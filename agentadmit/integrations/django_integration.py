"""
agentadmit.integrations.django_integration
-------------------------------------------
Django integration for AgentAdmit.

Usage:
    # settings.py
    MIDDLEWARE = [
        ...
        'agentadmit.integrations.django_integration.AgentAdmitMiddleware',
    ]

    AGENTADMIT_CONFIG = {
        'config_path': 'agentadmit.yaml',
        'users_collection': 'users',
        # ... or pass get_current_user, verify_user_token, etc.
    }

    # views.py
    from agentadmit.integrations.django_integration import require_scope_if_agent

    @require_scope_if_agent("read:orders")
    def get_orders(request):
        user = request.agentadmit_user
        ...

    # urls.py
    from agentadmit.integrations.django_integration import agentadmit_urls
    urlpatterns = [
        path('', include(agentadmit_urls)),
    ]
"""

import functools
import json
import logging
import secrets
from datetime import datetime
from typing import Callable, Optional

import httpx
from django.http import JsonResponse
from django.urls import path
from django.conf import settings

from agentadmit.auth import _active_refusal_payload, _attach_agent_designation, _introspect_with_retry, _report_outcome_from_status, _request_attestation, presence_verified
from agentadmit.config import load_config, get_config, get_scope_metadata, get_duration_options
from agentadmit.exceptions import IntrospectionUnavailableError, RateLimitError, VerifyRefusedError, verify_refused_error
from agentadmit.models import AppAttestedPresence, revocation_receipt_fields
from agentadmit.storage import create_storage

logger = logging.getLogger(__name__)

AGENTADMIT_VERSION = "0.1"

# Module-level state (initialized by middleware)
_storage = None
_config = None
_get_current_user = None
_verify_user_token = None
_determine_role = lambda u: "user"
_get_user_tier = None
_validate_scopes = None
_get_endpoints_for_scopes = lambda s: []
_require_token_mint_presence = None


def _init():
    """Initialize AgentAdmit from Django settings."""
    global _storage, _config, _get_current_user, _verify_user_token
    global _determine_role, _get_user_tier, _validate_scopes, _get_endpoints_for_scopes
    global _require_token_mint_presence

    if _config is not None:
        return  # Already initialized

    aa_settings = getattr(settings, 'AGENTADMIT_CONFIG', {})
    config_path = aa_settings.get('config_path', 'agentadmit.yaml')

    _config = load_config(config_path)
    _storage = create_storage(_config)

    if hasattr(_storage, 'set_users_collection'):
        _storage.set_users_collection(aa_settings.get('users_collection', 'users'))

    # Callbacks from settings
    _get_current_user = aa_settings.get('get_current_user')
    _verify_user_token = aa_settings.get('verify_user_token')
    _determine_role = aa_settings.get('determine_role', lambda u: "user")
    _get_user_tier = aa_settings.get('get_user_tier', lambda u: _config.default_tier)
    _get_endpoints_for_scopes = aa_settings.get('get_endpoints_for_scopes', lambda s: [])
    _require_token_mint_presence = aa_settings.get('require_token_mint_presence')

    if aa_settings.get('validate_scopes'):
        _validate_scopes = aa_settings['validate_scopes']
    else:
        valid_names = {s.name for s in _config.scopes}
        _validate_scopes = lambda scopes, user: (
            all(s in valid_names for s in scopes),
            [s for s in scopes if s not in valid_names],
        )

    logger.info("AgentAdmit Django integration initialized: %d scopes", len(_config.scopes))


def _get_bearer_token(request) -> Optional[str]:
    """Extract bearer token from request."""
    auth = request.META.get('HTTP_AUTHORIZATION', '')
    if auth.startswith('Bearer '):
        return auth[7:]
    return None


def _validate_agent_token(token: str, request=None, scope_used: Optional[str] = None) -> dict:
    """Validate an ag_at_ token via mandatory introspection.

    ``scope_used`` (1.10.0) is the scope the calling decorator enforces;
    it rides the verify call as audit telemetry along with the inbound
    endpoint (path only, query stripped) and method from ``request``.
    """
    _init()
    if not token.startswith(_config.token_prefix_access):
        raise ValueError("Not an AgentAdmit token")

    endpoint = getattr(request, "path", None) if request is not None else None
    method = (getattr(request, "method", "") or "").upper() or None if request is not None else None
    endpoint = endpoint[:500] if endpoint else None
    method = method[:20] if method else None
    action_attestation_id = _request_attestation(request)

    # MANDATORY INTROSPECTION — validate via AgentAdmit hosted service,
    # using the shared retry client (429 backoff, capped Retry-After, 120s
    # wait budget). RateLimitError propagates to the callers, which surface
    # 502 — a rate-limited introspection is a service condition, not an
    # invalid token.
    try:
        resp = _introspect_with_retry(
            _config.agentadmit_verify_url,
            token,
            _config.app_id,
            _config.api_key,
            scope_used=scope_used,
            endpoint=endpoint,
            method=method,
            action_attestation_id=action_attestation_id,
        )
    except RateLimitError:
        raise
    except Exception as exc:
        # Network failure (the shared client raises FastAPI's
        # HTTPException(502); any transport error lands here too).
        raise IntrospectionUnavailableError("Could not reach AgentAdmit verification service") from exc

    if resp.status_code == 401:
        err_data = resp.json() if "application/json" in resp.headers.get("content-type", "") else {}
        raise ValueError(err_data.get("error_description", "Token validation failed"))

    if resp.status_code != 200:
        raise IntrospectionUnavailableError(f"Verification service returned {resp.status_code}")

    data = resp.json()

    # Check active flag — must be the boolean True, not just truthy.
    if data.get("active") is not True:
        reason = data.get("error", "invalid_token")
        raise ValueError(f"Token is not active: {reason}")

    # Active-but-refused (1.10.0, fail-closed): an error field on an active
    # response is a per-call denial (insufficient_scope, bound_exceeded, or
    # a future refusal class) — surface 403, never pass through. Checked
    # before field validation: refusal responses omit identity fields.
    refusal = _active_refusal_payload(data, scope_used)
    if refusal is not None:
        raise verify_refused_error(refusal)  # ConfirmationRequiredError when typed

    # M5: Validate field types to block NoSQL-injection via crafted responses.
    scopes = data.get("scopes", [])
    user_id = data.get("user_id")
    connection_id = data.get("connection_id")
    agent_id = data.get("agent_id")

    type_errors = []
    if user_id is not None and not isinstance(user_id, str):
        type_errors.append(f"user_id must be str, got {type(user_id).__name__}")
    if connection_id is not None and not isinstance(connection_id, str):
        type_errors.append(f"connection_id must be str, got {type(connection_id).__name__}")
    if agent_id is not None and not isinstance(agent_id, str):
        type_errors.append(f"agent_id must be str, got {type(agent_id).__name__}")
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
        type_errors.append("scopes must be a list of str")

    if type_errors:
        logger.warning(
            "AgentAdmit introspection response failed type validation: %s",
            "; ".join(type_errors),
        )
        raise ValueError("Introspection response failed type validation")

    if not user_id:
        raise ValueError("Introspection returned no user")

    # user_id is str (type-checked above) — safe to pass to storage.
    user = _storage.get_user(user_id, _config.user_lookup_field) or {"user_id": user_id}
    connection = {"connection_id": connection_id, "scopes": scopes, "agent_label": data.get("agent_label", "Unknown Agent")}

    context = {"user": user, "connection": connection, "scopes": scopes}

    # Human-presence fact (WebAuthn step-up) rides along when the platform
    # returns it (additive). Same strictness as `active`: verified must be a
    # real bool, never coerced.
    presence = data.get("presence")
    if isinstance(presence, dict) and isinstance(presence.get("verified"), bool):
        context["presence"] = presence

    # Declared purpose rides along when the platform returns it (additive):
    # the user-facing reason recorded on the grant at the consent moment.
    # Review-time record only, never an enforcement input; authorization
    # decisions ride scopes, connection status, and consent.
    purpose = data.get("purpose")
    if isinstance(purpose, str):
        context["purpose"] = purpose

    # User-declared intent rides along the same way (additive): the user's
    # own words, typed at the consent moment (distinct from purpose, which
    # is the app's words). Review-time record only, never an enforcement
    # input.
    user_intent = data.get("user_intent")
    if isinstance(user_intent, str):
        context["user_intent"] = user_intent

    # Agent designation (1.14.0): who the user named, and what the agent
    # reported about itself. Review-time records only.
    _attach_agent_designation(context, data)

    return context


def _log_access(ctx, scope, request):
    """Write audit log."""
    try:
        conn = ctx.get("connection") or {}
        user = ctx.get("user") or {}
        _storage.log_access({
            "timestamp": datetime.utcnow(),
            "connection_id": conn.get("connection_id", "unknown"),
            "user_id": user.get(_config.user_lookup_field, "unknown"),
            "scope_used": scope,
            "resource": request.path,
            "method": request.method,
            "agent_label": conn.get("agent_label", "Unknown Agent"),
        })
    except Exception as exc:
        logger.error("Audit log failed: %s", exc)


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class AgentAdmitMiddleware:
    """Django middleware that initializes AgentAdmit and attaches auth context to requests."""

    def __init__(self, get_response):
        self.get_response = get_response
        _init()

    def __call__(self, request):
        token = _get_bearer_token(request)
        request.agentadmit_user = None
        if token and token.startswith(_config.token_prefix_access):
            # A token that CLAIMS to be an AgentAdmit token but fails
            # introspection is rejected here — silently treating it as an
            # anonymous request would let a forged/revoked token reach views
            # that use `agentadmit_user is None` to mean "no agent involved".
            try:
                ctx = _validate_agent_token(token, request=request)
                request.agentadmit_user = {"auth_type": "agent", **ctx}
            except RateLimitError:
                return JsonResponse({
                    "error": "rate_limited",
                    "error_description": "Authorization service is rate limiting; retry later",
                }, status=502)
            except IntrospectionUnavailableError as e:
                return JsonResponse({"error": "service_unavailable", "error_description": str(e)}, status=502)
            except VerifyRefusedError as e:
                return JsonResponse(e.payload, status=403)
            except Exception as e:
                return JsonResponse({"error": "invalid_token", "error_description": str(e)}, status=401)

        return self.get_response(request)


# ---------------------------------------------------------------------------
# Decorators
# ---------------------------------------------------------------------------

def require_scope(scope: str, report_outcome: bool = False):
    """Decorator: require scope (agent-only)."""
    def decorator(view_func):
        @functools.wraps(view_func)
        def wrapped(request, *args, **kwargs):
            _init()
            token = _get_bearer_token(request)
            if not token or not token.startswith(_config.token_prefix_access):
                return JsonResponse({"error": "invalid_token"}, status=401)

            try:
                ctx = _validate_agent_token(token, request=request, scope_used=scope)
            except RateLimitError:
                return JsonResponse({
                    "error": "rate_limited",
                    "error_description": "Authorization service is rate limiting; retry later",
                }, status=502)
            except IntrospectionUnavailableError as e:
                return JsonResponse({"error": "service_unavailable", "error_description": str(e)}, status=502)
            except VerifyRefusedError as e:
                return JsonResponse(e.payload, status=403)
            except Exception as e:
                return JsonResponse({"error": "invalid_token", "error_description": str(e)}, status=401)

            if scope not in ctx.get("scopes", []):
                return JsonResponse({"error": "insufficient_scope", "required_scope": scope}, status=403)

            _log_access(ctx, scope, request)
            request.agentadmit_user = {"auth_type": "agent", **ctx}
            response = view_func(request, *args, **kwargs)
            if report_outcome:
                _report_outcome_from_status(ctx.get("audit_row_id"), getattr(response, "status_code", None))
            return response
        return wrapped
    return decorator


def require_presence():
    """Decorator: require a presence-verified connection (agent-only).

    Fail closed: 403 presence_required when the connection was minted
    without a completed WebAuthn ceremony, including all connections from
    servers that predate the presence feature. Missing/non-agent tokens
    get 401, exactly as require_scope behaves.
    """
    def decorator(view_func):
        @functools.wraps(view_func)
        def wrapped(request, *args, **kwargs):
            _init()
            token = _get_bearer_token(request)
            if not token or not token.startswith(_config.token_prefix_access):
                return JsonResponse({"error": "invalid_token"}, status=401)

            try:
                ctx = _validate_agent_token(token, request=request)
            except RateLimitError:
                return JsonResponse({
                    "error": "rate_limited",
                    "error_description": "Authorization service is rate limiting; retry later",
                }, status=502)
            except IntrospectionUnavailableError as e:
                return JsonResponse({"error": "service_unavailable", "error_description": str(e)}, status=502)
            except VerifyRefusedError as e:
                return JsonResponse(e.payload, status=403)
            except Exception as e:
                return JsonResponse({"error": "invalid_token", "error_description": str(e)}, status=401)

            if not presence_verified(ctx):
                return JsonResponse({
                    "error": "presence_required",
                    "error_description": "This action requires a connection authorized with human presence verification.",
                }, status=403)

            request.agentadmit_user = {"auth_type": "agent", **ctx}
            return view_func(request, *args, **kwargs)
        return wrapped
    return decorator


def require_scope_if_agent(scope: str, report_outcome: bool = False):
    """Decorator: enforce scope only for agent tokens."""
    def decorator(view_func):
        @functools.wraps(view_func)
        def wrapped(request, *args, **kwargs):
            _init()
            token = _get_bearer_token(request)
            if not token or not token.startswith(_config.token_prefix_access):
                return view_func(request, *args, **kwargs)

            try:
                ctx = _validate_agent_token(token, request=request, scope_used=scope)
            except RateLimitError:
                return JsonResponse({
                    "error": "rate_limited",
                    "error_description": "Authorization service is rate limiting; retry later",
                }, status=502)
            except IntrospectionUnavailableError as e:
                return JsonResponse({"error": "service_unavailable", "error_description": str(e)}, status=502)
            except VerifyRefusedError as e:
                return JsonResponse(e.payload, status=403)
            except Exception as e:
                return JsonResponse({"error": "invalid_token", "error_description": str(e)}, status=401)

            if scope not in ctx.get("scopes", []):
                return JsonResponse({"error": "insufficient_scope", "required_scope": scope}, status=403)

            _log_access(ctx, scope, request)
            request.agentadmit_user = {"auth_type": "agent", **ctx}
            response = view_func(request, *args, **kwargs)
            if report_outcome:
                _report_outcome_from_status(ctx.get("audit_row_id"), getattr(response, "status_code", None))
            return response
        return wrapped
    return decorator


# ---------------------------------------------------------------------------
# JWT helper — DEPRECATED: AgentAdmit is a hosted service. All token
# operations go through the hosted service at agentadmit_api_url.
# No local JWT signing, no local key management.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# URL views
# ---------------------------------------------------------------------------

def discovery_view(request):
    _init()
    base = _config.api_base_url.rstrip("/")
    return JsonResponse({
        "agentadmit_version": AGENTADMIT_VERSION,
        "issuer": base,
        "app_name": _config.app_name,
        "api_base_url": base,
        "agentadmit_service_url": _config.agentadmit_api_url,
        "token_endpoint": f"{base}{_config.route_prefix}/token",
        "revocation_endpoint": f"{base}{_config.route_prefix}/revoke",
        "scopes_endpoint": f"{base}{_config.route_prefix}/scopes",
        "scopes_supported": [s.name for s in _config.scopes],
        "duration_options": get_duration_options(),
    })


def scopes_view(request):
    _init()
    return JsonResponse({"scopes": get_scope_metadata(), "roles": list(set(s.role for s in _config.scopes))})


def generate_token_view(request):
    """Generate a connection token via the AgentAdmit hosted service."""
    _init()
    if request.method != "POST":
        return JsonResponse({"error": "method_not_allowed"}, status=405)

    if not _get_current_user:
        return JsonResponse({"error": "not_configured"}, status=500)

    current_user = _get_current_user(request)
    if not current_user:
        return JsonResponse({"error": "unauthorized"}, status=401)

    data = json.loads(request.body)
    scopes = data.get("scopes", [])

    all_valid, invalid = _validate_scopes(scopes, current_user)
    if not all_valid:
        return JsonResponse({"error": "invalid_scope", "invalid_scopes": invalid}, status=400)

    # Declared purpose: the user-facing reason recorded on the grant at the
    # consent moment. Review-time record only, never an enforcement input;
    # authorization decisions ride scopes, connection status, and consent.
    # Local length check (1–300) before any hosted call — and before the
    # presence hook, so an invalid request never spends an attestation.
    purpose = data.get("purpose")
    if purpose is not None and (
        not isinstance(purpose, str) or not (1 <= len(purpose) <= 300)
    ):
        return JsonResponse({
            "error": "invalid_request",
            "error_description": "purpose must be a string between 1 and 300 characters.",
        }, status=400)

    # User-declared intent: the user's own words, typed at the consent moment
    # (distinct from purpose, which is the app's words). Review-time record
    # only, never an enforcement input. Same local length check (1–300)
    # before any hosted call — and before the presence hook.
    user_intent = data.get("user_intent")
    if user_intent is not None and (
        not isinstance(user_intent, str) or not (1 <= len(user_intent) <= 300)
    ):
        return JsonResponse({
            "error": "invalid_request",
            "error_description": "user_intent must be a string between 1 and 300 characters.",
        }, status=400)

    user_id = current_user.get(_config.user_lookup_field)
    role = _determine_role(current_user)

    presence_fact = None
    if _require_token_mint_presence is not None:
        # Presence gate: the hook RAISES to deny. It may return an
        # AppAttestedPresence to forward the consumed ceremony's fact to the
        # hosted service. Any OTHER non-None return is a contract violation
        # -> fail closed (500), never a passthrough.
        presence_result = _require_token_mint_presence(
            request=request,
            current_user=current_user,
            body=data,
        )
        if isinstance(presence_result, AppAttestedPresence):
            presence_fact = presence_result
        elif presence_result is not None:
            return JsonResponse({
                "error": "presence_hook_misconfigured",
                "error_description": "The token-mint presence hook must raise to deny; it may only return None or an AppAttestedPresence.",
            }, status=500)

    # duration_seconds is tri-state: key absent → hosted default (30 days);
    # explicit null → until revoked; integer → explicit duration.
    payload = {
        "user_id": str(user_id),
        "scopes": scopes,
        "role": role,
    }
    if "duration_seconds" in data:
        payload["duration_seconds"] = data["duration_seconds"]
    # Declared purpose is optional: include when provided, omit entirely when
    # absent (the hosted service rejects explicit nulls).
    if purpose is not None:
        payload["purpose"] = purpose
    # User-declared intent is optional too: include when provided, omit
    # entirely when absent.
    if user_intent is not None:
        payload["user_intent"] = user_intent
    # App-attested presence: the hook verified and consumed the app's own
    # ceremony attestation and returned the fact.
    if presence_fact is not None:
        payload["presence"] = presence_fact.to_wire()

    try:
        resp = httpx.post(
            f"{_config.agentadmit_api_url.rstrip('/')}/api/v1/apps/{_config.app_id}/token",
            headers={
                "Authorization": f"Bearer {_config.api_key}",
                "Content-Type": "application/json",
                "X-App-Id": _config.app_id,
            },
            json=payload,
            timeout=10,
        )
    except httpx.HTTPError as exc:
        return JsonResponse({"error": "service_unavailable", "error_description": str(exc)}, status=502)

    if resp.status_code not in (200, 201):
        logger.error("Hosted token generation failed: %s %s", resp.status_code, resp.text[:500])
        return JsonResponse({"error": "token_generation_failed", "error_description": "Authorization service could not generate token"}, status=502)

    token_data = resp.json()

    # Store a local record so /connections and revoke have something to
    # operate on (parity with the FastAPI router).
    try:
        _storage.store_connection({
            "connection_id": token_data.get("connection_id") or f"conn_{secrets.token_urlsafe(16)}",
            "user_id": str(user_id),
            "scopes": scopes,
            "role": role,
            "agent_label": data.get("label"),
            # Declared purpose is persisted locally so GET /connections
            # (served from this store) can surface it.
            "purpose": purpose,
            # User-declared intent is persisted locally for the same reason.
            "user_intent": user_intent,
            # App-attested presence fact is persisted locally so GET
            # /connections can surface it.
            "presence": presence_fact.to_wire() if presence_fact is not None else None,
            "duration_seconds": data.get("duration_seconds") if "duration_seconds" in data else None,
            "status": "active",
        })
    except Exception as exc:
        logger.error("Local connection store failed: %s", exc)

    return JsonResponse({
        "connection_token": token_data.get("token"),
        "expires_in": token_data.get("expires_in") or _config.connection_token_ttl,
        "scopes": scopes,
    })


def token_exchange_view(request):
    """Exchange a connection token for an access token via the AgentAdmit hosted service."""
    _init()
    if request.method != "POST":
        return JsonResponse({"error": "method_not_allowed"}, status=405)

    data = json.loads(request.body)
    if data.get("grant_type") != "connection_token":
        return JsonResponse({"error": "unsupported_grant_type"}, status=400)

    connection_token = data.get("connection_token")
    if not connection_token:
        return JsonResponse({"error": "invalid_request"}, status=400)

    # Optional fields must be OMITTED when absent: the hosted /api/v1/exchange
    # rejects explicit JSON nulls ("Expected string, received null"). Parity
    # with the FastAPI router's v1.1.0 fix.
    exchange_payload = {"token": connection_token}
    for field in ("agent_label", "agent_id", "agent_metadata", "agent_platform", "agent_model"):
        if data.get(field) is not None:
            exchange_payload[field] = data[field]

    try:
        # No API key on /exchange — the connection token is the credential.
        resp = httpx.post(
            f"{_config.agentadmit_api_url.rstrip('/')}/api/v1/exchange",
            headers={
                "Content-Type": "application/json",
                "X-App-Id": _config.app_id,
            },
            json=exchange_payload,
            timeout=10,
        )
    except httpx.HTTPError as exc:
        return JsonResponse({"error": "service_unavailable", "error_description": str(exc)}, status=502)

    if resp.status_code != 200:
        try:
            return JsonResponse(resp.json(), status=resp.status_code if resp.status_code < 500 else 502)
        except Exception:
            return JsonResponse({"error": "exchange_failed"}, status=502)

    exchange_data = resp.json()
    if _get_endpoints_for_scopes and exchange_data.get("scopes"):
        exchange_data["endpoints"] = _get_endpoints_for_scopes(exchange_data["scopes"])
    return JsonResponse(exchange_data)


def connections_view(request):
    _init()
    if not _get_current_user:
        return JsonResponse({"error": "not_configured"}, status=500)
    current_user = _get_current_user(request)
    if not current_user:
        return JsonResponse({"error": "unauthorized"}, status=401)
    user_id = current_user.get(_config.user_lookup_field)
    connections = _storage.list_connections(user_id)
    return JsonResponse({"connections": connections, "total": len(connections)})


def delete_connection_view(request, connection_id):
    _init()
    if request.method != "DELETE":
        return JsonResponse({"error": "method_not_allowed"}, status=405)
    if not _get_current_user:
        return JsonResponse({"error": "not_configured"}, status=500)
    current_user = _get_current_user(request)
    if not current_user:
        return JsonResponse({"error": "unauthorized"}, status=401)
    user_id = current_user.get(_config.user_lookup_field)
    conn = _storage.get_connection(connection_id)
    if not conn or conn.get("user_id") != user_id:
        return JsonResponse({"error": "not_found"}, status=404)
    # Revoke at the hosted service FIRST — that's where enforcement happens.
    # If this fails, the agent's token still verifies, so claiming
    # revoked=True would be false comfort. 404 means the hosted service has
    # no such connection — nothing to revoke there.
    try:
        resp = httpx.post(
            f"{_config.agentadmit_api_url.rstrip('/')}/api/v1/revoke",
            headers={
                "Authorization": f"Bearer {_config.api_key}",
                "Content-Type": "application/json",
                "X-App-Id": _config.app_id,
            },
            json={"connection_id": connection_id, "reason": "user_requested"},
            timeout=10,
        )
    except httpx.HTTPError as exc:
        logger.error("Hosted revoke failed for %s: %s", connection_id, exc)
        return JsonResponse({
            "revoked": False,
            "error": "revoke_failed",
            "error_description": "Authorization service could not be reached. Try again.",
        }, status=502)
    if not (200 <= resp.status_code < 300 or resp.status_code == 404):
        logger.error("Hosted revoke failed for %s: HTTP %s", connection_id, resp.status_code)
        return JsonResponse({
            "revoked": False,
            "error": "revoke_failed",
            "error_description": "Authorization service could not revoke the connection. Try again.",
        }, status=502)
    _storage.revoke_connection(connection_id)
    # A signed revocation receipt from the hosted answer, when present,
    # goes back to the person who revoked; absent fields stay absent.
    receipt = {}
    if 200 <= resp.status_code < 300:
        try:
            receipt = revocation_receipt_fields(resp.json())
        except ValueError:
            receipt = {}
    return JsonResponse({"revoked": True, "connection_id": connection_id, **receipt})


def durations_view(request):
    _init()
    return JsonResponse({"durations": get_duration_options()})


# URL patterns — include in your urls.py:
#   from agentadmit.integrations.django_integration import agentadmit_urls
#   urlpatterns = [ path('', include(agentadmit_urls)) ]
agentadmit_urls = [
    path(".well-known/agentadmit", discovery_view),
    path("agentadmit/scopes", scopes_view),
    path("agentadmit/connections/generate-token", generate_token_view),
    path("agentadmit/token", token_exchange_view),
    path("agentadmit/connections", connections_view),
    path("agentadmit/connections/<str:connection_id>", delete_connection_view),
    path("agentadmit/durations", durations_view),
]
