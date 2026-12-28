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
    from agentadmit.integrations.django_integration import caller_consent

    @caller_consent(required_scope="read:orders")
    def get_orders(request):
        caller = request.agentadmit_caller  # caller_class; user, scopes for an agent
        ...

    # urls.py
    from agentadmit.integrations.django_integration import agentadmit_urls
    urlpatterns = [
        path('', include(agentadmit_urls)),
    ]
"""

import contextlib
import functools
import json
import logging
import secrets
from datetime import datetime
from typing import Callable, Optional

import httpx
from django.http import JsonResponse
from django.urls import path, resolve
from django.conf import settings

from agentadmit.auth import GateDecision, _active_refusal_payload, _attach_agent_designation, _introspect_with_retry, _request_attestation, presence_verified
from agentadmit.config import load_config, get_config, get_scope_metadata, get_duration_options
from agentadmit.exceptions import IntrospectionUnavailableError, RateLimitError, VerifyRefusedError, verify_refused_error
from agentadmit.integrations._gate import OutcomeReport, Refusal, VerifiedCall, decision_for, is_async_iterable, parse_bearer, settle_external_agent, settle_non_agent, verify_behind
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
    return parse_bearer(request.META.get('HTTP_AUTHORIZATION', ''))


def _validate_agent_token(token: str, request=None, scope_used: Optional[str] = None, consent_first: bool = False) -> dict:
    """Validate an ag_at_ token via mandatory introspection.

    ``scope_used`` (1.10.0) is the scope the calling decorator enforces;
    it rides the verify call as audit telemetry along with the inbound
    endpoint (path only, query stripped) and method from ``request``.
    ``consent_first`` asks the hosted service to decide consent before scope.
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
            consent_first=consent_first,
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

    # Consent verdict and audit row id (1.17.0): the consent gate decides on
    # the first; an outcome report needs the second. ``app_user_id`` is the
    # identifier the hosted service knows the data owner by.
    context["app_user_id"] = user_id
    consent = data.get("consent")
    if isinstance(consent, dict) and isinstance(consent.get("granted"), bool):
        context["consent"] = consent
    audit_row_id = data.get("audit_row_id")
    if isinstance(audit_row_id, str) and audit_row_id:
        context["audit_row_id"] = audit_row_id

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
# One verification per call, one report per verified call (1.17.0)
# ---------------------------------------------------------------------------

# What ``request.agentadmit_user`` holds between the middleware and the view's
# own gate: an agent is calling and nothing about it is verified yet. No scopes,
# no user, and not None (None means no agent is involved).
_UNVERIFIED_AGENT = {"auth_type": "agent", "verified": False, "user": None, "connection": None, "scopes": ()}


def _verifies_itself(wrapped):
    wrapped.agentadmit_verifies = True
    return wrapped


def _verifies(view_func, request) -> bool:
    """True when this view's own gate verifies the agent call.

    ``functools.wraps`` carries the mark through other decorators, and Django's
    ``as_view()`` carries it from ``dispatch``. A gate on a single handler
    (``method_decorator(gate)`` on ``post``) is found on the class.
    """
    if getattr(view_func, "agentadmit_verifies", False) is True:
        return True
    view_class = getattr(view_func, "view_class", None)
    method = getattr(request, "method", None)
    if view_class is None or not isinstance(method, str):
        return False
    name = method.lower()
    if name == "head" and not hasattr(view_class, "head"):
        name = "get"  # Django's View serves HEAD with get()
    return getattr(getattr(view_class, name, None), "agentadmit_verifies", False) is True


def _view_verifies_itself(request) -> bool:
    try:
        match = resolve(request.path_info, urlconf=getattr(request, "urlconf", None))
    except Exception:
        return False  # no such view, or no URL configuration: verify here
    return _verifies(match.func, request)


def _this_call(request) -> tuple:
    return getattr(request, "method", None), getattr(request, "path", None), _request_attestation(request)


def _agent_ctx(token: str, request, scope: Optional[str] = None) -> dict:
    """The verify answer: an outer gate's own when it verified this very call
    (for this scope, when one is asked for), else a new one."""
    call = getattr(request, "_agentadmit_verified_call", None)
    if call is not None and call.answers(token, scope, _this_call(request)):
        return call.ctx
    return verify_behind(
        call, token,
        lambda first: _validate_agent_token(token, request=request, scope_used=scope, consent_first=first),
    )


def _answered_by_outer_gate(request, ctx: dict) -> bool:
    outer = getattr(request, "_agentadmit_verified_call", None)
    return outer is not None and outer.ctx is ctx


@contextlib.contextmanager
def _serving(request, token: str, scope: Optional[str], ctx: dict, decision: Optional[GateDecision] = None):
    """While the view runs, gates inside it reuse this verified call.
    ``decision`` comes from a consent gate; any other gate hands on the one of
    the consent gate in front of it."""
    if _answered_by_outer_gate(request, ctx):
        yield  # the outer gate ends the record itself
        return
    outer = getattr(request, "_agentadmit_verified_call", None)
    call = VerifiedCall(token, scope, _this_call(request), ctx, decision or decision_for(outer, token))
    request._agentadmit_verified_call = call
    try:
        yield
    finally:
        call.live = False
        request._agentadmit_verified_call = outer


def _view_then_report(view_func, request, args, kwargs, audit_row_id: Optional[str]):
    """Run the view; have this verified call reported once.

    With the middleware installed the report carries the status Django really
    sends, a raised ``Http404`` or an unhandled exception included. Without it
    only a response the view returned can be seen.

    Django does not say whether an ordinary (not streamed) body reached the
    client: for those the report is the status the app answered with.
    """
    rows = getattr(request, "_agentadmit_outcome_rows", None)
    if rows is None:
        rows = request._agentadmit_outcome_rows = []
    new = bool(audit_row_id) and audit_row_id not in rows
    if new:
        rows.append(audit_row_id)
    response = view_func(request, *args, **kwargs)
    if new and not getattr(request, "_agentadmit_outcome_middleware", False):
        _report_when_sent(request, response, audit_row_id)
    return response


def _report_when_sent(request, response, audit_row_id: str) -> None:
    if not isinstance(getattr(response, "status_code", None), int):
        return
    report = OutcomeReport(_config, audit_row_id)
    if getattr(response, "streaming", False):
        # Setting the content again also turns a file into plain chunks, so a
        # transfer cut short is seen.
        chunks = response.streaming_content
        response.streaming_content = (
            report.watch_async(chunks) if is_async_iterable(chunks) else report.watch(chunks)
        )
    close = response.close

    def close_then_report():
        try:
            close()
        finally:
            if getattr(request, "method", None) == "HEAD" or response.status_code in (204, 304):
                report.complete = True  # these have no body to send
            report.finish(response.status_code)

    response.close = close_then_report


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------

class AgentAdmitMiddleware:
    """Django middleware that initializes AgentAdmit and attaches auth context to requests."""

    def __init__(self, get_response):
        self.get_response = get_response
        _init()

    def __call__(self, request):
        request._agentadmit_outcome_middleware = True
        response = self._respond(request)
        for audit_row_id in getattr(request, "_agentadmit_outcome_rows", None) or ():
            _report_when_sent(request, response, audit_row_id)
        return response

    def _respond(self, request):
        token = _get_bearer_token(request)
        request.agentadmit_user = None
        if token and token.startswith(_config.token_prefix_access):
            if _view_verifies_itself(request):
                # The view's own gate verifies this call, with its scope and
                # its consent question. Verifying here too would count the call
                # twice against the limit the user set (1.17.0).
                request.agentadmit_user = dict(_UNVERIFIED_AGENT)
                return self.get_response(request)
            refused = self._verify(request, token)
            if refused is not None:
                return refused

        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        """The view Django really chose must be the one that verifies.

        Another middleware can change the URL configuration after ``__call__``
        looked the view up. An agent call left to a gate that is not there is
        verified here, before the view runs.
        """
        user = getattr(request, "agentadmit_user", None)
        if (
            isinstance(user, dict)
            and user.get("verified") is False
            and not _verifies(view_func, request)
        ):
            return self._verify(request, _get_bearer_token(request))
        return None

    def _verify(self, request, token):
        """Verify and attach the context, or return the refusal response."""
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
        return None


# ---------------------------------------------------------------------------
# Decorators
# ---------------------------------------------------------------------------

def caller_consent(
    required_scope: Optional[str] = None,
    resolve_data_owner_id: Optional[Callable] = None,
    classify_non_agent: Optional[Callable] = None,
    scope_group: Optional[str] = None,
    gate_human: bool = False,
    report_outcome: bool = False,
):
    """Decorator: caller-identity consent, then scope, at one view (1.17.0).

    The gate for a view an agent may call. An agent call is verified once (the
    middleware leaves it to this gate; a scope gate behind it that names a
    scope this gate does not verifies once more), and the data owner's own choice about
    external agents is decided before the scope: ``require_scope`` and
    ``require_scope_if_agent`` alone do not read that choice.

    A request without an AgentAdmit token is a person's (or your in-app AI's,
    when ``classify_non_agent`` says so) and goes on to your own
    authentication: this is a consent gate, not an authenticator.

    Args:
        required_scope: The scope an external agent needs here.
        resolve_data_owner_id: ``(request) -> str``, your identifier for the
            data owner. Required for in-app AI and for ``gate_human``.
        classify_non_agent: ``(request) -> "in_app_ai" | "human_session"``,
            derived from the credential, never from a value the caller can set.
            Any other answer is refused with 500.
        scope_group: Optional finer consent group. A permitted agent call
            then also asks the Consent Ledger for this group (one more hosted
            call, counted like any consent check). On a confirm-each-time
            route, give the group to this gate and the scope to a scope gate
            behind it: the group is asked for after the verify call, so with
            both here a confirmation can be spent on a call the group refuses.
        gate_human: Also hold a person's call to a stored switch.
        report_outcome: Report the response status of a permitted agent call
            after the response. Off by default; meant for views that change
            something.

    In the view, ``request.agentadmit_caller`` holds the caller context for
    every class; ``request.agentadmit_user`` holds it for an external agent
    only. On a class-based view use
    ``method_decorator(caller_consent(...), name="dispatch")``.
    """
    def decorator(view_func):
        @functools.wraps(view_func)
        def wrapped(request, *args, **kwargs):
            _init()
            request.agentadmit_caller = None
            token = _get_bearer_token(request)
            if not token or not token.startswith(_config.token_prefix_access):
                request.agentadmit_user = None
                try:
                    request.agentadmit_caller = settle_non_agent(
                        _config, request, classify_non_agent, resolve_data_owner_id, scope_group, gate_human,
                    )
                except Refusal as e:
                    return JsonResponse(e.body, status=e.status)
                return view_func(request, *args, **kwargs)

            try:
                verified = _validate_agent_token(
                    token, request=request, scope_used=required_scope, consent_first=True,
                )
                ctx = settle_external_agent(_config, verified, required_scope, scope_group)
            except Refusal as e:
                return JsonResponse(e.body, status=e.status)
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

            if required_scope:
                _log_access(ctx, required_scope, request)
            request.agentadmit_user = ctx
            request.agentadmit_caller = ctx
            with _serving(request, token, required_scope, ctx, GateDecision.of(ctx)):
                return _view_then_report(
                    view_func, request, args, kwargs, ctx.get("audit_row_id") if report_outcome else None,
                )
        return _verifies_itself(wrapped)
    return decorator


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
                ctx = _agent_ctx(token, request, scope)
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

            if not _answered_by_outer_gate(request, ctx):
                _log_access(ctx, scope, request)
            request.agentadmit_user = {"auth_type": "agent", **ctx}
            with _serving(request, token, scope, ctx):
                return _view_then_report(
                    view_func, request, args, kwargs, ctx.get("audit_row_id") if report_outcome else None,
                )
        return _verifies_itself(wrapped)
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
                ctx = _agent_ctx(token, request)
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
            with _serving(request, token, None, ctx):
                return view_func(request, *args, **kwargs)
        return _verifies_itself(wrapped)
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
                ctx = _agent_ctx(token, request, scope)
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

            if not _answered_by_outer_gate(request, ctx):
                _log_access(ctx, scope, request)
            request.agentadmit_user = {"auth_type": "agent", **ctx}
            with _serving(request, token, scope, ctx):
                return _view_then_report(
                    view_func, request, args, kwargs, ctx.get("audit_row_id") if report_outcome else None,
                )
        return _verifies_itself(wrapped)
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
