"""
agentadmit.integrations.flask_integration
------------------------------------------
Flask integration for AgentAdmit.

Usage:
    from flask import Flask
    from agentadmit.integrations.flask_integration import AgentAdmitFlask

    app = Flask(__name__)
    aa = AgentAdmitFlask(app, config_path="agentadmit.yaml")

    @app.route("/api/orders")
    @aa.caller_consent(required_scope="read:orders")
    def get_orders():
        caller = g.agentadmit_caller  # caller_class; user, scopes for an agent
        ...
"""

import contextlib
import functools
import logging
import secrets
from datetime import datetime
from typing import Callable, Optional

import httpx
from flask import Blueprint, Flask, g, has_app_context, has_request_context, jsonify, request

from agentadmit.auth import GateDecision, _active_refusal_payload, _attach_agent_designation, _introspect_with_retry, _request_attestation, presence_verified
from agentadmit.config import load_config, get_config, get_scope_metadata, get_duration_options, get_tier_limits
from agentadmit.integrations._gate import OUTCOME_ENVIRON_KEY, OutcomeReport, OutcomeWSGI, Refusal, VerifiedCall, decision_for, parse_bearer, settle_external_agent, settle_non_agent, verify_behind
from agentadmit.models import AppAttestedPresence, revocation_receipt_fields
from agentadmit.storage import create_storage, StorageBackend
from agentadmit.exceptions import ConfigurationError, IntrospectionUnavailableError, RateLimitError, VerifyRefusedError, verify_refused_error

logger = logging.getLogger(__name__)

AGENTADMIT_VERSION = "0.1"


class _OwnCaller:
    """Keeps one request's caller out of another's.

    ``g`` belongs to the application context, and requests can share one: a
    view that calls its own app, or requests made one after another inside
    ``with app.app_context()``. Every request starts without a caller. For a
    view that calls its own app, the inner request's caller is on ``g`` only
    while the inner request runs, a streamed body included, and the outer
    view's own is there the rest of the time. A request made in an app context
    alone leaves its caller on ``g`` to be read afterwards, and its body still
    reads its own when another request came in between.
    """

    def __init__(self, wsgi_app):
        self._wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        if not has_request_context():
            if not has_app_context():
                return self._wsgi_app(environ, start_response)
            body = _OwnBody(g._get_current_object())
            _swap_caller(body.holder, {})
            chunks = self._wsgi_app(environ, start_response)
            body.caller = _caller_on(body.holder)
            return body.over(chunks)
        body = _OwnBody(g._get_current_object())
        return body.run(lambda: body.over(self._wsgi_app(environ, start_response)))


def _caller_on(holder) -> dict:
    return {name: holder.get(name) for name in ("agent_ctx", "agentadmit_caller") if name in holder}


def _swap_caller(holder, fields: dict) -> dict:
    """Put these caller fields on ``g`` and return the ones that were there."""
    before = _caller_on(holder)
    for name in before:
        holder.pop(name)
    for name, value in fields.items():
        setattr(holder, name, value)
    return before


class _OwnBody:
    """The body of one request, read with that request's caller on ``g``."""

    def __init__(self, holder):
        self.holder = holder
        self.caller = {}

    def run(self, step):
        outer = _swap_caller(self.holder, self.caller)
        try:
            return step()
        finally:
            self.caller = _swap_caller(self.holder, outer)

    def over(self, body):
        self._body = body
        self._chunks = iter(body)
        return self

    def __iter__(self):
        return self

    def __next__(self):
        return self.run(lambda: next(self._chunks))

    def close(self):
        close = getattr(self._body, "close", None)
        if close is not None:
            self.run(close)


class AgentAdmitFlask:
    """
    Flask integration for AgentAdmit.

    Registers a Blueprint with all AgentAdmit endpoints and provides
    decorators for scope enforcement.
    """

    def __init__(
        self,
        app: Flask = None,
        config_path: str = "agentadmit.yaml",
        get_current_user: Callable = None,
        verify_user_token: Callable = None,
        determine_role: Callable = None,
        get_user_tier: Callable = None,
        validate_scopes: Callable = None,
        get_endpoints_for_scopes: Callable = None,
        require_token_mint_presence: Callable = None,
        users_collection: str = "users",
        auto_generate_keys: bool = True,
    ):
        self.config = load_config(config_path)
        self.storage = create_storage(self.config)
        self._get_current_user = get_current_user
        self._verify_user_token = verify_user_token
        self._determine_role = determine_role or (lambda u: "user")
        self._get_user_tier = get_user_tier or (lambda u: self.config.default_tier)
        self._get_endpoints_for_scopes = get_endpoints_for_scopes or (lambda s: [])
        self._require_token_mint_presence = require_token_mint_presence

        if validate_scopes:
            self._validate_scopes = validate_scopes
        else:
            valid_names = {s.name for s in self.config.scopes}
            self._validate_scopes = lambda scopes, user: (
                all(s in valid_names for s in scopes),
                [s for s in scopes if s not in valid_names],
            )

        # Set users collection
        if hasattr(self.storage, 'set_users_collection'):
            self.storage.set_users_collection(users_collection)

        if app:
            self.init_app(app)

    def init_app(self, app: Flask):
        """Register the AgentAdmit blueprint with the Flask app."""
        bp = self._create_blueprint()
        app.register_blueprint(bp)
        app.wsgi_app = _OwnCaller(OutcomeWSGI(app.wsgi_app))
        logger.info("AgentAdmit Flask integration registered: %d scopes", len(self.config.scopes))

    def _get_bearer_token(self) -> Optional[str]:
        """Extract bearer token from Authorization header."""
        return parse_bearer(request.headers.get("Authorization", ""))

    def _validate_agent_token(self, token: str, scope_used: Optional[str] = None, consent_first: bool = False) -> dict:
        """Validate an ag_at_ token via mandatory introspection.

        ``scope_used`` (1.10.0) is the scope the calling decorator enforces;
        it rides the verify call as audit telemetry along with the inbound
        endpoint (path only, query stripped) and method. ``consent_first``
        asks the hosted service to decide consent before scope.
        """
        if not token.startswith(self.config.token_prefix_access):
            raise ValueError("Not an AgentAdmit access token")

        try:
            endpoint = (request.path or None) if request else None
            method = ((request.method or "").upper() or None) if request else None
        except RuntimeError:  # outside a request context
            endpoint, method = None, None
        endpoint = endpoint[:500] if endpoint else None
        method = method[:20] if method else None
        try:
            action_attestation_id = _request_attestation(request) if request else None
        except RuntimeError:
            action_attestation_id = None

        # MANDATORY INTROSPECTION — validate via AgentAdmit hosted service,
        # using the shared retry client (429 backoff, capped Retry-After,
        # 120s wait budget). RateLimitError propagates to the decorators,
        # which surface 502 — a rate-limited introspection is a service
        # condition, not an invalid token.
        try:
            resp = _introspect_with_retry(
                self.config.agentadmit_verify_url,
                token,
                self.config.app_id,
                self.config.api_key,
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

        # Active-but-refused (1.10.0, fail-closed): an error field on an
        # active response is a per-call denial (insufficient_scope,
        # bound_exceeded, or a future refusal class) — surface 403, never
        # pass through. Checked before field validation: refusal responses
        # deliberately omit identity fields.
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
        user = self.storage.get_user(user_id, self.config.user_lookup_field) or {"user_id": user_id}
        connection = {"connection_id": connection_id, "scopes": scopes, "agent_label": data.get("agent_label", "Unknown Agent")}

        context = {"user": user, "connection": connection, "scopes": scopes}

        # Human-presence fact (WebAuthn step-up) rides along when the platform
        # returns it (additive). Same strictness as `active`: verified must be
        # a real bool, never coerced.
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

        # User-declared intent rides along the same way (additive): the
        # user's own words, typed at the consent moment (distinct from
        # purpose, which is the app's words). Review-time record only, never
        # an enforcement input.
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

    def get_current_user_or_agent(self) -> dict:
        """Get the current user or agent from the request."""
        token = self._get_bearer_token()
        if not token:
            return None

        if token.startswith(self.config.token_prefix_access):
            ctx = self._agent_ctx(token)
            return {"auth_type": "agent", **ctx}
        else:
            if self._verify_user_token:
                user_id = self._verify_user_token(token)
                user = self.storage.get_user(user_id, self.config.user_lookup_field)
                return {"auth_type": "user", "user": user, "scopes": ["*"], "connection": None}
            return None

    # The record lives on this request, not on ``g``: a view that calls its own
    # app shares ``g`` with the inner request. The key names this instance.
    @property
    def _call_key(self) -> str:
        return f"agentadmit.verified_call.{id(self)}"

    def _outer_call(self) -> Optional[VerifiedCall]:
        return request.environ.get(self._call_key)

    @staticmethod
    def _this_call() -> tuple:
        return request.method, request.path, _request_attestation(request)

    def _agent_ctx(self, token: str, scope: Optional[str] = None) -> dict:
        """The verify answer: an outer gate's own when it verified this very
        call (for this scope, when one is asked for), else a new one."""
        call = self._outer_call()
        if call is not None and call.answers(token, scope, self._this_call()):
            return call.ctx
        return verify_behind(
            call, token, lambda first: self._validate_agent_token(token, scope_used=scope, consent_first=first),
        )

    def _answered_by_outer_gate(self, ctx: dict) -> bool:
        outer = self._outer_call()
        return outer is not None and outer.ctx is ctx

    @contextlib.contextmanager
    def _serving(self, token: str, scope: Optional[str], ctx: dict, decision: Optional[GateDecision] = None):
        """While the view runs, gates and readers inside it reuse this call.
        ``decision`` comes from a consent gate; any other gate hands on the
        one of the consent gate in front of it."""
        if self._answered_by_outer_gate(ctx):
            yield  # the outer gate ends the record itself
            return
        outer = self._outer_call()
        call = VerifiedCall(token, scope, self._this_call(), ctx, decision or decision_for(outer, token))
        request.environ[self._call_key] = call
        try:
            yield
        finally:
            call.live = False
            request.environ[self._call_key] = outer

    def _report_when_sent(self, audit_row_id: Optional[str]) -> None:
        """Have this verified call reported once, by the status really sent."""
        if not audit_row_id:
            return
        reports = request.environ.get(OUTCOME_ENVIRON_KEY)
        if reports is None:
            logger.error("report_outcome=True has no effect: call init_app(app) on the app that serves this route.")
            return
        if all(r.audit_row_id != audit_row_id for r in reports):
            reports.append(OutcomeReport(self.config, audit_row_id))

    def caller_consent(
        self,
        required_scope: Optional[str] = None,
        resolve_data_owner_id: Optional[Callable] = None,
        classify_non_agent: Optional[Callable] = None,
        scope_group: Optional[str] = None,
        gate_human: bool = False,
        report_outcome: bool = False,
    ):
        """Decorator: caller-identity consent, then scope, at one endpoint (1.17.0).

        The gate for a route an agent may call. An agent call is verified once
        (once more by a scope gate behind it that names a scope this gate does
        not), and the data owner's own choice about external agents is decided before
        the scope: ``require_scope`` and ``require_scope_if_agent`` alone do
        not read that choice.

        A request without an AgentAdmit token is a person's (or your in-app
        AI's, when ``classify_non_agent`` says so) and goes on to your own
        authentication: this is a consent gate, not an authenticator.

        Args:
            required_scope: The scope an external agent needs here.
            resolve_data_owner_id: ``(request) -> str``, your identifier for
                the data owner. Required for in-app AI and for ``gate_human``.
            classify_non_agent: ``(request) -> "in_app_ai" | "human_session"``,
                derived from the credential, never from a value the caller can
                set. Any other answer is refused with 500.
            scope_group: Optional finer consent group. A permitted agent call
                then also asks the Consent Ledger for this group (one more hosted
                call, counted like any consent check). On a confirm-each-time
                route, give the group to this gate and the scope to a scope gate
                behind it: the group is asked for after the verify call, so with
                both here a confirmation can be spent on a call the group refuses.
            gate_human: Also hold a person's call to a stored switch.
            report_outcome: Report the response status of a permitted agent
                call after the response. Off by default; meant for routes that
                change something.

        In the view, ``g.agentadmit_caller`` holds the caller context for every
        class; ``g.agent_ctx`` holds it for an external agent only.
        """
        def decorator(f):
            @functools.wraps(f)
            def wrapped(*args, **kwargs):
                g.pop("agent_ctx", None)
                g.pop("agentadmit_caller", None)
                token = self._get_bearer_token()
                if not token or not token.startswith(self.config.token_prefix_access):
                    try:
                        g.agentadmit_caller = settle_non_agent(
                            self.config, request, classify_non_agent, resolve_data_owner_id, scope_group, gate_human,
                        )
                    except Refusal as e:
                        return jsonify(e.body), e.status
                    return f(*args, **kwargs)

                try:
                    verified = self._validate_agent_token(token, scope_used=required_scope, consent_first=True)
                    ctx = settle_external_agent(self.config, verified, required_scope, scope_group)
                except Refusal as e:
                    return jsonify(e.body), e.status
                except RateLimitError:
                    return jsonify({
                        "error": "rate_limited",
                        "error_description": "Authorization service is rate limiting; retry later",
                    }), 502
                except IntrospectionUnavailableError as e:
                    return jsonify({"error": "service_unavailable", "error_description": str(e)}), 502
                except VerifyRefusedError as e:
                    return jsonify(e.payload), 403
                except Exception as e:
                    return jsonify({"error": "invalid_token", "error_description": str(e)}), 401

                if required_scope:
                    self._log_access(ctx, required_scope)
                g.agent_ctx = ctx
                g.agentadmit_caller = ctx
                if report_outcome:
                    self._report_when_sent(ctx.get("audit_row_id"))
                with self._serving(token, required_scope, ctx, GateDecision.of(ctx)):
                    return f(*args, **kwargs)
            return wrapped
        return decorator

    def require_scope(self, scope: str, report_outcome: bool = False):
        """Decorator: require a specific scope (agent-only endpoints)."""
        def decorator(f):
            @functools.wraps(f)
            def wrapped(*args, **kwargs):
                token = self._get_bearer_token()
                if not token or not token.startswith(self.config.token_prefix_access):
                    return jsonify({"error": "invalid_token", "error_description": "AgentAdmit token required"}), 401

                try:
                    ctx = self._agent_ctx(token, scope)
                except RateLimitError:
                    return jsonify({
                        "error": "rate_limited",
                        "error_description": "Authorization service is rate limiting; retry later",
                    }), 502
                except IntrospectionUnavailableError as e:
                    return jsonify({"error": "service_unavailable", "error_description": str(e)}), 502
                except VerifyRefusedError as e:
                    # Active-but-refused: hosted service denied THIS call.
                    return jsonify(e.payload), 403
                except Exception as e:
                    return jsonify({"error": "invalid_token", "error_description": str(e)}), 401

                if scope not in ctx.get("scopes", []):
                    return jsonify({
                        "error": "insufficient_scope",
                        "required_scope": scope,
                        "granted_scopes": ctx.get("scopes", []),
                    }), 403

                if not self._answered_by_outer_gate(ctx):
                    self._log_access(ctx, scope)  # a reused call is logged already
                g.agent_ctx = ctx
                if report_outcome:
                    self._report_when_sent(ctx.get("audit_row_id"))
                with self._serving(token, scope, ctx):
                    return f(*args, **kwargs)
            return wrapped
        return decorator

    def require_presence(self):
        """Decorator: require a presence-verified connection (agent-only endpoints).

        Fail closed: 403 presence_required when the connection was minted
        without a completed WebAuthn ceremony, including all connections
        from servers that predate the presence feature. Missing/non-agent
        tokens get 401, exactly as require_scope behaves.
        """
        def decorator(f):
            @functools.wraps(f)
            def wrapped(*args, **kwargs):
                token = self._get_bearer_token()
                if not token or not token.startswith(self.config.token_prefix_access):
                    return jsonify({"error": "invalid_token", "error_description": "AgentAdmit token required"}), 401

                try:
                    ctx = self._agent_ctx(token)
                except RateLimitError:
                    return jsonify({
                        "error": "rate_limited",
                        "error_description": "Authorization service is rate limiting; retry later",
                    }), 502
                except IntrospectionUnavailableError as e:
                    return jsonify({"error": "service_unavailable", "error_description": str(e)}), 502
                except VerifyRefusedError as e:
                    return jsonify(e.payload), 403
                except Exception as e:
                    return jsonify({"error": "invalid_token", "error_description": str(e)}), 401

                if not presence_verified(ctx):
                    return jsonify({
                        "error": "presence_required",
                        "error_description": "This action requires a connection authorized with human presence verification.",
                    }), 403

                g.agent_ctx = ctx
                with self._serving(token, None, ctx):
                    return f(*args, **kwargs)
            return wrapped
        return decorator

    def require_scope_if_agent(self, scope: str, report_outcome: bool = False):
        """Decorator: enforce scope only if caller is an agent. Pass through for regular users."""
        def decorator(f):
            @functools.wraps(f)
            def wrapped(*args, **kwargs):
                token = self._get_bearer_token()
                if not token or not token.startswith(self.config.token_prefix_access):
                    return f(*args, **kwargs)

                try:
                    ctx = self._agent_ctx(token, scope)
                except RateLimitError:
                    return jsonify({
                        "error": "rate_limited",
                        "error_description": "Authorization service is rate limiting; retry later",
                    }), 502
                except IntrospectionUnavailableError as e:
                    return jsonify({"error": "service_unavailable", "error_description": str(e)}), 502
                except VerifyRefusedError as e:
                    return jsonify(e.payload), 403
                except Exception as e:
                    return jsonify({"error": "invalid_token", "error_description": str(e)}), 401

                if scope not in ctx.get("scopes", []):
                    return jsonify({
                        "error": "insufficient_scope",
                        "required_scope": scope,
                        "granted_scopes": ctx.get("scopes", []),
                    }), 403

                if not self._answered_by_outer_gate(ctx):
                    self._log_access(ctx, scope)  # a reused call is logged already
                g.agent_ctx = ctx
                if report_outcome:
                    self._report_when_sent(ctx.get("audit_row_id"))
                with self._serving(token, scope, ctx):
                    return f(*args, **kwargs)
            return wrapped
        return decorator

    def _log_access(self, ctx: dict, scope: str):
        """Write audit log entry."""
        try:
            conn = ctx.get("connection") or {}
            user = ctx.get("user") or {}
            self.storage.log_access({
                "timestamp": datetime.utcnow(),
                "connection_id": conn.get("connection_id", "unknown"),
                "user_id": user.get(self.config.user_lookup_field, "unknown"),
                "scope_used": scope,
                "resource": request.path,
                "method": request.method,
                "agent_label": conn.get("agent_label", "Unknown Agent"),
            })
        except Exception as exc:
            logger.error("Audit log failed: %s", exc)

    def _create_blueprint(self) -> Blueprint:
        """Create the Flask blueprint with all AgentAdmit routes."""
        bp = Blueprint("agentadmit", __name__, url_prefix=self.config.route_prefix)
        aa = self  # reference for closures

        @bp.route("/../.well-known/agentadmit", methods=["GET"])
        def discovery():
            base = aa.config.api_base_url.rstrip("/")
            return jsonify({
                "agentadmit_version": AGENTADMIT_VERSION,
                "issuer": base,
                "app_name": aa.config.app_name,
                "api_base_url": base,
                "agentadmit_service_url": aa.config.agentadmit_api_url,
                "token_endpoint": f"{base}{aa.config.route_prefix}/token",
                "revocation_endpoint": f"{base}{aa.config.route_prefix}/revoke",
                "scopes_endpoint": f"{base}{aa.config.route_prefix}/scopes",
                "scopes_supported": [s.name for s in aa.config.scopes],
                "roles_supported": list(set(s.role for s in aa.config.scopes)),
                "duration_options": get_duration_options(),
            })

        @bp.route("/scopes", methods=["GET"])
        def scopes_endpoint():
            return jsonify({"scopes": get_scope_metadata(), "roles": list(set(s.role for s in aa.config.scopes))})

        @bp.route("/connections/generate-token", methods=["POST"])
        def generate_token():
            """Generate a connection token via the AgentAdmit hosted service."""
            if not aa._get_current_user:
                return jsonify({"error": "not_configured"}), 500

            current_user = aa._get_current_user()
            if not current_user:
                return jsonify({"error": "unauthorized"}), 401

            data = request.get_json()
            scopes = data.get("scopes", [])

            all_valid, invalid = aa._validate_scopes(scopes, current_user)
            if not all_valid:
                return jsonify({"error": "invalid_scope", "invalid_scopes": invalid}), 400

            # Declared purpose: the user-facing reason recorded on the grant
            # at the consent moment. Review-time record only, never an
            # enforcement input; authorization decisions ride scopes,
            # connection status, and consent. Local length check (1–300)
            # before any hosted call — and before the presence hook, so an
            # invalid request never spends an attestation.
            purpose = data.get("purpose")
            if purpose is not None and (
                not isinstance(purpose, str) or not (1 <= len(purpose) <= 300)
            ):
                return jsonify({
                    "error": "invalid_request",
                    "error_description": "purpose must be a string between 1 and 300 characters.",
                }), 400

            # User-declared intent: the user's own words, typed at the
            # consent moment (distinct from purpose, which is the app's
            # words). Review-time record only, never an enforcement input.
            # Same local length check (1–300) before any hosted call — and
            # before the presence hook.
            user_intent = data.get("user_intent")
            if user_intent is not None and (
                not isinstance(user_intent, str) or not (1 <= len(user_intent) <= 300)
            ):
                return jsonify({
                    "error": "invalid_request",
                    "error_description": "user_intent must be a string between 1 and 300 characters.",
                }), 400

            user_id = current_user.get(aa.config.user_lookup_field)
            role = aa._determine_role(current_user)

            presence_fact = None
            if aa._require_token_mint_presence is not None:
                # Presence gate: the hook RAISES to deny (Flask maps a raised
                # HTTPException / abort()). It may return an
                # AppAttestedPresence to forward the consumed ceremony's fact
                # to the hosted service. Any OTHER non-None return is a
                # contract violation -> fail closed (500), never a passthrough
                # that a bare dict would otherwise serialize as a misleading 200.
                presence_result = aa._require_token_mint_presence(
                    request=request,
                    current_user=current_user,
                    body=data,
                )
                if isinstance(presence_result, AppAttestedPresence):
                    presence_fact = presence_result
                elif presence_result is not None:
                    return jsonify({
                        "error": "presence_hook_misconfigured",
                        "error_description": "The token-mint presence hook must raise to deny; it may only return None or an AppAttestedPresence.",
                    }), 500

            # duration_seconds is tri-state: key absent → hosted default (30
            # days); explicit null → until revoked; integer → explicit duration.
            payload = {
                "user_id": str(user_id),
                "scopes": scopes,
                "role": role,
            }
            if "duration_seconds" in data:
                payload["duration_seconds"] = data["duration_seconds"]
            # Declared purpose is optional: include when provided, omit
            # entirely when absent (the hosted service rejects explicit nulls).
            if purpose is not None:
                payload["purpose"] = purpose
            # User-declared intent is optional too: include when provided,
            # omit entirely when absent.
            if user_intent is not None:
                payload["user_intent"] = user_intent
            # App-attested presence: the hook verified and consumed the app's
            # own ceremony attestation and returned the fact.
            if presence_fact is not None:
                payload["presence"] = presence_fact.to_wire()

            try:
                resp = httpx.post(
                    f"{aa.config.agentadmit_api_url.rstrip('/')}/api/v1/apps/{aa.config.app_id}/token",
                    headers={
                        "Authorization": f"Bearer {aa.config.api_key}",
                        "Content-Type": "application/json",
                        "X-App-Id": aa.config.app_id,
                    },
                    json=payload,
                    timeout=10,
                )
            except httpx.HTTPError as exc:
                return jsonify({"error": "service_unavailable", "error_description": str(exc)}), 502

            if resp.status_code not in (200, 201):
                logger.error("Hosted token generation failed: %s %s", resp.status_code, resp.text[:500])
                return jsonify({"error": "token_generation_failed", "error_description": "Authorization service could not generate token"}), 502

            token_data = resp.json()

            # Store a local record so /connections and revoke have something
            # to operate on (parity with the FastAPI router).
            try:
                aa.storage.store_connection({
                    "connection_id": token_data.get("connection_id") or f"conn_{secrets.token_urlsafe(16)}",
                    "user_id": str(user_id),
                    "scopes": scopes,
                    "role": role,
                    "agent_label": data.get("label"),
                    # Declared purpose is persisted locally so GET
                    # /connections (served from this store) can surface it.
                    "purpose": purpose,
                    # User-declared intent is persisted locally for the same
                    # reason.
                    "user_intent": user_intent,
                    # App-attested presence fact is persisted locally so GET
                    # /connections can surface it.
                    "presence": presence_fact.to_wire() if presence_fact is not None else None,
                    "duration_seconds": data.get("duration_seconds") if "duration_seconds" in data else None,
                    "status": "active",
                })
            except Exception as exc:
                logger.error("Local connection store failed: %s", exc)

            return jsonify({
                "connection_token": token_data.get("token"),
                "expires_in": token_data.get("expires_in") or aa.config.connection_token_ttl,
                "scopes": scopes,
            })

        @bp.route("/token", methods=["POST"])
        def token_exchange():
            """Exchange a connection token for an access token via the AgentAdmit hosted service."""
            data = request.get_json()
            grant_type = data.get("grant_type")
            connection_token = data.get("connection_token")

            if grant_type != "connection_token":
                return jsonify({"error": "unsupported_grant_type"}), 400
            if not connection_token:
                return jsonify({"error": "invalid_request", "error_description": "connection_token required"}), 400

            # Optional fields must be OMITTED when absent: the hosted
            # /api/v1/exchange rejects explicit JSON nulls ("Expected string,
            # received null"). Parity with the FastAPI router's v1.1.0 fix.
            exchange_payload = {"token": connection_token}
            for field in ("agent_label", "agent_id", "agent_metadata", "agent_platform", "agent_model"):
                if data.get(field) is not None:
                    exchange_payload[field] = data[field]

            try:
                # No API key on /exchange — the connection token is the credential.
                resp = httpx.post(
                    f"{aa.config.agentadmit_api_url.rstrip('/')}/api/v1/exchange",
                    headers={
                        "Content-Type": "application/json",
                        "X-App-Id": aa.config.app_id,
                    },
                    json=exchange_payload,
                    timeout=10,
                )
            except httpx.HTTPError as exc:
                return jsonify({"error": "service_unavailable", "error_description": str(exc)}), 502

            if resp.status_code != 200:
                try:
                    return jsonify(resp.json()), resp.status_code if resp.status_code < 500 else 502
                except Exception:
                    return jsonify({"error": "exchange_failed"}), 502

            exchange_data = resp.json()
            if aa._get_endpoints_for_scopes and exchange_data.get("scopes"):
                exchange_data["endpoints"] = aa._get_endpoints_for_scopes(exchange_data["scopes"])
            return jsonify(exchange_data)

        @bp.route("/connections", methods=["GET"])
        def list_connections():
            if not aa._get_current_user:
                return jsonify({"error": "not_configured"}), 500
            current_user = aa._get_current_user()
            if not current_user:
                return jsonify({"error": "unauthorized"}), 401
            user_id = current_user.get(aa.config.user_lookup_field)
            connections = aa.storage.list_connections(user_id)
            return jsonify({"connections": connections, "total": len(connections)})

        @bp.route("/connections/<connection_id>", methods=["DELETE"])
        def delete_connection(connection_id):
            if not aa._get_current_user:
                return jsonify({"error": "not_configured"}), 500
            current_user = aa._get_current_user()
            if not current_user:
                return jsonify({"error": "unauthorized"}), 401
            user_id = current_user.get(aa.config.user_lookup_field)
            conn = aa.storage.get_connection(connection_id)
            if not conn or conn.get("user_id") != user_id:
                return jsonify({"error": "not_found"}), 404
            # Revoke at the hosted service FIRST — that's where enforcement
            # happens. If this fails, the agent's token still verifies, so
            # claiming revoked=True would be false comfort. 404 means the
            # hosted service has no such connection — nothing to revoke there.
            try:
                resp = httpx.post(
                    f"{aa.config.agentadmit_api_url.rstrip('/')}/api/v1/revoke",
                    headers={
                        "Authorization": f"Bearer {aa.config.api_key}",
                        "Content-Type": "application/json",
                        "X-App-Id": aa.config.app_id,
                    },
                    json={"connection_id": connection_id, "reason": "user_requested"},
                    timeout=10,
                )
            except httpx.HTTPError as exc:
                logger.error("Hosted revoke failed for %s: %s", connection_id, exc)
                return jsonify({
                    "revoked": False,
                    "error": "revoke_failed",
                    "error_description": "Authorization service could not be reached. Try again.",
                }), 502
            if not (200 <= resp.status_code < 300 or resp.status_code == 404):
                logger.error("Hosted revoke failed for %s: HTTP %s", connection_id, resp.status_code)
                return jsonify({
                    "revoked": False,
                    "error": "revoke_failed",
                    "error_description": "Authorization service could not revoke the connection. Try again.",
                }), 502
            aa.storage.revoke_connection(connection_id)
            # A signed revocation receipt from the hosted answer, when present,
            # goes back to the person who revoked; absent fields stay absent.
            receipt = {}
            if 200 <= resp.status_code < 300:
                try:
                    receipt = revocation_receipt_fields(resp.json())
                except ValueError:
                    receipt = {}
            return jsonify({"revoked": True, "connection_id": connection_id, **receipt})

        @bp.route("/durations", methods=["GET"])
        def durations():
            return jsonify({"durations": get_duration_options()})

        return bp
