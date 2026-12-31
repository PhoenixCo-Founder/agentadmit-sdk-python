"""
agentadmit.integrations._gate
-----------------------------
What the Flask and Django consent gates share: the order of the decisions and
the answers they give. No framework types here; each integration turns a
:class:`Refusal` into its own response.

Same semantics as the FastAPI dependency (``agentadmit.callerconsent``):
classify the caller from the structure of the credential, ask that class's own
consent path, never read another class's preference, fail closed.
"""

from typing import Callable, Optional

from agentadmit.auth import GateDecision, _close_if_coroutine, _report_outcome_from_status
from agentadmit.config import using_config
from agentadmit.consent import agent_consent_verdict, check_consent
from agentadmit.exceptions import verify_refused_error


class Refusal(Exception):
    """The gate refuses this call: an HTTP status and a JSON body."""

    def __init__(self, status: int, body: dict):
        super().__init__(body.get("error"))
        self.status = status
        self.body = body


def _unavailable(description: str) -> Refusal:
    return Refusal(503, {"error": "consent_unavailable", "error_description": description})


def _misconfigured(description: str) -> Refusal:
    return Refusal(500, {"error": "server_error", "error_description": description})


def parse_bearer(header) -> Optional[str]:
    """The token of an ``Authorization: Bearer`` header, or None.

    The scheme name is case-insensitive (RFC 7235 section 2.1). Reading only
    "Bearer" would let an agent's ``bearer ag_at_...`` pass a gate as if no
    agent were calling.
    """
    if not isinstance(header, str):
        return None
    scheme, _, token = header.strip().partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


def settle_external_agent(config, ctx: dict, required_scope: Optional[str], scope_group: Optional[str]) -> dict:
    """Consent, then scope, for a verified agent call. Returns the caller context.

    An absent verdict, and a named scope group, are resolved through the
    Consent Ledger (``agent_consent_verdict``).
    """
    try:
        with using_config(config):
            consent = agent_consent_verdict(ctx.get("consent"), ctx.get("app_user_id"), scope_group)
    except Exception as exc:
        raise _unavailable(str(exc))
    if consent.get("granted") is not True:
        raise Refusal(403, {
            "error": "consent_not_granted",
            "caller_class": "external_agent",
            "source": consent.get("source"),
        })
    granted_scopes = ctx.get("scopes", [])
    if required_scope and required_scope not in granted_scopes:
        raise Refusal(403, {
            "error": "insufficient_scope",
            "required_scope": required_scope,
            "granted_scopes": granted_scopes,
        })
    return {"auth_type": "agent", "caller_class": "external_agent", **ctx, "consent": consent}


def settle_non_agent(
    config,
    request,
    classify_non_agent: Optional[Callable],
    resolve_data_owner_id: Optional[Callable],
    scope_group: Optional[str],
    gate_human: bool,
) -> dict:
    """The in-app AI and human paths. Never calls the verify endpoint."""
    caller_class = classify_non_agent(request) if classify_non_agent else "human_session"
    if caller_class not in ("human_session", "in_app_ai"):
        # A misspelled class must not fall through to the human path.
        _close_if_coroutine(caller_class)
        raise _misconfigured("classify_non_agent must return 'in_app_ai' or 'human_session'")
    auth_type = "in_app_ai" if caller_class == "in_app_ai" else "user"
    if caller_class == "human_session" and not gate_human:
        return {"auth_type": auth_type, "caller_class": caller_class}

    owner = resolve_data_owner_id(request) if resolve_data_owner_id else None
    if not owner:
        raise _misconfigured(
            "resolve_data_owner_id is required for the in_app_ai path"
            if caller_class == "in_app_ai"
            else "resolve_data_owner_id is required when gate_human is set"
        )
    try:
        with using_config(config):
            verdict = check_consent(owner, caller_class, scope_group)
    except Exception as exc:
        raise _unavailable(str(exc))
    if verdict.get("granted") is not True:
        raise Refusal(403, {
            "error": "consent_not_granted",
            "caller_class": caller_class,
            "source": verdict.get("source"),
        })
    return {"auth_type": auth_type, "caller_class": caller_class, "consent": verdict}


class VerifiedCall:
    """One verified agent call, for the gates nested inside the one that made it.

    ``live`` is True only while the view behind the outer gate runs. A record
    that outlives its call would let a later one skip verification. ``call``
    is what else the verification declared: method, path and attestation.
    ``decision`` is what the consent gate in front settled, None without one.
    """

    __slots__ = ("token", "scope", "call", "ctx", "decision", "live")

    def __init__(self, token: str, scope: Optional[str], call: tuple, ctx: dict, decision: Optional[GateDecision] = None):
        self.token = token
        self.scope = scope
        self.call = call
        self.ctx = ctx
        self.decision = decision
        self.live = True

    def answers(self, token: str, scope: Optional[str], call: tuple) -> bool:
        """True for this very call. ``scope`` None asks who is calling, which
        any verification answers; a scope is answered only by a verification
        that declared it."""
        return (
            self.live
            and self.token == token
            and (scope is None or self.scope == scope)
            and self.call == call
        )


def decision_for(outer: Optional[VerifiedCall], token: str) -> Optional[GateDecision]:
    """What a consent gate in front settled for this token, or None."""
    return outer.decision if outer is not None and outer.live and outer.token == token else None


def verify_behind(outer: Optional[VerifiedCall], token: str, verify: Callable) -> dict:
    """A verify call of a gate's own: ``verify(consent_first)``.

    Behind a consent gate that let the same token through it asks for consent
    before the scope, as that gate did, and the context keeps the caller class
    and the decision of that gate. The call ends when the new answer refuses
    consent (403) or names another data owner (401).
    """
    decision = decision_for(outer, token)
    ctx = verify(decision is not None)
    if decision is None:
        return ctx
    refused = decision.refusal(ctx)
    if refused is not None:
        raise verify_refused_error(refused)
    return {**ctx, "caller_class": "external_agent", "consent": decision.verdict()}


class OutcomeReport:
    """Reports one verified call, when the server closes a response it sent whole.

    A body that was watched and stopped part way, or was never started, was
    not sent: nothing is reported for it.
    """

    def __init__(self, config, audit_row_id: str):
        self._config = config
        self.audit_row_id = audit_row_id
        self._done = False
        self.complete = True

    def watch(self, chunks):
        self.complete = False
        return self._watched(chunks)

    def _watched(self, chunks):
        for chunk in chunks:
            yield chunk
        self.complete = True

    def watch_async(self, chunks):
        self.complete = False
        return self._watched_async(chunks)

    async def _watched_async(self, chunks):
        async for chunk in chunks:
            yield chunk
        self.complete = True

    def finish(self, status_code: Optional[int]) -> None:
        if self._done or not self.complete:
            return
        self._done = True
        with using_config(self._config):
            _report_outcome_from_status(self.audit_row_id, status_code)


def is_async_iterable(value) -> bool:
    return hasattr(value, "__aiter__")


OUTCOME_ENVIRON_KEY = "agentadmit.outcome_reports"


class OutcomeWSGI:
    """Outside the framework: sees the status and the body the server really gets.

    Hooks that change or replace a response, error handlers and file responses
    are all behind this point. A request without a report asked for passes
    through untouched.
    """

    def __init__(self, wsgi_app):
        self._wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        reports = environ[OUTCOME_ENVIRON_KEY] = []
        sent = {}

        def start(status, headers, *exc_info):
            sent["status"] = int(status.split(" ", 1)[0])
            return start_response(status, headers, *exc_info)

        body = self._wsgi_app(environ, start)
        return _SentBody(body, reports, sent) if reports else body


class _SentBody:
    def __init__(self, body, reports, sent):
        self._body = body
        self._chunks = iter(body)
        self._reports = reports
        self._sent = sent
        self._complete = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self._chunks)
        except StopIteration:
            self._complete = True
            raise

    def close(self):
        try:
            close = getattr(self._body, "close", None)
            if close is not None:
                close()
        finally:
            for report in self._reports:
                report.complete = self._complete
                report.finish(self._sent.get("status"))
