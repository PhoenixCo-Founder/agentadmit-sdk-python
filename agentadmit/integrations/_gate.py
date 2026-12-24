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

import inspect
from typing import Callable, Optional

from agentadmit.auth import _report_outcome_from_status
from agentadmit.consent import check_consent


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


def settle_external_agent(ctx: dict, required_scope: Optional[str], scope_group: Optional[str]) -> dict:
    """Consent, then scope, for a verified agent call. Returns the caller context.

    The hosted verdict decides. An absent or malformed one is resolved through
    the Consent Ledger and is never a grant by itself.
    """
    consent = ctx.get("consent")
    if not (isinstance(consent, dict) and isinstance(consent.get("granted"), bool)):
        owner = ctx.get("app_user_id")
        if not owner or not isinstance(owner, str):
            raise _unavailable("introspection carried no consent verdict and no resolvable data owner")
        try:
            consent = check_consent(owner, "external_agent", scope_group)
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
    that outlives its call would let a later one skip verification.
    """

    __slots__ = ("token", "scope", "attestation", "ctx", "live")

    def __init__(self, token: str, scope: Optional[str], attestation: Optional[str], ctx: dict):
        self.token = token
        self.scope = scope
        self.attestation = attestation
        self.ctx = ctx
        self.live = True

    def answers(self, token: str, scope: str, attestation: Optional[str]) -> bool:
        return (
            self.live
            and self.token == token
            and self.scope == scope
            and self.attestation == attestation
        )


class OutcomeReport:
    """Reports one verified call once, after its response has been sent.

    ``finish`` is called when the server closes the response. A streamed body
    that stopped part way was not sent, so nothing is reported for it.
    """

    def __init__(self, audit_row_id: str, status_code: int):
        self._audit_row_id = audit_row_id
        self._status_code = status_code
        self._done = False
        self._cut_short = False

    def watch(self, chunks):
        self._cut_short = True
        for chunk in chunks:
            yield chunk
        self._cut_short = False

    async def watch_async(self, chunks):
        self._cut_short = True
        async for chunk in chunks:
            yield chunk
        self._cut_short = False

    def finish(self) -> None:
        if self._done or self._cut_short:
            return
        self._done = True
        _report_outcome_from_status(self._audit_row_id, self._status_code)


def is_async_iterable(value) -> bool:
    return hasattr(value, "__aiter__") or inspect.isasyncgen(value)
