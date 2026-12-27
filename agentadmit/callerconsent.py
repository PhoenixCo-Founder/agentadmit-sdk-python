"""
agentadmit.callerconsent
------------------------
Caller-Identity Consent as a FastAPI dependency: the "classify caller, then
gate the right independent path" recipe in one dependency, so an app owner
does not have to hand-roll it.

One endpoint serves every caller class. On each request the dependency:
  1. classifies the caller from the STRUCTURE of the credential (a class the
     caller cannot self-select), before any consent check;
  2. routes to that class's ISOLATED consent path; no path reads or inherits
     another class's preference;
  3. permits or denies, and returns the resolved context.

  external_agent : an ``ag_at_`` access token -> hosted introspection, which
                   returns the external-agent consent verdict inline plus the
                   granted scopes. Consent is evaluated BEFORE scope (a denied
                   class must not learn scope state or step-up guidance). A
                   missing or malformed verdict is resolved through the Consent
                   Ledger, fail-closed — absence is never a grant.
  in_app_ai      : your application's own server-side AI code path -> the
                   Consent Ledger ``/consent/check`` for the in-app-AI class.
  human_session  : your application's own permission model (sharing, roles,
                   grants). Deferred to your existing authorization by default;
                   opt in to a stored human-session switch with ``gate_human``.

The three decisions are independent: granting one never grants another.

SECURITY: this is a consent gate, not an authenticator. It classifies the
caller and enforces the per-class CONSENT decision; it does not by itself
authenticate a human session. Use it after your own authentication. On the
human_session path it defers to your permission model and returns without
re-authenticating, so a request carrying no agent token resolves as a human
session for your own authorization to judge. The external_agent path is always
authenticated (hosted introspection); the in_app_ai path always evaluates the
ledger.
"""

import logging
from typing import Callable, Optional

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials

from agentadmit.config import get_config
from agentadmit.auth import _close_if_coroutine, _mark_outcome_report, _share_granted_context, get_agentadmit_user, security
from agentadmit.consent import CALLER_CLASSES, agent_consent_verdict, check_consent

logger = logging.getLogger(__name__)

NON_AGENT_CLASSES = ("human_session", "in_app_ai")


def classify_caller(
    credentials: Optional[HTTPAuthorizationCredentials],
    classify_non_agent: Optional[Callable[[Request], str]] = None,
    request: Optional[Request] = None,
) -> str:
    """
    Classify the caller from credential structure, before any consent check.

    An ``ag_at_`` access token is an external agent; anything else is resolved
    by ``classify_non_agent`` (default: "human_session"). The class is derived,
    never self-selected by the caller.
    """
    config = get_config()
    token = credentials.credentials if credentials is not None else None
    if token and token.startswith(config.token_prefix_access):
        return "external_agent"
    if classify_non_agent is not None and request is not None:
        return classify_non_agent(request)
    return "human_session"


def caller_consent(
    resolve_data_owner_id: Optional[Callable[[Request], str]] = None,
    classify_non_agent: Optional[Callable[[Request], str]] = None,
    required_scope: Optional[str] = None,
    scope_group: Optional[str] = None,
    gate_human: bool = False,
    report_outcome: bool = False,
):
    """
    FastAPI dependency factory enforcing caller-identity consent at one endpoint.

    Args:
        resolve_data_owner_id: Given the request, return your app's identifier
            for the data owner whose resource is accessed. Required for the
            in_app_ai path, and for human_session when ``gate_human`` is set.
            For external_agent the owner comes from the token, so it is not used.
        classify_non_agent: Given the request, return "in_app_ai" or
            "human_session" for a non-agent caller, derived from the structure
            of the credential (for example an internal service token), never a
            value the caller can set. Defaults to "human_session".
        required_scope: For the external_agent path, require this scope.
        scope_group: Optional finer-than-class consent group. A permitted
            agent call then also asks the Consent Ledger for this group (one
            more hosted call, counted like any consent check). On a
            confirm-each-time route, give the group to this gate and the scope
            to a scope gate behind it: the group is asked for after the verify
            call, which names the owner, so with both here a confirmation can
            be asked for, or spent, on a call the group refuses.
        gate_human: Also gate the human_session class against a stored switch.
        report_outcome: Report the response status of a permitted external
            agent call to AgentAdmit after the response (1.17.0, off by
            default; needs ``AgentAdmitMiddleware``). Turn it on for routes
            that change something. Nothing is reported for a person, for
            in-app AI, or for a call this gate refuses.

    Usage:
        @app.get("/api/records/{owner_id}")
        async def get_record(
            ctx=Depends(caller_consent(
                classify_non_agent=lambda r: "in_app_ai" if r.headers.get("x-internal-ai") == SECRET else "human_session",
                resolve_data_owner_id=lambda r: r.path_params["owner_id"],
                required_scope="read:records",
            )),
        ):
            ...
    """

    unknown_class_logged = False

    def dependency(
        request: Request,
        credentials: HTTPAuthorizationCredentials = Depends(security),
    ) -> dict:
        nonlocal unknown_class_logged
        caller_class = classify_caller(credentials, classify_non_agent, request)
        _close_if_coroutine(caller_class)
        if caller_class not in CALLER_CLASSES and not unknown_class_logged:
            unknown_class_logged = True
            # The value itself is not logged: it may come from a credential.
            logger.error(
                "classify_non_agent returned a value (%s) that is neither 'human_session' nor 'in_app_ai'; "
                "such callers are treated as human sessions. An async classifier is not supported.",
                type(caller_class).__name__,
            )

        # ── external_agent: hosted introspection carries the verdict + scopes ──
        if caller_class == "external_agent":
            # One hosted round trip now carries the declared scope AND asks
            # the service to resolve consent first. A denied class therefore
            # cannot learn scope state, while allowed calls produce exact
            # per-call scope/endpoint/method audit telemetry.
            agent_ctx = get_agentadmit_user(
                credentials,
                request=request,
                scope_used=required_scope,
                consent_first=True,
            )

            # Consent first (Patent FIG. 3: the class consent decision precedes
            # scope evaluation). Checking scope first leaked granted-scope state
            # and step-up guidance to callers whose class the owner had denied.
            # An absent verdict, and a named scope group, are resolved through
            # the Consent Ledger — see agent_consent_verdict.
            try:
                consent = agent_consent_verdict(
                    agent_ctx.get("consent"), agent_ctx.get("app_user_id"), scope_group,
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=503,
                    detail={"error": "consent_unavailable", "error_description": str(exc)},
                )
            if consent.get("granted") is not True:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": "consent_not_granted",
                        "caller_class": "external_agent",
                        "source": consent.get("source"),
                    },
                )

            if required_scope and required_scope not in agent_ctx.get("scopes", []):
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": "insufficient_scope",
                        "required_scope": required_scope,
                        "granted_scopes": agent_ctx.get("scopes", []),
                    },
                )
            # For scope gates and readers only: another consent gate on
            # this route still finds the verify answer without a verdict and
            # asks the Ledger for its own scope group.
            _share_granted_context(
                request, credentials.credentials, required_scope, agent_ctx, consent,
            )
            if report_outcome:
                _mark_outcome_report(request, agent_ctx.get("audit_row_id"))
            return {"auth_type": "agent", "caller_class": "external_agent", **agent_ctx, "consent": consent}

        # ── in_app_ai: your own AI code path, gated on the ledger ─────────────
        if caller_class == "in_app_ai":
            owner = resolve_data_owner_id(request) if resolve_data_owner_id else None
            if not owner:
                raise HTTPException(
                    status_code=500,
                    detail={"error": "server_error", "error_description": "resolve_data_owner_id is required for the in_app_ai path"},
                )
            try:
                verdict = check_consent(owner, "in_app_ai", scope_group)
            except Exception as exc:
                # Fail closed: an unreachable or erroring ledger denies, never allows.
                raise HTTPException(status_code=503, detail={"error": "consent_unavailable", "error_description": str(exc)})
            if verdict.get("granted") is not True:
                raise HTTPException(
                    status_code=403,
                    detail={"error": "consent_not_granted", "caller_class": "in_app_ai", "source": verdict.get("source")},
                )
            return {"auth_type": "in_app_ai", "caller_class": "in_app_ai", "consent": verdict}

        # ── human_session: your own permission model (Branch A) ───────────────
        if gate_human:
            owner = resolve_data_owner_id(request) if resolve_data_owner_id else None
            if not owner:
                raise HTTPException(
                    status_code=500,
                    detail={"error": "server_error", "error_description": "resolve_data_owner_id is required when gate_human is set"},
                )
            try:
                verdict = check_consent(owner, "human_session", scope_group)
            except Exception as exc:
                raise HTTPException(status_code=503, detail={"error": "consent_unavailable", "error_description": str(exc)})
            if verdict.get("granted") is not True:
                raise HTTPException(
                    status_code=403,
                    detail={"error": "consent_not_granted", "caller_class": "human_session", "source": verdict.get("source")},
                )
            return {"auth_type": "user", "caller_class": "human_session", "consent": verdict}

        # Default: defer the human path to the app's existing authorization.
        return {"auth_type": "user", "caller_class": "human_session"}

    return dependency
