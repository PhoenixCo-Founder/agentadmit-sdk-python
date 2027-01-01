"""
agentadmit.auth
---------------
Token validation, scope enforcement, and audit logging.

Generalized from TrainerTracer's agentadmit_auth.py.
All app-specific references removed — works with any FastAPI app.
"""

import inspect
import json as _json
import logging
import math
import random
import time
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from typing import Annotated, Callable, NamedTuple, Optional

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool

from agentadmit.config import get_config
from agentadmit.keys import load_public_key
from agentadmit.exceptions import (
    InvalidTokenError,
    InsufficientScopeError,
    ConnectionRevokedError,
    ConnectionLimitError,
    ConfigurationError,
    RateLimitError,
    VerifyRefusedError,
    ActionFieldsRejectedError,
    ActionMoneyOptionError,
)

logger = logging.getLogger(__name__)

# Hard cap on any single retry wait — including a server-supplied Retry-After.
MAX_RETRY_WAIT_SECONDS = 30.0
# Hard cap on cumulative wait across all retries of a single verify call.
MAX_RETRY_BUDGET_SECONDS = 120.0

# Bearer token extractor
security = HTTPBearer(auto_error=False)

# Storage backend reference — set by middleware during startup
_storage = None

# App's user verification function — set by middleware during startup
# Signature: (token: str) -> str (returns user_id)
_verify_user_token: Optional[Callable] = None


def _set_storage(storage):
    """Called by middleware to inject the storage backend."""
    global _storage
    _storage = storage


def _set_user_verifier(fn: Callable):
    """Called by middleware to inject the app's user token verification function."""
    global _verify_user_token
    _verify_user_token = fn


def _get_storage():
    """Get the storage backend. Raises if not initialized."""
    if _storage is None:
        raise ConfigurationError("AgentAdmit storage not initialized. Did you add AgentAdmitMiddleware?")
    return _storage


# ---------------------------------------------------------------------------
# _introspect_with_retry — HTTP call with 429 exponential backoff + jitter
# ---------------------------------------------------------------------------

def _introspect_with_retry(
    url: str,
    token: str,
    app_id: str,
    api_key: str,
    timeout: int = 5,
    max_retries: int = 3,
    scope_used: Optional[str] = None,
    endpoint: Optional[str] = None,
    method: Optional[str] = None,
    consent_first: bool = False,
    action_attestation_id: Optional[str] = None,
    request_digest: Optional[str] = None,
    action_summary: Optional[str] = None,
    action_amount=None,
    action_currency=None,
    action_payee=None,
) -> "httpx.Response":
    """
    POST to the AgentAdmit introspection endpoint with automatic 429 retry.

    Retry policy:
      - Initial delay: 1 second
      - Each retry doubles the delay (exponential backoff), capped at 30 seconds
      - Each delay adds 0–500 ms of random jitter
      - Honors Retry-After header if present, capped at 30 seconds
        (Retry-After is untrusted server input and must not pin the caller)
      - Cumulative wait across retries is capped at 120 seconds
      - After max_retries or the wait budget is exhausted on 429, raises
        RateLimitError

    Returns the successful Response object (status 200 or non-429 error).
    """
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    # Per-call audit telemetry (1.10.0): the exercised scope and the inbound
    # endpoint/method ride the verify call so the hosted audit log records
    # what THIS call did — omitted entirely when unknown, never null.
    payload = {"token": token}
    if scope_used:
        payload["scope_used"] = scope_used
    if endpoint:
        payload["endpoint"] = endpoint
    if method:
        payload["method"] = method
    if consent_first:
        payload["consent_first"] = True
    # Confirm-each-time (1.11.0): the agent's attestation on its retry, the
    # request-body digest, and the app's plain-language action summary.
    if action_attestation_id:
        payload["action_attestation_id"] = action_attestation_id[:_ATTESTATION_MAX]
    if request_digest:
        payload["request_digest"] = request_digest[:_DIGEST_MAX]
    if action_summary:
        action_summary = _cap_summary(action_summary)
    if action_summary:
        payload["action_summary"] = action_summary
    # Amount, currency and payee (1.17.0): sent exactly as the app gave them;
    # the hosted service judges the form and answers 400 invalid_fields. The
    # shared wire boundary (also for callers of this function): a value JSON
    # would drop or change is refused before any request, never sent as an
    # action without money. None = not sent. The payload is built once, so
    # every retry attempt sends the same values.
    money = (action_amount, action_currency, action_payee)
    for value in money:
        _close_if_coroutine(value)
    for value in money:
        if value is not None and not _json_keeps_value(value):
            raise ActionMoneyOptionError("bad_value")
    if any(v is not None for v in money) and (action_amount is None or action_currency is None):
        raise ActionMoneyOptionError("missing")
    if action_amount is not None:
        payload["action_amount"] = action_amount
    if action_currency is not None:
        payload["action_currency"] = action_currency
    if action_payee is not None:
        payload["action_payee"] = action_payee

    delay = 1.0  # seconds — initial backoff
    waited = 0.0  # cumulative wait across retries

    for attempt in range(max_retries + 1):
        try:
            response = httpx.post(url, headers=headers, json=payload, timeout=timeout)
        except httpx.HTTPError as exc:
            logger.error("AgentAdmit introspection failed (network): %s", exc)
            raise HTTPException(
                status_code=502,
                detail={
                    "error": "introspection_failed",
                    "error_description": "Could not reach AgentAdmit verification service",
                },
            )

        if response.status_code != 429:
            return response

        # --- 429 handling ---
        # Parse rate-limit headers for error context
        rl_limit = _parse_int_header(response, "X-RateLimit-Limit")
        rl_remaining = _parse_int_header(response, "X-RateLimit-Remaining")
        rl_reset = _parse_int_header(response, "X-RateLimit-Reset")
        retry_after_hdr = _parse_float_header(response, "Retry-After")

        if attempt >= max_retries:
            # All retries exhausted — raise RateLimitError
            raise RateLimitError(
                message=(
                    f"AgentAdmit rate limit exceeded. "
                    f"Max retries ({max_retries}) exhausted."
                ),
                retry_after=retry_after_hdr,
                limit=rl_limit,
                remaining=rl_remaining,
                reset=rl_reset,
            )

        # Compute wait time: Retry-After beats exponential backoff, but both
        # are capped — Retry-After is untrusted server input.
        requested = retry_after_hdr if retry_after_hdr is not None else delay
        wait = min(max(0.0, requested), MAX_RETRY_WAIT_SECONDS)
        jitter = random.uniform(0, 0.5)  # 0–500 ms
        wait_total = wait + jitter

        if waited + wait_total > MAX_RETRY_BUDGET_SECONDS:
            raise RateLimitError(
                message=(
                    f"AgentAdmit rate limit retry budget "
                    f"({MAX_RETRY_BUDGET_SECONDS:.0f}s) exhausted."
                ),
                retry_after=retry_after_hdr,
                limit=rl_limit,
                remaining=rl_remaining,
                reset=rl_reset,
            )
        waited += wait_total

        logger.warning(
            "AgentAdmit introspection rate-limited (attempt %d/%d). "
            "Retrying in %.2fs (delay=%.1fs, jitter=%.3fs).",
            attempt + 1,
            max_retries,
            wait_total,
            wait,
            jitter,
        )

        time.sleep(wait_total)
        delay = min(delay * 2, 30.0)  # double for next attempt, cap at 30s

    # Should never be reached
    raise RuntimeError("Unexpected exit from retry loop")  # pragma: no cover


def _parse_int_header(response: "httpx.Response", name: str) -> Optional[int]:
    """Parse an integer HTTP response header, returning None if missing or invalid."""
    val = response.headers.get(name)
    if val is None:
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None


def _parse_float_header(response: "httpx.Response", name: str) -> Optional[float]:
    """Parse a float HTTP response header, returning None if missing or invalid."""
    val = response.headers.get(name)
    if val is None:
        return None
    try:
        return float(val)
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Per-call audit telemetry helpers (1.10.0)
# ---------------------------------------------------------------------------

# Hosted BodySchema caps (verify route): endpoint ≤500, method ≤20.
_ENDPOINT_MAX = 500
_METHOD_MAX = 20


# Hosted BodySchema caps (verify route), confirm-each-time fields.
_ATTESTATION_MAX = 120
_DIGEST_MAX = 128
_SUMMARY_MAX = 200


def _cap_summary(text: str) -> str:
    """``text`` cut to the hosted summary limit, trimmed at the cut (1.17.0).

    The hosted limit counts UTF-16 code units, so a character outside the
    Basic Multilingual Plane (an emoji) counts as two; the cut is always
    between characters. Reads no further than the cut.
    """
    units = 0
    for index, char in enumerate(text):
        units += 2 if ord(char) > 0xFFFF else 1
        if units > _SUMMARY_MAX:
            return text[:index].rstrip()
    return text



def _json_keeps_value(value) -> bool:
    """A value JSON sends unchanged: a string, a bool, an int or a finite float (1.17.0).

    Also encoded the way httpx encodes the verify body (``ensure_ascii=False``,
    ``allow_nan=False``, UTF-8), so a value the encoder would refuse (an int
    past Python's digit limit, a string with a lone surrogate) is refused here
    as ``bad_value`` instead of failing later as an untyped error.
    """
    if isinstance(value, float):
        if not math.isfinite(value):
            return False
    elif not isinstance(value, (str, bool, int)):
        return False
    try:
        _json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        return False
    return True


def _parse_json_body(raw: bytes):
    """A fresh parse of the request body (JSON when possible, else None)."""
    if not raw:
        return None
    try:
        return _json.loads(raw)
    except Exception:
        return None


def _money_cache_key(action_money: Optional[tuple]):
    """The money part of the per-request cache key, by exact wire value (1.17.0).

    Keyed by the JSON encoding, never by the app's own equality, so two values
    that compare equal but send different text (a str subclass with its own
    ``__eq__``, ``50`` and ``"50"``) never share a verdict.
    """
    if action_money is None:
        return None
    return tuple(
        None if v is None else _json.dumps(v, ensure_ascii=False, allow_nan=False)
        for v in action_money
    )


def _close_if_coroutine(value) -> None:
    """Close a coroutine the SDK will refuse, so it is never left un-awaited."""
    if inspect.iscoroutine(value):
        value.close()


def _read_action_money(option, body, request, has_request: bool, body_parser=None):
    """Read the ``action_money`` option once, in one protected step (1.17.0).

    Returns ``None`` for an action without money, else the tuple
    ``(amount, currency, payee)`` (payee may be None). Every read of app code
    (the function call, the mapping check, each member) happens inside the
    try, so an app exception becomes the fixed :class:`ActionMoneyOptionError`
    with the exception on ``cause``. Only a ``None`` result means "this action
    has no money"; anything else that is not a mapping with an amount and a
    currency fails the call before verify is called. ``body_parser`` (the
    dependency's lazy parse of the request body) is called only for a
    callable option, inside the same step; the value checks run there too.
    """
    if option is None:
        return None
    failure = None
    amount = currency = payee = None
    try:
        if callable(option) and not isinstance(option, Mapping):
            if not has_request:
                failure = "no_request"
                money = None
            else:
                money = option(body_parser() if body_parser is not None else body, request)
        else:
            money = option
        if failure is None:
            if money is None:
                return None
            if inspect.isawaitable(money):
                # Refused without awaiting it; a coroutine is closed so it
                # cannot be left un-awaited.
                _close_if_coroutine(money)
                failure = "async"
            elif not isinstance(money, Mapping):
                failure = "not_object"
            else:
                # Each member read once, in one pass; a coroutine member is
                # closed as it is read (it fails below as bad_value).
                amount = money.get("amount")
                _close_if_coroutine(amount)
                currency = money.get("currency")
                _close_if_coroutine(currency)
                payee = money.get("payee")
                _close_if_coroutine(payee)
                if amount is None or currency is None:
                    failure = "missing"
                elif not _json_keeps_value(amount) or not _json_keeps_value(currency) or (
                    payee is not None and not _json_keeps_value(payee)
                ):
                    failure = "bad_value"
    except Exception as exc:
        raise ActionMoneyOptionError("threw", exc) from exc
    if failure is not None:
        raise ActionMoneyOptionError(failure)
    # Passed as given (no strip, no slice, no conversion).
    return (amount, currency, payee)

#: The names the hosted verify route can list in ``invalid_fields`` for an
#: action field (1.17.0): its own three, and the action-sessions names it
#: refuses on verify. A 400 naming anything else keeps the earlier path.
_ACTION_FIELD_NAMES = frozenset(
    {"action_amount", "action_currency", "action_payee", "amount", "currency", "payee"}
)

#: What the agent is told when a money route could not read its own body (1.17.0).
BODY_UNREADABLE_DESCRIPTION = "The request body could not be read, so the call was not sent."

#: Request header an agent sets on its retry after the human confirmed.
ACTION_ATTESTATION_HEADER = "x-agentadmit-action-attestation"

OUTCOMES = {"executed", "failed", "unknown"}
STATUS_CLASSES = {"1xx", "2xx", "3xx", "4xx", "5xx"}


def status_class_for(status_code: Optional[int]) -> Optional[str]:
    if not isinstance(status_code, int) or status_code < 100 or status_code > 599:
        return None
    return f"{status_code // 100}xx"


def outcome_for_status(status_code: Optional[int]) -> Optional[str]:
    """What the automatic option reports for a response status.

    Below 400 ``executed``, 400 to 499 ``failed``, 500 to 599 ``unknown``
    (1.17.0; ``failed`` before). None for anything that is not a status.
    """
    klass = status_class_for(status_code)
    if klass is None:
        return None
    if status_code >= 500:
        # A server error does not say whether the change was stored (1.17.0).
        return "unknown"
    return "executed" if status_code < 400 else "failed"


def report_outcome(audit_row_id: str, outcome: str, status_class: Optional[str] = None) -> dict:
    """Report what the app observed after a successful verify call.

    This appends an outcome row to AgentAdmit's tamper-evident audit chain.
    It reports what the app says happened; it is not independent proof of
    execution. Use ``unknown`` when the app cannot truthfully classify the
    result.
    """
    if not isinstance(audit_row_id, str) or not audit_row_id:
        raise ValueError("audit_row_id is required")
    if outcome not in OUTCOMES:
        raise ValueError("outcome must be executed, failed, or unknown")
    if status_class is not None and status_class not in STATUS_CLASSES:
        raise ValueError("status_class must be 1xx, 2xx, 3xx, 4xx, 5xx, or None")
    config = get_config()
    resp = httpx.post(
        f"{config.agentadmit_api_url.rstrip('/')}/api/v1/audit/{audit_row_id}/outcome",
        headers={"Authorization": f"Bearer {config.api_key}", "Content-Type": "application/json"},
        json={"outcome": outcome, "status_class": status_class},
        timeout=10,
    )
    if not 200 <= resp.status_code < 300:
        try:
            data = resp.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        raise AgentAdmitErrorForOutcome(data.get("error_description") or data.get("error") or f"Outcome report failed with HTTP {resp.status_code}")
    try:
        receipt = resp.json()
    except Exception:
        receipt = None
    row = receipt.get("outcome_row_id") if isinstance(receipt, dict) else None
    # The hosted service names the row it stored and repeats the outcome.
    if not isinstance(row, str) or not row.strip() or receipt.get("outcome") != outcome:
        raise AgentAdmitErrorForOutcome(
            f"Outcome report answered HTTP {resp.status_code} with an unreadable receipt; it may have been stored"
        )
    return receipt


class AgentAdmitErrorForOutcome(Exception):
    pass


def _report_outcome_from_status(audit_row_id: Optional[str], status_code: Optional[int]) -> None:
    if not audit_row_id:
        return
    status_class = status_class_for(status_code)
    outcome = outcome_for_status(status_code)
    if status_class is None or outcome is None:
        return
    try:
        report_outcome(audit_row_id, outcome, status_class)
    except Exception as exc:
        logger.error("AgentAdmit outcome report failed: %s", exc)


_warned_no_outcome_middleware = False


def _mark_outcome_report(request, audit_row_id: Optional[str]) -> None:
    """Ask ``AgentAdmitMiddleware`` to report this verified call's outcome.

    Rows are kept by id, so two gates that share one verified call report it
    once.
    """
    global _warned_no_outcome_middleware
    if request is None or not audit_row_id:
        return
    try:
        state = request.state
        if not getattr(state, "agentadmit_outcome_middleware", False) and not _warned_no_outcome_middleware:
            _warned_no_outcome_middleware = True
            logger.error(
                "report_outcome=True has no effect: AgentAdmitMiddleware is not installed, "
                "so the response status is never seen. Add the middleware or call report_outcome()."
            )
        rows = getattr(state, "agentadmit_outcome_audit_row_ids", None)
        if not isinstance(rows, list):
            rows = []
            state.agentadmit_outcome_audit_row_ids = rows
        if audit_row_id not in rows:
            rows.append(audit_row_id)
    except Exception:
        return


def _request_attestation(request) -> Optional[str]:
    """The agent's ``X-AgentAdmit-Action-Attestation`` header, or None."""
    if request is None:
        return None
    try:
        value = request.headers.get(ACTION_ATTESTATION_HEADER)
    except Exception:
        return None
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:_ATTESTATION_MAX]


def request_digest_for(body: Optional[bytes]) -> Optional[str]:
    """``sha256:<hex>`` over the raw request body bytes, or None when empty."""
    if not body:
        return None
    import hashlib
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _request_telemetry(request) -> tuple:
    """(endpoint, method) from an inbound request, or (None, None).

    Path only — the query string is stripped (it can carry PII the audit
    log must never receive). Values are capped to the hosted schema limits.
    """
    if request is None:
        return None, None
    try:
        endpoint = request.url.path or None
        method = (request.method or "").upper() or None
    except Exception:
        return None, None
    return (
        endpoint[:_ENDPOINT_MAX] if endpoint else None,
        method[:_METHOD_MAX] if method else None,
    )


def _active_refusal_payload(data: dict, scope_used: Optional[str]) -> Optional[dict]:
    """403 body for an active-but-refused introspection response, else None.

    An ``error`` field on an ``active: true`` response is a per-call DENIAL
    (insufficient_scope, bound_exceeded, or a future refusal class) — never
    a pass-through. Shared by the FastAPI, Flask, and Django paths.
    """
    error = data.get("error")
    if not isinstance(error, str) or not error:
        return None
    if error == "insufficient_scope":
        payload = {
            "error": "insufficient_scope",
            "required_scope": scope_used,
            "granted_scopes": data.get("granted_scopes") or data.get("scopes") or [],
        }
        return payload
    if error == "bound_exceeded":
        payload = {
            "error": "bound_exceeded",
            "error_description": data.get(
                "error_description",
                "A usage ceiling the user set for this connection has been reached.",
            ),
        }
        if isinstance(data.get("bound"), dict):
            payload["bound"] = data["bound"]
        if isinstance(data.get("renewal"), str):
            payload["renewal"] = data["renewal"]
        return payload
    if error == "confirmation_required":
        # Confirm-each-time (1.11.0): the scope is granted but THIS call needs
        # a fresh human confirmation. Pass the staged ceremony through so the
        # agent can hand the link to the human; nothing else from the wire.
        confirmation = parse_action_confirmation(data.get("confirmation"))
        payload = {
            "error": "confirmation_required",
            "error_description": data.get(
                "error_description",
                "This action requires a fresh human confirmation. Give the confirmation "
                "link to the user, then retry with the X-AgentAdmit-Action-Attestation header.",
            ),
        }
        # 1.15.0: when the user has no passkey yet, the link alone cannot be
        # used; the agent is told to send the user into the app instead.
        if confirmation is not None and confirmation.get("enrollment_required") is True:
            payload["error_description"] = ENROLLMENT_REQUIRED_DESCRIPTION
        if confirmation is not None:
            payload["confirmation"] = confirmation
        if isinstance(data.get("attestation_status"), str):
            payload["attestation_status"] = data["attestation_status"]
        if isinstance(data.get("attestation_description"), str):
            payload["attestation_description"] = data["attestation_description"]
        if isinstance(data.get("renewal"), str):
            payload["renewal"] = data["renewal"]
        return payload
    if error == "confirmation_declined":
        # Confirm-each-time (1.12.0): the user declined exactly this action on
        # the hosted page and the hold still runs. Relay the decline so the
        # agent can tell the user instead of nagging with a link; nothing else
        # from the wire.
        payload = {
            "error": "confirmation_declined",
            "error_description": data.get(
                "error_description",
                "The user declined this action on the hosted confirmation page. "
                "Do not retry it unless the user asks you to.",
            ),
        }
        declined = parse_action_decline(data.get("declined"))
        if declined is not None:
            payload["declined"] = declined
        if isinstance(data.get("attestation_status"), str):
            payload["attestation_status"] = data["attestation_status"]
        if isinstance(data.get("attestation_description"), str):
            payload["attestation_description"] = data["attestation_description"]
        if isinstance(data.get("renewal"), str):
            payload["renewal"] = data["renewal"]
        return payload
    # Unknown refusal class: fail closed (forward-compatible).
    return {
        "error": error,
        "error_description": "Call refused by the authorization service.",
    }


def parse_designated_agent(raw) -> Optional[dict]:
    """Strict reader for the verify response's ``designated_agent`` (1.14.0).

    The agent app (and, when named, the AI model family) the USER said a
    connection is for on the consent page. Declared by the user; not a
    verified identity of the agent. Only a dict with a non-empty string name
    and source ``user_declared`` is accepted; anything else is treated as
    absent, never coerced. A malformed model is dropped and the app is kept.
    """
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    if not isinstance(name, str) or not name or raw.get("source") != "user_declared":
        return None
    model = raw.get("model")
    model_out = None
    if isinstance(model, dict) and isinstance(model.get("name"), str) and model["name"]:
        model_id = model.get("model_id")
        model_out = {"model_id": model_id if isinstance(model_id, str) else None, "name": model["name"]}
    agent_id = raw.get("agent_id")
    return {
        "agent_id": agent_id if isinstance(agent_id, str) else None,
        "name": name,
        "source": "user_declared",
        "model": model_out,
    }


def parse_agent_reported(raw) -> Optional[dict]:
    """Strict reader for the verify response's ``agent_reported`` (1.14.0).

    What the AGENT reported about itself when it redeemed the connection
    token. Unverified. Returns None when the block carries neither a string
    platform nor a model with a string id.
    """
    if not isinstance(raw, dict):
        return None
    platform = raw.get("platform")
    platform = platform if isinstance(platform, str) and platform else None
    model = raw.get("model")
    model_out = None
    if isinstance(model, dict) and isinstance(model.get("id"), str) and model["id"]:
        version = model.get("version")
        model_out = {"id": model["id"], "version": version if isinstance(version, str) else None}
    if platform is None and model_out is None:
        return None
    return {"platform": platform, "model": model_out}


def _attach_agent_designation(context: dict, data: dict) -> None:
    """Agent designation rides along when the platform returns it (additive).

    ``designated_agent`` is who the USER said the connection is for;
    ``agent_reported`` is what the agent said about itself at exchange.
    Review-time records only, never an enforcement input; authorization
    decisions ride scopes, connection status, and consent. Absent on older
    servers and on connections without one; malformed values are dropped
    without failing the verify result.
    """
    designated = parse_designated_agent(data.get("designated_agent"))
    if designated is not None:
        context["designated_agent"] = designated
    reported = parse_agent_reported(data.get("agent_reported"))
    if reported is not None:
        context["agent_reported"] = reported


def parse_action_decline(raw) -> Optional[dict]:
    """Strictly typed copy of the wire ``declined`` block, or None."""
    if not isinstance(raw, dict):
        return None
    for key in ("action_session_id", "declined_at", "hold_until", "scope"):
        if not isinstance(raw.get(key), str):
            return None

    def nullable(value):
        return value if isinstance(value, str) else None

    return {
        "action_session_id": raw["action_session_id"],
        "declined_at": raw["declined_at"],
        "hold_until": raw["hold_until"],
        "scope": raw["scope"],
        "method": nullable(raw.get("method")),
        "endpoint": nullable(raw.get("endpoint")),
        "request_digest": nullable(raw.get("request_digest")),
        "summary": nullable(raw.get("summary")),
        # 1.17.0: only when the action has them (only a JSON string is kept),
        # as the hosted service sends them; an action without money is unchanged.
        **_money_members(raw),
    }


def _money_members(raw: dict) -> dict:
    """The amount, currency and payee members of a wire block, strings only (1.17.0)."""
    out = {}
    for key in ("amount", "currency", "payee"):
        if isinstance(raw.get(key), str):
            out[key] = raw[key]
    return out


#: What the agent is told when the confirmation needs a passkey the user has
#: not created yet (1.15.0): the confirmation link alone cannot be used.
ENROLLMENT_REQUIRED_DESCRIPTION = (
    "This action requires a fresh human confirmation, and this user has no passkey "
    "on file for the app yet, so the confirmation link alone cannot be used. Ask the "
    "user to open the request from inside the app. After they confirm, retry with the "
    "X-AgentAdmit-Action-Attestation header."
)


def parse_action_confirmation(raw) -> Optional[dict]:
    """Strictly typed copy of the wire ``confirmation`` block, or None.

    ``enrollment_required`` (1.15.0) is present only when the wire value is a
    bool; any other value is treated as if the key were missing.
    """
    if not isinstance(raw, dict):
        return None
    for key in ("action_session_id", "action_session_url", "expires_at", "scope"):
        if not isinstance(raw.get(key), str):
            return None

    def nullable(value):
        return value if isinstance(value, str) else None

    confirmation = {
        "action_session_id": raw["action_session_id"],
        "action_session_url": raw["action_session_url"],
        "expires_at": raw["expires_at"],
        "scope": raw["scope"],
        "method": nullable(raw.get("method")),
        "endpoint": nullable(raw.get("endpoint")),
        "request_digest": nullable(raw.get("request_digest")),
        "summary": nullable(raw.get("summary")),
        # 1.17.0: only when the action has them (strings only).
        **_money_members(raw),
    }
    # isinstance(1, bool) is False, so 1/0 are not taken for True/False.
    if isinstance(raw.get("enrollment_required"), bool):
        confirmation["enrollment_required"] = raw["enrollment_required"]
    return confirmation


# ---------------------------------------------------------------------------
# get_agentadmit_user — primary agent token validation
# ---------------------------------------------------------------------------

def _unset_none() -> None:
    """Dependency that always resolves to None (never read from the request)."""
    return None


def _unset_false() -> bool:
    """Dependency that always resolves to False (never read from the request)."""
    return False


def get_agentadmit_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    request: Request = None,
    scope_used: Annotated[Optional[str], Depends(_unset_none)] = None,
    consent_first: Annotated[bool, Depends(_unset_false)] = False,
    request_digest: Annotated[Optional[str], Depends(_unset_none)] = None,
    action_summary: Annotated[Optional[str], Depends(_unset_none)] = None,
) -> dict:
    """
    Validates an AgentAdmit access token (ag_at_ prefixed RS256 JWT).

    Validation steps:
      1. Authorization header present
      2. Token starts with ag_at_ prefix
      3. JWT signature valid (RS256)
      4. JWT not expired
      5. Audience matches
      6. Connection record exists with status == "active"
      7. User account exists

    ``request_digest`` / ``action_summary`` (1.11.0): confirm-each-time
    telemetry for custom gates that read the body themselves (see
    ``require_scope(..., action_summary=...)`` for the managed path). The
    agent's ``X-AgentAdmit-Action-Attestation`` header is read from
    ``request`` automatically.

    Used as ``Depends(get_agentadmit_user)``, the four keywords
    ``scope_used``, ``consent_first``, ``request_digest`` and
    ``action_summary`` are never read from the request (1.17.0): before
    that, FastAPI turned them into query parameters an agent could set.
    Pass them only by calling the function directly.

    Returns:
        {
            "user": <user document>,
            "connection": <connection document>,
            "scopes": <list[str]>,
            "action_confirmation": {...}  # only when a confirmation was consumed
        }
    """
    return _authenticate_agent(
        credentials,
        request=request,
        scope_used=scope_used,
        consent_first=consent_first,
        request_digest=request_digest,
        action_summary=action_summary,
    )


def _serve_later_gates(cache: dict, cache_key: tuple, context: dict) -> None:
    """Let one verified call answer the later dependencies of the same request.

    A consent-first verification that was granted answers a scope gate that
    declares the same call (1.17.0); a scope-aware one also answers a generic
    dependency. Never the other way round, and never for a denied consent.
    """
    token, scope_used, _, attestation = cache_key[:4]
    cache.setdefault((token, scope_used, False) + cache_key[3:], context)
    if scope_used is not None:
        cache.setdefault((token, None, False, attestation, None, None, None), context)


def _reader_context(request, cache_key: tuple, verified: dict) -> dict:
    """The one context scope gates and readers get for a consent-first call.

    One per verified call for the whole request, because FastAPI keeps what a
    dependency returned: a later consent gate updates its verdict in place. The
    verify answer itself stays as it came, for other consent gates.
    """
    readers = getattr(request.state, "_agentadmit_reader_ctx", None)
    if not isinstance(readers, dict):
        readers = request.state._agentadmit_reader_ctx = {}
    return readers.setdefault(cache_key, [dict(verified)])[0]


def _follow_reader(request, reader: dict, view: dict) -> dict:
    """Keep a context built from a reader's at the reader's verdict."""
    for held in (getattr(getattr(request, "state", None), "_agentadmit_reader_ctx", None) or {}).values():
        if held[0] is reader:
            held.append(view)
    return view


def _share_granted_context(request, token: str, scope_used: Optional[str], verified: dict, consent: dict) -> None:
    """Later scope gates and readers of this verified call see the verdict that
    decided it: the one the last consent gate went by, the Ledger's included."""
    state = getattr(request, "state", None)
    if state is not None:
        decisions = getattr(state, "_agentadmit_gate_decisions", None)
        if not isinstance(decisions, dict):
            decisions = state._agentadmit_gate_decisions = {}
        decisions[token] = GateDecision.of({**verified, "consent": consent})
    cache = getattr(getattr(request, "state", None), "_agentadmit_ctx_cache", None)
    if isinstance(cache, dict):
        key = (token, scope_used, True, _request_attestation(request), None, None, None)
        reader = _reader_context(request, key, verified)
        for held in request.state._agentadmit_reader_ctx[key]:
            held["consent"] = consent
        _serve_later_gates(cache, key, reader)


class GateDecision(NamedTuple):
    """What a consent gate settled for the token it let through (1.17.0).

    A scope or presence gate behind it that verifies for itself asks for
    consent before the scope too, and holds its own answer against this.
    """

    owner: Optional[str]
    consent: dict

    @classmethod
    def of(cls, ctx: dict) -> "GateDecision":
        """From the caller context a consent gate permitted; the app may edit that one."""
        return cls(ctx.get("app_user_id"), deepcopy(ctx["consent"]))

    def refusal(self, ctx: dict) -> Optional[dict]:
        """The 403 body when the gate's own answer refuses consent, else None.

        Raises ValueError when that answer names another data owner, whose
        consent nobody asked for.
        """
        if ctx.get("app_user_id") != self.owner:
            raise ValueError("Two verify answers for this call name different users")
        own = ctx.get("consent")
        if isinstance(own, dict) and own.get("granted") is False:
            return {"error": "consent_not_granted", "caller_class": "external_agent", "source": own.get("source")}
        return None

    def verdict(self) -> dict:
        """The gate's verdict, which may be a scope group's from the Ledger."""
        return deepcopy(self.consent)


def _gate_decision(request, token: str):
    """What a consent gate earlier in this request settled for this token, or None."""
    decisions = getattr(getattr(request, "state", None), "_agentadmit_gate_decisions", None)
    return decisions.get(token) if isinstance(decisions, dict) else None


def _authenticate_agent(
    credentials: Optional[HTTPAuthorizationCredentials],
    request: Request = None,
    scope_used: Optional[str] = None,
    consent_first: bool = False,
    request_digest: Optional[str] = None,
    action_summary: Optional[str] = None,
    action_money: Optional[tuple] = None,
) -> dict:
    """Shared implementation behind get_agentadmit_user and require_scope*.

    ``scope_used`` is the single scope the calling dependency enforces for
    this request; it rides the verify call as audit telemetry. Custom
    caller-identity gates also set ``consent_first`` so the hosted service
    resolves consent before scope without requiring a second verify call.
    ``request`` supplies endpoint/method telemetry and hosts a per-request
    introspection cache.
    """
    config = get_config()
    storage = _get_storage()

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_token", "error_description": "Authorization header is required"},
        )

    token = credentials.credentials

    # Prefix check
    if not token.startswith(config.token_prefix_access):
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_token", "error_description": f"Not an AgentAdmit access token (expected {config.token_prefix_access} prefix)"},
        )

    raw_token = token[len(config.token_prefix_access):]

    # Per-request introspection cache: two scope dependencies on one route
    # must not double-verify (and double-bill). Keyed by token.
    action_attestation_id = _request_attestation(request)
    # Keyed by what is sent: a summary the verify call cuts, or leaves out, is
    # cut here first, so a custom gate and require_scope share one call.
    action_summary = (_cap_summary(action_summary) or None) if action_summary else None
    request_digest = (request_digest or "")[:_DIGEST_MAX] or None
    # ``action_money`` is the tuple already read by ``_read_action_money``
    # (1.17.0); a call with other money never shares a cached verdict.
    cache_key = (token, scope_used, bool(consent_first), action_attestation_id, request_digest, action_summary, _money_cache_key(action_money))
    if request is not None:
        try:
            cache = getattr(request.state, "_agentadmit_ctx_cache", None)
            if isinstance(cache, dict) and cache_key in cache:
                return cache[cache_key]
        except Exception:
            pass

    # MANDATORY INTROSPECTION — validate via AgentAdmit hosted service
    # No local JWT decode. Every verification call goes through AgentAdmit.
    # This is how we meter usage, seed the marketplace, and enforce billing.

    endpoint, http_method = _request_telemetry(request)
    max_retries = getattr(config, "max_retries", 3)
    # Behind a consent gate that let this token through, a call that differs
    # asks for consent before the scope as well (1.17.0).
    decision = None if consent_first else _gate_decision(request, token)
    try:
        verify_response = _introspect_with_retry(
            url=config.agentadmit_verify_url,
            token=token,
            app_id=config.app_id,
            api_key=config.api_key,
            timeout=5,
            max_retries=max_retries,
            scope_used=scope_used,
            endpoint=endpoint,
            method=http_method,
            consent_first=consent_first or decision is not None,
            action_attestation_id=action_attestation_id,
            request_digest=request_digest,
            action_summary=action_summary,
            action_amount=action_money[0] if action_money else None,
            action_currency=action_money[1] if action_money else None,
            action_payee=action_money[2] if action_money else None,
        )
    except RateLimitError:
        raise  # Let RateLimitError propagate as-is for caller to handle

    if verify_response.status_code == 401:
        raise HTTPException(
            status_code=401,
            detail=verify_response.json() if verify_response.headers.get("content-type", "").startswith("application/json") else {"error": "invalid_token", "error_description": "Token validation failed"},
        )

    if verify_response.status_code == 400:
        # 1.17.0: a 400 naming invalid_fields is the app's action field in the
        # wrong form (the token was not looked at). Any other 400 keeps the
        # earlier path below.
        try:
            err_data = verify_response.json()
        except Exception:
            err_data = None
        fields = err_data.get("invalid_fields") if isinstance(err_data, dict) else None
        if (
            isinstance(err_data, dict)
            and err_data.get("error") == "invalid_request"
            and isinstance(fields, list)
            and fields
            and all(isinstance(f, str) and f in _ACTION_FIELD_NAMES for f in fields)
        ):
            description = err_data.get("error_description")
            raise ActionFieldsRejectedError(fields, description if isinstance(description, str) else None)

    if verify_response.status_code != 200:
        logger.error("AgentAdmit introspection returned %d: %s", verify_response.status_code, verify_response.text)
        raise HTTPException(
            status_code=502,
            detail={"error": "introspection_failed", "error_description": f"Verification service returned {verify_response.status_code}"},
        )

    introspection_data = verify_response.json()

    # Check active flag (RFC 7662 introspection pattern).
    # The verify endpoint returns {active: false} with HTTP 200 for invalid/
    # expired/revoked tokens. Without this check, we'd read empty scopes.
    # The error code is one of VERIFY_ERROR_CODES (e.g. token_expired,
    # connection_expired, environment_mismatch); unknown codes pass through.
    #
    # IMPORTANT: active must be the boolean True — not just truthy. A crafted
    # response {"active": 1} or {"active": "yes"} must not bypass this check.
    if introspection_data.get("active") is not True:
        reason = introspection_data.get("error", "invalid_token")
        raise HTTPException(
            status_code=403 if reason == "insufficient_scope" else 401,
            detail={"error": reason, "error_description": f"Token is not active: {reason}"},
        )

    # Active-but-refused (1.10.0, fail-closed): an error field on an active
    # response means the hosted service refused THIS call (insufficient_scope,
    # bound_exceeded, or a future refusal class). The token stays valid; the
    # call is denied 403. Checked before field validation — refusal responses
    # deliberately omit identity fields.
    refusal = _active_refusal_payload(introspection_data, scope_used)
    if refusal is not None:
        raise HTTPException(status_code=403, detail=refusal)

    # --- M5: Validate introspection response field types ---
    # A malicious introspection response (e.g. {"active":true,"user_id":{"$ne":null}})
    # can inject arbitrary values into downstream Mongo queries.
    # Reject any response where the fields the SDK consumes are not the expected types.
    user_id = introspection_data.get("user_id")
    connection_id = introspection_data.get("connection_id")
    agent_id = introspection_data.get("agent_id")
    scopes = introspection_data.get("scopes", [])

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
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_token", "error_description": "Introspection response failed type validation"},
        )

    if not user_id:
        raise HTTPException(
            status_code=401,
            detail={"error": "invalid_token", "error_description": "Introspection returned no user"},
        )

    # User lookup from app's local database.
    # Guard: user_id is guaranteed str at this point (type-checked above).
    if not isinstance(user_id, str):
        raise HTTPException(  # pragma: no cover — belt-and-suspenders guard
            status_code=401,
            detail={"error": "invalid_token", "error_description": "user_id must be a string"},
        )
    user = storage.get_user(user_id, config.user_lookup_field) if storage else None
    connection = {"connection_id": connection_id, "scopes": scopes, "agent_label": introspection_data.get("agent_label", "Unknown Agent")}

    # ``app_user_id`` (1.17.0): the identifier the hosted service knows the data
    # owner by, whatever the app's own user record looks like.
    context = {"user": user or {"user_id": user_id}, "app_user_id": user_id, "connection": connection, "scopes": scopes}

    # Consent Ledger verdict rides along when the platform returns it (additive).
    consent = introspection_data.get("consent")
    if isinstance(consent, dict) and isinstance(consent.get("granted"), bool):
        context["consent"] = consent

    if decision is not None:
        try:
            refused = decision.refusal(context)
        except ValueError as exc:
            raise HTTPException(
                status_code=401, detail={"error": "invalid_token", "error_description": str(exc)},
            )
        if refused is not None:
            raise HTTPException(status_code=403, detail=refused)
        context["consent"] = decision.verdict()

    # Human-presence fact (WebAuthn step-up) rides along when the platform
    # returns it (additive). Same strictness as `active`: verified must be a
    # real bool, never coerced. Absent on older servers; verified=False for
    # connections minted without a completed ceremony (direct-API tokens,
    # presence-off sessions, pre-presence connections).
    presence = introspection_data.get("presence")
    if isinstance(presence, dict) and isinstance(presence.get("verified"), bool):
        context["presence"] = presence

    # Declared purpose rides along when the platform returns it (additive):
    # the user-facing reason recorded on the grant at the consent moment.
    # Review-time record only, never an enforcement input; authorization
    # decisions ride scopes, connection status, and consent. Absent on older
    # servers and on grants recorded without one; non-string junk is dropped
    # without failing the verify result.
    purpose = introspection_data.get("purpose")
    if isinstance(purpose, str):
        context["purpose"] = purpose

    # User-declared intent rides along the same way (additive): the user's
    # own words, typed at the consent moment (distinct from purpose, which is
    # the app's words). Review-time record only, never an enforcement input;
    # authorization decisions ride scopes, connection status, and consent.
    # Absent on older servers and on grants recorded without one; non-string
    # junk is dropped without failing the verify result.
    user_intent = introspection_data.get("user_intent")
    if isinstance(user_intent, str):
        context["user_intent"] = user_intent

    _attach_agent_designation(context, introspection_data)

    # Confirm-each-time (1.11.0): present only when THIS call was accepted
    # because the hosted service consumed a human confirmation for exactly
    # this action. Strict: a string session id and consumed is True, else
    # dropped. Apps running their own transaction step-up can treat this as
    # that confirmation instead of asking the human twice.
    confirmation = introspection_data.get("action_confirmation")
    if (
        isinstance(confirmation, dict)
        and isinstance(confirmation.get("action_session_id"), str)
        and confirmation.get("consumed") is True
    ):
        context["action_confirmation"] = {
            "action_session_id": confirmation["action_session_id"],
            "consumed": True,
        }

    audit_row_id = introspection_data.get("audit_row_id")
    if isinstance(audit_row_id, str):
        context["audit_row_id"] = audit_row_id

    consumed_receipt = introspection_data.get("consumed_receipt")
    if consumed_receipt is None and "consumed_receipt" in introspection_data:
        context["consumed_receipt"] = None
    elif (
        isinstance(consumed_receipt, dict)
        and isinstance(consumed_receipt.get("consumed_at"), str)
        and isinstance(consumed_receipt.get("connection_id"), str)
    ):
        context["consumed_receipt"] = {
            "consumed_at": consumed_receipt["consumed_at"],
            "connection_id": consumed_receipt["connection_id"],
            "chain_seq": consumed_receipt.get("chain_seq") if isinstance(consumed_receipt.get("chain_seq"), int) else None,
            "row_hash": consumed_receipt.get("row_hash") if isinstance(consumed_receipt.get("row_hash"), str) else None,
        }

    if request is not None:
        try:
            cache = getattr(request.state, "_agentadmit_ctx_cache", None)
            if not isinstance(cache, dict):
                cache = {}
                request.state._agentadmit_ctx_cache = cache
            cache[cache_key] = context
            if not consent_first:
                _serve_later_gates(cache, cache_key, context)
            elif (context.get("consent") or {}).get("granted") is True:
                _serve_later_gates(cache, cache_key, _reader_context(request, cache_key, context))
        except Exception:
            pass

    return context


# ---------------------------------------------------------------------------
# presence_verified: strict human-presence check on an agent context
# ---------------------------------------------------------------------------

def presence_verified(agent_ctx: Optional[dict]) -> bool:
    """
    True only when the connection behind this context was authorized by a
    human who completed a presence ceremony (WebAuthn) on the consent page.

    Strict: absent or malformed presence data is NOT verified. Only a
    presence block whose ``verified`` field is the boolean True counts.
    """
    if not isinstance(agent_ctx, dict):
        return False
    presence = agent_ctx.get("presence")
    return isinstance(presence, dict) and presence.get("verified") is True


# ---------------------------------------------------------------------------
# require_scope — strict scope enforcement (agent-only endpoints)
# ---------------------------------------------------------------------------

def _finish_scope_check(agent_ctx: dict, scope: str) -> dict:
    granted_scopes = agent_ctx.get("scopes", [])
    if scope not in granted_scopes:
        raise HTTPException(
            status_code=403,
            detail={
                "error": "insufficient_scope",
                "required_scope": scope,
                "granted_scopes": granted_scopes,
                "message": f"This action requires '{scope}' scope. Adding it takes a new connection that the user authorizes.",
            },
        )
    log_agent_access(agent_ctx=agent_ctx, scope_used=scope)
    return agent_ctx


def require_scope(
    scope: str,
    action_summary: Optional[Callable] = None,
    report_outcome: bool = False,
    action_money=None,
):
    """
    FastAPI dependency factory. Checks the agent's granted scopes include
    the required scope, then logs access.

    Usage:
        @app.get("/api/orders")
        async def get_orders(agent_ctx=Depends(require_scope("read:orders"))):
            user = agent_ctx["user"]
            ...

    ``action_summary`` (1.11.0, confirm-each-time routes): a callable
    ``(body: Any, request) -> Optional[str]`` producing the plain-language
    description of THIS action for the human ("Pay Alex $50"). When given,
    the dependency reads the request body (JSON when possible, cached for
    the handler), computes the ``sha256:`` request digest, and carries both
    on the verify call. The hosted service refuses the first call with
    ``confirmation_required`` (403 to the agent, carrying the confirmation
    link) and accepts the retry that presents the
    ``X-AgentAdmit-Action-Attestation`` header. AgentAdmit does not verify
    the summary against the request; the signature commits to the text as
    sent: trimmed, at most 200 UTF-16 code units, and left out when the
    callable raises.
    The callable runs on the event loop, as it has since 1.11.0, so keep it
    fast; ``action_money`` runs in the threadpool. Neither is called for a
    request without a bearer token (1.17.0); both are called before the token
    is verified, so they must not change anything.

    ``action_money`` (1.17.0, confirm-each-time routes): the amount, currency
    and payee of THIS action, as a mapping ``{"amount": "50.00", "currency":
    "USD", "payee": "Alex Rivera"}`` (``payee`` optional) or a callable
    ``(body: Any, request) -> Optional[Mapping]`` (return None for an action
    without money). Sent exactly as given as ``action_amount`` /
    ``action_currency`` / ``action_payee``: nothing is stripped, re-cased,
    rounded or converted (pass strings: ``"50.00"``, not ``Decimal`` or
    ``50.0``). The hosted page shows them as reported by the app and the
    passkey signature covers them; AgentAdmit does not check them against the
    request or the payment. Unlike a summary, a callable that raises, returns
    an awaitable, or returns something other than a mapping with an amount and
    a currency fails the call with HTTP 500 ``server_error``
    (:class:`ActionMoneyOptionError`): the call is never sent without the money
    the app meant to have signed. A form the hosted service refuses (HTTP 400
    ``invalid_fields``) is :class:`ActionFieldsRejectedError`, also HTTP 500.
    """
    if action_summary is not None or action_money is not None:
        async def confirming_scope_checker(
            credentials: HTTPAuthorizationCredentials = Depends(security),
            request: Request = None,
            response: Response = None,
        ) -> dict:
            if credentials is None:
                # 1.17.0: no token, so the body is not read and no callback of
                # the app runs; this raises the HTTP 401.
                _authenticate_agent(credentials, request=request, scope_used=scope)
            raw = b""
            if request is not None:
                try:
                    raw = await request.body()  # Starlette caches; the handler still sees it
                except Exception:
                    if action_money is not None:
                        # 1.17.0: a money route never goes to verify without
                        # the digest of the body it is about to act on.
                        raise HTTPException(
                            status_code=500,
                            detail={
                                "error": "server_error",
                                "error_description": BODY_UNREADABLE_DESCRIPTION,
                            },
                        )
                    raw = b""
            summary = None
            if action_summary is not None:
                try:
                    # Each callback gets a parse of its own (1.17.0): a summary
                    # callback that edits the dict cannot change the money.
                    summary = action_summary(_parse_json_body(raw), request)
                except Exception:
                    summary = None
                if not isinstance(summary, str) or not summary.strip():
                    summary = None
                else:
                    summary = _cap_summary(summary.strip())
            # Read once, before verify; a failure is HTTP 500 and verify is
            # not called (1.17.0). In the threadpool, as FastAPI runs any sync
            # function of the app: a slow lookup does not block the event loop.
            money = await run_in_threadpool(
                _read_action_money,
                action_money, None, request, request is not None,
                body_parser=lambda: _parse_json_body(raw),
            )
            # Verification is synchronous (httpx.post, sleeps on 429): run it
            # and the access log in the threadpool so this async dependency
            # never blocks the event loop (1.17.0).
            agent_ctx = await run_in_threadpool(
                _authenticate_agent,
                credentials,
                request=request,
                scope_used=scope,
                request_digest=request_digest_for(raw),
                action_summary=summary,
                action_money=money,
            )
            agent_ctx = await run_in_threadpool(_finish_scope_check, agent_ctx, scope)
            if report_outcome:
                _mark_outcome_report(request, agent_ctx.get("audit_row_id"))
            return agent_ctx

        return confirming_scope_checker

    def scope_checker(
        credentials: HTTPAuthorizationCredentials = Depends(security),
        request: Request = None,
        response: Response = None,
    ) -> dict:
        # The verify call carries scope_used=scope (1.10.0 telemetry) — the
        # hosted service records the exercised scope and refuses ungranted
        # ones itself; the local check below stays as defense in depth.
        agent_ctx = _authenticate_agent(credentials, request=request, scope_used=scope)
        granted_scopes = agent_ctx.get("scopes", [])

        if scope not in granted_scopes:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "insufficient_scope",
                    "required_scope": scope,
                    "granted_scopes": granted_scopes,
                    "message": f"This action requires '{scope}' scope. Adding it takes a new connection that the user authorizes.",
                },
            )

        log_agent_access(agent_ctx=agent_ctx, scope_used=scope)
        if report_outcome:
            _mark_outcome_report(request, agent_ctx.get("audit_row_id"))
        return agent_ctx

    return scope_checker


# ---------------------------------------------------------------------------
# require_presence: fail-closed human-presence enforcement (agent-only)
# ---------------------------------------------------------------------------

def require_presence():
    """
    FastAPI dependency factory. Requires a presence-verified connection.

    Fail closed: 403 ``presence_required`` when the connection was minted
    without a completed WebAuthn ceremony, including all connections from
    servers that predate the presence feature (mirrors require_scope's
    posture). Missing or non-agent tokens are rejected by the underlying
    token validation, exactly as require_scope behaves.

    Usage:
        @app.post("/api/transfers")
        async def create_transfer(agent_ctx=Depends(require_presence())):
            ...
    """
    def presence_checker(
        agent_ctx: dict = Depends(get_agentadmit_user),  # endpoint/method telemetry rides get_agentadmit_user's request param
    ) -> dict:
        if not presence_verified(agent_ctx):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "presence_required",
                    "error_description": "This action requires a connection authorized with human presence verification.",
                },
            )

        return agent_ctx

    return presence_checker


# ---------------------------------------------------------------------------
# require_scope_if_agent — dual-token scope enforcement
# ---------------------------------------------------------------------------

def require_scope_if_agent(scope: str):
    """
    FastAPI dependency factory for dual-token endpoints.

    - Regular user JWT → passes silently (no scope enforcement)
    - AgentAdmit token (ag_at_) → validates and enforces scope

    Usage:
        @app.get("/api/orders")
        async def get_orders(
            auth_ctx=Depends(get_current_user_or_agent),
            _scope=Depends(require_scope_if_agent("read:orders")),
        ):
            user = auth_ctx["user"]
            ...
    """
    config = get_config()

    def scope_checker(
        credentials: HTTPAuthorizationCredentials = Depends(security),
        request: Request = None,
    ) -> Optional[dict]:
        if credentials is None:
            return None

        token = credentials.credentials

        # Not an agent token — regular user, no scope enforcement
        if not token.startswith(config.token_prefix_access):
            return None

        # Agent token — validate and enforce (scope_used telemetry rides the
        # verify call; local check below stays as defense in depth)
        agent_ctx = _authenticate_agent(credentials, request=request, scope_used=scope)
        granted_scopes = agent_ctx.get("scopes", [])

        if scope not in granted_scopes:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "insufficient_scope",
                    "required_scope": scope,
                    "granted_scopes": granted_scopes,
                    "message": f"This action requires '{scope}' scope. Adding it takes a new connection that the user authorizes.",
                },
            )

        log_agent_access(agent_ctx=agent_ctx, scope_used=scope)
        return agent_ctx

    return scope_checker


# ---------------------------------------------------------------------------
# get_current_user_or_agent — unified dual-token resolver
# ---------------------------------------------------------------------------

def get_current_user_or_agent(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    request: Request = None,
) -> dict:
    """
    Accepts both regular app JWTs and AgentAdmit tokens.

    - Regular JWT → auth_type="user", scopes=["*"]
    - AgentAdmit token → auth_type="agent", scopes=[granted list]

    The app must provide a user token verifier via AgentAdmitMiddleware(verify_user_token=fn).
    """
    config = get_config()

    if credentials is None:
        raise HTTPException(status_code=401, detail="Not authenticated")

    token = credentials.credentials

    if token.startswith(config.token_prefix_access):
        # AgentAdmit path (endpoint/method telemetry; no single scope known here)
        agent_ctx = _authenticate_agent(credentials, request=request)
        return _follow_reader(request, agent_ctx, {"auth_type": "agent", **agent_ctx})
    else:
        # Regular user path — delegate to app's verifier
        if _verify_user_token is None:
            raise ConfigurationError(
                "No user token verifier configured. "
                "Pass verify_user_token to AgentAdmitMiddleware."
            )

        try:
            user_id = _verify_user_token(token)
        except Exception:
            raise HTTPException(status_code=401, detail="Invalid or expired authentication token")

        storage = _get_storage()
        user = storage.get_user(user_id, config.user_lookup_field)
        if not user:
            raise HTTPException(status_code=404, detail="User not found")

        return {
            "auth_type": "user",
            "user": user,
            "scopes": ["*"],
            "connection": None,
        }


# ---------------------------------------------------------------------------
# log_agent_access — per-request audit trail
# ---------------------------------------------------------------------------

def log_agent_access(
    agent_ctx: dict,
    scope_used: str,
    resource: str = "",
    method: str = "",
    status_code: int = 200,
) -> None:
    """Write a structured audit entry. Errors are swallowed — must not break API calls."""
    try:
        storage = _get_storage()
        connection = agent_ctx.get("connection") or {}
        user = agent_ctx.get("user") or {}
        config = get_config()

        entry = {
            "timestamp": datetime.utcnow(),
            "connection_id": connection.get("connection_id", "unknown"),
            "user_id": user.get(config.user_lookup_field, "unknown"),
            "scope_used": scope_used,
            "resource": resource,
            "method": method,
            "status_code": status_code,
            "agent_label": connection.get("agent_label", "Unknown Agent"),
            "agent_id": connection.get("agent_id"),
        }

        storage.log_access(entry)

    except Exception as exc:
        logger.error("Failed to write AgentAdmit audit log: %s", exc)


# ---------------------------------------------------------------------------
# check_connection_cap — tier enforcement for new connections
# ---------------------------------------------------------------------------

def check_connection_cap(user_id: str, tier: str) -> None:
    """
    Check if user is at their connection hard cap before allowing a new connection.

    Raises HTTPException 429 if at limit with hard_cap=True.
    """
    from agentadmit.config import get_tier_limits as _get_tier_limits

    limits = _get_tier_limits(tier)
    storage = _get_storage()

    if not limits.get("hard_cap", False):
        return

    connections_limit = limits["connections_limit"]
    active_count = storage.count_active_connections(user_id)

    if active_count >= connections_limit:
        raise HTTPException(
            status_code=429,
            detail={
                "error": "connection_limit_reached",
                "error_description": f"Your {tier} plan allows a maximum of {connections_limit} active agent connections.",
                "connections_used": active_count,
                "connections_limit": connections_limit,
                "tier": tier,
            },
        )
