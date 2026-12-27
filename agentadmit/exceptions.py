"""
agentadmit.exceptions
---------------------
Custom exceptions for the AgentAdmit SDK.
"""

from typing import Optional


class AgentAdmitError(Exception):
    """Base exception for all AgentAdmit errors."""
    pass


class InvalidTokenError(AgentAdmitError):
    """Token validation failed — expired, malformed, bad signature, or wrong audience."""
    def __init__(self, message: str = "Invalid access token", error_code: str = "invalid_token"):
        self.error_code = error_code
        super().__init__(message)


class InsufficientScopeError(AgentAdmitError):
    """Agent does not have the required scope for this action."""
    def __init__(self, required_scope: str, granted_scopes: list):
        self.required_scope = required_scope
        self.granted_scopes = granted_scopes
        super().__init__(
            f"This action requires '{required_scope}' scope. "
            f"Granted scopes: {granted_scopes}"
        )


class ConnectionRevokedError(AgentAdmitError):
    """The agent connection has been revoked or does not exist."""
    def __init__(self, connection_id: str = ""):
        self.connection_id = connection_id
        super().__init__("This agent connection has been revoked or does not exist")


class ConnectionLimitError(AgentAdmitError):
    """User has reached their maximum number of active agent connections."""
    def __init__(self, tier: str, limit: int, current: int):
        self.tier = tier
        self.limit = limit
        self.current = current
        super().__init__(
            f"Your {tier} plan allows a maximum of {limit} active agent connections. "
            f"Currently using {current}. Revoke an existing connection or upgrade."
        )


class ConfigurationError(AgentAdmitError):
    """SDK is misconfigured — missing keys, bad config file, etc."""
    def __init__(self, message: str = "AgentAdmit SDK configuration error"):
        super().__init__(message)


class WebhookSignatureError(AgentAdmitError):
    """Inbound alert webhook failed X-AgentAdmit-Signature verification."""
    def __init__(self, message: str = "Webhook signature verification failed"):
        super().__init__(message)


class RateLimitError(AgentAdmitError):
    """
    The AgentAdmit introspection endpoint returned 429 Too Many Requests
    and all retry attempts were exhausted.

    Attributes:
        retry_after: seconds to wait before retrying (from Retry-After header), or None
        limit: total request limit for the window (X-RateLimit-Limit), or None
        remaining: requests remaining in the current window (X-RateLimit-Remaining), or None
        reset: Unix timestamp when the rate limit window resets (X-RateLimit-Reset), or None
    """
    def __init__(
        self,
        message: str = "AgentAdmit rate limit exceeded. Max retries exhausted.",
        retry_after: float | None = None,
        limit: int | None = None,
        remaining: int | None = None,
        reset: int | None = None,
    ):
        self.retry_after = retry_after
        self.limit = limit
        self.remaining = remaining
        self.reset = reset
        super().__init__(message)


class IntrospectionUnavailableError(Exception):
    """The AgentAdmit hosted service could not be reached or errored (5xx).

    Distinct from an invalid token: callers must surface 502, never 401.
    """


class VerifyRefusedError(AgentAdmitError):
    """The hosted service answered active=true but refused THIS call.

    Raised when an introspection response carries an ``error`` field on an
    active token (``insufficient_scope``, ``bound_exceeded``, or a future
    refusal class). The token is valid; this specific call must be denied
    with HTTP 403 and ``payload`` as the response body. Never treat as a
    401 invalid-token condition.
    """

    def __init__(self, code: str, payload: dict):
        self.code = code
        self.payload = payload
        super().__init__(f"Call refused by the authorization service: {code}")


class ConfirmationRequiredError(VerifyRefusedError):
    """``confirmation_required`` (1.11.0): the scope is granted, but THIS call
    needs a fresh human confirmation. ``confirmation`` is the hosted ceremony
    staged for the exact action (``action_session_url`` for the human,
    ``action_session_id`` for the agent's retry header
    ``X-AgentAdmit-Action-Attestation``). ``attestation_status`` explains why
    a presented attestation was not accepted, when one was presented.
    """

    def __init__(self, payload: dict, confirmation: Optional[dict] = None, attestation_status: Optional[str] = None):
        super().__init__("confirmation_required", payload)
        # None when the hosted service named the class but sent no well-formed
        # ceremony block; the call is still refused (fail closed).
        self.confirmation = confirmation
        self.attestation_status = attestation_status


class ConfirmationDeclinedError(VerifyRefusedError):
    """``confirmation_declined`` (1.12.0): the user declined exactly this
    action on the hosted confirmation page and the hosted service holds that
    answer until ``declined["hold_until"]``. No new ceremony is staged and no
    notification is sent while the hold runs. ``declined`` is the typed
    decline block (``action_session_id``, ``declined_at``, ``hold_until``,
    ``scope`` plus optional ``method``, ``endpoint``, ``request_digest``,
    ``summary``); ``attestation_status`` explains why a presented attestation
    was not accepted, when one was presented. Agents should relay the decline
    to the user and not retry unless the user asks; only the user can lift it.
    """

    def __init__(self, payload: dict, declined: Optional[dict] = None, attestation_status: Optional[str] = None):
        super().__init__("confirmation_declined", payload)
        # None when the hosted service named the class but sent no well-formed
        # decline block; the call is still refused (fail closed).
        self.declined = declined
        self.attestation_status = attestation_status


class OwnerLinkError(AgentAdmitError):
    """The owner-link call failed (1.15.0).

    ``status`` is the HTTP status the hosted service answered and ``code`` its
    ``error`` code (``invalid_api_key``, ``api_key_not_app_linked``,
    ``not_found``, ``already_consumed``, ``already_verified``,
    ``session_expired``, ...), or None for a malformed success body. The
    message never carries the owner link.
    """

    def __init__(self, message: str, status: int, code: Optional[str] = None):
        self.status = status
        self.code = code
        super().__init__(message)


def verify_refused_error(payload: dict) -> VerifyRefusedError:
    """Build the typed refusal for an ``_active_refusal_payload`` result.

    ``confirmation_required`` becomes :class:`ConfirmationRequiredError` and
    ``confirmation_declined`` becomes :class:`ConfirmationDeclinedError` (both
    ``VerifyRefusedError`` subclasses, so existing ``except VerifyRefusedError``
    handlers keep working); every other class stays ``VerifyRefusedError``.
    """
    code = payload.get("error")
    status = payload.get("attestation_status")
    if code == "confirmation_required":
        confirmation = payload.get("confirmation")
        return ConfirmationRequiredError(
            payload,
            confirmation if isinstance(confirmation, dict) else None,
            status if isinstance(status, str) else None,
        )
    if code == "confirmation_declined":
        declined = payload.get("declined")
        return ConfirmationDeclinedError(
            payload,
            declined if isinstance(declined, dict) else None,
            status if isinstance(status, str) else None,
        )
    return VerifyRefusedError(code, payload)


# Amount, currency and payee (1.17.0). Both errors are also FastAPI
# ``HTTPException``s with status 500 ``server_error``: the problem is the
# app's own action field, never the agent's token, and an existing
# ``except HTTPException`` (what the verify path raised for a hosted 400
# before) still catches them.
from fastapi import HTTPException as _HTTPException  # noqa: E402

#: Fixed messages: an exception from the app's own ``action_money`` function
#: (which can hold invoice or customer details) never reaches the agent; it is
#: kept on ``cause`` (and ``__cause__``) for the app's own logs.
ACTION_MONEY_OPTION_MESSAGES = {
    "threw": "The app could not give the amount for this action, so the call was not sent.",
    "async": "The app gave the amount for this action from an async function, which the SDK does not wait for, so the call was not sent.",
    "not_object": "The app gave the amount for this action in a shape the SDK does not accept, so the call was not sent.",
    "missing": "The app gave the money of this action without an amount or a currency, so the call was not sent.",
    "no_request": "The app gave the amount for this action as a function, but there was no request to call it on, so the call was not sent.",
    "bad_value": "The app gave an amount, currency or payee of a kind that cannot be sent unchanged, so the call was not sent.",
}


class ActionMoneyOptionError(AgentAdmitError, _HTTPException):
    """The app's ``action_money`` option failed (1.17.0).

    ``reason`` is ``threw`` (the function raised), ``async`` (it returned an
    awaitable, which the SDK does not wait for), ``not_object`` (not a
    mapping), ``missing`` (no amount or no currency), ``no_request`` (a
    function with no request to call it on) or ``bad_value`` (a value JSON
    would drop or change). The call is not sent without the money, because a
    money field the app meant to have signed must never vanish.
    """

    def __init__(self, reason: str, cause: Optional[BaseException] = None):
        message = ACTION_MONEY_OPTION_MESSAGES[reason]
        AgentAdmitError.__init__(self, message)
        _HTTPException.__init__(
            self,
            status_code=500,
            detail={"error": "server_error", "error_description": message},
        )
        self.reason = reason
        self.cause = cause
        self.message = message

    def __str__(self) -> str:
        return self.message


class ActionFieldsRejectedError(AgentAdmitError, _HTTPException):
    """The hosted service refused the form of an action field (1.17.0).

    HTTP 400 ``invalid_request`` with an ``invalid_fields`` list, for example
    an amount with the wrong number of decimals for its currency. The fields
    are stored and shown exactly as sent, so nothing is corrected: fix the
    value in the app. The agent's token was never looked at, so this is not
    an invalid-token condition; the FastAPI dependency answers HTTP 500
    ``server_error``.
    """

    def __init__(self, invalid_fields: list, description: Optional[str] = None):
        # Fixed words and the field names only: this text is the answer to the
        # agent. The hosted description stays on ``description`` for the app.
        message = "The authorization service refused action field(s) " + ", ".join(invalid_fields)
        AgentAdmitError.__init__(self, message)
        _HTTPException.__init__(
            self,
            status_code=500,
            detail={"error": "server_error", "error_description": message},
        )
        self.invalid_fields = list(invalid_fields)
        self.description = description
        self.message = message

    def __str__(self) -> str:
        return self.message
