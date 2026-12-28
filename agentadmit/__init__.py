"""
AgentAdmit SDK for Python
=========================

User-mediated AI agent authorization. Plug-and-play for any FastAPI app.

Quick Start:
    from agentadmit import AgentAdmitMiddleware, caller_consent

    app.add_middleware(AgentAdmitMiddleware, config_path="agentadmit.yaml")

    @app.get("/api/orders")
    async def get_orders(
        caller=Depends(caller_consent(required_scope="read:orders")),
    ):
        # An agent acts for caller["app_user_id"]. A person passes the gate:
        # check your own sign-in here, as in the README's Quick Start.
        ...
"""

from agentadmit._version import __version__

from agentadmit.config import AgentAdmitConfig, load_config
from agentadmit.middleware import AgentAdmitMiddleware
from agentadmit.auth import (
    get_agentadmit_user,
    get_current_user_or_agent,
    require_scope,
    require_scope_if_agent,
    require_presence,
    presence_verified,
    log_agent_access,
    check_connection_cap,
    request_digest_for,
    report_outcome,
    parse_designated_agent,
    parse_agent_reported,
    ACTION_ATTESTATION_HEADER,
    ENROLLMENT_REQUIRED_DESCRIPTION,
)
from agentadmit.routes import create_agentadmit_router
# keys.py is deprecated — AgentAdmit is a hosted service, no local keys needed
from agentadmit.alerts import (
    configure_alerts,
    list_alerts,
    get_alert_config,
    ALERT_TYPES,
)
from agentadmit.owner_link import create_owner_link
from agentadmit.consent import check_consent, CALLER_CLASSES
from agentadmit.callerconsent import caller_consent, classify_caller
from agentadmit.models import VERIFY_ERROR_CODES, AppAttestedPresence, VerifyResponse
from agentadmit.webhooks import (
    verify_webhook_signature,
    is_valid_webhook_signature,
)
from agentadmit.exceptions import (
    AgentAdmitError,
    InvalidTokenError,
    InsufficientScopeError,
    ConnectionRevokedError,
    ConnectionLimitError,
    ConfigurationError,
    WebhookSignatureError,
    VerifyRefusedError,
    ConfirmationRequiredError,
    ConfirmationDeclinedError,
    ActionMoneyOptionError,
    ActionFieldsRejectedError,
    OwnerLinkError,
)

__all__ = [
    "AgentAdmitMiddleware",
    "AgentAdmitConfig",
    "load_config",
    "get_agentadmit_user",
    "get_current_user_or_agent",
    "require_scope",
    "require_scope_if_agent",
    "log_agent_access",
    "check_connection_cap",
    "create_agentadmit_router",

    # Consent Ledger
    "check_consent",
    "CALLER_CLASSES",

    # Caller-Identity Consent middleware
    "caller_consent",
    "classify_caller",

    # Presence verification (WebAuthn step-up)
    "require_presence",
    "presence_verified",

    # Confirm each time (exercise-time human confirmation)
    "request_digest_for",
    "report_outcome",
    "parse_designated_agent",
    "parse_agent_reported",
    "ACTION_ATTESTATION_HEADER",
    "ENROLLMENT_REQUIRED_DESCRIPTION",

    # Owner link for a pending confirmation (1.15.0)
    "create_owner_link",

    # Alerts API
    "configure_alerts",
    "list_alerts",
    "get_alert_config",
    "ALERT_TYPES",

    # Verify error codes, typed verify response + webhook signature verification
    "VERIFY_ERROR_CODES",
    "VerifyResponse",

    # App-attested presence (typed forwarding at token issuance)
    "AppAttestedPresence",
    "verify_webhook_signature",
    "is_valid_webhook_signature",

    "AgentAdmitError",
    "InvalidTokenError",
    "InsufficientScopeError",
    "ConnectionRevokedError",
    "ConnectionLimitError",
    "ConfigurationError",
    "WebhookSignatureError",
    "VerifyRefusedError",
    "ConfirmationRequiredError",
    "ConfirmationDeclinedError",
    "ActionMoneyOptionError",
    "ActionFieldsRejectedError",
    "OwnerLinkError",
]
