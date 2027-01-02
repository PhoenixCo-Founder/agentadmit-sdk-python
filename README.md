# AgentAdmit SDK for Python

User-mediated AI agent authorization for Python apps. Supports **FastAPI**, **Flask**, and **Django**.

> **Get started:** Sign up at [agentadmit.com](https://agentadmit.com) and get your test keys. Install the SDK and build.
> Test Mode keys are available immediately after signup. Live keys become available when you subscribe an app.

> **Where the consent step runs (live keys).** The agent grant is approved on the AgentAdmit **hosted consent page**, opened on your app's behalf: your backend creates a consent session (`POST /api/v1/apps/{app_id}/consent-sessions`) with your live key and sends the signed-in user to the returned `session_url`. Scope selection, duration, intent, existing-grant review, the passkey ceremony, and the one-time token all happen there. **Direct token issuance (`POST /api/v1/apps/{app_id}/token`, and this SDK's issue-token helpers and any SDK-mounted `generate-token` route) is a sandbox facility for `aa_test_` keys only; a live key receives `403 hosted_consent_required`.** Verification (`/verify`) is unchanged and is the core of this SDK. Full walkthrough: [App Owner Guide, Step 4](https://agentadmit.com/docs/app-owner-guide).

## Quick Start

**Requires Python 3.10+** (the install fails on 3.9 and older with a confusing resolver error — check `python3 --version` first).

```bash
pip install agentadmit
agentadmit init
```

`agentadmit init` writes `agentadmit.yaml`. Fill in `app_id` and `api_key` from your AgentAdmit dashboard and define your scopes. The file it writes uses `storage: backend: "mongodb"`, which needs a running MongoDB; set the backend to `"memory"` for a first run on your own machine. Then add to your FastAPI app:

```python
from fastapi import Depends, FastAPI, HTTPException, Request
from agentadmit import AgentAdmitMiddleware, caller_consent

app = FastAPI()

app.add_middleware(
    AgentAdmitMiddleware,
    config_path="agentadmit.yaml",
    get_current_user=your_auth_dependency,
    verify_user_token=your_token_verifier,
)

# Whose records: the user in the agent's token, or your own signed-in user.
def owner_id(request: Request, caller: dict) -> str:
    if caller["auth_type"] == "agent":
        return caller["app_user_id"]
    user_id = your_signed_in_user_id(request)  # None if not signed in
    if not user_id:
        raise HTTPException(status_code=401, detail="Not signed in")
    return user_id

# Agents: the data owner's consent for external agents, then the scope.
# People: passed through, so your own sign-in check decides.
@app.get("/api/orders")
async def get_orders(
    request: Request,
    caller=Depends(caller_consent(required_scope="read:orders")),
):
    return {"orders": get_orders_for(owner_id(request, caller))}

# A route that changes something: also report how an agent's call ended.
@app.post("/api/orders", status_code=201)
async def create_order(
    order: dict,
    request: Request,
    caller=Depends(caller_consent(required_scope="create:orders", report_outcome=True)),
):
    return create_order_for(owner_id(request, caller), order)
```

`caller_consent` is the gate for a route an agent may call. `require_scope` and `require_scope_if_agent` check the scope only: they do not read whether the data owner allows external agents, so do not use one of them alone on a route that serves a user's data. The gate does not sign people in; your handler does. `report_outcome` on the gate is new in 1.17.0 (see [Outcome Reporting](#outcome-reporting)), and so is `app_user_id` on the caller context.

If you set `agentadmit_api_url` or `agentadmit_verify_url` in `agentadmit.yaml`, give the final `https://` address: the SDK follows no redirect.

Your app now supports AI agent connections with:
- Scoped access control (you define the scopes)
- User-controlled connection duration
- Token generation and exchange
- Revocation
- Audit logging

## How It Works

1. User clicks "AgentAdmit" in your app
2. Selects scopes and connection duration
3. Gets a token to give to their AI agent
4. Agent exchanges the token for scoped API access
5. User revokes anytime

The token is shown to the user, who gives it to the agent. It does not travel through an automated channel such as a redirect or a webhook, where an injected prompt could intercept it.

## CLI

```bash
agentadmit init      # Generate agentadmit.yaml config file
agentadmit check     # Validate configuration and show scope summary
agentadmit sync      # Sync scopes from agentadmit.yaml to the hosted service
agentadmit keys      # Prints a deprecation notice (hosted service holds keys)
```

## Flask Integration

```python
from flask import Flask, abort, g, jsonify, request
from agentadmit.integrations.flask_integration import AgentAdmitFlask

app = Flask(__name__)
aa = AgentAdmitFlask(app, config_path="agentadmit.yaml")

def owner_id():
    agent = g.get("agent_ctx")  # set for an agent only
    user_id = agent["app_user_id"] if agent else your_signed_in_user_id(request)
    if not user_id:
        abort(401)
    return user_id

@app.get("/api/orders")
@aa.caller_consent("read:orders")
def get_orders():
    return jsonify(orders=orders_for(owner_id()))

@app.post("/api/orders")
@aa.caller_consent("create:orders", report_outcome=True)
def create_order():
    return jsonify(create_order_for(owner_id(), request.get_json())), 201
```

`aa.caller_consent` is new in 1.17.0. It decides the data owner's consent for external agents first, then the scope; `aa.require_scope` and `aa.require_scope_if_agent` check the scope only. `g.agentadmit_caller` holds the caller context for every class, `g.agent_ctx` for an agent only.

## Django Integration

```python
# settings.py
MIDDLEWARE = [
    # ... your own middleware
    "agentadmit.integrations.django_integration.AgentAdmitMiddleware",
]
AGENTADMIT_CONFIG = {"config_path": "agentadmit.yaml"}

# views.py
import json

from django.http import JsonResponse
from django.utils.decorators import method_decorator
from django.views import View
from agentadmit.integrations.django_integration import caller_consent

def owner_id(request):
    agent = request.agentadmit_user  # set for an agent only
    return agent["app_user_id"] if agent else your_signed_in_user_id(request)

class OrdersView(View):
    @method_decorator(caller_consent("read:orders"))
    def get(self, request):
        owner = owner_id(request)
        if not owner:
            return JsonResponse({"error": "not_signed_in"}, status=401)
        return JsonResponse({"orders": orders_for(owner)})

    @method_decorator(caller_consent("create:orders", report_outcome=True))
    def post(self, request):
        owner = owner_id(request)
        if not owner:
            return JsonResponse({"error": "not_signed_in"}, status=401)
        return JsonResponse(create_order_for(owner, json.loads(request.body)), status=201)
```

- `caller_consent` for Django is new in 1.17.0. It decides the data owner's consent for external agents first, then the scope; `require_scope` and `require_scope_if_agent` check the scope only. On a function view use it as a plain decorator.
- Since 1.17.0 the middleware leaves an agent's call to the gate on the view, so the call is verified once. On a view without a gate the middleware verifies it, as before.
- While a call is left to that gate, `request.agentadmit_user` is a placeholder until the gate has verified it: `verified` is `False`, `user` and `connection` are `None`, `scopes` is empty, and there is no `app_user_id`. Code of yours that runs in between, a middleware listed after AgentAdmit's or a decorator outside the gate, must not read the user or the scopes from it: read them in the view. Before 1.17.0 the middleware had verified the call by then.
- Django's CSRF check refuses a POST without a CSRF token, an agent's included. Exempt such a view with `csrf_exempt` only when your own sign-in check still enforces CSRF for people.
- `request.agentadmit_caller` holds the caller context for every class, `request.agentadmit_user` for an agent only. Async views are not supported by these decorators.

## MCP Server Integration

Building an MCP server in Python? AgentAdmit is the auth layer. MCP servers are app owners. Same SDK, same pricing.

For **STDIO transport** (most MCP servers), the agent includes the token in tool arguments:

```python
import requests
import os

AGENTADMIT_VERIFY_URL = "https://api.agentadmit.com/api/v1/verify"
AGENTADMIT_API_KEY = os.environ["AGENTADMIT_API_KEY"]

def handle_tool_call(name: str, arguments: dict) -> dict:
    # 1. Extract token from tool arguments
    token = arguments.pop("agentadmit_token", None)
    if not token:
        raise PermissionError("agentadmit_token required")
    
    # 2. The scope of this tool; a tool without one is refused
    required_scope = SCOPE_MAP.get(name)
    if not required_scope:
        raise PermissionError(f"Unknown tool '{name}'")

    # 3. Verify, declaring that scope; the hosted service decides consent first
    resp = requests.post(
        AGENTADMIT_VERIFY_URL,
        headers={
            "Authorization": f"Bearer {AGENTADMIT_API_KEY}",
            "Content-Type": "application/json",
        },
        json={"token": token, "scope_used": required_scope, "consent_first": True},
        timeout=5,
        allow_redirects=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"AgentAdmit verification failed: {resp.status_code}")
    ctx = resp.json()
    # Invalid / expired / revoked tokens return HTTP 200 with active: false
    if ctx.get("active") is not True:
        raise PermissionError("Invalid or expired token")
    # active: true with an error means that this call is refused, a
    # confirm-each-time scope (confirmation_required) included
    if ctx.get("error"):
        raise PermissionError(ctx["error"])

    # 4. The data owner's consent for external agents, then the scope.
    #    No verdict is no grant.
    if (ctx.get("consent") or {}).get("granted") is not True:
        raise PermissionError("consent_not_granted")
    scopes = ctx.get("scopes")
    if not isinstance(scopes, list) or required_scope not in scopes:
        raise PermissionError(f"Missing scope '{required_scope}'")

    # 5. The tool works on this user's data; without a user there is none
    user_id = ctx.get("user_id")
    if not isinstance(user_id, str) or not user_id.strip():
        raise PermissionError("The verify answer names no user")

    # 6. Run the tool
    return TOOL_HANDLERS[name](arguments, user_id)
```

This example does not carry a confirmation: a tool whose scope is confirm-each-time stays refused. To offer one, also send `request_digest` and `action_summary`, give the agent the `confirmation` block of the refusal without running the tool, and send its `action_session_id` back as `action_attestation_id` on the retry (see [Confirm Each Time](#confirm-each-time-exercise-time-human-confirmation)).

For **HTTP transport** (FastAPI-based MCP servers), use the full SDK middleware. The agent sends the token via `Authorization: Bearer` header, same as any HTTP API.

Full MCP integration guide with complete before/after examples: `agentadmit.com/docs/mcp-guide`

**MCP operators:** You also get admin scopes for your own AI agent to monitor your server and full audit trail for billing. See the Admin Panel section in the dashboard for details.

## Important

**Mandatory introspection.** All token validation goes through api.agentadmit.com. There is no self-hosted mode. No local JWT validation. No bypass. This is required for security, audit logging, and scope enforcement.

**User revocation.** Users can revoke any of their own agent connections via `DELETE /agentadmit/connections/{connection_id}` (requires the user to be authenticated via your app's session). The SDK router registers this endpoint when you call `create_agentadmit_router()`. Since 1.16.0 the answer (FastAPI, Flask and Django) also carries `revocation_receipt` when the hosted service returned one: a signed record of when the app revoked the agent's access (a JWS signed with your app's key, pointing at the revoke's row on the consent trail). Give it to the person who revoked; anyone can check it with `verify-revocation-receipt.mjs` from [agentadmit-verifiers](https://github.com/PhoenixCo-Founder/agentadmit-verifiers) and the keys at `GET /api/v1/apps/{app_id}/signing-keys`. It does not prove the agent stopped: a call already past verification when the revoke lands still finishes. When none came back, `revocation_receipt_unavailable` says why; the connection is revoked either way.

**In-app AI scopes.** If your app has built-in AI features (analysis, plan generation, photo recognition), do not expose those as agent scopes. The user's AI agent can read the raw data and do the analysis itself. Exposing in-app AI endpoints to agents creates double cost.

## Consent Ledger (Caller-Identity Consent)

AgentAdmit can host per-user consent switches for three independent caller classes: `human_session`, `in_app_ai`, and `external_agent`. No class's setting implies another's.

**External agents:** the verify response already carries the verdict; it appears on the agent context as `auth_ctx["consent"]` when present. The hosted service deliberately omits the verdict when its consent store is unreadable (degraded mode), so treat an absent verdict as *unresolved*, never as a grant — resolve it with `check_consent`:

```python
consent = auth_ctx.get("consent")
if not (isinstance(consent, dict) and isinstance(consent.get("granted"), bool)):
    consent = check_consent(auth_ctx["app_user_id"], "external_agent")  # fail closed on error
if consent["granted"] is not True:
    raise HTTPException(403, "The data owner has not enabled external agent access.")
```

**Human sessions and in-app AI** never hold AgentAdmit tokens, so ask directly:

```python
from agentadmit import check_consent

verdict = check_consent(app_user_id="user_8842", caller_class="in_app_ai")
if verdict["granted"] is not True:
    ...  # do not run AI over this user's data
```

Consent is orthogonal to revocation: a denied verdict means your app returns its own 403; the connection and token stay valid so the user can flip consent back on without re-connecting. Write switches through `PUT /api/v1/consent/settings` from your backend; export the audit trail with `GET /api/v1/consent/export` (every plan).

**One-dependency drop-in.** Instead of wiring the three paths by hand, `caller_consent()` classifies the caller from the credential and evaluates the right independent path:

```python
from fastapi import Depends
from agentadmit import caller_consent

@app.get("/api/records/{owner_id}")
async def get_record(
    ctx=Depends(caller_consent(
        # derive the class from your own credential structure, never caller input
        classify_non_agent=lambda r: "in_app_ai" if r.headers.get("x-internal-ai") == INTERNAL_SECRET else "human_session",
        resolve_data_owner_id=lambda r: r.path_params["owner_id"],
        required_scope="read:records",
    )),
):
    ...  # ctx["caller_class"] is external_agent | in_app_ai | human_session
```

Flask and Django have the same gate since 1.17.0 (`aa.caller_consent(...)` and `django_integration.caller_consent(...)`, with the same options). In-app AI goes through the Consent Ledger and is refused when that gives no clear answer; the human path defers to your own permission model unless you pass `gate_human=True`. For an agent the data owner is the user in its token (`ctx["app_user_id"]`), not the id in the address: check in your handler that the two agree. It is a consent gate, not an authenticator, so run it after your own authentication.

What the gate does with an agent's call:

- **Consent first, then scope.** When the data owner has switched external agents off, the agent gets 403 `consent_not_granted` and learns nothing about scopes. When the verify answer carries no clear verdict, the Consent Ledger is asked; when that gives no clear answer either, the call is refused with 503 `consent_unavailable`.
- **One verify call.** Since 1.17.0, a scope or presence gate behind this gate on the same route uses its answer when it would ask the hosted service nothing new. It verifies again when it enforces another scope, or a scope this gate did not name, and when it sends a summary or money. Each successful verify counts toward the daily limit on calls the user set.
- **Scope groups.** The verdict in a verify answer covers external agents as a whole, not a single group. With `scope_group` set, since 1.17.0 a permitted agent call also asks the Consent Ledger for that group: one more hosted call, counted like any consent check. Earlier versions did not ask when verify had answered, so a group the user had switched off could still be served.
- **A scope group on a confirm-each-time route.** Give the group to this gate and the scope to a scope gate behind it. The group can only be asked for after the verify call, which names the owner. With both on this gate, the user can be asked to confirm, or a confirmation can be used up, for a call the group then refuses. The refused call never reaches your handler.
- **Your own classifier.** `classify_non_agent` answers `human_session` or `in_app_ai`, from the credential, never from a value the caller can set. In FastAPI `external_agent` for a request without an AgentAdmit token is refused with 401, and a value that is none of the three is treated as a person's call and, since 1.17.0, logged once as an error, without the value. The Flask and Django gates refuse any other answer than the first two with 500.

## Presence Verification (WebAuthn Step-Up)

The verify response can carry a human-presence fact for the connection: whether the person who authorized it completed a WebAuthn ceremony on the consent page. It appears on the agent context as `auth_ctx["presence"]` when the platform returns it. Older servers omit it, and `verified` is `false` for connections minted without a ceremony (direct-API tokens, presence-off sessions, pre-presence connections).

```python
from agentadmit import presence_verified

if not presence_verified(auth_ctx):
    ...  # not presence-verified; absent or malformed data never counts as verified
```

Guard sensitive endpoints with the fail-closed dependency; a connection without a completed ceremony gets a 403 `presence_required`:

```python
from agentadmit import caller_consent, require_presence

@app.post(
    "/api/transfers",
    dependencies=[Depends(caller_consent(required_scope="write:transfers"))],
)
async def create_transfer(agent_ctx=Depends(require_presence())):
    ...
```

Flask and Django ship the same guard: `@aa.require_presence()` on the Flask integration, and `require_presence()` from `agentadmit.integrations.django_integration`.

### Presence gate for embedded token minting

If you mount the SDK's user-authenticated `/agentadmit/connections/generate-token`
route inside your own app, gate that route with your app's own human-presence
ceremony. A browser-driving agent can ride a logged-in user session, so scoped
token minting should require a fresh passkey, WebAuthn, or equivalent
out-of-band confirmation before the hosted token call is made.

FastAPI:

```python
from fastapi import HTTPException

def require_token_mint_presence(*, request, current_user, body):
    attestation_id = body.presence_attestation_id
    if not verify_and_consume_passkey_attestation(
        user_id=current_user["user_id"],
        attestation_id=attestation_id,
        purpose="token_mint",
    ):
        raise HTTPException(
            status_code=403,
            detail={"error": "presence_attestation_required"},
        )

wellknown_router, agentadmit_router = create_agentadmit_router(
    get_current_user=get_current_user,
    require_token_mint_presence=require_token_mint_presence,
)
```

Flask accepts the same callback name on `AgentAdmitFlask(...)`; Django reads it
from `AGENTADMIT_CONFIG["require_token_mint_presence"]`. The hook runs after
user authentication and local request validation, and before AgentAdmit's
hosted token mint or any local connection record is written. If no hook is
configured, existing apps keep the previous behavior.

**Deny by raising.** The hook must `raise` (an `HTTPException` in FastAPI,
`abort()` / an exception in Flask/Django) to deny, and must *verify and
consume* the attestation single-use (checking alone lets it be replayed).
Returning `None` allows the mint; returning an `AppAttestedPresence` allows
the mint and forwards the ceremony fact (below); any other return value fails
closed with a `500` so a malformed hook can never emit a misleading success
response.

### App-Attested Presence (forward the ceremony fact)

Your ceremony is origin-bound, so AgentAdmit never witnesses it: by default
the hosted service reports `presence.verified: false` for connections your
hook gated, even though a real passkey ceremony happened. To close that gap,
return an `AppAttestedPresence` from the hook after verifying and consuming
your attestation:

```python
from agentadmit import AppAttestedPresence

def require_token_mint_presence(*, request, current_user, body):
    attestation = verify_and_consume_passkey_attestation(
        user_id=current_user["user_id"],
        attestation_id=body.presence_attestation_id,
        purpose="token_mint",
    )
    if attestation is None:
        raise HTTPException(
            status_code=403,
            detail={"error": "presence_attestation_required"},
        )
    return AppAttestedPresence(
        method="my_webauthn",              # lowercase alphanumeric/underscore
        verified_at=attestation.created_at,  # MUST be timezone-aware
    )
```

The SDK forwards it to the hosted mint as
`presence: {verified: true, uv: true, method, verified_at}`. The hosted
service validates freshness (10-minute window, 60 s future clock-skew slack)
and stores the method provenance-marked `app:<method>` so app-attested facts
stay distinct from ceremonies AgentAdmit witnessed itself. Introspection, the
grant-event ledger, and the evidence API then carry `presence.verified: true`
for the connection, and the local record behind `GET /connections` carries
the same `presence` object.

Honesty ceiling: this is *your app's attestation*, recorded and
provenance-marked. It is not witnessed by AgentAdmit and not independently
verifiable. Only construct one for a ceremony that verified the user with UV
(biometric or PIN user verification); `verified`/`uv` are literal `true`; a
ceremony without UV carries no presence fact, so return `None` instead.
`verified_at` must be timezone-aware (`datetime.now(timezone.utc)`, not
`datetime.utcnow()`); naive timestamps are rejected at construction because
they serialize without an offset and the hosted mint rejects them.

## Declared Purpose

Declared purpose: the user-facing reason recorded on the grant at the consent
moment. Review-time record only, never an enforcement input; authorization
decisions ride scopes, connection status, and consent.

Pass an optional `purpose` (1–300 characters) when generating a connection
token. The SDK forwards it to the hosted mint, where it is shown to the human
on the consent page ("Declared purpose: …"), stamped into every audit log row,
and returned by `/verify` introspection:

```json
POST /agentadmit/connections/generate-token
{
  "scopes": ["read:workouts"],
  "purpose": "Book my Tuesday workout sessions"
}
```

The field works the same on the FastAPI router, the Flask blueprint, and the
Django view. Omit it to mint without one — existing callers keep working. A
purpose over 300 characters is rejected locally with `400 invalid_request`
before any hosted call, and the field has no interaction with the token-mint
presence hook.

On verification, the purpose appears on the agent context as
`auth_ctx["purpose"]` when the platform returns it (older servers omit it, as
do grants recorded without one). Integrators calling `/verify` directly — the
STDIO MCP pattern above — can parse the response with the typed
`VerifyResponse` model; `purpose` is `Optional[str]` and defaults to `None`
when absent:

```python
from agentadmit import VerifyResponse

result = VerifyResponse.model_validate(resp.json())
if result.purpose:
    show_in_review_ui(result.purpose)  # display/audit only — never an access decision
```

## User-Declared Intent

User-declared intent: the user's own words, typed at the consent moment.
Where `purpose` is the app's words (what the application says the grant is
for), `user_intent` is what the user themselves typed when approving it.
Review-time record only, never an enforcement input; authorization decisions
ride scopes, connection status, and consent.

Pass an optional `user_intent` (1–300 characters) when generating a
connection token. It flows identically to `purpose`: forwarded to the hosted
mint, recorded on the grant, stamped into audit log rows and ledger events,
and returned by `/verify` introspection:

```json
POST /agentadmit/connections/generate-token
{
  "scopes": ["read:workouts"],
  "purpose": "Book my Tuesday workout sessions",
  "user_intent": "I want my assistant to handle my gym schedule for me"
}
```

The field works the same on the FastAPI router, the Flask blueprint, and the
Django view. Omit it to mint without one — existing callers keep working. A
`user_intent` over 300 characters is rejected locally with
`400 invalid_request` before any hosted call, and the field has no
interaction with the token-mint presence hook.

When the hosted presence ceremony runs, `user_intent` is included in the
verifiable-consent-evidence commitment — the user's authenticator signs their
own words alongside the rest of the grant record.

On verification, it appears on the agent context as
`auth_ctx["user_intent"]` when the platform returns it (older servers omit
it, as do grants recorded without one). On the typed `VerifyResponse` model,
`user_intent` is `Optional[str]` and defaults to `None` when absent:

```python
from agentadmit import VerifyResponse

result = VerifyResponse.model_validate(resp.json())
if result.user_intent:
    show_in_review_ui(result.user_intent)  # display/audit only — never an access decision
```

## Agent Designation

On AgentAdmit's consent page the user says which agent app a connection is
for and, optionally, which AI model family it mainly uses. That is the user's
statement, recorded with the grant; it is not a verified identity of the
agent. Separately, an agent may report its own platform and model when it
redeems the connection token; that is unverified too.

On verification, both appear on the agent context when the platform returns
them: `auth_ctx["designated_agent"]` and `auth_ctx["agent_reported"]`. The
keys are absent on connections without one. It works the same with FastAPI,
Flask, and Django:

```python
from fastapi import Depends
from agentadmit import caller_consent, require_scope

# Consent first, then an agent-only scope gate; the two share one verify call.
@app.get("/api/flights", dependencies=[Depends(caller_consent(required_scope="read:flights"))])
def flights(auth_ctx: dict = Depends(require_scope("read:flights"))):
    # {"agent_id", "name", "source": "user_declared", "model": {"model_id", "name"} | None}
    named = auth_ctx.get("designated_agent")
    # {"platform", "model": {"id", "version"} | None}
    reported = auth_ctx.get("agent_reported")
    ...
```

Use `designated_agent["name"]` when you tell a user which of their
connections did something: it is the name they chose. `agent_id` and
`model["model_id"]` are the ids of your list entries, or `None` when the user
typed a name that is not on your list. On the typed `VerifyResponse` model
both fields are `Optional[dict]` and default to `None`. The strict readers
are exported as `parse_designated_agent` and `parse_agent_reported`.

If agents redeem connection tokens through your app's `/token` route (FastAPI, Flask or Django), the route passes `agent_platform` and `agent_model` along to the hosted exchange when the agent sends them (since 1.14.1).

Do not branch authorization on either field. They are records for people
reviewing a connection, not a gate. Scope checks, connection status, and
consent verdicts remain the only decision inputs. To act on a designation,
use the hosted revoke API (`designated_agent_id`, `designated_model_id`) or
your list's block setting in the dashboard.

## Per-Call Audit Telemetry

Since 1.10.0, every verification call reports what the call actually did, so the
app's tamper-evident audit log on the AgentAdmit hosted service records per-call
usage instead of just token validity:

- `scope_used` — the scope the route enforces, sent automatically by
  `require_scope` / `require_scope_if_agent` (FastAPI, Flask, and Django).
- `endpoint` — the inbound request path (path only; the query string is never
  sent).
- `method` — the HTTP method.

No integration changes are needed: the decorators and dependencies you already
use collect these automatically. Calls verified without a scope-enforcing entry
point (for example `get_agentadmit_user` alone) still send endpoint and method,
and the hosted audit log honestly records that no exercised scope was declared.

`caller_consent(required_scope=...)` also reports the exact scope in the same
round trip. It sets the hosted `consent_first` guard so a denied caller class
cannot learn scope state. Custom consent gates can use the equivalent public
form: `get_agentadmit_user(credentials, request=request,
scope_used="read:orders", consent_first=True)`.
Those keywords (`scope_used`, `consent_first`, `request_digest`,
`action_summary`) are set only by your code in a direct call: under
`Depends(get_agentadmit_user)` they are never read from the request, so an
agent cannot set them through the query string (1.17.0; earlier versions
exposed them as query parameters).

The SDK also fails closed on per-call refusals: when the hosted service answers
that the token is valid but THIS call is refused (`insufficient_scope`,
`bound_exceeded` when a user-set usage ceiling is reached, or any future refusal
class), the SDK returns 403 and never invokes your route handler.

## Confirm Each Time (Exercise-Time Human Confirmation)

Some actions should never run on a standing grant alone: moving money, sending
or publishing on the user's behalf, deleting data, touching production. Mark
those scopes `confirm_each_time: true` in `agentadmit.yaml` (or on
`ScopeDefinition`), and the hosted service requires a fresh human confirmation
for every call that exercises them, even inside a valid connection. The flag
rides the startup catalog sync; unmarked scopes default to `false`.

```yaml
scopes:
  - name: read:orders
    description: View order history
  - name: write:payments
    description: Send payments on your behalf
    category: Payments
    confirm_each_time: true
```

How a call flows:

1. The agent calls your route. The dependency verifies the token as usual,
   carrying the exercised scope, a `sha256:` digest of the raw request body,
   and the plain-language `action_summary` you provide.
2. The hosted service refuses the first call with `confirmation_required` and
   stages a one-time ceremony for exactly that action. Your route returns 403
   with a `confirmation` block; the agent gives `confirmation["action_session_url"]`
   to the user.
3. The user confirms on AgentAdmit's hosted page with their passkey. The
   signature commits to the scope, method, endpoint, request digest, and the
   summary as sent. Only a signature from a passkey already on file for that
   user produces an attestation; the link alone confirms nothing.
4. The agent retries the same request with the header
   `X-AgentAdmit-Action-Attestation: <action_session_id>`. The SDK forwards it,
   the hosted service consumes the attestation once (exact action only), and
   the call proceeds. The audit row names the confirmation.

```python
from agentadmit import caller_consent, require_scope

@app.post(
    "/api/payments",
    dependencies=[Depends(caller_consent())],  # the data owner's consent; names no scope here
)
async def pay(
    payload: PaymentIn,
    agent_ctx=Depends(require_scope(
        "write:payments",
        action_summary=lambda body, request: f"Pay {body['trainer']} ${body['amount']}",
    )),
):
    ...
```

`require_scope` does not read the data owner's consent, so `caller_consent()`
stands in front. Give the scope to `require_scope` only: the consent gate sends
no summary, and a confirmation asked for by its own scoped verify call would not
cover it. The two gates verify the call separately, and each successful verify
counts toward the daily limit on calls the user set.

`action_summary` receives the parsed JSON body (or `None`) and the request.
When it is given, the dependency reads the body once (Starlette caches it for
your handler) and computes the request digest. Flask and Django decorators
forward the attestation header automatically.

Notes:

- The summary is yours. AgentAdmit shows it as the headline of the confirmation
  page and the signature commits to it as sent; it does not verify the description
  against the request.
- A confirmation covers exactly one call. A retry whose route, method, summary
  or body digest differs, as sent, is refused again with
  `attestation_status: "action_mismatch"`. A call that sent no digest is
  confirmed without its body. `require_scope` sends
  the digest of a non-empty body it can read, on a route with `action_summary`
  or `action_money`; a gate of your own passes `request_digest` on both calls
  (`request_digest_for(raw_body)`).
- Flask and Django raise `ConfirmationRequiredError` (a `VerifyRefusedError`
  subclass, so existing handlers still see a 403): `.confirmation` is the typed
  ceremony block, `.attestation_status` explains a rejected attestation, and
  `.payload` is the full 403 body. FastAPI's `require_scope` returns the same
  body as the `HTTPException` detail. The confirmation block is copied
  field-by-field (`action_session_id`, `action_session_url`, `expires_at`,
  `scope`, plus optional `method`, `endpoint`, `request_digest`, `summary`);
  a malformed block is dropped and the call is still refused.
- **The user can decline.** If the user taps Decline on the hosted page, the
  hosted service answers the agent's retry with `confirmation_declined` and
  holds that answer until `declined["hold_until"]`; no new ceremony is staged
  and the user is not notified again. FastAPI's `require_scope` returns the
  403 body with the typed `declined` block (`action_session_id`,
  `declined_at`, `hold_until`, `scope`, plus optional `method`, `endpoint`,
  `request_digest`, `summary`); Flask and Django raise
  `ConfirmationDeclinedError` (a `VerifyRefusedError` subclass) with
  `.declined` and `.attestation_status`. Agents should relay the decline to
  the user and not retry unless the user asks; only the user can lift a
  decline, and after the hold ends a retry stages a fresh confirmation.
- Any other refusal class (`insufficient_scope`, `bound_exceeded`, or one this
  SDK does not know yet) still fails closed with a 403, unchanged from 1.10.0.
- Confirmation only applies when the call declares the exercised scope, which
  `require_scope` always does.

### Confirm each time: amount, currency and payee

Since 1.17.0. When a confirm-each-time call moves money, give the SDK the amount,
its currency and the payee with `action_money`, next to `action_summary`. The SDK
sends them as `action_amount`, `action_currency` and `action_payee` on the
verify call. The hosted page shows them in a block of their own above your
summary, under the caption "Amount and payee as reported by {your app}.", and
the amount, currency and payee the person approved are part of what their
passkey signs. A call that is not a payment gives no `action_money`, and
nothing about it changes.

```python
from agentadmit import caller_consent, require_scope

@app.post(
    "/api/payments",
    dependencies=[Depends(caller_consent())],  # the data owner's consent; names no scope here
)
async def pay(
    payload: PaymentIn,
    agent_ctx=Depends(require_scope(
        "write:payments",
        action_summary=lambda body, request: f"Pay invoice {body['invoice_id']}",
        action_money=lambda body, request: {
            "amount": body["amount_text"],  # "50.00"
            "currency": body["currency"],   # "USD"
            "payee": body.get("payee_name"),  # "Alex Rivera" (optional)
        },
    )),
):
    ...
```

In these notes "verify" is this dependency's own verify call. The consent gate in
front has verified the token once before it, without the scope.

- `action_money` is a mapping or a function `(body, request)` like
  `action_summary`. Each value is a string in one accepted form, and the SDK
  sends it exactly as you give it: nothing is stripped, re-cased, rounded or
  converted, so pass `"50.00"`, not `Decimal("50.00")` or `50.0`. The
  currency is a capital ISO 4217 code (`USD`, `JPY`, `KWD`); the amount has
  exactly the currency's number of decimals (`"50.00"` USD, `"5000"` JPY,
  `"1.250"` KWD) and is greater than zero; the payee is 1 to 140 characters.
  The App Owner Guide ("Amount, currency and payee") has the full rules.
- A value in another form is refused by the hosted service with HTTP 400,
  `error` `invalid_request` and an `invalid_fields` list. The SDK raises `ActionFieldsRejectedError`
  (`invalid_fields`, `description`), and `require_scope` answers the agent
  with HTTP 500 `server_error` naming the field: it is your app's value, not
  the agent's token. When the values come from the agent's request, check them
  in a dependency listed in the route's `dependencies=[...]`, which run first,
  and answer your own 400 there: otherwise a badly written amount ends as that
  500.
- `action_money` runs in a worker thread, so a slow function does not hold up
  other requests. `action_summary` runs on the event loop, as in every earlier
  version: keep it fast. For a request without a bearer token neither of them
  runs and the SDK does not read the body. FastAPI itself reads a body your
  route declares (`payload: PaymentIn`) before any dependency runs, so it
  answers malformed JSON with its own 422, with or without a token.
- Return `None` for an action without money. Anything else that is not a
  mapping with an amount and a currency fails the call with
  `ActionMoneyOptionError` (HTTP 500 `server_error` from `require_scope`), and
  the call is not sent: a function that raises, an `async` function (the SDK
  does not wait for it), a value that is not a mapping, a mapping without
  `amount` or `currency`, or a value JSON would drop or change (a `Decimal`,
  `float("nan")`, `bytes`). Unlike a summary, the money is not left out
  silently. The answer to the agent is a fixed sentence; the exception from
  your function is on the error's `cause`. Both errors are `HTTPException`
  subclasses, so an existing `except HTTPException` still catches them.
- On the retry, give the same three values: a retry whose values differ is
  refused with `attestation_status: "action_mismatch"`.
- The `confirmation` and `declined` blocks carry `amount`, `currency` and
  `payee` when the action has them, and are unchanged when it has none. This
  holds for the Flask and Django decorators too; they take no `action_money`
  (nor an `action_summary`), so a payment route that should show its amount
  uses FastAPI's `require_scope`.
- **The amount is the one you report.** AgentAdmit does not see the request
  itself, and the fields decide nothing: whether a call needs a confirmation
  is still the mark on the scope, and AgentAdmit sets no limit on the amount.
  Build the values from the same payload you are about to charge.

### Confirm each time: when the user has no passkey yet

A confirmation needs a passkey the user already has for your app. A user who
granted before you marked the scope `confirm_each_time`, or whose passkeys you
removed, has none, and the link the agent holds cannot be used alone. The
hosted service says so on the refusal: `confirmation["enrollment_required"]`
is `True`, and the SDK tells the agent to ask the user to open the request from
inside your app. `False` means a passkey is on file. The key is left out of the
typed `confirmation` dict when the hosted service did not state it; any wire
value other than `true` or `false` is treated the same way.

The 403 body in that case (FastAPI's `HTTPException` detail; Flask and Django
return the same body):

```json
{
  "error": "confirmation_required",
  "error_description": "This action requires a fresh human confirmation, and this user has no passkey on file for the app yet, so the confirmation link alone cannot be used. Ask the user to open the request from inside the app. After they confirm, retry with the X-AgentAdmit-Action-Attestation header.",
  "confirmation": {
    "action_session_id": "asess_...",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_...",
    "enrollment_required": true,
    "expires_at": "2026-11-20T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:...",
    "summary": "Pay Alex $50"
  }
}
```

Your app then opens the confirmation for its own signed-in user with
`create_owner_link(action_session_id, app_user_id)` and sends that user to
`owner_session_url`. On that page the user creates a passkey and confirms the
action; on a computer the page can show a QR code to continue on the user's
phone. When a passkey is already on file the result has
`enrollment_required: false` and the URL is the ordinary confirmation page.

```python
from fastapi import Depends
from fastapi.responses import RedirectResponse
from agentadmit import create_owner_link

# A route your signed-in user uses (your own session auth), not an agent route.
@app.post("/account/pending-confirmations/{action_session_id}/open")
def open_pending_confirmation(action_session_id: str, user=Depends(current_signed_in_user)):
    link = create_owner_link(action_session_id, user.id)
    return RedirectResponse(link["owner_session_url"], status_code=303)
```

Two rules:

- Call `create_owner_link` only from a route your signed-in human uses, and pass
  that user's id. The hosted service answers `404 not_found` when the
  confirmation belongs to another user, another app, or the other environment.
- Do not return `owner_session_url` to an agent, and do not log it. Whoever opens
  it can create the passkey that confirms the action.

The SDK does not mount this on its router. A bad argument raises `ValueError`
before any request. Hosted errors raise `OwnerLinkError` with `.status` and the
hosted `.code` (`invalid_api_key`, `api_key_not_app_linked`, `not_found`,
`already_consumed`, `already_verified`, `session_expired`); the call does not
retry on a 4xx. Calling it again is safe: a new link replaces the previous
one.

Webhook: when your app removes a user's passkeys through the API, AgentAdmit
sends a signed `agentadmit.passkey_removed` event to your webhook URL, and
`verify_webhook_signature` verifies it the same way as every other delivery. The
event carries `removal_id` and, under `data`, `app_user_id`, `credential_ids`,
`removed`, `remaining`, `wait_sec`, `removed_at`, `reenrollment_not_before` and
`removed_by`.

## Rate Limiting

The AgentAdmit introspection endpoint enforces rate limits. The Python SDK handles HTTP 429 responses **automatically** with exponential backoff and jitter - no changes needed in your app code.

### Retry behavior

| Parameter | Default | Description |
|-----------|---------|-------------|
| Initial delay | 1 second | First retry wait |
| Backoff multiplier | 2x | Doubles each retry |
| Cap | 30 seconds | Maximum wait per retry |
| Jitter | 0-500 ms | Random addition to each delay |
| Max retries | **3** | Configurable |

The SDK also respects the `Retry-After` response header - if present, it overrides the computed backoff delay.

### Configuring max retries

In `agentadmit.yaml`:

```yaml
max_retries: 5  # default: 3. Set to 0 to disable retries.
```

### Handling exhausted retries

When all retries are exhausted, the SDK raises `RateLimitError`:

```python
from agentadmit.exceptions import RateLimitError

try:
    # Any endpoint protected with require_scope / get_agentadmit_user
    ...
except RateLimitError as e:
    print(f"Rate limited. Retry after {e.retry_after}s")
    print(f"Limit: {e.limit}, Remaining: {e.remaining}, Reset: {e.reset}")
    # Return 429 to the caller or queue for retry
```

`RateLimitError` attributes:
- `retry_after` - seconds from `Retry-After` header (or `None`)
- `limit` - `X-RateLimit-Limit` header value (or `None`)
- `remaining` - `X-RateLimit-Remaining` header value (or `None`)
- `reset` - `X-RateLimit-Reset` Unix timestamp (or `None`)

## Route Registration Order (FastAPI)

When using `create_agentadmit_router()`, the SDK registers default endpoints for
`/agentadmit/scopes`, `/agentadmit/connections/generate-token`, etc.

If you need to **override** any SDK endpoint with your own (e.g., a user-aware
`/scopes` endpoint), register your route **before** calling `app.include_router()`.
FastAPI resolves routes in registration order - the first matching route wins.

```python
# Correct: custom /scopes registered before SDK router
@app.get("/agentadmit/scopes")
async def my_scopes(current_user: dict = Depends(get_current_user)):
    # your user-aware logic
    ...

wellknown_router, agentadmit_router = create_agentadmit_router(...)
app.include_router(wellknown_router)
app.include_router(agentadmit_router, prefix="/agentadmit")

# Wrong: custom route registered AFTER SDK router (shadowed, never reached)
wellknown_router, agentadmit_router = create_agentadmit_router(...)
app.include_router(agentadmit_router, prefix="/agentadmit")  # SDK route wins
@app.get("/agentadmit/scopes")  # never reached
async def my_scopes(): ...
```

**Tip:** Use the `filter_scopes_for_user` callback parameter on
`create_agentadmit_router()` as a cleaner alternative to overriding `/scopes`
entirely - the SDK handles the endpoint and calls your function to filter results.

## Documentation

Full integration guide: https://agentadmit.com/docs/app-owner-guide

## Outcome Reporting

Report the calls that change something: a payment, a write, a delete. A read needs no report. The report says what your app says happened; it is not proof that the action happened.

- `executed`: the change is stored.
- `failed`: the change did not happen.
- `unknown`: your app cannot tell, for example because a service you called did not answer in time.

**Let the SDK report.** Off unless you ask for it, per route:

```python
@app.post("/api/orders")
async def create_order(caller=Depends(caller_consent(required_scope="create:orders", report_outcome=True))):
    ...
```

The option is on `caller_consent` since 1.17.0 (FastAPI, Flask and Django), and on `require_scope`; Flask and Django also have it on `require_scope_if_agent`. FastAPI needs `AgentAdmitMiddleware` for it, so that the SDK can see the final status; without it the SDK logs one error and reports nothing. In Django install the middleware too: without it only a response the view returns is reported, not a raised exception.

The report goes out after the response and never changes it. By the HTTP status: below 400 is `executed`, 400 to 499 is `failed`, and since 1.17.0 500 to 599 is `unknown`, because a server error does not say whether the change was stored (before, it was `failed`, so rows written from 1.17.0 on differ). Nothing is reported for a person, for in-app AI, or for a stream that stopped part way. A failed report is logged as an error.

A report belongs to one verify call. A gate reports nothing for a call it refuses itself. Gates that share a verify call (see [Consent Ledger](#consent-ledger-caller-identity-consent)) send one report. When a gate behind the reporting gate refuses the call, the reporting gate's row is reported by the status of that refusal: `failed` for a 403, `unknown` for a 503. On a route where two gates verify for themselves, turn the option on at the last gate only.

In Flask and Django versions before 1.17.0 this option never sent a report, although this README said it did.

**Report by hand** with the audit row id of the verified call:

```python
import logging
from agentadmit import report_outcome

def report(audit_row_id, outcome, status_class=None):
    """A failed report must not change the answer your app gives."""
    if not audit_row_id:
        return
    try:
        report_outcome(audit_row_id, outcome, status_class)
    except Exception:
        logging.exception("Outcome report failed")

# In your job, when it ends. Keep caller.get("audit_row_id") with the job.
report(job.audit_row_id, "executed", "2xx")
```

`outcome` is `executed`, `failed` or `unknown`; the status class is optional, `1xx` through `5xx`. `report_outcome` is a blocking call: in an async route run it in a worker thread or a background task.

Report by hand, and leave the option off, in these cases:

- **Queued and slow work.** If the route only accepts the job, answer the agent "accepted" and keep the audit row id with the job. Report when the job ends. Never report `executed` for work that is only queued: the first report stands, and a different one for the same call is refused with 409.
- **A route that can fail after its write is stored.** The option can only say `unknown` for a server error. Your app may know that the change is stored: then report `executed` yourself.
- **A gate of your own.** If your code calls `get_agentadmit_user` itself, report with the `audit_row_id` of its result.

`report_outcome` raises when the report fails, so catch it as above: an uncaught one would turn a stored change into a 500. Since 1.17.0 a report also fails when the hosted service answers with a success status but does not name the stored row: the report may have been stored then. Sending the same outcome and status class again is safe, because it returns the row that is already there. The SDK sends a report once and does not retry it.

A hosted `already_consumed` replay diagnostic is exposed as `consumed_receipt`; it is review data, not authorization to run the action again.

## Data Collection & Privacy

The AgentAdmit Python SDK runs server-side and does not interact with app stores or end-user devices directly.

### What the SDK does
- Validates AgentAdmit tokens by calling AgentAdmit's hosted introspection endpoint (`https://api.agentadmit.com/api/v1/verify`) on every agent request - this is mandatory introspection; there is no local or offline validation mode
- Enforces scope-based access control on your API routes
- Manages connection lifecycle (create, revoke, audit) using your configured storage backend (MongoDB or in-memory)

### What the SDK does NOT do
- Does not collect end-user PII (such as name, email, or device identifiers) on its own - each introspection request sends the opaque access token and your API key, plus what your app passes for a confirm-each-time action: the `action_summary` text and, with `action_money`, the amount, currency and payee. A payee is often a person's name, and the hosted service stores these values with the confirmation. The request path is sent too, without its query string: do not put personal data in a path. The `action_summary` text is trimmed and cut to at most 200 UTF-16 code units, the unit the hosted limit is counted in (many emoji count as two)
- Does not perform passive background telemetry or analytics - network calls occur only when an agent's token is validated, a consent switch is checked, an outcome is reported, your own code calls one of the SDK's clients, or `AgentAdmitMiddleware` (FastAPI) starts: it then sends the scopes of `agentadmit.yaml` (name, description, category, role, confirm-each-time mark) to your app's catalog. `sync_scopes=False` on the middleware turns that off; `agentadmit sync` sends them by hand

### What the AgentAdmit hosted service records
On every token validation, AgentAdmit's `/api/v1/verify` endpoint receives the access token and API key, resolves the token to its `user_id`, `connection_id`, granted `scopes`, and `agent_label`, and records per-call metadata (including the endpoint and timestamp) for billing, audit logging, the security alerts engine, and usage metering. This is integral to how AgentAdmit works and applies to both Test Mode and live keys. See the "Mandatory introspection" notes above and the [compliance guide](https://agentadmit.com/docs/compliance) for the full data-handling description.

### Privacy impact
Since this SDK runs on your server, it has no direct App Store or Play Store compliance surface. Your client-side integration (e.g., the AgentAdmit React SDK) handles privacy manifest and data safety requirements.

For complete compliance guidance, see our [compliance guide](https://agentadmit.com/docs/compliance).

## License

All rights reserved. Patent pending.

## Security Alerts

Monitor suspicious agent activity with the AgentAdmit alerts API. Six alert types are supported:
- `volume_spike` - unusual request volume
- `failed_scope_attempts` - repeated scope access failures
- `burst_pattern` - rapid burst of requests
- `stale_reactivation` - dormant connection suddenly active
- `new_scope_usage` - agent using a scope for the first time
- `revoked_connection_attempt` - revoked connection trying to authenticate

The hosted service has a seventh, `boundary_deviation` (use that drifts from the connection's own pattern; for review only, no kill switch): set it in the dashboard.

### Configure Alert Thresholds

```python
from agentadmit import configure_alerts

result = configure_alerts(
    app_id="app_abc123",
    alert_type="volume_spike",
    enabled=True,
    threshold_value=3,
    threshold_window_minutes=60,
    kill_switch_enabled=True,
    kill_switch_threshold_value=10,
)
# {"ok": True, "config": {...}}
if not result.get("ok"):
    ...  # not confirmed: result says why; get_alert_config() shows what is in effect
```

For `volume_spike` the two thresholds are multiples of the connection's own average over the last 7 days: 3 alerts at three times the average (and at least 10 calls in the window), 10 revokes at ten times. A kill switch without `kill_switch_threshold_value` revokes nothing. With an API key you can only tighten: a value looser than the current one is refused with 403 `weakening_requires_human`. Settings for the whole app, like this example, take the live key or the dashboard; a test key sets those of one of its test connections (give its connection id).

### List Alert Events

```python
from agentadmit import list_alerts

events = list_alerts(app_id="app_abc123", alert_type="volume_spike", limit=50)
# {"events": [...], "total": 12, "limit": 50, "offset": 0}
```

### Get Current Config

```python
from agentadmit import get_alert_config

config = get_alert_config(app_id="app_abc123")
conn_config = get_alert_config(app_id="app_abc123", connection_id="conn_xyz")
```


### Notifying Your Users

AgentAdmit detects anomalies, fires alerts, and (with kill switch) auto-revokes connections. **How you notify your own users is up to you.** AgentAdmit provides the data - you deliver it through your own system (in-app notifications, email, push, etc.).

- **Poll alerts** - Use the SDK methods above from your backend to check for new events, then notify users through your existing system.
- **Webhook delivery** - Configure a webhook URL in your AgentAdmit dashboard. When an alert fires, AgentAdmit POSTs the payload to your server, signed with your `whsec_...` secret. The payload carries `alert_id`, `alert_type`, `severity`, the connection's `agent_label`, and the grant's declared `purpose`; the full shape is documented in the Webhook Delivery section of the MCP guide at https://agentadmit.com/docs/mcp-guide. Always verify the signature before trusting the payload:

  ```python
  from agentadmit import verify_webhook_signature, WebhookSignatureError

  @app.post("/agentadmit/alerts")
  async def alerts(request: Request):
      payload = await request.body()
      try:
          verify_webhook_signature(
              payload,
              request.headers.get("X-AgentAdmit-Signature", ""),
              secret=os.environ["AGENTADMIT_WEBHOOK_SECRET"],  # whsec_...
          )
      except WebhookSignatureError:
          return JSONResponse({"error": "invalid_signature"}, status_code=400)
      event = json.loads(payload)
      ...
  ```

  The header format is `t=<unix_ts>,v1=<hex>` - an HMAC-SHA256 of `{t}.{raw_body}` keyed with your signing secret. The helper compares in constant time and rejects timestamps more than 5 minutes off (replay protection).
- **React SDK** - Embed the `<AlertsPanel>` component so users can view their own alert history and tighten thresholds.
