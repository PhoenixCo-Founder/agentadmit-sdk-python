"""get_agentadmit_user as a FastAPI dependency takes nothing from the query string.

Until 1.16.x its plain keyword parameters (scope_used, consent_first,
request_digest, action_summary) became QUERY parameters under
``Depends(get_agentadmit_user)``: an agent could pick the scope telemetry,
the consent-first path and, on a confirm-each-time scope, the summary the
hosted page shows as the app's description of the action. The dependency
form must send none of them; direct calls keep every keyword.
"""

from types import SimpleNamespace

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from fastapi.security import HTTPAuthorizationCredentials

from agentadmit import auth as auth_mod
from agentadmit.auth import get_agentadmit_user, require_presence
from agentadmit.storage import MemoryStorage

AGENT_QUERY = (
    "?scope_used=pay:confirm&consent_first=true"
    "&request_digest=sha256:aa&action_summary=Agent%20words"
)

PAYLOAD = {
    "active": True,
    "user_id": "user_123",
    "connection_id": "conn_1",
    "scopes": ["read:things"],
    "presence": {"verified": True, "method": "webauthn", "uv": True,
                 "verified_at": "2026-07-05T00:00:00Z"},
}


@pytest.fixture
def sent(monkeypatch):
    calls = []
    fake_config = SimpleNamespace(
        app_id="app_test",
        api_key="aa_test_key",
        agentadmit_verify_url="https://agentadmit.example/api/v1/verify",
        token_prefix_access="ag_at_",
        user_lookup_field="user_id",
        max_retries=0,
    )
    monkeypatch.setattr(auth_mod, "get_config", lambda: fake_config)
    storage = MemoryStorage()
    storage.add_test_user("user_123", {"user_id": "user_123"})
    monkeypatch.setattr(auth_mod, "_get_storage", lambda: storage)

    def fake_introspect(*args, **kwargs):
        calls.append((args, kwargs))
        return httpx.Response(200, json=PAYLOAD)

    monkeypatch.setattr(auth_mod, "_introspect_with_retry", fake_introspect)
    return calls


def _payload_of(call):
    """The keyword arguments the verify call was built from."""
    _args, kwargs = call
    return kwargs


AGENT_KEYS = ("scope_used", "consent_first", "request_digest", "action_summary")


def _app():
    app = FastAPI()

    @app.get("/plain")
    def plain(ctx: dict = Depends(get_agentadmit_user)):
        return {"ok": True}

    @app.get("/presence")
    def presence(ctx: dict = Depends(require_presence())):
        return {"ok": True}

    return app


@pytest.mark.parametrize("path", ["/plain", "/presence"])
def test_query_string_reaches_nothing(sent, path):
    client = TestClient(_app())
    r = client.get(path + AGENT_QUERY, headers={"Authorization": "Bearer ag_at_tok"})
    assert r.status_code == 200, r.text
    assert len(sent) == 1
    payload = _payload_of(sent[0])
    for key in AGENT_KEYS:
        assert payload[key] in (None, False), (key, payload)


def test_query_string_changes_nothing(sent):
    client = TestClient(_app())
    h = {"Authorization": "Bearer ag_at_tok"}
    client.get("/plain", headers=h)
    client.get("/plain" + AGENT_QUERY, headers=h)
    assert _payload_of(sent[0]) == _payload_of(sent[1])


def test_openapi_lists_no_agent_parameters():
    schema = _app().openapi()
    for path in ("/plain", "/presence"):
        names = [p["name"] for p in schema["paths"][path]["get"].get("parameters", [])]
        assert not set(names) & set(AGENT_KEYS), names


def test_direct_call_keeps_every_keyword(sent):
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials="ag_at_tok")
    get_agentadmit_user(
        creds,
        scope_used="read:things",
        consent_first=True,
        request_digest="sha256:" + "a" * 64,
        action_summary="App words",
    )
    payload = _payload_of(sent[0])
    assert payload.get("scope_used") == "read:things"
    assert payload.get("action_summary") == "App words"
    assert payload.get("consent_first") is True
    assert payload.get("request_digest") == "sha256:" + "a" * 64
