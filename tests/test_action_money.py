"""Confirm each time: amount, currency and payee (1.17.0).

The hosted service accepts ``action_amount`` / ``action_currency`` /
``action_payee`` on verify (agentadmit #186). The SDK must (1) send them
exactly as the app gives them, (2) fail the call, never drop the money,
when the app's ``action_money`` option fails, (3) turn a hosted 400 with
``invalid_fields`` into a typed error answered as 500, not 401/502, and
(4) surface the three members on the typed confirmation and decline blocks
only when the hosted block has them as strings.
"""

import asyncio
import logging
from decimal import Decimal
from types import SimpleNamespace

import httpx
import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from agentadmit import auth as auth_mod
from agentadmit.auth import (
    _introspect_with_retry,
    _read_action_money,
    parse_action_confirmation,
    parse_action_decline,
    require_scope,
)
from agentadmit.exceptions import ActionFieldsRejectedError, ActionMoneyOptionError
from agentadmit.storage import MemoryStorage

OK = {"active": True, "user_id": "u1", "connection_id": "c1", "scopes": ["write:payments"]}
USD = {"amount": "50.00", "currency": "USD", "payee": "Alex Rivera"}

CONFIRMATION = {
    "action_session_id": "asess_abc",
    "action_session_url": "https://agentadmit.com/confirm/action/asess_abc",
    "expires_at": "2026-12-21T18:30:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:deadbeef",
    "summary": "Pay an invoice",
}
DECLINED = {
    "action_session_id": "asess_abc",
    "declined_at": "2026-12-21T18:00:00.000Z",
    "hold_until": "2026-12-21T18:15:00.000Z",
    "scope": "write:payments",
    "method": "POST",
    "endpoint": "/api/payments",
    "request_digest": "sha256:deadbeef",
    "summary": "Pay an invoice",
}


def _fake_config():
    return SimpleNamespace(
        app_id="app_test",
        api_key="aa_test_key",
        agentadmit_api_url="https://agentadmit.example",
        agentadmit_verify_url="https://agentadmit.example/api/v1/verify",
        token_prefix_access="ag_at_",
        user_lookup_field="user_id",
        max_retries=0,
    )


@pytest.fixture
def hosted(monkeypatch):
    """Capture every verify body; answer with ``state['answer']``."""
    state = {"bodies": [], "answer": (200, OK)}
    monkeypatch.setattr(auth_mod, "get_config", _fake_config)
    monkeypatch.setattr(auth_mod, "_get_storage", lambda: MemoryStorage())
    monkeypatch.setattr(auth_mod, "log_agent_access", lambda **kw: None)

    def fake_post(url, headers=None, json=None, timeout=None):
        state["bodies"].append(json)
        status, body = state["answer"]
        return httpx.Response(status, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(auth_mod.httpx, "post", fake_post)
    return state


def _client(**kwargs):
    app = FastAPI()
    handled = []

    @app.post("/api/payments")
    def pay(ctx=Depends(require_scope("write:payments", **kwargs))):
        handled.append(ctx)
        return {"ok": True}

    client = TestClient(app, raise_server_exceptions=False)
    client.handled = handled
    return client


def _post(client, body=None):
    return client.post("/api/payments", json=body or {"invoice": "inv_1"}, headers={"Authorization": "Bearer ag_at_tok"})


# --- request side ---------------------------------------------------------

def test_value_is_sent_exactly_as_given(hosted):
    r = _post(_client(action_money=USD))
    assert r.status_code == 200
    body = hosted["bodies"][0]
    assert body["action_amount"] == "50.00"
    assert body["action_currency"] == "USD"
    assert body["action_payee"] == "Alex Rivera"
    assert body["request_digest"].startswith("sha256:")


def test_nothing_is_trimmed_recased_or_cut(hosted):
    odd = {"amount": " 50.0 ", "currency": "usd", "payee": "  " + "x" * 300}
    _post(_client(action_money=odd))
    body = hosted["bodies"][0]
    assert body["action_amount"] == " 50.0 "
    assert body["action_currency"] == "usd"
    assert body["action_payee"] == "  " + "x" * 300


def test_function_gets_the_parsed_body_and_request(hosted):
    seen = {}

    def money(body, request):
        seen["body"] = body
        seen["path"] = request.url.path
        return {"amount": body["amount"], "currency": "JPY"}

    _post(_client(action_money=money), {"amount": "5000"})
    assert seen == {"body": {"amount": "5000"}, "path": "/api/payments"}
    body = hosted["bodies"][0]
    assert body["action_amount"] == "5000" and body["action_currency"] == "JPY"
    assert "action_payee" not in body


def test_function_returning_none_means_no_money(hosted):
    r = _post(_client(action_money=lambda b, req: None))
    assert r.status_code == 200
    assert not any(k.startswith("action_") and k != "action_summary" for k in hosted["bodies"][0])


def test_payee_none_is_left_out(hosted):
    _post(_client(action_money={"amount": "1.250", "currency": "KWD", "payee": None}))
    assert "action_payee" not in hosted["bodies"][0]
    assert hosted["bodies"][0]["action_amount"] == "1.250"


def test_numbers_and_bools_go_unchanged_for_the_hosted_service_to_judge(hosted):
    _post(_client(action_money={"amount": 50, "currency": "USD", "payee": True}))
    body = hosted["bodies"][0]
    assert body["action_amount"] == 50 and body["action_payee"] is True


def test_money_and_summary_together(hosted):
    _post(_client(action_money=USD, action_summary=lambda b, req: "Pay an invoice"))
    body = hosted["bodies"][0]
    assert body["action_summary"] == "Pay an invoice"
    assert body["action_amount"] == "50.00"


def test_without_the_option_nothing_changes(hosted):
    _post(_client(action_summary=lambda b, req: "Pay an invoice"))
    body = hosted["bodies"][0]
    for key in ("action_amount", "action_currency", "action_payee"):
        assert key not in body


@pytest.mark.parametrize(
    "option, reason",
    [
        (lambda b, req: (_ for _ in ()).throw(ValueError("invoice inv_1 for Alex")), "threw"),
        (lambda b, req: "50.00 USD", "not_object"),
        (lambda b, req: ["50.00", "USD"], "not_object"),
        ("50.00", "not_object"),
        ({"amount": "50.00"}, "missing"),
        ({"currency": "USD"}, "missing"),
        ({"amount": None, "currency": "USD"}, "missing"),
        ({"amount": Decimal("50.00"), "currency": "USD"}, "bad_value"),
        ({"amount": float("nan"), "currency": "USD"}, "bad_value"),
        ({"amount": float("inf"), "currency": "USD"}, "bad_value"),
        ({"amount": "50.00", "currency": "USD", "payee": {"name": "Alex"}}, "bad_value"),
        ({"amount": "50.00", "currency": "USD", "payee": b"Alex"}, "bad_value"),
    ],
)
def test_a_failing_option_fails_the_call_before_verify(hosted, option, reason):
    client = _client(action_money=option)
    r = _post(client)
    assert r.status_code == 500
    assert r.json()["detail"]["error"] == "server_error"
    assert r.json()["detail"]["error_description"] == auth_mod.ActionMoneyOptionError(reason).message
    assert hosted["bodies"] == []
    assert client.handled == []


def test_app_exception_text_never_reaches_the_agent(hosted):
    def money(body, request):
        raise ValueError("card 4242 for Alex Rivera")

    r = _post(_client(action_money=money))
    assert r.status_code == 500
    assert "4242" not in r.text and "Alex" not in r.text


def test_app_exception_is_kept_on_cause():
    boom = ValueError("private")
    with pytest.raises(ActionMoneyOptionError) as info:
        _read_action_money(lambda b, r: (_ for _ in ()).throw(boom), None, object(), True)
    assert info.value.reason == "threw"
    assert info.value.cause is boom and info.value.__cause__ is boom


def test_async_function_is_refused_and_its_coroutine_closed(hosted, recwarn):
    async def money(body, request):
        return USD

    r = _post(_client(action_money=money))
    assert r.status_code == 500
    assert r.json()["detail"]["error_description"] == ActionMoneyOptionError("async").message
    assert hosted["bodies"] == []
    assert not [w for w in recwarn if "never awaited" in str(w.message)]


def test_coroutine_member_is_refused_and_closed(recwarn):
    async def later():
        return "50.00"

    coro = later()
    with pytest.raises(ActionMoneyOptionError) as info:
        _read_action_money({"amount": coro, "currency": "USD"}, None, None, False)
    assert info.value.reason == "bad_value"
    assert coro.cr_frame is None  # closed
    assert not [w for w in recwarn if "never awaited" in str(w.message)]


def test_throwing_mapping_member_is_the_fixed_error():
    class Bad(dict):
        def get(self, key, default=None):
            if key == "currency":
                raise RuntimeError("customer 77")
            return super().get(key, default)

    with pytest.raises(ActionMoneyOptionError) as info:
        _read_action_money(Bad(amount="1.00"), None, None, False)
    assert info.value.reason == "threw"
    assert "77" not in str(info.value)


def test_each_member_is_read_once():
    reads = []

    class Counting(dict):
        def get(self, key, default=None):
            reads.append(key)
            return super().get(key, default)

    assert _read_action_money(Counting(USD), None, None, False) == ("50.00", "USD", "Alex Rivera")
    assert sorted(reads) == ["amount", "currency", "payee"]


def test_plain_value_applies_without_a_request():
    assert _read_action_money(USD, None, None, False) == ("50.00", "USD", "Alex Rivera")


def test_function_without_a_request_fails():
    with pytest.raises(ActionMoneyOptionError) as info:
        _read_action_money(lambda b, r: USD, None, None, False)
    assert info.value.reason == "no_request"


def test_failure_is_an_http_exception_for_old_handlers():
    assert isinstance(ActionMoneyOptionError("missing"), HTTPException)
    assert isinstance(ActionFieldsRejectedError(["action_amount"]), HTTPException)


def test_wire_boundary_refuses_for_direct_callers(monkeypatch):
    calls = []
    monkeypatch.setattr(auth_mod.httpx, "post", lambda *a, **k: calls.append(1))
    with pytest.raises(ActionMoneyOptionError) as info:
        _introspect_with_retry("https://x/api/v1/verify", "ag_at_t", "app", "key", action_amount=Decimal("1.00"), action_currency="USD")
    assert info.value.reason == "bad_value"
    assert calls == []


def test_same_body_on_every_retry(monkeypatch):
    bodies = []
    sent = []
    answers = [httpx.Response(429, headers={"Retry-After": "0"}), httpx.Response(200, json=OK)]

    def fake_post(url, headers=None, json=None, timeout=None):
        bodies.append(json)
        sent.append(dict(json))  # a snapshot of what this attempt sent
        return answers.pop(0)

    monkeypatch.setattr(auth_mod.httpx, "post", fake_post)
    monkeypatch.setattr(auth_mod.time, "sleep", lambda s: None)
    _introspect_with_retry("https://x/api/v1/verify", "ag_at_t", "app", "key", max_retries=1,
                           action_amount="50.00", action_currency="USD", action_payee="Alex")
    assert len(sent) == 2
    for attempt in sent:
        assert (attempt["action_amount"], attempt["action_currency"], attempt["action_payee"]) == ("50.00", "USD", "Alex")


def test_cached_verdict_is_not_shared_across_different_money(hosted):
    request = SimpleNamespace(state=SimpleNamespace(), headers={}, url=SimpleNamespace(path="/p"), method="POST")
    creds = SimpleNamespace(credentials="ag_at_tok")
    auth_mod._authenticate_agent(creds, request=request, scope_used="write:payments", action_money=("50.00", "USD", None))
    auth_mod._authenticate_agent(creds, request=request, scope_used="write:payments", action_money=("60.00", "USD", None))
    assert [b["action_amount"] for b in hosted["bodies"]] == ["50.00", "60.00"]


# --- hosted 400 invalid_fields ------------------------------------------

def test_invalid_fields_is_a_typed_500_not_401_or_502(hosted):
    hosted["answer"] = (400, {
        "error": "invalid_request",
        "error_description": "action_amount: a decimal string with exactly 2 decimals for USD",
        "invalid_fields": ["action_amount"],
    })
    client = _client(action_money={"amount": "50", "currency": "USD"})
    r = _post(client)
    assert r.status_code == 500
    detail = r.json()["detail"]
    assert detail["error"] == "server_error"
    # Fixed words and the field name; the hosted free text stays with the app.
    assert detail["error_description"] == "The authorization service refused action field(s) action_amount"
    assert client.handled == []


@pytest.mark.parametrize("given, expected", [
    ("a" * 199 + "\U0001F600z", "a" * 199),
    ("a" * 198 + "\U0001F600z", "a" * 198 + "\U0001F600"),
    ("\U0001F600" * 150, "\U0001F600" * 100),
    ("\u00e9" * 201, "\u00e9" * 200),
    ("a" * 199 + " next", "a" * 199),
    ("  Pay invoice 1042  ", "Pay invoice 1042"),
])
def test_the_summary_is_cut_between_characters_in_utf16_units(hosted, given, expected):
    client = _client(action_summary=lambda body, request: given)
    assert _post(client).status_code == 200
    assert hosted["bodies"][-1]["action_summary"] == expected
    assert auth_mod._cap_summary(expected) == expected


def test_a_direct_caller_gets_the_same_cut(hosted):
    auth_mod._introspect_with_retry(
        "https://agentadmit.example/api/v1/verify", "ag_at_x", "app_test", "aa_test_key",
        action_summary="\U0001F600" * 150,
    )
    assert hosted["bodies"][-1]["action_summary"] == "\U0001F600" * 100


def test_no_token_means_no_callback_and_no_body_read(hosted):
    called = []
    client = _client(
        action_summary=lambda body, request: called.append("summary") or "Pay",
        action_money=lambda body, request: called.append("money") or USD,
    )
    r = client.post("/api/payments", json={"amount": "50.00"})
    assert r.status_code == 401
    assert r.json()["detail"]["error"] == "invalid_token"
    assert called == []
    assert hosted["bodies"] == []


def test_fastapi_answers_malformed_json_for_a_declared_body_before_any_gate(hosted):
    from pydantic import create_model

    app = FastAPI()
    gate = auth_mod.require_scope("write:payments", action_summary=lambda body, request: "Pay")
    model = create_model("PaymentIn", amount=(str, ...))

    @app.post("/api/payments")
    def pay(payload: model, ctx=Depends(gate)):
        return {}

    r = TestClient(app).post("/api/payments", content="{", headers={"Content-Type": "application/json"})
    assert r.status_code == 422
    r = TestClient(app).post("/api/payments", json={"amount": "50.00"})
    assert r.status_code == 401
    assert hosted["bodies"] == []


def test_without_a_token_the_dependency_never_asks_for_the_body(hosted):
    import asyncio
    import inspect
    from types import SimpleNamespace

    reads = []

    async def body():
        reads.append(1)
        return b"{}"

    _client(action_summary=lambda body, request: "Pay")  # loads the config
    dependency = auth_mod.require_scope("write:payments", action_summary=lambda body, request: "Pay")
    request = SimpleNamespace(state=SimpleNamespace(), headers={}, url=SimpleNamespace(path="/x"), method="POST", body=body)
    with pytest.raises(auth_mod.HTTPException) as refused:
        result = dependency(request=request, credentials=None)
        if inspect.isawaitable(result):
            asyncio.run(result)
    assert (refused.value.status_code, reads) == (401, [])


def test_the_money_callable_runs_off_the_event_loop(hosted):
    import asyncio

    seen = []

    def money(body, request):
        try:
            asyncio.get_running_loop()
            seen.append("on the event loop")
        except RuntimeError:
            seen.append("in a worker thread")
        return USD

    assert _post(_client(action_money=money)).status_code == 200
    assert seen == ["in a worker thread"]


def test_invalid_fields_error_carries_the_fields():
    err = ActionFieldsRejectedError(["action_amount", "action_payee"], "the accepted form")
    assert err.invalid_fields == ["action_amount", "action_payee"]
    assert err.description == "the accepted form"


@pytest.mark.parametrize("body", [
    {"error": "invalid_request"},
    {"error": "invalid_request", "invalid_fields": []},
    {"error": "invalid_request", "invalid_fields": [1]},
    {"error": "invalid_request", "invalid_fields": "action_amount"},
    {"error": "invalid_request", "invalid_fields": ["token"]},
    {"error": "invalid_request", "invalid_fields": ["action_amount", "token"]},
    {"error": "bad_request", "invalid_fields": ["action_amount"]},
    None,
])
def test_any_other_400_keeps_the_earlier_path(hosted, body):
    hosted["answer"] = (400, body)
    r = _post(_client(action_money=USD))
    assert r.status_code == 502
    assert r.json()["detail"]["error"] == "introspection_failed"


# --- response side --------------------------------------------------------

def test_confirmation_block_carries_the_money_members():
    parsed = parse_action_confirmation({**CONFIRMATION, **USD})
    assert parsed["amount"] == "50.00" and parsed["currency"] == "USD" and parsed["payee"] == "Alex Rivera"


def test_decline_block_carries_the_money_members():
    parsed = parse_action_decline({**DECLINED, "amount": "5000", "currency": "JPY"})
    assert parsed["amount"] == "5000" and parsed["currency"] == "JPY"
    assert "payee" not in parsed


def test_blocks_without_money_are_unchanged():
    assert set(parse_action_confirmation(CONFIRMATION)) == {
        "action_session_id", "action_session_url", "expires_at", "scope",
        "method", "endpoint", "request_digest", "summary",
    }
    assert set(parse_action_decline(DECLINED)) == {
        "action_session_id", "declined_at", "hold_until", "scope",
        "method", "endpoint", "request_digest", "summary",
    }


def test_non_string_money_members_are_left_out():
    parsed = parse_action_confirmation({**CONFIRMATION, "amount": 50, "currency": None, "payee": {"x": 1}})
    for key in ("amount", "currency", "payee"):
        assert key not in parsed


def test_agent_403_carries_the_money(hosted):
    hosted["answer"] = (200, {"active": True, "error": "confirmation_required", "confirmation": {**CONFIRMATION, **USD}})
    r = _post(_client(action_money=USD))
    assert r.status_code == 403
    conf = r.json()["detail"]["confirmation"]
    assert conf["amount"] == "50.00" and conf["payee"] == "Alex Rivera"


def test_flask_and_django_share_the_refusal_reader():
    # Flask and Django build their 403 with the same _active_refusal_payload.
    from agentadmit.auth import _active_refusal_payload
    payload = _active_refusal_payload(
        {"active": True, "error": "confirmation_declined", "declined": {**DECLINED, **USD}}, "write:payments"
    )
    assert payload["declined"]["amount"] == "50.00" and payload["declined"]["payee"] == "Alex Rivera"


# --- second read 1 ------------------------------------------------------

def _huge_int():
    import sys
    limit = sys.get_int_max_str_digits() if hasattr(sys, "get_int_max_str_digits") else 0
    if not limit:
        pytest.skip("integer digit limit disabled")
    return 10 ** (limit + 1)


@pytest.mark.parametrize("kind", ["huge_int", "lone_surrogate"])
def test_values_the_json_encoder_refuses_are_bad_value(monkeypatch, kind):
    value = _huge_int() if kind == "huge_int" else "Alex \ud800"
    posts = []
    monkeypatch.setattr(auth_mod.httpx, "post", lambda *a, **k: posts.append(1))
    with pytest.raises(ActionMoneyOptionError) as info:
        _read_action_money({"amount": "1.00", "currency": "USD", "payee": value}, None, None, False)
    assert info.value.reason == "bad_value"
    with pytest.raises(ActionMoneyOptionError):
        _introspect_with_retry("https://x/api/v1/verify", "ag_at_t", "app", "key",
                               action_amount="1.00", action_currency="USD", action_payee=value)
    assert posts == []


def test_a_body_that_cannot_be_read_stops_a_money_route(hosted):
    from fastapi import Request

    app = FastAPI()
    handled = []

    async def eat(request: Request):
        async for _ in request.stream():  # consumes the stream without caching it
            pass

    @app.post("/api/payments")
    def pay(_=Depends(eat), ctx=Depends(require_scope("write:payments", action_money=USD))):
        handled.append(ctx)
        return {"ok": True}

    r = _post(TestClient(app, raise_server_exceptions=False))
    assert r.status_code == 500
    assert r.json()["detail"] == {"error": "server_error", "error_description": auth_mod.BODY_UNREADABLE_DESCRIPTION}
    assert hosted["bodies"] == [] and handled == []


def test_verification_does_not_block_the_event_loop(monkeypatch):
    import threading

    monkeypatch.setattr(auth_mod, "get_config", _fake_config)
    monkeypatch.setattr(auth_mod, "_get_storage", lambda: MemoryStorage())
    monkeypatch.setattr(auth_mod, "log_agent_access", lambda **kw: None)
    other_ran = threading.Event()
    seen = {}

    entered = threading.Event()

    def slow_post(url, headers=None, json=None, timeout=None):
        entered.set()
        # Waits for the unrelated request; if the event loop were blocked by
        # this call, that request could not run and the wait would time out.
        seen["other_ran_during_verify"] = other_ran.wait(timeout=3)
        return httpx.Response(200, json=OK, request=httpx.Request("POST", url))

    monkeypatch.setattr(auth_mod.httpx, "post", slow_post)
    app = FastAPI()

    @app.post("/api/payments")
    def pay(ctx=Depends(require_scope("write:payments", action_money=USD))):
        return {"ok": True}

    @app.get("/health")
    async def health():
        other_ran.set()
        return {"ok": True}

    async def run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            pay_task = asyncio.ensure_future(client.post(
                "/api/payments", json={"invoice": "inv_1"}, headers={"Authorization": "Bearer ag_at_tok"}))
            # Ask for /health only once verify is running in its thread.
            assert await asyncio.to_thread(entered.wait, 3)
            health = await client.get("/health")
            pay = await pay_task
        return pay.status_code, health.status_code

    assert asyncio.run(run()) == (200, 200)
    assert seen["other_ran_during_verify"] is True


# --- second read 2 ------------------------------------------------------

def test_a_summary_callback_that_edits_the_body_cannot_change_the_money(hosted):
    def summary(body, request):
        body.pop("payee_name")
        body["amount_text"] = "1.00"
        raise RuntimeError("after editing")

    client = _client(
        action_summary=summary,
        action_money=lambda body, request: {
            "amount": body["amount_text"], "currency": "USD", "payee": body.get("payee_name"),
        },
    )
    r = _post(client, {"amount_text": "50.00", "payee_name": "Alex Rivera"})
    assert r.status_code == 200
    sent = hosted["bodies"][0]
    assert (sent["action_amount"], sent["action_payee"]) == ("50.00", "Alex Rivera")


def test_cache_tells_apart_values_the_app_calls_equal(hosted):
    class Loose(str):
        def __eq__(self, other):
            return isinstance(other, str) and str.lower(self) == str.lower(other)

        def __hash__(self):
            return hash(str.lower(self))

    request = SimpleNamespace(state=SimpleNamespace(), headers={}, url=SimpleNamespace(path="/p"), method="POST")
    creds = SimpleNamespace(credentials="ag_at_tok")
    for payee in (Loose("Alex"), Loose("ALEX"), Loose("ALEX")):
        auth_mod._authenticate_agent(creds, request=request, scope_used="write:payments", action_money=("50.00", "USD", payee))
    assert [b["action_payee"] for b in hosted["bodies"]] == ["Alex", "ALEX"]  # the repeat is cached


@pytest.mark.parametrize("money", [
    {"action_amount": "50.00"},
    {"action_currency": "USD"},
    {"action_payee": "Alex"},
    {"action_amount": "50.00", "action_payee": "Alex"},
])
def test_wire_helper_refuses_incomplete_money(monkeypatch, money):
    posts = []
    monkeypatch.setattr(auth_mod.httpx, "post", lambda *a, **k: posts.append(1))
    with pytest.raises(ActionMoneyOptionError) as info:
        _introspect_with_retry("https://x/api/v1/verify", "ag_at_t", "app", "key", **money)
    assert info.value.reason == "missing"
    assert posts == []


# --- second read 3 ------------------------------------------------------

def test_summary_only_route_parses_the_body_once(hosted, monkeypatch):
    calls = []
    real = auth_mod._parse_json_body
    monkeypatch.setattr(auth_mod, "_parse_json_body", lambda raw: (calls.append(1), real(raw))[1])
    _post(_client(action_summary=lambda b, req: "Pay an invoice"))
    assert len(calls) == 1
    calls.clear()
    _post(_client(action_summary=lambda b, req: "Pay an invoice", action_money=USD))
    assert len(calls) == 1  # a plain money value needs no parse


# --- second read 5 ------------------------------------------------------

def test_a_proxy_that_raises_on_its_class_is_the_fixed_error(hosted):
    class Proxy:
        @property
        def __class__(self):
            raise HTTPException(status_code=418, detail="proxy internals for invoice inv_1")

        def __call__(self, body, request):
            return USD

    r = _post(_client(action_money=Proxy()))
    assert r.status_code == 500
    assert r.json()["detail"]["error_description"] == ActionMoneyOptionError("threw").message
    assert "inv_1" not in r.text
    assert hosted["bodies"] == []


def test_a_member_that_raises_on_its_class_is_the_fixed_error():
    class Odd:
        @property
        def __class__(self):
            raise RuntimeError("customer 77")

    with pytest.raises(ActionMoneyOptionError) as info:
        _read_action_money({"amount": Odd(), "currency": "USD"}, None, None, False)
    assert info.value.reason == "threw"
