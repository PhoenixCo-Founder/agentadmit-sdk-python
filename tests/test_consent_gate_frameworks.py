"""The consent gate and its outcome option, through each real framework.

A stand-in hosted service answers verify, consent/check and outcome calls and
counts them, so "verified once" and "reported once" are measured on the wire.
"""

import json
from unittest.mock import MagicMock

import django
import httpx
import pytest
from django.conf import settings as dj_settings

if not dj_settings.configured:
    dj_settings.configure(DEBUG=True, ALLOWED_HOSTS=["*"], USE_TZ=True)
    django.setup()

import django.http
import django.test
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse, JsonResponse, StreamingHttpResponse
from django.test import RequestFactory
from django.urls import path
from django.utils.decorators import method_decorator
from django.views import View
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from flask import Flask, Response, abort, g, send_file

import agentadmit.auth as auth_mod
import agentadmit.consent as consent_mod
import agentadmit.middleware as mw_mod
from agentadmit import AgentAdmitMiddleware, caller_consent, require_scope
from agentadmit.auth import get_agentadmit_user, outcome_for_status
from agentadmit.config import load_config
from agentadmit.integrations import _gate, django_integration as di, flask_integration as fi
from agentadmit.storage import MemoryStorage

AGENT = {"Authorization": "Bearer ag_at_x"}
SCOPE = "write:x"


class Hosted:
    """The hosted service as the SDK sees it."""

    def __init__(self):
        self.verifies, self.checks, self.outcomes = [], [], []
        self.consent = {"caller_class": "external_agent", "granted": True, "source": "setting"}
        self.scopes = [SCOPE]
        self.ledger = {"granted": True, "source": "setting"}
        self.outcome_status = 201
        self.presence = None
        self.ledger_for = {}

    def post(self, url, headers=None, json=None, timeout=None, **_):
        req = httpx.Request("POST", url)
        if url.endswith("/api/v1/verify"):
            self.verifies.append(json)
            body = {
                "active": True, "user_id": "u1", "connection_id": "c1", "scopes": self.scopes,
                "audit_row_id": f"row-{len(self.verifies)}",
            }
            if self.presence is not None:
                body["presence"] = self.presence
            if self.consent is not None:
                body["consent"] = self.consent
                if not self.consent["granted"]:
                    body["scopes"] = []
                    del body["audit_row_id"]
            return httpx.Response(200, json=body, request=req)
        assert url.endswith("/outcome"), url
        self.outcomes.append((url.split("/")[-2], json["outcome"], json["status_class"]))
        return httpx.Response(self.outcome_status, json={"error": "refused"}, request=req)

    def call(self, method, route, json=None, **_):
        self.checks.append(json)
        if json.get("scope_group") in self.ledger_for:
            return httpx.Response(200, json=self.ledger_for[json["scope_group"]], request=httpx.Request(method, "https://x"))
        if isinstance(self.ledger, Exception):
            raise self.ledger
        return httpx.Response(200, json=self.ledger, request=httpx.Request(method, "https://x" + route))


@pytest.fixture()
def hosted(monkeypatch):
    h = Hosted()
    monkeypatch.setattr(httpx, "post", h.post)
    monkeypatch.setattr(consent_mod, "_call_hosted_service", h.call)
    return h


@pytest.fixture()
def config_path(tmp_path):
    f = tmp_path / "agentadmit.yaml"
    f.write_text("\n".join([
        "app_id: app_test", "app_name: Test App", "api_key: aa_test_dummy",
        "api_base_url: http://localhost:8000", "agentadmit_api_url: https://agentadmit.example",
        "storage:", "  backend: memory", "scopes:", f"  - name: {SCOPE}",
        "    description: Write x", "    category: X", "    role: user",
    ]))
    return str(f)


# --- one client per framework: call(gate_kwargs, view_result, headers) -----

class FlaskKit:
    def __init__(self, config_path):
        self.aa = fi.AgentAdmitFlask(config_path=config_path)
        self.module = fi

    def gate(self, **kw):
        return self.aa.caller_consent(**kw)

    def scope_gate(self, *a, **kw):
        return self.aa.require_scope(*a, **kw)

    def run(self, decorators, status=200, headers=AGENT, raises=None, stream=None, setup=None, inside=None):
        app = Flask(__name__)
        self.aa.init_app(app)
        if setup:
            setup(app)
        self.seen = None

        def view():
            self.seen = dict(g.get("agentadmit_caller") or {})
            self.agent = g.get("agent_ctx")
            if inside:
                return inside()
            if raises == "not_found":
                abort(404)
            if raises:
                raise raises
            if stream is not None:
                return Response(stream(), status=status)
            return {"ok": True}, status

        for d in reversed(decorators):
            view = d(view)
        app.add_url_rule("/x", "x", view, methods=["POST"])
        res = app.test_client().post("/x", headers=headers)
        body = res.get_data()
        res.close()
        return res.status_code, body


class DjangoKit:
    middleware = True

    def __init__(self, config_path, monkeypatch):
        monkeypatch.setattr(di, "_config", None)
        monkeypatch.setattr(dj_settings, "AGENTADMIT_CONFIG", {"config_path": config_path}, raising=False)
        self.monkeypatch = monkeypatch
        dj_settings.SECRET_KEY = "test"  # read when Django renders its own 500 page
        self.module = di

    def gate(self, **kw):
        return di.caller_consent(**kw)

    def scope_gate(self, *a, **kw):
        return di.require_scope(*a, **kw)

    def run(self, decorators, status=200, headers=AGENT, raises=None, stream=None, view=None):
        self.seen = None

        def plain(request):
            self.seen = dict(getattr(request, "agentadmit_caller", None) or {})
            self.agent = request.agentadmit_user
            if raises == "not_found":
                raise Http404()
            if raises:
                raise raises
            if stream is not None:
                return StreamingHttpResponse(stream(), status=status)
            return JsonResponse({"ok": True}, status=status)

        view = view or plain
        for d in reversed(decorators):
            view = d(view)

        class Urls:
            urlpatterns = [path("x", view)]

        name = "agentadmit.integrations.django_integration.AgentAdmitMiddleware"
        with django.test.override_settings(ROOT_URLCONF=Urls, DEBUG=False, MIDDLEWARE=[name] if self.middleware else []):
            client = django.test.Client(raise_request_exception=False)
            res = client.post("/x", headers=headers)
            body = b"".join(res.streaming_content) if res.streaming else res.content
            if res.streaming:
                res.close()
        return res.status_code, body


@pytest.fixture(params=["flask", "django", "django-no-middleware"])
def kit(request, config_path, hosted, monkeypatch):
    if request.param == "flask":
        return FlaskKit(config_path)
    k = DjangoKit(config_path, monkeypatch)
    k.middleware = request.param == "django"
    return k


# --- consent, then scope, one verification ----------------------------------

def test_permitted_agent_call_is_verified_once_consent_first(kit, hosted):
    status, _ = kit.run([kit.gate(required_scope=SCOPE)])
    assert status == 200
    assert len(hosted.verifies) == 1
    assert hosted.verifies[0]["consent_first"] is True
    assert hosted.verifies[0]["scope_used"] == SCOPE
    assert kit.seen["caller_class"] == "external_agent"
    assert kit.seen["consent"]["granted"] is True
    assert kit.seen["audit_row_id"] == "row-1"
    assert kit.agent["scopes"] == [SCOPE]
    assert hosted.outcomes == [] and hosted.checks == []


def test_switched_off_agents_are_refused_before_scope(kit, hosted):
    hosted.consent = {"granted": False, "source": "setting"}
    status, body = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)])
    assert status == 403
    assert json.loads(body) == {"error": "consent_not_granted", "caller_class": "external_agent", "source": "setting"}
    assert kit.seen is None and hosted.outcomes == []


def test_missing_scope_is_refused(kit, hosted):
    hosted.scopes = ["read:x"]
    status, body = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)])
    assert status == 403 and json.loads(body)["error"] == "insufficient_scope"
    assert kit.seen is None and hosted.outcomes == []


@pytest.mark.parametrize("ledger,expected", [
    ({"granted": True}, 200), ({"granted": False}, 403), (RuntimeError("down"), 503), ({"granted": "yes"}, 403),
])
def test_absent_verdict_is_settled_by_the_ledger(kit, hosted, ledger, expected):
    hosted.consent, hosted.ledger = None, ledger
    status, _ = kit.run([kit.gate(required_scope=SCOPE)])
    assert status == expected
    assert hosted.checks == [{"app_user_id": "u1", "caller_class": "external_agent"}]


@pytest.mark.parametrize("scheme", ["bearer", "BEARER", "Bearer "])
def test_an_agent_cannot_pass_as_a_person_by_the_scheme_name(kit, hosted, scheme):
    hosted.consent = {"granted": False, "source": "setting"}
    status, _ = kit.run([kit.gate(required_scope=SCOPE)], headers={"Authorization": f"{scheme} ag_at_x"})
    assert status == 403 and kit.seen is None


# --- the paths without an agent ---------------------------------------------

@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer session"}])
def test_a_person_goes_on_to_the_app(kit, hosted, headers):
    status, _ = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)], headers=headers)
    assert status == 200
    assert kit.seen == {"auth_type": "user", "caller_class": "human_session"}
    assert kit.agent is None
    assert (hosted.verifies, hosted.checks, hosted.outcomes) == ([], [], [])


@pytest.mark.parametrize("ledger,expected", [
    ({"granted": True}, 200), ({"granted": False}, 403), ({"granted": "yes"}, 403), (RuntimeError("x"), 503),
])
@pytest.mark.parametrize("caller_class", ["in_app_ai", "human_session"])
def test_in_app_ai_and_gated_person_ask_their_own_path(kit, hosted, ledger, expected, caller_class):
    hosted.ledger = ledger
    status, _ = kit.run([kit.gate(
        classify_non_agent=lambda r: caller_class, resolve_data_owner_id=lambda r: "u9",
        gate_human=True, report_outcome=True,
    )], headers={})
    assert status == expected
    assert hosted.checks == [{"app_user_id": "u9", "caller_class": caller_class}]
    assert hosted.verifies == [] and hosted.outcomes == []


def test_a_misspelled_class_is_refused(kit, hosted):
    status, body = kit.run([kit.gate(
        classify_non_agent=lambda r: "in-app-ai", resolve_data_owner_id=lambda r: "u9",
    )], headers={})
    assert status == 500 and b"classify_non_agent" in body
    assert kit.seen is None and hosted.checks == []


def test_no_owner_for_in_app_ai_is_refused(kit, hosted):
    status, _ = kit.run([kit.gate(classify_non_agent=lambda r: "in_app_ai")], headers={})
    assert status == 500 and kit.seen is None and hosted.checks == []


# --- outcome reports --------------------------------------------------------

@pytest.mark.parametrize("status,outcome,klass", [
    (200, "executed", "2xx"), (302, "executed", "3xx"), (409, "failed", "4xx"), (503, "unknown", "5xx"),
])
@pytest.mark.parametrize("which", ["gate", "scope_gate"])
def test_option_reports_the_status_once(kit, hosted, status, outcome, klass, which):
    option = kit.gate(required_scope=SCOPE, report_outcome=True) if which == "gate" else kit.scope_gate(SCOPE, report_outcome=True)
    got, _ = kit.run([option], status=status)
    assert got == status
    assert hosted.outcomes == [("row-1", outcome, klass)]


def test_both_gates_verify_once_and_report_once(kit, hosted):
    kit.run([kit.gate(required_scope=SCOPE, report_outcome=True), kit.scope_gate(SCOPE, report_outcome=True)])
    assert len(hosted.verifies) == 1
    assert hosted.outcomes == [("row-1", "executed", "2xx")]


@pytest.mark.parametrize("presence,expected", [({"verified": True}, 200), ({"verified": False}, 403), (None, 403)])
def test_the_presence_gate_reads_the_same_verification(kit, hosted, presence, expected):
    hosted.presence = presence
    inner = kit.aa.require_presence() if isinstance(kit, FlaskKit) else di.require_presence()
    assert kit.run([kit.gate(required_scope=SCOPE), inner])[0] == expected
    assert len(hosted.verifies) == 1


def test_a_presence_gate_outside_does_not_answer_for_a_scope(kit, hosted):
    hosted.presence = {"verified": True}
    outer = kit.aa.require_presence() if isinstance(kit, FlaskKit) else di.require_presence()
    kit.run([outer, kit.scope_gate(SCOPE)])
    assert [v.get("scope_used") for v in hosted.verifies] == [None, SCOPE]


def test_one_call_is_logged_once(kit, hosted):
    storage = MagicMock()
    storage.get_user.return_value = {"user_id": "u1"}
    if isinstance(kit, FlaskKit):
        kit.aa.storage = storage
    else:
        di._init()
        kit.monkeypatch.setattr(di, "_storage", storage)
    kit.run([kit.gate(required_scope=SCOPE), kit.scope_gate(SCOPE)])
    assert storage.log_access.call_count == 1


def test_flask_the_view_reads_the_caller_without_a_second_verify(config_path, hosted):
    kit = FlaskKit(config_path)
    for outer in (kit.gate(required_scope=SCOPE), kit.scope_gate(SCOPE)):
        hosted.verifies.clear()
        got = kit.run([outer], inside=lambda: {"who": kit.aa.get_current_user_or_agent()["user"]["user_id"]})
        assert (got[0], json.loads(got[1])) == (200, {"who": "u1"})
        assert len(hosted.verifies) == 1


def test_flask_a_request_made_inside_the_view_verifies_itself(config_path, hosted):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    kit.aa.init_app(app)
    inner_status = []

    @app.post("/outer")
    @kit.gate(required_scope=SCOPE)
    def outer():
        for where in ("/inner", "/outer-again"):
            with app.test_client().post(where, headers=AGENT) as res:
                inner_status.append(res.status_code)
                res.get_data()
        return "ok"

    for where in ("/inner", "/outer-again"):
        app.add_url_rule(where, where, kit.scope_gate(SCOPE, report_outcome=True)(lambda: "ok"), methods=["POST"])
    assert app.test_client().post("/outer", headers=AGENT).status_code == 200
    assert inner_status == [200, 200]
    assert [v["endpoint"] for v in hosted.verifies] == ["/outer", "/inner", "/outer-again"]
    assert hosted.outcomes == [("row-2", "executed", "2xx"), ("row-3", "executed", "2xx")]


def test_a_record_answers_only_the_call_it_was_made_for():
    record = _gate.VerifiedCall("t", SCOPE, ("POST", "/x", None), {})
    assert record.answers("t", SCOPE, ("POST", "/x", None)) and record.answers("t", None, ("POST", "/x", None))
    for other in (("PUT", "/x", None), ("POST", "/y", None), ("POST", "/x", "att")):
        assert not record.answers("t", SCOPE, other)
    assert not record.answers("t2", SCOPE, ("POST", "/x", None))


def test_an_inner_gate_for_another_scope_verifies_itself(kit, hosted):
    hosted.scopes = [SCOPE, "delete:x"]
    kit.run([kit.gate(required_scope=SCOPE), kit.scope_gate("delete:x")])
    assert [v.get("scope_used") for v in hosted.verifies] == [SCOPE, "delete:x"]


def test_a_failed_report_leaves_the_answer_and_is_logged(kit, hosted, caplog):
    hosted.outcome_status = 500
    status, body = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)])
    assert status == 200 and json.loads(body) == {"ok": True}
    assert "outcome report failed" in caplog.text


def test_a_raised_not_found_is_reported_by_the_status_sent(kit, hosted):
    if getattr(kit, "middleware", True) is False:
        pytest.skip("without the middleware only a returned response is seen")
    status, _ = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)], raises="not_found")
    assert status == 404
    assert hosted.outcomes == [("row-1", "failed", "4xx")]


def test_an_unhandled_exception_is_unknown(kit, hosted):
    if getattr(kit, "middleware", True) is False:
        pytest.skip("without the middleware only a returned response is seen")
    status, _ = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)], raises=RuntimeError("after the write"))
    assert status == 500
    assert hosted.outcomes == [("row-1", "unknown", "5xx")]


def test_the_report_waits_for_the_whole_stream(kit, hosted):
    during = []

    def body():
        yield b"a"
        during.append(list(hosted.outcomes))
        yield b"b"

    status, sent = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)], stream=body)
    assert (status, sent) == (200, b"ab")
    assert during == [[]]
    assert hosted.outcomes == [("row-1", "executed", "2xx")]


@pytest.mark.parametrize("read_first", [True, False])
@pytest.mark.parametrize("wsgi", [True, False])
def test_a_body_cut_short_or_never_started_reports_nothing(hosted, config_path, read_first, wsgi):
    report = _gate.OutcomeReport(load_config(config_path), "row-1")
    if wsgi:
        def app(environ, start_response):
            start_response("200 OK", [])
            environ[_gate.OUTCOME_ENVIRON_KEY].append(report)
            return iter([b"a", b"b"])
        body = _gate.OutcomeWSGI(app)({}, lambda *a: None)
        finish = body.close
    else:
        body = report.watch(iter([b"a", b"b"]))
        finish = lambda: (body.close(), report.finish(200))
    if read_first:
        next(body)
    finish()
    assert hosted.outcomes == []


def test_an_async_body_is_reported_only_when_whole(hosted, config_path):
    import asyncio
    load_config(config_path)

    async def source():
        yield b"a"
        yield b"b"

    async def go(whole):
        report = _gate.OutcomeReport(load_config(config_path), "row-1")
        chunks = report.watch_async(source())
        async for _ in chunks:
            if not whole:
                break
        report.finish(200)

    asyncio.run(go(False))
    assert hosted.outcomes == []
    asyncio.run(go(True))
    assert hosted.outcomes == [("row-1", "executed", "2xx")]


def test_flask_hooks_that_change_or_replace_the_response_are_seen(config_path, hosted):
    def change(app):
        @app.after_request
        def hook(response):
            response.status_code = 503
            return response

    def replace(app):
        @app.after_request
        def hook(_response):
            return app.response_class("no", status=409)

    kit = FlaskKit(config_path)
    gate = kit.gate(required_scope=SCOPE, report_outcome=True)
    assert kit.run([gate], setup=change)[0] == 503
    assert kit.run([gate], setup=replace)[0] == 409
    assert hosted.outcomes == [("row-1", "unknown", "5xx"), ("row-2", "failed", "4xx")]


def test_a_file_response_is_reported(kit, hosted, tmp_path):
    f = tmp_path / "f.bin"
    f.write_bytes(b"x" * 100_000)
    gate = kit.gate(required_scope=SCOPE, report_outcome=True)
    if isinstance(kit, FlaskKit):
        got = kit.run([gate], inside=lambda: send_file(f))
    else:
        got = kit.run([gate], view=lambda request: django.http.FileResponse(open(f, "rb")))
    assert got == (200, b"x" * 100_000)
    assert hosted.outcomes == [("row-1", "executed", "2xx")]


def test_two_flask_apps_keep_their_own_configuration(tmp_path, monkeypatch):
    calls = []

    def kit_for(name):
        f = tmp_path / f"{name}.yaml"
        f.write_text("\n".join([
            f"app_id: {name}", f"app_name: {name}", f"api_key: aa_test_{name}", "api_base_url: http://localhost",
            f"agentadmit_api_url: https://{name}.example", "storage:", "  backend: memory", "scopes:",
            f"  - name: {SCOPE}", "    description: d", "    category: c", "    role: user",
        ]))
        return FlaskKit(str(f))

    def post(url, headers=None, json=None, timeout=None, **_):
        calls.append((url.split("/")[2], url.split("/")[-1], headers["Authorization"]))
        body = {"active": True, "user_id": "u1", "connection_id": "c1", "scopes": [SCOPE], "audit_row_id": "r"}
        if url.endswith("/check"):
            body = {"granted": True, "source": "setting"}
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(httpx.Client, "post", lambda self, url, **kw: post(url, **kw))
    first, _second = kit_for("one"), kit_for("two")
    assert first.run([first.gate(required_scope=SCOPE, report_outcome=True)])[0] == 200
    assert calls == [("one.example", last, "Bearer aa_test_one") for last in ("verify", "check", "outcome")]


def test_the_record_of_a_verified_call_ends_with_the_call(kit, hosted):
    records = []

    class Spy(_gate.VerifiedCall):
        def __init__(self, *a):
            super().__init__(*a)
            records.append(self)

    kit_module = kit.module
    original = kit_module.VerifiedCall
    kit_module.VerifiedCall = Spy
    try:
        kit.run([kit.gate(required_scope=SCOPE)])
        kit.run([kit.gate(required_scope=SCOPE)], raises="not_found")
    finally:
        kit_module.VerifiedCall = original
    assert [r.live for r in records] == [False, False]
    assert not records[0].answers("ag_at_x", SCOPE, ("POST", "/x", None))
    assert len(hosted.verifies) == 2


def test_an_app_callback_that_raises_is_not_an_invalid_token(kit, hosted):
    def broken(_request):
        raise KeyError("app bug")
    status, _ = kit.run([kit.gate(classify_non_agent=broken)], headers={})
    assert status == 500


# --- Django: who verifies ---------------------------------------------------

@pytest.fixture()
def dj(config_path, hosted, monkeypatch):
    return DjangoKit(config_path, monkeypatch)


def test_django_ungated_view_is_still_verified_by_the_middleware(dj, hosted):
    assert dj.run([])[0] == 200
    assert len(hosted.verifies) == 1 and dj.agent["scopes"] == [SCOPE]


def test_django_class_view_is_verified_once_on_dispatch_and_on_a_handler(dj, hosted):
    gate = di.caller_consent(required_scope=SCOPE)

    @method_decorator(gate, name="dispatch")
    class OnDispatch(View):
        def post(self, request):
            return HttpResponse(request.agentadmit_caller["caller_class"])

    class OnHandler(View):
        @method_decorator(gate)
        def post(self, request):
            return HttpResponse(request.agentadmit_caller["caller_class"])

    for view in (OnDispatch, OnHandler):
        hosted.verifies.clear()
        assert dj.run([], view=view.as_view()) == (200, b"external_agent")
        assert len(hosted.verifies) == 1


def test_django_head_is_served_by_a_gated_get(dj, hosted):
    gate = di.caller_consent(required_scope=SCOPE)

    class Implicit(View):
        @method_decorator(gate)
        def get(self, request):
            return HttpResponse("x")

    class Explicit(Implicit):
        def head(self, request):
            return HttpResponse(request.agentadmit_user["scopes"][0])

    request = RequestFactory().head("/x")
    assert di._verifies(Implicit.as_view(), request) is True
    assert di._verifies(Explicit.as_view(), request) is False


def test_django_code_before_the_gate_sees_an_agent_with_no_rights(dj, hosted):
    import functools
    seen = {}

    def outer(view):
        @functools.wraps(view)
        def wrapped(request):
            seen.update(request.agentadmit_user)
            return view(request)
        return wrapped

    dj.run([outer, di.caller_consent(required_scope=SCOPE)])
    assert seen["verified"] is False and not seen["scopes"] and seen["user"] is None


def test_django_a_view_swapped_after_the_lookup_is_verified(dj, hosted):
    di._init()
    mw = di.AgentAdmitMiddleware(lambda r: None)
    request = RequestFactory().post("/x", headers=AGENT)
    request.agentadmit_user = dict(di._UNVERIFIED_AGENT)
    assert mw.process_view(request, lambda r: None, (), {}) is None
    assert len(hosted.verifies) == 1 and request.agentadmit_user["scopes"] == [SCOPE]

    gated = di.caller_consent()(lambda r: None)
    request.agentadmit_user = dict(di._UNVERIFIED_AGENT)
    assert mw.process_view(request, gated, (), {}) is None
    assert len(hosted.verifies) == 1


# --- FastAPI ----------------------------------------------------------------

@pytest.fixture()
def fast(config_path, hosted, monkeypatch):
    monkeypatch.setattr(mw_mod, "create_storage", lambda _c: MemoryStorage())
    monkeypatch.setattr(auth_mod, "_warned_no_outcome_middleware", False)
    monkeypatch.setattr(auth_mod, "_storage", MemoryStorage())

    def run(*deps, status=200, headers=AGENT, middleware=True):
        app = FastAPI()
        if middleware:
            app.add_middleware(AgentAdmitMiddleware, config_path=config_path, sync_scopes=False)
        else:
            load_config(config_path)

        @app.post("/x", dependencies=[Depends(d) for d in deps])
        async def x():
            return JSONResponse({"ok": True}, status_code=status)

        return TestClient(app).post("/x", headers=headers).status_code

    return run


@pytest.mark.parametrize("status,outcome,klass", [(200, "executed", "2xx"), (409, "failed", "4xx"), (500, "unknown", "5xx")])
def test_fastapi_consent_gate_reports(fast, hosted, status, outcome, klass):
    assert fast(caller_consent(required_scope=SCOPE, report_outcome=True), status=status) == status
    assert hosted.outcomes == [("row-1", outcome, klass)]


def test_fastapi_is_off_by_default_and_silent_for_people_and_refusals(fast, hosted):
    fast(caller_consent(required_scope=SCOPE))
    fast(caller_consent(required_scope=SCOPE, report_outcome=True), headers={"Authorization": "Bearer session"})
    hosted.consent = {"granted": False, "source": "setting"}
    assert fast(caller_consent(required_scope=SCOPE, report_outcome=True)) == 403
    assert hosted.outcomes == []


def test_fastapi_both_gates_verify_once_and_report_once(fast, hosted):
    fast(caller_consent(required_scope=SCOPE, report_outcome=True), require_scope(SCOPE, report_outcome=True), get_agentadmit_user)
    assert len(hosted.verifies) == 1
    assert hosted.outcomes == [("row-1", "executed", "2xx")]


def test_fastapi_a_grant_from_the_ledger_serves_later_dependencies(fast, hosted):
    hosted.consent = None
    assert fast(
        caller_consent(required_scope=SCOPE, report_outcome=True), require_scope(SCOPE, report_outcome=True), get_agentadmit_user,
    ) == 200
    assert (len(hosted.verifies), len(hosted.checks)) == (1, 1)
    assert hosted.outcomes == [("row-1", "executed", "2xx")]


def test_fastapi_each_consent_group_gets_its_own_answer(fast, hosted):
    hosted.consent = None
    hosted.ledger_for = {"open": {"granted": True}, "closed": {"granted": False}}
    assert fast(
        caller_consent(required_scope=SCOPE, scope_group="open"), caller_consent(required_scope=SCOPE, scope_group="closed"),
    ) == 403
    assert [c["scope_group"] for c in hosted.checks] == ["open", "closed"]
    assert len(hosted.verifies) == 1


def test_fastapi_says_so_when_no_middleware_can_report(fast, hosted, caplog):
    assert fast(caller_consent(required_scope=SCOPE, report_outcome=True), middleware=False) == 200
    assert "AgentAdmitMiddleware is not installed" in caplog.text


def test_fastapi_no_warning_with_the_middleware(fast, hosted, caplog):
    fast(caller_consent(required_scope=SCOPE, report_outcome=True))
    assert "not installed" not in caplog.text


def test_a_denied_consent_first_answer_never_serves_another_gate(fast, hosted):
    from types import SimpleNamespace
    from fastapi.security import HTTPAuthorizationCredentials

    fast()  # loads the config
    hosted.consent = {"granted": False, "source": "setting"}
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials="ag_at_x")
    for later in ({"scope_used": SCOPE}, {}):
        hosted.verifies.clear()
        request = SimpleNamespace(state=SimpleNamespace(), headers={}, url=SimpleNamespace(path="/x"), method="POST")
        get_agentadmit_user(creds, request=request, scope_used=SCOPE, consent_first=True)
        get_agentadmit_user(creds, request=request, **later)
        assert [v.get("consent_first") for v in hosted.verifies] == [True, None]


def test_the_status_mapping():
    got = {s: outcome_for_status(s) for s in (200, 399, 400, 499, 500, 599, 600, None)}
    assert got == {200: "executed", 399: "executed", 400: "failed", 499: "failed",
                   500: "unknown", 599: "unknown", 600: None, None: None}
