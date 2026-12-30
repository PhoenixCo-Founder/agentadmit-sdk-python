"""The consent gate and its outcome option, through each real framework.

A stand-in hosted service answers verify, consent/check and outcome calls and
counts them, so "verified once" and "reported once" are measured on the wire.
"""

import json
from json import dumps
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
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from flask import Flask, Response, abort, g, send_file, stream_with_context
from werkzeug.test import EnvironBuilder

import agentadmit.auth as auth_mod
import agentadmit.consent as consent_mod
import agentadmit.middleware as mw_mod
from agentadmit import AgentAdmitMiddleware, caller_consent, require_scope
from agentadmit.auth import get_agentadmit_user, get_current_user_or_agent, outcome_for_status, require_presence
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
        self.row = "row-{}"
        self.scopes_when_denied = []
        self.then = {}  # what every verify answer after the first says instead

    def post(self, url, headers=None, json=None, timeout=None, **_):
        req = httpx.Request("POST", url)
        if url.endswith("/api/v1/verify"):
            self.verifies.append(json)
            body = {
                "active": True, "user_id": "u1", "connection_id": "c1", "scopes": self.scopes,
                "audit_row_id": self.row and self.row.format(len(self.verifies)),
            }
            if self.presence is not None:
                body["presence"] = self.presence
            if self.consent is not None:
                body["consent"] = self.consent
                if not self.consent["granted"]:
                    body["scopes"] = self.scopes_when_denied
                    del body["audit_row_id"]
            if len(self.verifies) > 1:
                body.update(self.then)
            return httpx.Response(200, json=body, request=req)
        assert url.endswith("/outcome"), url
        self.outcomes.append((url.split("/")[-2], json["outcome"], json["status_class"]))
        stored = 200 <= self.outcome_status < 300
        answer = {"outcome_row_id": "o1", "outcome": json["outcome"]} if stored else {"error": "refused"}
        return httpx.Response(self.outcome_status, json=answer, request=req)

    def call(self, method, route, json=None, **_):
        self.checks.append(json)
        if json.get("scope_group") in self.ledger_for:
            return httpx.Response(200, content=dumps(self.ledger_for[json["scope_group"]]), request=httpx.Request(method, "https://x"))
        if isinstance(self.ledger, Exception):
            raise self.ledger
        return httpx.Response(200, content=dumps(self.ledger), request=httpx.Request(method, "https://x" + route))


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
    ({"granted": True}, 200), ({"granted": False}, 403), (RuntimeError("down"), 503), ({"granted": "yes"}, 503),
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
    ({"granted": True}, 200), ({"granted": False}, 403), ({"granted": "yes"}, 503), (RuntimeError("x"), 503),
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


@pytest.mark.filterwarnings("error::pytest.PytestUnraisableExceptionWarning", "error::RuntimeWarning")
def test_an_async_classifier_is_refused(kit, hosted):
    assert kit.run([kit.gate(classify_non_agent=_async_class)], headers={})[0] == 500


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


def test_the_reporting_gate_reports_a_refusal_behind_it_as_failed(kit, hosted):
    refused = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True), kit.scope_gate("other:x", report_outcome=True)])
    assert refused[0] == 403
    assert hosted.outcomes == [("row-1", "failed", "4xx")]


def test_a_503_behind_the_reporting_gate_is_unknown(kit, hosted):
    hosted.ledger_for = {"g": {}}  # the group's check answers without a verdict
    outer = kit.gate(required_scope=SCOPE, report_outcome=True)
    assert kit.run([outer, kit.gate(required_scope=SCOPE, scope_group="g")])[0] == 503
    assert hosted.outcomes == [("row-1", "unknown", "5xx")]


def test_a_stored_report_logs_no_error(kit, hosted, caplog):
    kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)])
    assert hosted.outcomes == [("row-1", "executed", "2xx")]
    assert [r for r in caplog.records if r.levelname == "ERROR"] == []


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


def _identity():
    ctx, caller = g.get("agent_ctx") or {}, g.get("agentadmit_caller") or {}
    return ctx.get("audit_row_id"), caller.get("audit_row_id"), caller.get("caller_class")


OUTER = ("row-1", "row-1", "external_agent")


@pytest.mark.parametrize("inner", ["/scope", "/consent", "/person", "/refused", "/broken", "/open", "/outer"])
def test_flask_a_request_made_inside_the_view_is_its_own_call(config_path, hosted, inner):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    kit.aa.init_app(app)
    seen = {}

    def note():
        seen["inner"] = _identity()
        return "ok"

    def broken():
        note()
        raise RuntimeError("after the gate")

    @app.post("/outer")
    @kit.gate(required_scope=SCOPE)
    def outer():
        if "started" in seen:  # the same path, method and token, one level in
            return note()
        seen["started"] = True
        headers = {} if inner in ("/person", "/open") else AGENT
        with app.test_client().post(inner, headers=headers) as res:
            seen["status"] = res.status_code
            res.get_data()
        seen["after"] = _identity()
        return "ok"

    gates = {
        "/scope": kit.scope_gate(SCOPE, report_outcome=True)(note),
        "/consent": kit.gate(required_scope=SCOPE)(note),
        "/person": kit.gate()(note),
        "/refused": kit.gate(required_scope="other:x")(note),
        "/broken": kit.gate(required_scope=SCOPE)(broken),
        "/open": kit.aa.require_scope_if_agent(SCOPE)(note),
    }
    for where, view in gates.items():
        app.add_url_rule(where, where, view, methods=["POST"])

    assert app.test_client().post("/outer", headers=AGENT).status_code == 200
    assert seen["after"] == OUTER
    agent, person = ("row-2", "row-2", "external_agent"), (None, None, "human_session")
    expected = {
        "/scope": (200, ("row-2", None, None), 2), "/consent": (200, agent, 2), "/person": (200, person, 1),
        "/refused": (403, None, 2), "/broken": (500, agent, 2), "/open": (200, (None, None, None), 1),
        "/outer": (200, agent, 2),
    }[inner]
    assert (seen["status"], seen.get("inner"), len(hosted.verifies)) == expected
    assert hosted.outcomes == ([("row-2", "executed", "2xx")] if inner == "/scope" else [])


def test_flask_an_inner_call_that_raises_through_leaves_the_outer_caller(config_path, hosted):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    app.testing = True  # exceptions reach the caller of the inner request
    kit.aa.init_app(app)
    seen = {}

    @app.post("/inner")
    @kit.gate(required_scope=SCOPE)
    def inner():
        raise RuntimeError("inner")

    @app.post("/outer")
    @kit.gate(required_scope=SCOPE)
    def outer():
        with pytest.raises(RuntimeError):
            app.test_client().post("/inner", headers=AGENT)
        seen["after"] = _identity()
        return "ok"

    assert app.test_client().post("/outer", headers=AGENT).status_code == 200
    assert seen["after"] == OUTER


def test_flask_an_ungated_view_is_not_given_an_inner_caller(config_path, hosted):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    kit.aa.init_app(app)
    seen = []
    app.add_url_rule("/inner", "inner", kit.gate(required_scope=SCOPE)(lambda: "ok"), methods=["POST"])

    @app.post("/outer")
    def outer():
        with app.test_client().post("/inner", headers=AGENT) as res:
            seen.append(res.status_code)
        seen.append(_identity())
        return "ok"

    app.test_client().post("/outer")
    assert seen == [200, (None, None, None)]


@pytest.mark.parametrize("early", [False, True])
@pytest.mark.parametrize("agent", [True, False])
def test_flask_an_inner_stream_reads_its_own_caller(config_path, hosted, agent, early):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    kit.aa.init_app(app)
    seen = []

    @app.post("/inner")
    @kit.gate(required_scope=SCOPE)
    def inner():
        def rows():
            try:
                for _ in range(2):
                    seen.append(("inner", _identity()))
                    yield "a"
            finally:
                seen.append(("inner end", _identity()))
        return Response(stream_with_context(rows()))

    @app.post("/outer")
    @kit.gate(required_scope=SCOPE)
    def outer():
        environ = EnvironBuilder(path="/inner", method="POST", headers=AGENT if agent else {}).get_environ()
        body = app.wsgi_app(environ, lambda *a: None)
        chunks = iter(body)
        next(chunks)
        seen.append(("outer", _identity()))
        if not early:
            assert list(chunks) == [b"a"]
        body.close()
        seen.append(("outer", _identity()))
        return "ok"

    assert app.test_client().post("/outer", headers=AGENT).status_code == 200
    own = ("row-2", "row-2", "external_agent") if agent else (None, None, "human_session")
    assert {i for who, i in seen if who.startswith("inner")} == {own}
    assert {i for who, i in seen if who == "outer"} == {OUTER}
    assert [who for who, _ in seen].count("inner") == (1 if early else 2)
    assert "inner end" in [who for who, _ in seen]


def test_flask_requests_in_one_app_context_do_not_inherit_a_caller(config_path, hosted):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    kit.aa.init_app(app)
    seen = []
    view = kit.aa.require_scope_if_agent(SCOPE)(lambda: (seen.append(_identity()), "ok")[1])
    app.add_url_rule("/x", "x", view, methods=["POST"])
    with app.app_context():
        app.test_client().post("/x", headers=AGENT)
        assert g.agent_ctx["audit_row_id"] == "row-1"  # still there to read after the request
        app.test_client().post("/x")
    assert seen == [("row-1", None, None), (None, None, None)]


def test_flask_two_open_bodies_in_one_app_context_read_their_own_caller(config_path, hosted):
    kit = FlaskKit(config_path)
    app = Flask(__name__)
    kit.aa.init_app(app)
    seen = []

    @app.post("/x")
    @kit.gate(required_scope=SCOPE)
    def x():
        def rows():
            try:
                for _ in range(2):
                    seen.append(_identity())
                    yield "a"
            finally:
                seen.append(_identity())
        return Response(rows())

    def send(headers):
        environ = EnvironBuilder(path="/x", method="POST", headers=headers).get_environ()
        return app.wsgi_app(environ, lambda *a: None)

    with app.app_context():
        for first, second, one, two in (
            (AGENT, {}, ("row-1", "row-1", "external_agent"), (None, None, "human_session")),
            ({}, AGENT, (None, None, "human_session"), ("row-2", "row-2", "external_agent")),
        ):
            a, b = send(first), send(second)
            assert _identity() == two  # the last request's, to read afterwards
            for body, own in ((a, one), (b, two)):
                seen.clear()
                assert next(iter(body)) == b"a"
                body.close()
                assert seen == [own, own]
                assert _identity() == two


def test_flask_after_request_still_reads_the_caller(config_path, hosted):
    kit = FlaskKit(config_path)
    seen = []

    def setup(app):
        app.after_request(lambda res: (seen.append(_identity()), res)[1])

    kit.run([kit.gate(required_scope=SCOPE)], setup=setup)
    assert seen == [OUTER]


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


LATE = {"consent": {"granted": False, "source": "late"}}
ENDED = [
    # what the inner gate's own answer says -> status, error
    ({"user_id": "u2"}, 401, "invalid_token"),
    ({"user_id": "u2", "scopes": []}, 401, "invalid_token"),
    (LATE, 403, "consent_not_granted"),
    ({**LATE, "scopes": []}, 403, "consent_not_granted"),
]


def _as_put(view):
    """Another call than the consent gate verified: a gate behind verifies for itself."""
    def changed(*args, **kwargs):
        if args:
            args[0].method = "PUT"
        else:
            from flask import request
            request.method = "PUT"
        return view(*args, **kwargs)
    return changed


def _behind(kit, which):
    aa = kit.aa if isinstance(kit, FlaskKit) else di
    return {
        "scope": [aa.require_scope(SCOPE)], "if_agent": [aa.require_scope_if_agent(SCOPE)],
        "presence": [_as_put, aa.require_presence()],
    }[which]


@pytest.mark.parametrize("which", ["scope", "if_agent", "presence"])
@pytest.mark.parametrize("then,status,error", ENDED)
def test_a_gate_behind_ends_the_call_before_a_scope_answer(kit, hosted, which, then, status, error):
    hosted.presence = {"verified": True}
    hosted.then = then
    got, body = kit.run([kit.gate(scope_group="g")] + _behind(kit, which))
    body = json.loads(body)
    assert (got, body["error"]) == (status, error)
    assert "granted_scopes" not in body and "required_scope" not in body
    assert [v.get("consent_first") for v in hosted.verifies] == [True, True]
    assert kit.seen is None
    if status == 403:
        assert body == {"error": error, "caller_class": "external_agent", "source": "late"}


@pytest.mark.parametrize("which", ["scope", "if_agent", "presence"])
def test_a_gate_behind_keeps_what_the_consent_gate_settled(kit, hosted, which):
    hosted.presence = {"verified": True}
    hosted.ledger_for = {"g": {"granted": True, "source": "group", "deep": {"a": 1}}}

    def meddle(view):
        def edited(*args, **kwargs):
            ctx = g.agent_ctx if isinstance(kit, FlaskKit) else args[0].agentadmit_user
            ctx["consent"]["deep"].clear()
            ctx["caller_class"] = "human_session"
            return view(*args, **kwargs)
        return edited

    other = kit.scope_gate("delete:x")
    hosted.scopes = [SCOPE, "delete:x"]
    status, _ = kit.run([kit.gate(scope_group="g"), meddle] + _behind(kit, which) + [meddle, other])
    assert status == 200
    assert [v.get("consent_first") for v in hosted.verifies] == [True] * 3
    assert (kit.agent["caller_class"], kit.agent["audit_row_id"]) == ("external_agent", "row-3")
    assert kit.agent["consent"] == {"granted": True, "source": "group", "deep": {"a": 1}}


def test_an_absent_verdict_behind_goes_by_the_consent_gate(kit, hosted):
    hosted.then = {"consent": None}
    assert kit.run([kit.gate(), kit.scope_gate(SCOPE)])[0] == 200
    assert kit.agent["consent"]["source"] == "setting"


def test_without_a_consent_gate_in_front_a_gate_asks_as_before(kit, hosted):
    hosted.presence = {"verified": True}
    hosted.then = {"user_id": "u2"}
    outer = kit.aa.require_presence() if isinstance(kit, FlaskKit) else di.require_presence()
    assert kit.run([outer, kit.scope_gate(SCOPE)])[0] == 200
    assert not any("consent_first" in v for v in hosted.verifies)
    assert "caller_class" not in kit.agent


def test_another_token_behind_takes_nothing_over(kit, hosted):
    hosted.then = {"consent": {"granted": False, "source": "late"}}

    def swap(view):
        def swapped(*args, **kwargs):
            from flask import request as flask_request
            environ = args[0].META if args else flask_request.environ
            environ["HTTP_AUTHORIZATION"] = "Bearer ag_at_y"
            return view(*args, **kwargs)
        return swapped

    assert kit.run([kit.gate(), swap, kit.scope_gate(SCOPE)])[0] == 200
    assert [v.get("consent_first") for v in hosted.verifies] == [True, None]
    assert "caller_class" not in kit.agent and kit.agent["consent"]["source"] == "late"


@pytest.mark.parametrize("then,status,error", ENDED)
def test_fastapi_a_gate_behind_ends_the_call_before_a_scope_answer(fast, hosted, then, status, error):
    from fastapi import HTTPException

    hosted.then = then
    said = []
    inner = require_scope(SCOPE)

    def listening(request: Request, credentials=Depends(auth_mod.security)):
        try:
            return inner(credentials, request)
        except HTTPException as exc:
            said.append(exc.detail)
            raise

    assert fast(caller_consent(scope_group="g"), listening) == status
    assert said[0]["error"] == error and "granted_scopes" not in said[0]
    assert [v.get("consent_first") for v in hosted.verifies] == [True, True]


def test_fastapi_a_gate_behind_keeps_the_group_decision(fast, hosted):
    hosted.ledger_for = {"g": {"granted": True, "source": "group"}}
    seen = []

    def read(ctx=Depends(require_scope(SCOPE))):
        seen.append((ctx["consent"]["source"], ctx["audit_row_id"]))

    assert fast(caller_consent(scope_group="g"), read) == 200
    assert seen == [("group", "row-2")]
    hosted.then = {"consent": None}
    assert fast(caller_consent(scope_group="g"), read) == 200
    assert seen[1][0] == "group"


def test_fastapi_a_gate_in_front_or_alone_asks_as_before(fast, hosted):
    assert fast(require_scope(SCOPE), caller_consent()) == 200
    assert [v.get("consent_first") for v in hosted.verifies] == [None, True]


def test_a_failed_report_leaves_the_answer_and_is_logged(kit, hosted, caplog):
    hosted.outcome_status = 500
    status, body = kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)])
    assert status == 200 and json.loads(body) == {"ok": True}
    assert "outcome report failed" in caplog.text


def test_a_redirect_is_no_receipt_for_a_report(kit, hosted, caplog):
    hosted.outcome_status = 302
    assert kit.run([kit.gate(required_scope=SCOPE, report_outcome=True)])[0] == 200
    assert "302" in caplog.text or "refused" in caplog.text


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
    # The README documents this shape: an app's own code may meet it there.
    assert seen == {"auth_type": "agent", "verified": False, "user": None, "connection": None, "scopes": ()}
    assert seen["verified"] is False  # process_view tests identity; 0 == False
    assert len(hosted.verifies) == 1
    assert dj.agent["user"] and dj.agent["app_user_id"] and dj.agent["scopes"] == [SCOPE]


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


GROUP_CASES = [
    # inline verdict, the group's own answer -> status, groups asked
    (True, {"granted": True, "source": "setting"}, 200, ["g"]),
    (True, {"granted": False, "source": "setting"}, 403, ["g"]),
    (False, {"granted": True, "source": "setting"}, 403, []),
    (None, {"granted": True, "source": "setting"}, 200, ["g"]),
    (None, {"granted": False, "source": "setting"}, 403, ["g"]),
]


def _set_inline(hosted, inline):
    hosted.consent = None if inline is None else {"granted": inline, "source": "setting"}


@pytest.mark.parametrize("inline,group,status,asked", GROUP_CASES)
def test_a_named_group_is_asked_for(kit, hosted, inline, group, status, asked):
    _set_inline(hosted, inline)
    hosted.ledger_for = {"g": group}
    assert kit.run([kit.gate(required_scope=SCOPE, scope_group="g")])[0] == status
    assert [c["scope_group"] for c in hosted.checks] == asked
    assert all((c["app_user_id"], c["caller_class"]) == ("u1", "external_agent") for c in hosted.checks)
    if status == 200:
        assert kit.seen["consent"] == group


@pytest.mark.parametrize("inline,group,status,asked", GROUP_CASES)
def test_fastapi_a_named_group_is_asked_for(fast, hosted, inline, group, status, asked):
    _set_inline(hosted, inline)
    hosted.ledger_for = {"g": group}
    assert fast(caller_consent(required_scope=SCOPE, scope_group="g")) == status
    assert [c["scope_group"] for c in hosted.checks] == asked
    assert all((c["app_user_id"], c["caller_class"]) == ("u1", "external_agent") for c in hosted.checks)


def test_a_group_nobody_can_answer_for_is_refused(kit, hosted):
    hosted.ledger = RuntimeError("down")
    assert kit.run([kit.gate(required_scope=SCOPE, scope_group="g")])[0] == 503


def test_fastapi_a_group_nobody_can_answer_for_is_refused(fast, hosted):
    hosted.ledger = RuntimeError("down")
    assert fast(caller_consent(required_scope=SCOPE, scope_group="g")) == 503


NO_VERDICT = [None, [], "yes", True, {}, {"granted": "false"}, {"granted": "true"}, {"granted": 1}, {"granted": None}]


@pytest.mark.parametrize("body", NO_VERDICT)
def test_an_answer_that_is_no_verdict_is_unavailable(kit, hosted, body):
    hosted.ledger_for = {"g": body}
    status, sent = kit.run([kit.gate(required_scope=SCOPE, scope_group="g")])[:2]
    assert (status, json.loads(sent)["error"]) == (503, "consent_unavailable")


@pytest.mark.parametrize("body", NO_VERDICT)
def test_fastapi_an_answer_that_is_no_verdict_is_unavailable(fast, hosted, body):
    hosted.ledger_for = {"g": body}
    assert fast(caller_consent(required_scope=SCOPE, scope_group="g")) == 503


@pytest.mark.parametrize("inline", [True, None])
def test_fastapi_later_readers_see_the_verdict_that_decided(fast, hosted, inline):
    _set_inline(hosted, inline)
    hosted.ledger_for = {"a": {"granted": True, "source": "a"}, "b": {"granted": True, "source": "b"}}
    seen = []

    def read(ctx=Depends(get_agentadmit_user)):
        seen.append(ctx["consent"]["source"])

    def read_scoped(ctx=Depends(require_scope(SCOPE))):
        seen.append(ctx["consent"]["source"])

    gates = [caller_consent(required_scope=SCOPE, scope_group=n) for n in ("a", "b")]
    assert fast(*gates, read, read_scoped) == 200
    assert (seen, len(hosted.verifies)) == (["b", "b"], 1)


def test_fastapi_a_reader_kept_from_before_sees_the_last_verdict(fast, hosted):
    hosted.presence = {"verified": True}
    hosted.ledger_for = {"a": {"granted": True, "source": "a"}, "b": {"granted": True, "source": "b"}}
    seen = []

    def read(
        ctx=Depends(get_agentadmit_user), scoped=Depends(require_scope(SCOPE)), dual=Depends(get_current_user_or_agent),
    ):
        seen.extend([c["consent"]["source"] for c in (ctx, scoped, dual)])
        seen.extend([ctx["audit_row_id"], dual["auth_type"], "auth_type" in ctx])

    first, second = (caller_consent(required_scope=SCOPE, scope_group=n) for n in ("a", "b"))
    assert fast(first, require_presence(), get_current_user_or_agent, require_scope(SCOPE), second, read) == 200
    assert (seen, len(hosted.verifies)) == (["b", "b", "b", "row-1", "agent", False], 1)


@pytest.mark.parametrize("person", ["in_app_ai", "human_session"])
@pytest.mark.parametrize("body", NO_VERDICT + ["denied"])
def test_fastapi_a_caller_without_a_token_needs_a_true_verdict(fast, hosted, person, body):
    hosted.ledger = {"granted": False} if body == "denied" else body
    gate = caller_consent(classify_non_agent=lambda r: person, resolve_data_owner_id=lambda r: "u1", gate_human=True)
    assert fast(gate, headers={}) == (403 if body == "denied" else 503)


async def _async_class(_request):
    return "in_app_ai"


@pytest.mark.filterwarnings("error::pytest.PytestUnraisableExceptionWarning", "error::RuntimeWarning")
@pytest.mark.parametrize("classify", [lambda r: "robot", lambda r: None, _async_class])
def test_fastapi_an_unknown_class_is_a_person_and_logged_once(fast, hosted, caplog, classify):
    gate = caller_consent(classify_non_agent=classify)
    seen = []

    def read(ctx=Depends(gate)):
        seen.append(ctx)

    assert [fast(read, headers={}), fast(read, headers={})] == [200, 200]
    assert seen == [{"auth_type": "user", "caller_class": "human_session"}] * 2
    said = [r.getMessage() for r in caplog.records if "classify_non_agent" in r.getMessage()]
    assert len(said) == 1 and "robot" not in said[0]


def test_fastapi_the_two_classes_log_nothing_and_an_agent_is_never_a_person(fast, hosted, caplog):
    for known in ("human_session", "in_app_ai"):
        assert fast(caller_consent(classify_non_agent=lambda r: known, resolve_data_owner_id=lambda r: "u1"), headers={}) == 200
    assert "classify_non_agent" not in caplog.text
    assert fast(caller_consent(classify_non_agent=lambda r: "external_agent"), headers={}) == 401


def test_without_a_group_the_inline_verdict_costs_no_ledger_call(kit, hosted):
    assert kit.run([kit.gate(required_scope=SCOPE)])[0] == 200
    assert hosted.checks == []


def test_fastapi_two_groups_on_an_inline_grant_each_decide(fast, hosted):
    hosted.ledger_for = {"open": {"granted": True}, "closed": {"granted": False}}
    gates = [caller_consent(required_scope=SCOPE, scope_group=n) for n in ("open", "closed")]
    assert fast(*gates) == 403
    assert (len(hosted.verifies), [c["scope_group"] for c in hosted.checks]) == (1, ["open", "closed"])


@pytest.mark.parametrize("row", [None, "", "row-{}"])
def test_fastapi_a_consent_gate_leaves_another_verified_call_alone(fast, hosted, row):
    hosted.row = row
    hosted.scopes = [SCOPE, "delete:x"]
    assert fast(
        require_scope("delete:x"), caller_consent(required_scope=SCOPE), require_scope("delete:x"), require_scope(SCOPE),
    ) == 200
    assert [v["scope_used"] for v in hosted.verifies] == ["delete:x", SCOPE]


def test_fastapi_a_group_grant_is_not_the_class_wide_answer(fast, hosted):
    hosted.consent = None
    hosted.ledger = {"granted": False, "source": "setting"}  # class-wide
    hosted.ledger_for = {"open": {"granted": True}}
    assert fast(caller_consent(required_scope=SCOPE, scope_group="open"), caller_consent(required_scope=SCOPE)) == 403
    assert [c.get("scope_group") for c in hosted.checks] == ["open", None]


def test_fastapi_the_owner_is_the_hosted_one_whatever_the_user_record_holds(fast, hosted, monkeypatch):
    store = MemoryStorage()
    monkeypatch.setattr(store, "get_user", lambda *a, **k: {"_id": 7, "name": "A"})
    monkeypatch.setattr(mw_mod, "create_storage", lambda _c: store)
    monkeypatch.setattr(auth_mod, "_storage", store)
    assert fast(caller_consent(required_scope=SCOPE, scope_group="g")) == 200
    assert hosted.checks[0]["app_user_id"] == "u1"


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


@pytest.mark.parametrize("body", NO_VERDICT)
def test_check_consent_gives_only_a_verdict(fast, hosted, body):
    fast()  # loads the config
    hosted.ledger = body
    with pytest.raises(RuntimeError, match="no verdict"):
        consent_mod.check_consent("u1", "in_app_ai")


def test_fastapi_an_apps_own_consent_first_gate_serves_later_dependencies(fast, hosted):
    def own(request: Request, credentials=Depends(auth_mod.security)):
        get_agentadmit_user(credentials, request=request, scope_used=SCOPE, consent_first=True)

    assert fast(own, require_scope(SCOPE), get_agentadmit_user) == 200
    assert len(hosted.verifies) == 1


@pytest.mark.parametrize("own, digest, managed, verifies", [
    ("\U0001F600" * 150, None, "\U0001F600" * 150, 1), ("", None, None, 1), ("Pay A", "", "Pay A", 1),
    ("Pay A", None, "Pay B", 2), ("Pay A", "sha256:other", "Pay A", 2),
])
def test_fastapi_an_apps_own_gate_shares_the_call_it_words_the_same(fast, hosted, own, digest, managed, verifies):
    async def gate(request: Request, credentials=Depends(auth_mod.security)):
        sent = auth_mod.request_digest_for(await request.body()) if digest is None else digest
        get_agentadmit_user(credentials, request=request, scope_used=SCOPE, consent_first=True,
                            request_digest=sent, action_summary=own)

    assert fast(gate, require_scope(SCOPE, action_summary=lambda body, request: managed)) == 200
    assert len(hosted.verifies) == verifies


def test_a_digest_is_cut_before_the_call_is_looked_up(fast, hosted):
    from types import SimpleNamespace
    from fastapi.security import HTTPAuthorizationCredentials

    fast()  # loads the config
    hosted.verifies.clear()
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials="ag_at_x")
    request = SimpleNamespace(state=SimpleNamespace(), headers={}, url=SimpleNamespace(path="/x"), method="POST")
    for digest in ("d" * 128 + "a", "d" * 128 + "b", "d" * 127 + "x"):
        get_agentadmit_user(creds, request=request, scope_used=SCOPE, request_digest=digest)
    assert [v["request_digest"] for v in hosted.verifies] == ["d" * 128, "d" * 127 + "x"]


def test_fastapi_a_reader_of_another_call_keeps_its_own_verdict(fast, hosted):
    hosted.scopes = [SCOPE, "delete:x"]
    hosted.ledger_for = {"g": {"granted": True, "source": "g"}}
    seen = []

    def read(dual=Depends(get_current_user_or_agent)):
        seen.append((dual["audit_row_id"], dual["consent"]["source"]))

    assert fast(
        require_scope("delete:x"), caller_consent(required_scope=SCOPE), get_current_user_or_agent,
        caller_consent(required_scope=SCOPE, scope_group="g"), read,
    ) == 200
    assert seen == [("row-1", "setting")]
