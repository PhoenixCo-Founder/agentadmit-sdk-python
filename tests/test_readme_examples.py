"""The first examples of the README, run as printed."""

import re
import types
from pathlib import Path

import pytest
from django.test import RequestFactory
from django.urls import path
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentadmit.integrations import django_integration as di
from tests.test_consent_gate_frameworks import AGENT, config_path, hosted  # noqa: F401  (fixtures)

README = (Path(__file__).parent.parent / "README.md").read_text()


def block(heading: str) -> str:
    """The first Python block under a heading."""
    part = README.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    return re.search(r"```python\n(.*?)```", part, re.S).group(1)


def own_code(signed_in):
    return {
        "__name__": __name__,
        "your_signed_in_user_id": lambda request: signed_in,
        "your_auth_dependency": lambda: None,
        "your_token_verifier": lambda token: None,
        "get_orders_for": lambda owner: [owner],
        "orders_for": lambda owner: [owner],
        "create_order_for": lambda owner, order: {"owner": owner, **order},
    }


@pytest.fixture(params=["fastapi", "flask", "django"])
def app(request, hosted, config_path, monkeypatch):  # noqa: F811
    hosted.scopes = ["read:orders", "create:orders"]
    monkeypatch.chdir(Path(config_path).parent)

    def build(signed_in=None):
        names = own_code(signed_in)
        if request.param == "django":
            monkeypatch.setattr(di, "_config", None)
            exec(block("Django Integration").split("# views.py", 1)[1], names)
            di._init()
            urls = types.ModuleType("readme_urls")
            urls.urlpatterns = [path("api/orders", names["OrdersView"].as_view())]
            view = urls.urlpatterns[0].callback

            def call(method, headers):
                rq = RequestFactory().generic(
                    method, "/api/orders", data='{"item": "x"}' if method == "POST" else "",
                    content_type="application/json", headers=headers,
                )
                rq.urlconf = urls
                response = di.AgentAdmitMiddleware(view)(rq)
                response.close()
                return response.status_code, response.content.decode()
            return call
        if request.param == "flask":
            exec(block("Flask Integration"), names)
            client = names["app"].test_client()

            def call(method, headers):
                r = client.open("/api/orders", method=method, headers=headers, json={"item": "x"} if method == "POST" else None)
                body = r.get_data(as_text=True)
                r.close()
                return r.status_code, body
            return call
        exec(block("Quick Start"), names)
        assert isinstance(names["app"], FastAPI)
        client = TestClient(names["app"])

        def call(method, headers):
            r = client.request(method, "/api/orders", headers=headers, json={"item": "x"} if method == "POST" else None)
            return r.status_code, r.text
        return call

    return build


def test_an_agent_reads_and_writes_as_the_user_in_its_token(app, hosted):  # noqa: F811
    call = app()
    status, body = call("GET", AGENT)
    assert (status, "u1" in body) == (200, True)
    assert hosted.outcomes == []
    status, body = call("POST", AGENT)
    assert (status, "u1" in body) == (201, True)
    assert [v["scope_used"] for v in hosted.verifies] == ["read:orders", "create:orders"]
    assert hosted.outcomes == [("row-2", "executed", "2xx")]


def test_external_agents_switched_off_are_refused(app, hosted):  # noqa: F811
    hosted.consent = {"caller_class": "external_agent", "granted": False, "source": "user"}
    assert app()("GET", AGENT)[0] == 403


def test_a_person_goes_by_the_apps_own_sign_in(app, hosted):  # noqa: F811
    assert app()("GET", {})[0] == 401
    status, body = app(signed_in="p1")("GET", {})
    assert (status, "p1" in body) == (200, True)
    assert hosted.verifies == []
