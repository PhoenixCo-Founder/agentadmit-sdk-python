"""The missing-scope answer an agent relays to its user names no settings screen.

No route changes the scopes of an existing connection: more access takes a new
connection that the user authorizes.
"""

from pathlib import Path

import pytest
from fastapi import HTTPException

import agentadmit.auth as auth_mod


def test_missing_scope_names_a_new_connection():
    with pytest.raises(HTTPException) as err:
        auth_mod._finish_scope_check({"scopes": ["read:orders"]}, "write:orders")
    assert err.value.status_code == 403
    assert err.value.detail == {
        "error": "insufficient_scope",
        "required_scope": "write:orders",
        "granted_scopes": ["read:orders"],
        "message": "This action requires 'write:orders' scope. Adding it takes a new connection that the user authorizes.",
    }


def test_no_answer_sends_the_user_to_agentadmit_settings():
    package = Path(auth_mod.__file__).parent
    for source in package.rglob("*.py"):
        assert "AgentAdmit settings" not in source.read_text(encoding="utf-8"), source
