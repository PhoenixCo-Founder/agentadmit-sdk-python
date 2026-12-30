# Changelog

Versions before 1.17.0 are listed under the repository's tags and releases.

## 1.17.0 (2026-12)

### Added

- `report_outcome=True` on `caller_consent`: the consent gate can report the outcome of a permitted agent call, per route, off by default.
- **A consent gate for Flask and Django**: `aa.caller_consent(...)` and `django_integration.caller_consent(...)`, with the options of the FastAPI dependency. Until now these two integrations had scope checks only, which serve an agent whose data owner has switched external agents off.
- `action_money` on FastAPI's `require_scope`: amount, currency and payee of a confirm-each-time action (`ActionMoneyOptionError`, `ActionFieldsRejectedError`).
- `app_user_id` on the caller context: the data owner's id as the hosted service knows it.

### Changed

- **Automatic outcome reports: a response status of 500 to 599 is reported as `unknown`** (before: `failed`); 400 to 499 stays `failed`. A server error does not say whether the change was stored. Rows written from this version on differ from earlier ones.
- **`caller_consent` with `scope_group` asks the Consent Ledger for that group** after a verify answer that permits external agents as a whole (one more hosted call, counted like any consent check). Before, a group the user had switched off could be served.
- A scope or presence gate behind the consent gate uses its verify answer when it would ask the same. Django's middleware leaves an agent's call to the gate on the view; until that gate has verified it, `request.agentadmit_user` is a placeholder without user, connection or scopes. Before, the middleware had filled it in by then, and such calls were verified and counted twice. A call that two gates share has one outcome report.
- A scope or presence gate behind `caller_consent` that verifies for itself keeps the consent decision of `caller_consent` on its context (in Flask and Django the `caller_class` too). It asks for consent before the scope; when its own verify answer refuses consent the call ends with 403 `consent_not_granted`, and when it names another user with 401. Before, the call went on.
- A manual outcome report fails when a success answer does not name the stored row and repeat the outcome; the report may have been stored.
- A consent check answer without a true or false `granted` is refused.
- In FastAPI `classify_non_agent` returning a value that is no caller class is still treated as a person, now with one error line that does not print the value. The new Flask and Django gates refuse it with 500.
- The action summary is cut at 200 UTF-16 code units (it was 200 code points) and never splits a surrogate pair.
- For a confirm-each-time route the SDK refuses a request without a bearer token before it reads the body.
- README: every example of a route that serves a user's data uses the consent gate.

### Fixed

- Flask and Django dropped `audit_row_id`, so `report_outcome=True` on their scope gates never sent a report.
- `Authorization: bearer ag_at_...` with a lower-case scheme was treated as a request without an agent in Flask and Django.
- An agent could set the reported scope, endpoint and method through the query string on a route that uses `Depends(get_agentadmit_user)` or `require_presence()` directly.
- `report_outcome` on an error answer whose JSON is no object raised `AttributeError` instead of its own error.
