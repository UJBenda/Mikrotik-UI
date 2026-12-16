# Working in this repository

- Talk to the maintainer in Czech. Code comments, docstrings, commit messages and documentation in English;
  identifiers in English.
- Documentation lives in `docs/` (English). `docs/cs/` holds the Czech versions – a change to a document goes into
  both (`docs/architecture.md` and `docs/cs/architecture.md` etc.).
- UI texts in JS always through `__("…")` / `` __`… ${x}` `` (Czech is the source language and the key). Server
  messages shown to users (errors, alerts, findings, change descriptions) stay Czech in the code too – they are
  translation keys. After adding texts run `python3 tools/i18n.py template` and `python3 tools/i18n.py sync <lang>`
  for en, de, pl and es, and fill in the translations in `src/mtcontroller/i18n/<lang>.json`.
- The design is in `docs/architecture.md`; record larger architecture changes there.
- Runtime target: native Debian, systemd, no Docker. RouterOS v7 only (REST API).
- Stack only from Debian apt: Starlette, uvicorn, psycopg, pydantic, cryptography.
  Do not add dependencies that are not in Debian 13.
- The DB schema changes only through migrations `src/mtcontroller/sql/NNNN_*.up.sql` + `.down.sql`.
  SQL parameters `%(x)s`, select inet/cidr as text.
- Every new table with tenant data: a `tenant_id` column, `ENABLE` + `FORCE ROW LEVEL SECURITY`, a policy via
  `mtc_current_tenant()` / `mtc_is_operator()`, a GRANT for `{app_role}`, and a check in `tests/db/checks.sql`.
- Tenant data only through `db.tenant_scope()`; `operator_scope()` only for operator operations and lookups by
  token/key.
- Commit the audit record of a failure (wrong password etc.) before raising the exception – otherwise the rollback
  deletes it.
- RouterOS scripts: only via `routeros.q()`, pure ASCII, wrapped in `{ }`, everything the controller creates has an
  `mtc` name/comment. Add new scripts to the tests in `test_routeros.py`.
- Secrets never in plaintext in the DB or the log: `security.SecretBox` with a context bound to the record.
- Every state-changing action writes `audit_log`.
- Tests: `python3 -m pytest` and `sudo -u postgres tests/db/run.sh`. Default tests go through `tests/pgwire.py`;
  `MTC_TEST_PSYCOPG=1` runs the DB tests through real psycopg (the production path – server-side parameters: no
  `interval %(x)s`, no lone `%`).
