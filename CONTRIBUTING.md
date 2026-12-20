# Contributing

Thanks for wanting to help! MikroTik Controller is young, so feedback from real networks is just as
valuable as code.

## Ways to help

- **Report bugs and ideas** – use the [issue templates](https://github.com/UJBenda/Mikrotik-UI/issues/new/choose).
  For bugs, include the RouterOS version, the device model and the output of `sudo mtc-admin doctor`.
- **Translate** – a language is one JSON file in `src/mtcontroller/i18n/`; see [docs/TRANSLATING.md](docs/TRANSLATING.md).
- **Code and docs** – pull requests are welcome. For bigger changes please open an issue first so we
  can agree on the direction.

## Development setup

Everything comes from Debian 13 packages – no virtualenv or Docker needed.

```sh
sudo apt install python3-starlette python3-uvicorn python3-psycopg python3-pydantic \
                 python3-cryptography python3-pytest postgresql ieee-data nodejs
git clone https://github.com/UJBenda/Mikrotik-UI.git && cd Mikrotik-UI

python3 -m pytest                  # unit and end-to-end tests (DB tests are skipped without PostgreSQL)
sudo -u postgres tests/db/run.sh   # schema checks: row-level security, audit, tokens
node tests/ui/uitest.js src/mtcontroller/web/static/app.js \
     src/mtcontroller/web/static/index.html tests/ui/api-fixture.json
python3 tools/i18n.py check en     # every interface text has an English translation
python3 -m pyflakes src tools tests   # no unused imports or names (python3-pyflakes)
sh packaging/build-deb.sh          # builds dist/mtcontroller_<version>_all.deb
```

A restyle appended to `style.css` as a layer of overrides is folded back with `python3 tools/cssmerge.py style.css
out.css`: it drops declarations a later rule overrides anyway and merges duplicate selectors where the cascade
provably stays the same.

README screenshots are generated from the same test data: `python3 tools/screenshots.py` (needs Playwright
for Python and Chrome/Chromium – development only). Packages are not committed: CI publishes every build
of `main` as the pre-release `edge` and every `v*` tag as a release; user-visible changes go into
[CHANGELOG.md](CHANGELOG.md).

## Ground rules

These keep the controller safe to run against production networks:

- **Dependencies only from Debian 13** (Starlette, uvicorn, psycopg, pydantic, cryptography).
  The frontend is vanilla JavaScript without a build step.
- **Database schema changes only via migrations** – `src/mtcontroller/sql/NNNN_*.up.sql` + `.down.sql`.
- **Every table with tenant data** has `tenant_id`, `ENABLE` + `FORCE ROW LEVEL SECURITY`, a policy
  using `mtc_current_tenant()` / `mtc_is_operator()`, and a check in `tests/db/checks.sql`.
  Access tenant data only through `db.tenant_scope()`.
- **RouterOS scripts** go through `routeros.q()`, are pure ASCII, wrapped in `{ }`, and everything the
  controller creates is named or commented `mtc`. Add new scripts to `tests/test_routeros.py`.
- **Secrets are never stored or logged in plaintext** – use `security.SecretBox`.
- **Every state-changing action writes to `audit_log`.**
- **Interface texts** go through `__("…")` in JavaScript. Czech is the source language and the key;
  after adding texts run `python3 tools/i18n.py template && python3 tools/i18n.py sync en` and fill
  in the English text in `src/mtcontroller/i18n/en.json`.
- **Code comments, docstrings and documentation are in English.** Documentation lives in `docs/`; the
  Czech versions are in `docs/cs/` and are updated together with the English ones. Older modules still
  carry Czech comments – they are being translated module by module.

## Pull requests

- Keep a pull request focused on one thing and describe *why*, not only *what*.
- Make sure the tests above pass – CI runs them on Debian 13 for every pull request.
- By contributing you agree that your contribution is licensed under the [AGPL-3.0](LICENSE).

## Code of conduct

Be kind and constructive. We follow the spirit of the
[Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/):
harassment and personal attacks are not tolerated.
