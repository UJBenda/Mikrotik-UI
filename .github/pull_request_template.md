## What and why

<!-- What does this change and which problem does it solve? Link the issue if there is one. -->

## How it was tested

<!-- Tests, a lab with real devices (models, RouterOS version), screenshots for UI changes. -->

## Checklist

- [ ] `python3 -m pytest` passes
- [ ] Schema changes are a migration (`.up.sql` + `.down.sql`) with row-level security for tenant data
- [ ] New interface texts use `__()` and have an English translation (`python3 tools/i18n.py check en`)
- [ ] State-changing actions write to `audit_log`
