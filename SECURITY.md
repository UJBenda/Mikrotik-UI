# Security policy

MikroTik Controller manages network devices, so security reports are taken seriously.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report it privately through GitHub:
[**Security → Report a vulnerability**](https://github.com/UJBenda/Mikrotik-UI/security/advisories/new).

Please include:

- what an attacker can do and under which conditions (authenticated user, another tenant,
  a device, the network),
- steps to reproduce or a proof of concept,
- the version (`/opt/mtcontroller/app/VERSION` or `sudo mtc-admin doctor`).

You will get a reply within a few days. Once a fix is released, the advisory is published and you
are credited unless you prefer otherwise.

## Supported versions

The project does not have stable release branches yet – fixes go into the latest version on `main`
and the next package build.

## Scope

Especially interesting: tenant isolation (row-level security), authentication and 2FA, the device
check-in and adoption flow, secrets handling, and anything that could make the controller push an
unintended configuration to devices.
