# Contributing

Thank you for helping.

## Reporting a bug or asking for a feature

Open an issue at <https://github.com/caplogue/cap-security/issues> (in English
or Japanese). Say what you did, what you expected and what happened, and the
component and version (the web vault shows it under Security, in the list of
devices). Issues stay public and searchable, with our replies.
Vulnerabilities are the exception: see [SECURITY.md](SECURITY.md).

## Before you start

- Security issues: do **not** open an issue or pull request. Follow
  [SECURITY.md](SECURITY.md).
- Larger changes (new features, changes to the crypto or the wire format):
  open an issue first so we can agree on the design.

## The Contributor License Agreement

Every contribution is accepted under the [CLA](CLA.md). You keep the
copyright in your work; the CLA gives the project the rights it needs to
ship it, including under other licenses (for example, in app stores whose
terms do not fit the GPL).

To agree, add this line to the description of your first pull request:

> I have read the CAP SECURITY Contributor License Agreement (CLA.md) and agree to it.

If you contribute on behalf of your employer, make sure you are allowed to
agree for them.

## Pull requests

- Keep one change per pull request.
- Run `npm run typecheck` and `npm test` and make sure both pass.
- Add tests for behaviour you add or fix.
- Do not log, send or store secrets, plaintext vault data or master
  passwords anywhere — including in tests' fixtures and error messages.
- Sign off commits with your real name or a stable handle.
