# Contributing to Comply

Thanks for helping improve Comply. The project values small, reviewable changes with tests and updated documentation.

## Development setup

Requirements: Python 3.11+, Node.js (for console syntax checks), and the `dev` optional dependencies.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
python -m pytest
```

Run the console locally with a seeded demo workspace:

```bash
python -m comply serve        # http://localhost:8420
python -m comply demo         # in another terminal
```

## Before opening a pull request

Run the same gates as CI:

```bash
make lint      # pyflakes + compileall + Node ES-module syntax checks
make test      # full pytest suite
```

If you touched the console, verify the affected flows in a real browser at desktop and mobile widths (no console errors, no horizontal overflow). If you touched security, authentication, audit, backups, or releases, follow the checklists in [docs/security.md](docs/security.md) and [docs/releasing.md](docs/releasing.md).

## Guidelines

- **SDK must stay dependency-free** (Python standard library only at import/runtime).
- **Fail closed:** any uncertainty in authorization or control-plane reachability must deny execution, never allow it silently.
- **Server-side validation:** validate every field, cap sizes/lengths, and return structured `ApiError` envelopes (`{error, code}`).
- **Audit everything that matters:** identity, credential, policy, settings, approval, lockdown, and authorization changes must write to the hash-chained audit log inside the same transaction.
- **Canonical context wins:** server-computed authorization facts must never be overridable by client context.
- **Tests for behavior:** add or update tests for new endpoints, policy semantics, CLI commands, and SDK flows. Prefer deterministic tests without external network calls.
- **Docs stay current:** update `README.md`, relevant `docs/*.md`, `CHANGELOG.md` (Unreleased/next version), and `docs/openapi.yaml` when API behavior changes.
- **Branding:** use the real GreyNOC owl assets only — never redraw or recolor the owl, and never replace it with a shield. See [docs/branding.md](docs/branding.md).
- **No secrets in commits:** runtime data, `*.pem`, `*.key`, and `.env` are ignored; keep demo-only credentials clearly labeled.

## Commit and PR style

- Keep commits focused and explain the **why** in the message.
- Describe behavior changes, migration/upgrade impact, and verification performed in the PR description.
- For security fixes, follow [SECURITY.md](SECURITY.md) and avoid public details before a patched release.
- By contributing, you agree that your contributions are licensed under the project's [MIT License](LICENSE).
