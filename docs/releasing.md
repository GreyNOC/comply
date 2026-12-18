# Release process

Comply follows [Semantic Versioning](https://semver.org/) (`MAJOR.MINOR.PATCH`). While pre-1.0, minor releases may add features and security hardening; patch releases are fixes. Every release is built from a clean, tested commit, tagged, and published on GitHub with verifiable artifacts, checksums, an SBOM, and owl brand assets.

## 1. Prepare the version

1. Ensure `main` is green on CI and all local QA gates pass.
2. Update the version in every location:

   | File | Field |
   | --- | --- |
   | `pyproject.toml` | `[project] version` |
   | `comply/__init__.py` | `__version__` |
   | `comply/sdk.py` | `User-Agent` (`comply-sdk/<version>`) |
   | `comply/server/static/js/pages/login.js` | login footer version |
   | `comply/server/static/js/pages/settings.js` | fallback system version |
   | `comply/server/static/js/app.js` | sidebar mode version label |
   | `tests/test_cli.py` | `test_version` expectation |
   | `docs/api-reference.md` | `/healthz` and `/readyz` examples |
   | `README.md` | test counts and release references |
   | `CHANGELOG.md` | new version section with date |

3. Update `CHANGELOG.md` with **Added**, **Changed**, **Security**, **Fixed**, and **Verification** notes. Link the new version at the bottom.
4. Update `docs/openapi.yaml` if agent API contracts changed.
5. Regenerate `docs/screenshots/` if the console changed (including the owl brand mark). See [Branding](branding.md).

## 2. Run the QA gates

```bash
make lint                 # pyflakes, compileall, Node ES-module syntax checks
python3 -m pytest         # full automated suite (all must pass)
```

Additional release QA for user-visible or security-relevant changes:

- **Browser E2E** on desktop and mobile widths: login, overview, agents CRUD/lifecycle, policies + simulator, approvals approve/deny, audit verify/export, roles, settings, developers, lockdown, and error/empty states. Confirm zero console errors and zero failed/5xx requests.
- **Security checks**: headers/CSP, CSRF, cookie flags, login throttling, path traversal, oversized payloads, and stored-XSS escaping.
- **Resilience checks**: concurrent approval consumption (single use), parallel authorization writes with an intact audit chain, and restart persistence.
- **Backup/restore round trip**: create a demo backup, restore into a fresh directory, run `comply doctor`.
- **SDK checks**: sync and async guarded tools, approvals, delegation, fail-closed behavior, examples.
- **Scans**: `gitleaks detect --source . --redact`, Semgrep Python rules, docs link checks, and dependency audit (`pip-audit`).
- **OpenAPI**: validate `docs/openapi.yaml` parses as YAML and paths match `docs/api-reference.md`.

## 3. Build and validate artifacts

Use an isolated build environment:

```bash
python3 -m venv .release-venv
.release-venv/bin/pip install --upgrade pip build twine pip-audit cyclonedx-bom
rm -rf release && mkdir release

.release-venv/bin/python -m build --outdir release
.release-venv/bin/twine check release/*
```

Verify the wheel from a clean environment outside the repository:

```bash
python3 -m venv /tmp/comply-wheel-smoke
/tmp/comply-wheel-smoke/bin/pip install release/comply_iam-<version>-py3-none-any.whl
/tmp/comply-wheel-smoke/bin/comply --version
# start the server from an empty directory and confirm /readyz, static owl icons, and manifest load
```

Verify the source distribution includes tests, docs, examples, and assets:

```bash
tar -tzf release/comply_iam-<version>.tar.gz | grep -E 'assets/|docs/openapi.yaml|tests/test_control_plane_api.py'
mkdir /tmp/comply-sdist && tar -xzf release/comply_iam-<version>.tar.gz -C /tmp/comply-sdist
cd /tmp/comply-sdist/comply_iam-<version>
/tmp/comply-wheel-smoke/bin/pip install pytest
/tmp/comply-wheel-smoke/bin/python -m pytest
```

Audit dependencies (exclude the local `comply-iam` project itself if auditing a `pip freeze` list):

```bash
/tmp/comply-wheel-smoke/bin/pip freeze | grep -v '^comply-iam' > /tmp/comply-deps.txt
.release-venv/bin/pip-audit -r /tmp/comply-deps.txt --strict
```

Generate an SBOM from the clean installed environment:

```bash
/tmp/comply-wheel-smoke/bin/cyclonedx-py environment -o release/comply_iam-<version>.cdx.json
```

## 4. Prepare release assets

Copy the owl mark files (see [Branding](branding.md)) and compute checksums:

```bash
cp assets/comply-icon.svg            release/comply-icon.svg
cp assets/comply-icon-512.png        release/comply-icon-512.png
cp assets/comply-icon-1024.png       release/comply-icon-1024.png
cp assets/comply-icon.ico            release/comply-icon.ico
cp assets/social-preview.png         release/comply-social-preview.png

cd release
sha256sum comply_iam-<version>-py3-none-any.whl \
          comply_iam-<version>.tar.gz \
          comply_iam-<version>.cdx.json \
          comply-icon.svg comply-icon-512.png comply-icon-1024.png comply-icon.ico \
          comply-social-preview.png > SHA256SUMS.txt
```

Write release notes in a temporary file (not committed unless you add it to `CHANGELOG.md`). Include:

- Owl icon header and social preview image using the immutable tag URL:
  `https://raw.githubusercontent.com/GreyNOC/comply/v<version>/assets/...`
- Highlights and any breaking changes / upgrade notes.
- Verification summary (tests, CI, browser QA, scans, packaging, container).
- Asset table with SHA-256 values matching `SHA256SUMS.txt`.
- Link to `CHANGELOG.md` and any relevant docs.
- Known limitations and support window.

## 5. Commit, tag, and publish

```bash
git add -A
git commit -m "Release v<version>"
git push origin main
gh run watch   # wait for CI (tests 3.11–3.13 + package) to pass
```

Create an annotated tag and release:

```bash
git tag -a v<version> -m "Comply v<version>"
git push origin v<version>

gh release create v<version> \
  --title "v<version> — <title>" \
  --notes-file /path/to/RELEASE_NOTES.md \
  --verify-tag --latest \
  release/comply_iam-<version>-py3-none-any.whl \
  release/comply_iam-<version>.tar.gz \
  release/comply_iam-<version>.cdx.json \
  release/comply-icon.svg release/comply-icon-512.png \
  release/comply-icon-1024.png release/comply-icon.ico \
  release/comply-social-preview.png release/SHA256SUMS.txt
```

Do not move a published tag after external adoption. Fix issues in a new patch/minor release. (The `v0.1.0` tag was re-pointed once, before public adoption, to correct the brand mark to the GreyNOC owl.)

## 6. Verify the published release

```bash
mkdir verify && cd verify
gh release download v<version>
sha256sum -c SHA256SUMS.txt
```

Also verify:

- The GitHub release is published, not a draft or prerelease, and marked latest.
- Every asset is attached with the expected size.
- Raw tag URLs used in the release notes return `200` with image content types.
- CI passed on both `main` and the tag commit.
- `comply --version` from the downloaded wheel prints the expected version.
- The console serves the owl favicon/icons and `/readyz` returns ready.

## Rollback and deprecation

- **Bad release:** publish a patch release rather than deleting a widely consumed tag; if the release was just created and not announced, mark it as a pre-release or replace assets only after recording why in the changelog.
- **Deprecation:** note deprecated endpoints or flags in `CHANGELOG.md` and docs; keep backwards compatibility within a minor line where practical.
- **Security fix:** keep the advisory private until a patched release and SBOM are published, then publish a GitHub Security Advisory referencing the fixed version.
