# Automated DevSecOps Pipeline

## CI/CD security gate

Both GitHub Actions (`.github/workflows/devsecops.yml`) and Jenkins (`Jenkinsfile`)
use Python 3.12, install the development requirements and Semgrep, run the Python unit
tests first, and then run the Bandit, Semgrep, and pip-audit scans. The scan step
calls the existing `evaluate_security_gate()` policy; critical and high findings
or a failed required scanner block the pipeline, while low and medium findings
follow the existing policy and do not block it.

The runner writes separate scanner reports to `reports/bandit-report.json`,
`reports/semgrep-report.json`, and `reports/dependency-report.json`, plus
`reports/security-gate-report.json`. GitHub Actions uploads these as a workflow
artifact, and Jenkins archives them even when a pipeline stage fails.
Both pipelines first remove prior-run report files so failed or skipped scans
cannot leave stale reports in the artifact. The GitHub upload step uses
`if: always()`; Jenkins archives reports in its `post { always { ... } }` block.
If unit tests pass but the source-security gate blocks, both pipelines still run
the container scan to collect its report; the failed source gate remains a
pipeline failure. If unit tests fail, security scans are skipped.

The workflow order is tests, the Bandit/Semgrep/pip-audit gate, then Docker
image build and Trivy scan. There is currently no deployment or image-push
stage; images are only built and scanned locally by the CI runner. Both CI
systems invoke the same Python gate functions, so they share the critical/high
blocking policy.

The workflows do not currently require GitHub Secrets or Jenkins credentials:
they scan local source and a locally built image. The application reads
`SECRET_KEY`, `JWT_SECRET_KEY`, and `DATABASE_URL` from its runtime environment;
the CI jobs do not launch the application. `app/config.py` loads the root `.env`
before reading settings. With `APP_ENV=production`, application startup rejects
missing, placeholder, short, or identical signing keys and the default SQLite
database URL. Set distinct signing keys of at least 32 characters and an
explicit `DATABASE_URL` through the deployment environment or secret manager.
If a future CI step needs credentials,
store them in GitHub Actions Secrets or Jenkins Credentials and expose them only
to that step as environment variables—never print them or pass them as Docker
build arguments. Local `.env` files are ignored by Git; `.env.example` is the
placeholder-only template. Copy it for local development and replace its
placeholder values; never copy those values into production.

## Run locally

Use Python 3.12 and run these commands from the project root.

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r app\requirements-dev.txt semgrep
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m scripts.run_security_gate
```

### Linux or macOS shell

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r app/requirements-dev.txt semgrep
.venv/bin/python -m pytest
.venv/bin/python -m scripts.run_security_gate
```

The security-gate command returns exit code `0` when the pipeline is allowed and
nonzero when the gate blocks it. pip-audit does not provide finding severity in
its JSON output, so those findings retain the existing gate's `unknown` severity
classification rather than introducing a second severity policy.

## Docker image scan with Trivy

Install Docker Engine (or Docker Desktop on Windows) and Trivy before running an
image scan. Follow the [official Trivy installation instructions](https://trivy.dev/latest/getting-started/installation/)
and verify the CLI is available with `trivy --version`. Jenkins agents must have
both `docker` and `trivy` on `PATH` and permission to access the Docker daemon.
GitHub Actions installs Trivy in the workflow.

From the project root, run the shared local/CI command:

```sh
python -m scripts.run_trivy_scan
```

The command builds the root `Dockerfile` as
`automated-devsecops:trivy-scan`, scans the image's OS and application
dependencies, and writes Trivy's JSON report to `reports/trivy-report.json`.
Use `--image-tag <tag>` to select a different local image tag. The scan does not
filter vulnerability severities; the existing `evaluate_security_gate()`
function blocks CRITICAL and HIGH findings and scanner or report failures.
MEDIUM and LOW counts are displayed in the console summary.

The workflow runs this container scan after the Python tests and existing
security gate, then includes the Trivy report in the existing CI report
artifacts. `.dockerignore` excludes environment files, reports, and local
development files from the build context; runtime secrets must be provided
through deployment environment configuration, not Docker build arguments or
image files.

The container installs only `app/requirements.txt` (runtime dependencies).
Tests, Bandit, and pip-audit are installed separately through
`app/requirements-dev.txt`. The image removes pip and packaging tools after
installation so their bundled dependencies are not shipped in the runtime image.

## Trivy remediation record

The supplied 2026-12-22 Debian 13.8 report had 53 HIGH records with no
`FixedVersion` reported by Trivy:

| Package(s) | Installed version(s) | CVE ID(s) | Severity | Fixed version |
| --- | --- | --- | --- | --- |
| `bsdutils`, `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `mount`, `util-linux` | `2.41.5-0+deb13u1` | `CVE-2026-76642`, `CVE-2026-78408`, `CVE-2026-78409`, `CVE-2026-78410` | HIGH | Not reported |
| `login` | `1:4.16.0-2+really2.41.5-0+deb13u1` | Same four util-linux CVEs above | HIGH | Not reported |
| `dpkg` | `1.22.22` | `CVE-2026-91094` | HIGH | Not reported |
| `libacl1` | `2.3.2-2+b1` | `CVE-2026-54369` | HIGH | Not reported |
| `libc-bin`, `libc6` | `2.41-12+deb13u6` | `CVE-2026-146838` | HIGH | Not reported |
| `libncursesw6`, `libtinfo6`, `ncurses-base`, `ncurses-bin` | `6.5+20250216-2` | `CVE-2025-69720` | HIGH | Not reported |
| `libsqlite3-0` | `3.46.1-7+deb13u2` | `CVE-2026-119373`, `CVE-2026-119374`, `CVE-2026-119379`, `CVE-2026-119586`, `CVE-2026-154739`, `CVE-2026-154740` | HIGH | Not reported |
| `libsystemd0`, `libudev1` | `257.13-1~deb13u1` | `CVE-2026-16742` | HIGH | Not reported |
| `perl-base` | `5.40.1-6+deb13u1` | `CVE-2026-9538` | HIGH | Not reported |

The original report also had 19 UNKNOWN records with no fixed version:
`liblzma5` 5.8.1-1+deb13u2 (`TEMP-0000000-071C74`,
`TEMP-0000000-6EAC3E`, `TEMP-0000000-BA0480`); `libseccomp2` 2.6.0-2
(`TEMP-0000000-402D17`, `TEMP-0000000-414660`, `TEMP-0000000-43231F`,
`TEMP-0000000-AE2C66`, `TEMP-0000000-ED49F3`, `TEMP-0000000-F88C7E`,
`TEMP-0000000-FCA4C0`); and `libsqlite3-0` 3.46.1-7+deb13u2
(`CVE-2026-156327` through `CVE-2026-156335`).

No ignore rules were added. The image now uses the maintained official Python
3.12 Alpine 3.23 base, contains runtime dependencies only, and upgrades its
base packages during a fresh build. The report's fixable Python findings were
addressed with certifi 2026.10.18, msgpack 1.2.3, setuptools 84.1.0,
urllib3 2.8.0, wheel 0.46.2, and jaraco.context 6.1.0 in the development
requirements; pip 26.2.0 is used for installation and removed from the runtime
image. The final Trivy report at `reports/trivy-report.json` contains zero
findings, so none of the original no-fixed-version findings remain in the
rebuilt image.