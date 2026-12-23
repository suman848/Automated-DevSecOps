# Automated DevSecOps

## Project overview

Automated DevSecOps is a Python 3.12 Flask application with a dashboard and REST
API for recording security scans and findings, using JWT authentication and
role-based access. Its CI workflow runs unit tests, source dependency/security
scanners, and a Docker image vulnerability scan. A shared security-gate policy
determines whether the pipeline may continue.

The API can execute the existing Bandit, Semgrep, and pip-audit scanners
against the local application project and persist their findings. It does not
clone or execute scans against submitted repository URLs. The CI/local scanner
scripts remain separate from the API.

## Features

- Account registration, login, and JWT-protected profile access.
- A responsive dashboard for scan summaries, findings, available scanner
  reports, and authorized scan execution.
- `admin`, `analyst`, and `viewer` roles. Public registration creates viewers;
  admins and analysts can create and manage scans and findings.
- A confirmed local Flask CLI command for promoting an existing active user to
  `admin` or `analyst`.
- Scan records, scan status updates, findings, and dashboard summary APIs.
- Bandit, Semgrep, and pip-audit source/dependency scans.
- Docker image builds and Trivy vulnerability scans.
- A security gate that blocks critical/high findings and scanner or report
  failures.
- JSON scan reports under `reports/`, with GitHub Actions artifact upload.
- A production configuration check for signing keys and the database URL.

## Architecture and project structure

```text
.
├── .github/workflows/devsecops.yml  # GitHub Actions CI workflow
├── app/
│   ├── __init__.py                  # Flask application factory and routes
│   ├── config.py                    # Environment-based configuration
│   ├── extensions.py                # SQLAlchemy, migrations, JWT, CORS
│   ├── models.py                    # User, scan, finding, audit-log models
│   ├── routes/
│   │   ├── auth.py                  # Registration, login, profile
│   │   ├── dashboard.py             # Dashboard JSON endpoints
│   │   ├── pages.py                 # Login and dashboard pages
│   │   └── scans.py                 # Scan and finding record endpoints
│   ├── services/security_service.py # Scanner integration and gate policy
│   ├── static/                      # Dashboard and login styles/scripts
│   ├── templates/                   # Login and dashboard pages
│   ├── requirements.txt             # Runtime dependencies
│   └── requirements-dev.txt         # Test and development scanner packages
├── scripts/
│   ├── run_security_gate.py         # Bandit, Semgrep, pip-audit and gate
│   └── run_trivy_scan.py            # Docker build, Trivy scan and gate
├── tests/                           # pytest suite
├── reports/                         # Generated JSON security reports
├── Dockerfile                       # Root application image definition
└── README.md
```

The dashboard uses the existing JWT-protected scan and finding APIs. It reads
scanner JSON reports from `reports/` when those files are present in the Flask
runtime; missing reports are shown as unavailable. Jenkins build status and
stage execution status remain unavailable unless a live Jenkins integration is
configured. Other empty files/directories include `docker-compose.yml`,
`database/init.sql`, `docker/Dockerfile`, and configuration placeholders under
`monitoring/` and `security/`; they are not used by the current CI workflow.

## Technology stack

- Python 3.12 and Flask 3.1.
- Flask-SQLAlchemy and Flask-Migrate for persistence and migration integration.
- Flask-JWT-Extended for JWT authentication and Flask-CORS for CORS support.
- SQLite is the configured local default; the dependencies also include the
  PostgreSQL `psycopg` driver.
- pytest, Bandit, Semgrep, pip-audit, Docker, and Trivy.
- Gunicorn serves the containerized application.

## Prerequisites

- Python 3.12.
- Docker Engine or Docker Desktop with a running Docker daemon for image builds
  and Trivy scans.
- Trivy on `PATH` for local image scans. The GitHub Actions workflow installs
  Trivy itself.
- Network access to install Python packages and retrieve scanner vulnerability
  databases.

## Local setup and installation

Run these commands from the repository root in Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r app\requirements-dev.txt semgrep
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
New-Item -ItemType Directory -Force instance | Out-Null
```

Edit `.env` locally as needed. `.env.example` contains placeholders, not
production credentials. `.env` is ignored by Git and excluded from the Docker
build context. Never commit secrets or put them in Docker build arguments.

Linux/macOS setup:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r app/requirements-dev.txt semgrep
test -f .env || cp .env.example .env
mkdir -p instance
```

## Environment variables

`app/config.py` loads the root `.env` file and reads these settings:

| Variable | Purpose |
| --- | --- |
| `APP_ENV` | Selects the environment; defaults to `development`. |
| `SECRET_KEY` | Flask signing key. |
| `JWT_SECRET_KEY` | JWT signing key; configure a distinct value from `SECRET_KEY`. |
| `DATABASE_URL` | SQLAlchemy database connection string; defaults to the local SQLite database. |

For production, set both signing keys through the deployment environment or a
secret manager. Production startup rejects missing, short, placeholder,
development-default, or identical signing keys, as well as the default SQLite
URL. Use distinct random signing keys of at least 32 characters and an explicit
production database URL. Do not copy placeholder values from `.env.example`
into production.

## Running the Flask application

Start the development server from the repository root:

```powershell
.\.venv\Scripts\python.exe -m flask --app app:create_app run --host 127.0.0.1 --port 5000
```

The health endpoint is `GET http://127.0.0.1:5000/health`. Database-backed
endpoints require an initialized database schema. The models are defined in
`app/models.py`, but this repository does not contain populated SQL
initialization scripts or checked-in migration scripts.

### API endpoints

All endpoints below return JSON. JWT authentication is required except for
health, registration, and login.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Application health check. |
| `POST` | `/api/auth/register` | Register a viewer account. |
| `POST` | `/api/auth/login` | Authenticate and receive a JWT. |
| `GET` | `/api/auth/me` | Return the authenticated user's profile. |
| `GET` | `/api/dashboard/summary` | Return scan totals, finding counts, and recent scans. |
| `GET` | `/api/dashboard/findings` | Return recent findings visible to the user. |
| `GET` | `/api/dashboard/reports` | Return available local scanner reports and explicitly unavailable Jenkins/runtime data. |
| `POST` | `/api/scans/` | Create a pending scan record; admin or analyst only. |
| `POST` | `/api/scans/start` | Execute a supported scan locally and persist its findings; admin or analyst only. |
| `GET` | `/api/scans/` | List scans visible to the user. |
| `GET` | `/api/scans/<scan_id>` | Get a scan and its findings. |
| `POST` | `/api/scans/<scan_id>/findings` | Add a finding; admin or analyst only. |
| `PATCH` | `/api/scans/<scan_id>/status` | Update a scan status; admin or analyst only. |

Admins can see all scans. Analysts and viewers are scoped to their own scans;
viewers cannot create scans, add findings, or change scan status.
Supported execution types are `SAST` (Bandit and Semgrep), `SEMGREP`,
`SCA` (pip-audit), and `FULL` (all three). Scan execution is synchronous;
scanner failures are recorded separately from findings and do not invoke or
change the security-gate policy. Trivy is available as a separate container
scan script and is not an API scan type.

### Bootstrapping an administrator or analyst

Public registration always creates a viewer. To promote an existing active
account locally, run the Flask CLI command from the repository root and
confirm the prompt:

```powershell
.\.venv\Scripts\python.exe -m flask --app app:create_app bootstrap-role --username <username> --role admin
```

Use `--role analyst` to assign the analyst role. The command requires an
explicit username and role, rejects inactive or missing users, and records the
change in the audit log. It does not expose a role-promotion API.

## Running tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

The test suite includes API, CLI, scanner, and application integration tests.

## Running security scans

The source security runner invokes Bandit on the `app/` tree, Semgrep with its
Python ruleset, and pip-audit against `app/requirements.txt`. It writes separate
JSON reports to:

- `reports/bandit-report.json`
- `reports/semgrep-report.json`
- `reports/dependency-report.json`
- `reports/security-gate-report.json`

Run the scanners and evaluate their results with:

```powershell
.\.venv\Scripts\python.exe -m scripts.run_security_gate
```

## Running the security gate

The command above runs all three required source scanners and applies the
existing `evaluate_security_gate()` policy. It exits successfully only when
all required scanners complete and no blocking finding is present. See
[Security gate policy](#security-gate-policy) for the severity behavior.

The container gate is run separately with
[`scripts/run_trivy_scan.py`](scripts/run_trivy_scan.py); it builds the image,
scans it, and applies the same policy.

## Building the Docker image

Build the root `Dockerfile` from the repository root:

```powershell
docker build -t automated-devsecops:local .
```

The image uses the Python 3.12 Alpine base, exposes port 8000, and starts the
application with Gunicorn. The Dockerfile creates and runs as a non-root `app`
user. Runtime dependencies are installed from `app/requirements.txt`; test and
scanner packages are not installed into the runtime image.

## Running Trivy scans

Install Trivy using the
[official installation instructions](https://trivy.dev/latest/getting-started/installation/)
and confirm it is available with `trivy --version`. Docker must also be running.

From the project root, run:

```powershell
.\.venv\Scripts\python.exe -m scripts.run_trivy_scan
```

This command builds the root Dockerfile with the default tag
`automated-devsecops:trivy-scan`, scans the image's OS and application
dependencies, and writes `reports/trivy-report.json`. A different tag can be
selected with `--image-tag <tag>`. The script requires both the Docker CLI and
Trivy CLI on `PATH`.

## GitHub Actions pipeline

The workflow is `.github/workflows/devsecops.yml`. It runs on pushes, pull
requests, and manual dispatch, uses Python 3.12, and follows this sequence:

1. Clears prior JSON reports.
2. Installs project and scanner dependencies.
3. Runs pytest before security scanning.
4. Runs Bandit, Semgrep, and pip-audit through the source security gate.
5. Sets up Trivy 0.77.0, builds the Docker image, and scans it.
6. Uploads `reports/*.json` as the `security-scan-reports` artifact, including
   when a scan fails.

If tests pass but the source gate blocks, the workflow still attempts the
container scan so its report can be collected; the failed gate still fails the
job. If tests fail, scans are skipped. The workflow does not deploy or push the
image.

## Security gate policy

Both the source and container runners use the existing
`evaluate_security_gate()` function:

| Finding/check result | Gate behavior |
| --- | --- |
| CRITICAL or HIGH finding | Blocks the pipeline. |
| MEDIUM or UNKNOWN finding | Warning; does not by itself block the pipeline. |
| LOW finding | Allowed; does not block the pipeline. |
| Required scanner, Docker build, or report failure | Blocks the pipeline. |

The gate does not suppress findings or add scanner-specific exceptions.
pip-audit findings are classified as `UNKNOWN` because its JSON output does not
provide severity to the current integration.

## Limitations and future enhancements

- The API manages scan records and findings; scan execution is performed by the
  CI/local scripts, not by an API request.
- The HTML templates and static CSS/JavaScript are empty placeholders; no
  browser-based dashboard or login interface is implemented.
- Database models exist, but the repository has no populated `database/init.sql`
  or checked-in migrations. Provision the database schema before using
  database-backed API endpoints.
- `docker-compose.yml` and `docker/Dockerfile` are empty; use the root
  `Dockerfile` and direct Docker commands.
- A `Jenkinsfile` is present, but this README does not claim a verified Jenkins
  run. SonarQube, OWASP ZAP, SBOM generation, Prometheus, Grafana, and deployment
  are not implemented by the current workflow.
