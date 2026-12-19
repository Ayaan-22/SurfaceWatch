# SurfaceWatch

SurfaceWatch is an authorized attack surface monitoring platform that helps organizations track public-facing assets, detect risky configuration changes, identify missing web security controls, monitor certificate health, run deeper website exposure checks, and generate professional security reports.

It is designed for small companies, cybersecurity interns, and portfolio use. Default scans are conservative and passive-first. Explicit aggressive scans broaden coverage for authorized scopes while still avoiding exploitation, brute force, credential attacks, and destructive testing.

## Features

- FastAPI backend with JWT authentication, password hashing, project CRUD, ownership checks, and domain safety validation.
- PostgreSQL schema for users, projects, assets, scans, logs, findings, ports, SSL/TLS, security headers, technologies, changes, reports, notifications, and scheduled monitoring.
- Scanner modules for multi-source discovery with source health, aggressive DNS enrichment, DNS safety validation, root and alternate-port HTTP probing, invalid-certificate recovery, weak-header/CORS/cookie analysis, concurrent safe/aggressive TCP profiles, richer technology fingerprinting, secret/backup/diagnostic exposure checks, risk scoring, and change descriptions.
- Immutable per-scan target manifests preserve complete historical HTTP, TLS, port, header, technology, exposure, finding, and error observations across rescans.
- Honest coverage telemetry distinguishes discovered, processed, failed, skipped, blocked, partial, and completed work; timeouts and source failures are never presented as clean completions.
- Atomic worker claiming and an autonomous scheduler prevent duplicate production execution while revalidating authorization immediately before each scan.
- Next.js dashboard with dark cybersecurity SaaS styling, risk metrics, charts, findings, assets, scans, reports, notifications, and ethical-use messaging.
- Demo seed data so the dashboard looks useful before scanning real authorized assets.
- Docker Compose for PostgreSQL, Redis, the API, a dedicated claiming worker, the autonomous scheduler, the frontend, and persistent generated reports.

## Screenshots

Add screenshots from the local demo dashboard after running the app.

## Architecture

```mermaid
flowchart LR
  User["User"] --> Frontend["Next.js Frontend"]
  Frontend --> API["FastAPI REST API"]
  API --> DB["PostgreSQL"]
  API --> Queue["Database Scan Queue"]
  Scheduler["Scheduler"] --> Queue
  Queue --> Worker["Claiming Worker"]
  Worker --> Scanner["Bounded Scanner Engine"]
  Scanner --> PublicDNS["DNS and CT Sources"]
  Scanner --> PublicWeb["Authorized Public Hosts"]
  API --> Reports["PDF and Excel Reports"]
```

## Quick Start

The fastest local demo uses the backend's default SQLite database. Run these commands from the project root in PowerShell.

### 1. Start The Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
alembic upgrade head
$env:DEMO_ADMIN_PASSWORD = Read-Host "Choose a unique demo password (16+ characters)"
python -m app.bootstrap
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Keep this terminal open. The API will be available at:

- API base URL: `http://localhost:8000/api/v1`
- API docs: `http://127.0.0.1:8000/docs`

### 2. Start The Frontend

Open a second PowerShell terminal and run:

```powershell
cd frontend
npm ci
npm run dev
```

Open the app at `http://localhost:3000`.

The development command uses Webpack to avoid a Turbopack hot-reload crash observed on Windows.

Demo login (created only when you seed the database):

- Email: `demo@surfacewatch.dev`
- Password: the unique password you entered for `DEMO_ADMIN_PASSWORD`

When upgrading an existing database, apply migrations and run the bootstrap with a new `DEMO_ADMIN_PASSWORD`. The migration disables demo accounts created by the old public seed password until that reseed rotates their password.

### 3. Register A New User

Use the app UI at `http://localhost:3000/register`, then log in at `http://localhost:3000/login`.

## Docker Compose Setup

### Development

`.env.example` is the local development template. Docker Compose defaults to `ENVIRONMENT=development` and `DEBUG=true`, and binds the frontend and API to localhost only. If `SECRET_KEY` is blank, development generates a random key when the API starts, so sessions expire when that process restarts. Set a unique `DEMO_ADMIN_PASSWORD` only when seeding demo data.

Use this path when you want PostgreSQL and Redis running in containers. Run from the repository root.

```powershell
Copy-Item .env.example .env
```

Set `POSTGRES_PASSWORD` to a random URL-safe value in `.env`. Development can use the generated signing key. For development seeding, set `DEMO_ADMIN_PASSWORD` to another unique password of at least 16 characters. The seed account password is never stored in the repository.

```powershell
docker compose up --build
```

For development only, seed the demo data from a second terminal:

```powershell
docker compose exec backend python -m app.bootstrap
```

Open:

- Frontend: `http://localhost:3000`
- API docs: `http://localhost:8000/docs`


### Production

Use [.env.production.example](/C:/Users/Home/Desktop/Projects/SurfaceWatch/.env.production.example) as a checklist for host settings. Set `ENVIRONMENT=production`, `DEBUG=false`, an explicit random `SECRET_KEY` of at least 32 characters, a production PostgreSQL `DATABASE_URL`, and `CORS_ORIGINS` to the exact public frontend origin. Set `NEXT_PUBLIC_API_URL` to the API URL reachable by the user's browser and rebuild the frontend when that URL changes. Production rejects blank or placeholder signing keys, SQLite, local or wildcard CORS origins, and internal-target scanning. Secure cookies and HSTS are enabled, and demo seeding is disabled.

Never set `DEMO_ADMIN_PASSWORD` in production. The bootstrap command exits in production. If you configure trusted reverse proxies, list their IP addresses or CIDRs in `TRUSTED_PROXY_IPS`; forwarded client addresses are ignored otherwise. Production services should be exposed through the hosting provider's HTTPS proxy, not the local-only Docker Compose port mappings.

## Render Deployment

Deploy two Docker web services from this repository. The frontend and API can each be on Render Free, but each service may spin down independently after 15 minutes without inbound traffic. The first request after sleep can take about a minute; the browser retries safe API reads for temporary gateway errors. Writes are not retried automatically, to avoid duplicate scans or updates.

Configure Render with the production values described above. Do not copy the development `.env.example` into hosted services. Keep `DEMO_ADMIN_PASSWORD` unset.

### API service

Create a **Web Service** with these settings:

- Runtime: Docker
- Root Directory: `backend`
- Dockerfile Path: `./Dockerfile`
- Health Check Path: `/health/ready`
- Plan: Free, if suitable for your workload

Set these environment variables on the API service:

| Key | Value |
| --- | --- |
| `ENVIRONMENT` | `production` |
| `DEBUG` | `false` |
| `SECRET_KEY` | A unique random value of at least 32 characters |
| `DATABASE_URL` | Your PostgreSQL connection URL using SQLAlchemy's `postgresql+psycopg://` driver |
| `CORS_ORIGINS` | JSON array containing the exact frontend origin, for example `["https://surfacewatch-ui.onrender.com"]` |
| `ALLOW_INTERNAL_TARGETS` | `false` |
| `INLINE_SCAN_RUNNER` | `true` |

The container runs Alembic migrations with bounded connection timeouts and retries before starting Uvicorn. Uvicorn binds to `0.0.0.0:$PORT`; Render supplies `PORT`. `/health/live` checks only that the process responds, while `/health/ready` also checks PostgreSQL and returns 503 if the database is unavailable. Set Render's health check to the readiness path.

### Frontend service

Create a second **Web Service** with:

- Runtime: Docker
- Root Directory: `frontend`
- Dockerfile Path: `./Dockerfile`
- Plan: Free, if suitable for your workload

Set `NEXT_PUBLIC_API_URL` to the API's public URL plus `/api/v1`, such as `https://surfacewatch-api.onrender.com/api/v1`. This value is embedded at frontend build time, so save it before deploying and trigger a rebuild after changing it. The Docker build now fails early if it is missing, instead of producing a site whose browser calls `localhost`.

Use the exact frontend origin in the API's `CORS_ORIGINS` value. Do not include a trailing slash in either URL. You do not need Redis for this setup; interactive scans run inline. Scheduled scans still require the existing scheduler and scan-worker processes. This two-web-service setup does not start them, and Render Free does not provide free background workers, so scheduled scans need separately operated worker processes.

Use PostgreSQL for production. SQLite in a Render web service is stored on an ephemeral filesystem, so its data can disappear on restart, deploy, or spin-down. Render's current Free Postgres offering expires 30 days after creation; check the current Render plan details and arrange an appropriate database before relying on long-term data retention. Generated reports are also stored on the service filesystem and can disappear when the instance restarts.

### Recovery checks

After deploy, open `https://<api-service>.onrender.com/health/live` and `/health/ready`. Both should return HTTP 200 while the database is available. In Render logs, look for `HTTP request completed` with the status and duration, `Readiness check failed` for database outages, and migration retry or final failure messages during startup. A process exit after five migration attempts is deliberate: Render can restart the failed instance, while logs retain the actual migration error instead of leaving the service stuck in startup.

## Render Deployment

Deploy two Docker web services from this repository. The frontend and API can each be on Render Free, but each service may spin down independently after 15 minutes without inbound traffic. The first request after sleep can take about a minute; the browser retries safe API reads for temporary gateway errors. Writes are not retried automatically, to avoid duplicate scans or updates.

### API service

Create a **Web Service** with these settings:

- Runtime: Docker
- Root Directory: `backend`
- Dockerfile Path: `./Dockerfile`
- Health Check Path: `/health/ready`
- Plan: Free, if suitable for your workload

Set these environment variables on the API service:

| Key | Value |
| --- | --- |
| `ENVIRONMENT` | `production` |
| `DEBUG` | `false` |
| `SECRET_KEY` | A unique random value of at least 32 characters |
| `DATABASE_URL` | Your PostgreSQL connection URL using SQLAlchemy's `postgresql+psycopg://` driver |
| `CORS_ORIGINS` | JSON array containing the exact frontend origin, for example `["https://surfacewatch-ui.onrender.com"]` |
| `ALLOW_INTERNAL_TARGETS` | `false` |
| `INLINE_SCAN_RUNNER` | `true` |

The container runs Alembic migrations with bounded connection timeouts and retries before starting Uvicorn. Uvicorn binds to `0.0.0.0:$PORT`; Render supplies `PORT`. `/health/live` checks only that the process responds, while `/health/ready` also checks PostgreSQL and returns 503 if the database is unavailable. Set Render's health check to the readiness path.

### Frontend service

Create a second **Web Service** with:

- Runtime: Docker
- Root Directory: `frontend`
- Dockerfile Path: `./Dockerfile`
- Plan: Free, if suitable for your workload

Set `NEXT_PUBLIC_API_URL` to the API's public URL plus `/api/v1`, such as `https://surfacewatch-api.onrender.com/api/v1`. This value is embedded at frontend build time, so save it before deploying and trigger a rebuild after changing it. The Docker build now fails early if it is missing, instead of producing a site whose browser calls `localhost`.

Use the exact frontend origin in the API's `CORS_ORIGINS` value. Do not include a trailing slash in either URL. You do not need Redis for this setup; interactive scans run inline. Scheduled scans still require the existing scheduler and scan-worker processes. This two-web-service setup does not start them, and Render Free does not provide free background workers, so scheduled scans need separately operated worker processes.

Use PostgreSQL for production. SQLite in a Render web service is stored on an ephemeral filesystem, so its data can disappear on restart, deploy, or spin-down. Render's current Free Postgres offering expires 30 days after creation; check the current Render plan details and arrange an appropriate database before relying on long-term data retention. Generated reports are also stored on the service filesystem and can disappear when the instance restarts.

### Recovery checks

After deploy, open `https://<api-service>.onrender.com/health/live` and `/health/ready`. Both should return HTTP 200 while the database is available. In Render logs, look for `HTTP request completed` with the status and duration, `Readiness check failed` for database outages, and migration retry or final failure messages during startup. A process exit after five migration attempts is deliberate: Render can restart the failed instance, while logs retain the actual migration error instead of leaving the service stuck in startup.

## Render Deployment

Deploy two Docker web services from this repository. The frontend and API can each be on Render Free, but each service may spin down independently after 15 minutes without inbound traffic. The first request after sleep can take about a minute; the browser retries safe API reads for temporary gateway errors. Writes are not retried automatically, to avoid duplicate scans or updates.

### API service

Create a **Web Service** with these settings:

- Runtime: Docker
- Root Directory: `backend`
- Dockerfile Path: `./Dockerfile`
- Health Check Path: `/health/ready`
- Plan: Free, if suitable for your workload

Set these environment variables on the API service:

| Key | Value |
| --- | --- |
| `ENVIRONMENT` | `production` |
| `DEBUG` | `false` |
| `SECRET_KEY` | A unique random value of at least 32 characters |
| `DATABASE_URL` | Your PostgreSQL connection URL using SQLAlchemy's `postgresql+psycopg://` driver |
| `CORS_ORIGINS` | JSON array containing the exact frontend origin, for example `["https://surfacewatch-ui.onrender.com"]` |
| `ALLOW_INTERNAL_TARGETS` | `false` |
| `INLINE_SCAN_RUNNER` | `true` |

The container runs Alembic migrations with bounded connection timeouts and retries before starting Uvicorn. Uvicorn binds to `0.0.0.0:$PORT`; Render supplies `PORT`. `/health/live` checks only that the process responds, while `/health/ready` also checks PostgreSQL and returns 503 if the database is unavailable. Set Render's health check to the readiness path.

### Frontend service

Create a second **Web Service** with:

- Runtime: Docker
- Root Directory: `frontend`
- Dockerfile Path: `./Dockerfile`
- Plan: Free, if suitable for your workload

Set `NEXT_PUBLIC_API_URL` to the API's public URL plus `/api/v1`, such as `https://surfacewatch-api.onrender.com/api/v1`. This value is embedded at frontend build time, so save it before deploying and trigger a rebuild after changing it. The Docker build now fails early if it is missing, instead of producing a site whose browser calls `localhost`.

Use the exact frontend origin in the API's `CORS_ORIGINS` value. Do not include a trailing slash in either URL. You do not need Redis for this setup; interactive scans run inline. Scheduled scans still require the existing scheduler and scan-worker processes. This two-web-service setup does not start them, and Render Free does not provide free background workers, so scheduled scans need separately operated worker processes.

Use PostgreSQL for production. SQLite in a Render web service is stored on an ephemeral filesystem, so its data can disappear on restart, deploy, or spin-down. Render's current Free Postgres offering expires 30 days after creation; check the current Render plan details and arrange an appropriate database before relying on long-term data retention. Generated reports are also stored on the service filesystem and can disappear when the instance restarts.

### Recovery checks

After deploy, open `https://<api-service>.onrender.com/health/live` and `/health/ready`. Both should return HTTP 200 while the database is available. In Render logs, look for `HTTP request completed` with the status and duration, `Readiness check failed` for database outages, and migration retry or final failure messages during startup. A process exit after five migration attempts is deliberate: Render can restart the failed instance, while logs retain the actual migration error instead of leaving the service stuck in startup.

Stop Docker services with:

```powershell
docker compose down
```

## Local Commands

Run backend tests:

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest
```

Test and build the frontend from the project root:

```powershell
cd frontend
npm test -- --run
npm run lint
npm run build
```

Stop local dev servers with Ctrl+C in their own terminals.

## CLI

```bash
cd backend
python -m app.cli scan example.com --authorized
python -m app.cli scan example.com --aggressive --max-assets 500 --authorized
python -m app.cli ssl example.com --authorized
python -m app.cli ports example.com --ports 80,443,8080 --authorized
python -m app.cli repair-scan-summaries
python -m app.cli repair-scan-summaries --apply
```

Outbound CLI commands require `--authorized` and must only be used against domains you own or are explicitly authorized to assess.
The historical summary repair command is offline and previews its scan/project changes by default. Add `--apply` to commit the complete selected scope atomically; use `--scan-id` or `--project-id` to narrow it.

## Safety And Authorization Policy

SurfaceWatch must only be used for assets owned by the user or covered by explicit authorization. Default checks are passive-first, bounded, time-limited, and non-exploitative. Aggressive checks must be explicitly selected for an authorized project and add common-name DNS enrichment, broader service coverage, alternate web ports, and safe HTTP probes for common public exposure mistakes such as exposed secrets, VCS metadata, backup archives, database dumps, API specifications, directory listings, metrics, profiling, and diagnostic pages. Internal and localhost targets are blocked by default unless `ALLOW_INTERNAL_TARGETS=true` is set for development. Authorization scope and expiry are revalidated when queued, retried, or scheduled work actually begins.

## Skills Demonstrated

- External attack surface management
- DNS and subdomain discovery
- SSL/TLS analysis
- HTTP security header assessment
- Safe port scanning
- Technology fingerprinting
- Risk scoring
- Change detection
- Background job architecture
- Report generation architecture
- Full-stack cybersecurity dashboard development

## Current Phase

SurfaceWatch now includes API-backed auth, project management, authorization-scoped safe/aggressive scans, atomic database-backed workers with execution leases and heartbeats, crash recovery, autonomous scheduling, immutable result history, coverage diagnostics, assets/findings/scans, scan logs, change timelines, notifications, complete scan-scoped PDF/Excel reports, finding notes, audit logs, auth throttling, and scan cancel/retry controls. Natural next production extensions are email/webhook delivery, organization/team administration, authenticated commercial discovery sources, and horizontally scalable object storage for generated reports.
