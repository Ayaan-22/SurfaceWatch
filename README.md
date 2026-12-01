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
python -m app.bootstrap
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Keep this terminal open. The API will be available at:

- API base URL: `http://127.0.0.1:8000/api/v1`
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

Demo login:

- Email: `demo@surfacewatch.dev`
- Password: `SurfaceWatchDemo123!`

### 3. Register A New User

Use the app UI at `http://localhost:3000/register`, or call the API directly:

```powershell
Invoke-RestMethod `
  -Method Post `
  -Uri http://127.0.0.1:8000/api/v1/auth/register `
  -ContentType "application/json" `
  -Body '{"email":"you@example.com","password":"ChangeMe123!","full_name":"Your Name"}'
```

Then log in at `http://localhost:3000/login`.

## Docker Compose Setup

Use this path when you want PostgreSQL and Redis running in containers. Run from the repository root.

```powershell
Copy-Item .env.example .env
```

Set `POSTGRES_PASSWORD` to a random URL-safe value and `SECRET_KEY` to a separate random value of at least 32 characters. Then start the stack.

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

For production, set `ENVIRONMENT=production`, `DEBUG=false`, and `CORS_ORIGINS` to the public frontend origin. Set `NEXT_PUBLIC_API_URL` to the API URL reachable by the user's browser and rebuild the frontend when that URL changes.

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
