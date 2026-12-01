
# Dependency Risk Analyzer

An npm dependency analysis tool designed to help developers understand dependency relationships, identify known vulnerabilities, and investigate structural risks in their projects.

## Overview

Modern JavaScript projects often depend on large dependency trees. Understanding how packages relate to one another and how vulnerabilities can affect downstream dependencies is not always straightforward.

Dependency Risk Analyzer aims to make these relationships easier to explore through dependency graph visualization and explainable analysis.

## Planned Features

- Parse npm `package-lock.json` files (v2 and v3).
- Build dependency graphs using NetworkX.
- Visualize dependency relationships interactively.
- Identify known vulnerabilities using the OSV API.
- Explore dependency paths and downstream impact.
- Analyze structural properties of dependency graphs.
- Present explainable findings rather than relying on a single opaque risk score.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Tailwind CSS |
| Backend | Python, FastAPI |
| Graph Analysis | NetworkX |
| Graph Visualization | Cytoscape.js |
| Database | SQLite |
| Vulnerability Data | OSV API |
| Package Metadata | npm Registry API |

## Project Scope

The MVP analysis API requires both `package.json` and `package-lock.json`.
Resolved dependency versions come exclusively from supported npm lockfiles
(lockfile versions 2 and 3).

Manifest-only estimated dependency resolution and individual package lookup are
deferred to Stage 10.

## Development Status

The backend supports lockfile-based analysis, structural findings, OSV scanning,
SQLite result persistence, and report/status API endpoints. The dashboard and
interactive graph are planned for later stages.

## Analysis API

`POST /api/v1/analyses` accepts JSON containing the raw UTF-8 strings
`package_json` and `package_lock_json`; both are required. The API validates the
files and their consistency, then analyzes exact lockfile-resolved versions.
It does not estimate versions from the manifest.

Use the returned `analysis_id` with `GET /api/v1/analyses/{analysis_id}` to
retrieve status and `GET /api/v1/analyses/{analysis_id}/report` to retrieve a
completed report. SQLite snapshots and derived dependency data expire after
24 hours; periodic cleanup runs every five minutes and processes at most 100
due analyses per transaction. Uploaded manifest and lockfile contents are not
stored. Serialized reports are limited to 15 MiB of UTF-8 JSON.

## Local setup

### Prerequisites

- Python 3.11
- Node.js 24 LTS or a compatible current Node.js release
- npm 11 or a compatible current npm release

### Backend

Create or reuse the backend virtual environment:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000 --no-proxy-headers
```

Run one Uvicorn worker. Request-rate tracking and request-body buffering are
process-local, and startup recovery is not coordinated across workers. The API
uses the ASGI client address and does not read forwarded headers itself. When
deploying behind a trusted proxy, enable Uvicorn proxy headers only for the
proxy's explicit IP allowlist and configure that proxy to replace forwarded
client-address headers.

The health endpoint is available at:

- `http://127.0.0.1:8000/api/v1/health`

Backend checks:

```powershell
python -m pytest
python -m ruff check app tests
python -m mypy app
```

### Frontend

```powershell
cd frontend
npm ci
npm run dev
npm run test -- --run
npm run lint
npm run build
```

The Vite development server normally uses `http://localhost:5173`.

### Frontend-to-Backend Communication

The frontend communicates with the FastAPI backend over REST JSON under `/api/v1` using the typed client in `frontend/src/api/client.ts` and types generated from the backend OpenAPI schema (`frontend/src/api/generated/schema.ts`).

- By default, the frontend targets `http://127.0.0.1:8000` (overridable via `VITE_API_BASE_URL`).
- The backend enables CORS for origins listed in `DRA_CORS_ORIGINS` (default: `http://localhost:5173`).

### Environment Variables

| Variable | Side | Default | Purpose |
|---|---|---|---|
| `DRA_CORS_ORIGINS` | Backend | `http://localhost:5173` | Comma-separated allowed frontend origins |
| `DRA_DB_PATH` | Backend | `./data/dependency-risk-analyzer.db` | SQLite database path for analysis status and result snapshots |
| `DRA_ANALYSIS_EXPIRY_CLEANUP_INTERVAL_S` | Backend | `300` | Periodic expired-result cleanup interval in seconds |
| `DRA_MAX_ANALYSIS_RESULT_BYTES` | Backend | `15728640` | Maximum UTF-8 serialized report size (15 MiB) |
| `VITE_API_BASE_URL` | Frontend | `http://127.0.0.1:8000` | Base URL for backend API requests |

### OpenAPI Type Generation & Contract Check

Backend Pydantic schemas are the single source of truth. To regenerate `backend/openapi.json` and `frontend/src/api/generated/schema.ts`:

```powershell
.\backend\.venv\Scripts\python.exe scripts\export_openapi.py
cd frontend
npm run gen:types
```

To verify that committed TypeScript types match the current backend OpenAPI schema:

```powershell
.\backend\.venv\Scripts\python.exe scripts\check_api_contract.py
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
