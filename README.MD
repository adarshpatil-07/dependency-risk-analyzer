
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

The initial MVP prioritizes accuracy through lockfile-based dependency analysis.

Manifest-only estimated dependency resolution and individual package lookup are outside the initial MVP scope.

## Development Status

<text>Early development. The frontend scaffold and development environment have been initialized. Core analysis functionality is not yet implemented.</text>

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
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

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
| `DRA_DB_PATH` | Backend | `./data/dependency-risk-analyzer.db` | SQLite database path (used in later stages) |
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
