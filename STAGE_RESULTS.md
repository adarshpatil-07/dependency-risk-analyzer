# Stage Results

This document records actual implementation progress, verification results, Git status, and known issues for each development stage.

---

## Stage 1: Repository and Backend Foundation

**Status:** Completed and Approved
**Definition of Done:** Met
**Commit status:** Committed and pushed to GitHub

### 1. Objective

Establish the initial project foundation, including:

- Backend project structure and FastAPI application.
- Frontend testing infrastructure.
- Backend development and quality-checking tools.
- Basic health endpoint.
- Local development setup documentation.
- GitHub Actions CI workflow.

No dependency-analysis functionality was implemented in this stage.

### 2. Files Created

**Backend**
- `backend/pyproject.toml`
- `backend/requirements.txt`
- `backend/requirements-dev.txt`
- `backend/app/__init__.py`
- `backend/app/main.py`
- `backend/tests/test_health.py`

**Frontend**
- `frontend/package-lock.json`
- `frontend/src/App.test.tsx`
- `frontend/src/test/setup.ts`

**Project configuration**
- `.github/workflows/ci.yml`
- `.env.example`

### 3. Files Modified

- `README.MD`
- `frontend/package.json`
- `frontend/vite.config.ts`

The original technical specification was not modified.

### 4. Dependencies Added

**Backend runtime**

| Package | Version |
|---|---:|
| FastAPI | 0.165.0 |
| Uvicorn | 0.55.0 |
| Pydantic | 2.14.4 |
| Pydantic Settings | 2.16.3 |
| HTTPX | 0.29.0 |
| NetworkX | 3.6.1 |

**Backend development**

| Package | Version |
|---|---:|
| Pytest | 8.4.2 |
| Pytest Asyncio | 1.5.0 |
| Ruff | 0.17.6 |
| MyPy | 1.20.2 |

**Frontend testing**

| Package | Version |
|---|---:|
| Vitest | 4.1.12 |
| jsdom | 27.4.0 |
| Testing Library React | 16.3.3 |
| Jest DOM | 6.9.1 |

Existing React, Vite, ESLint, and TypeScript dependencies were retained, apart from the additions required for frontend testing.

### 5. Verification Results

| Check | Result |
|---|---|
| Backend Pytest | Passed, 1 test |
| Backend Ruff | Passed |
| Backend MyPy | Passed |
| Frontend ESLint | Passed |
| Frontend Vitest | Passed, 1 test |
| Frontend production build | Passed |
| Backend editable installation | Passed |
| Frontend `npm ci` | Passed |
| Live FastAPI health endpoint | Passed |
| npm audit | 0 vulnerabilities reported |

**Live health endpoint response:**

```json
{
  "status": "ok",
  "version": "0.1.0",
  "uptime_s": 82
}
```

The backend was successfully started with Uvicorn from the `backend/` directory, and the health endpoint was verified locally.

### 6. Known Issues and Limitations

- Pytest reports a Starlette deprecation warning concerning HTTPX and `TestClient`.
- GitHub Actions workflow was created, but its remote execution was not independently verified during this stage.
- Tailwind CSS, frontend routing, and application-specific dependencies were intentionally deferred.
- No package parsing, dependency graph construction, vulnerability scanning, or risk analysis functionality exists yet.

### 7. Git Status

Stage 1 implementation was committed and pushed to the GitHub repository.

Repository: https://github.com/adarshpatil-07/dependency-risk-analyzer

The exact commit hash should be recorded here when verified.

### 8. Final Outcome

Stage 1 successfully established the backend and frontend development foundations.

The project now has:

- A working FastAPI application.
- A basic health endpoint.
- Backend testing, linting, and type-checking infrastructure.
- Frontend testing infrastructure.
- Reproducible dependency installation.
- Initial CI configuration.
- Local development documentation.

**Stage 1 is complete and accepted.**

---

## Stage 2: API Contracts and Frontend Integration

**Status:** Completed and Approved
**Definition of Done:** Met
**Implementation commit:** Committed and pushed to GitHub
**Dependency compatibility fix:** Verified and approved; separate commit status to be recorded

### 1. Objective

Establish a stable backend API contract and connect the frontend to it through generated TypeScript types, a typed API client, and TanStack Query.

This stage establishes the integration foundation. It does not implement package parsing, dependency resolution, graph construction, vulnerability scanning, or the analysis pipeline.

### 2. Files Created

**Backend API and schemas**
- `backend/app/api/errors.py`
- `backend/app/api/v1/router.py`
- `backend/app/api/v1/endpoints/health.py`
- `backend/app/api/v1/endpoints/analyses.py`
- `backend/app/core/config.py`
- `backend/app/schemas/common.py`
- `backend/app/schemas/analysis.py`
- `backend/openapi.json`
- `backend/tests/test_api_contracts.py`

**Frontend API integration**
- `frontend/src/api/generated/schema.ts`
- `frontend/src/api/types.ts`
- `frontend/src/api/client.ts`
- `frontend/src/api/client.test.ts`
- `frontend/src/lib/queryClient.ts`
- `frontend/src/routes/AppRoutes.tsx`

**Scripts**
- `scripts/export_openapi.py`
- `scripts/check_api_contract.py`

### 3. Files Modified

- `.env.example`
- `.github/workflows/ci.yml`
- `README.MD`
- `backend/app/main.py`
- `frontend/package.json`
- `frontend/package-lock.json`
- `frontend/src/App.tsx`
- `frontend/src/App.test.tsx`
- `frontend/src/main.tsx`

The original technical specification and roadmap were not modified.

### 4. Backend Implementation

Implemented Pydantic schemas for:

- Common API errors.
- Health responses.
- Analysis submission requests.
- Analysis acceptance responses.
- Analysis status responses.
- Analysis report responses.

Implemented versioned API routes:

| Method | Endpoint | Current behavior |
|---|---|---|
| GET | `/api/v1/health` | Returns health response |
| POST | `/api/v1/analyses` | Contract implemented; currently returns 501 |
| GET | `/api/v1/analyses/{analysis_id}` | Contract implemented; currently returns 501 |
| GET | `/api/v1/analyses/{analysis_id}/report` | Contract implemented; currently returns 501 |

Additional implementation:

- Centralized JSON error handling.
- Application configuration using Pydantic Settings.
- Configurable CORS origins.
- OpenAPI documentation and schema export.
- API documentation available through `/api/v1/docs` and `/api/v1/redoc`.

The analysis endpoints are contract placeholders. They do not perform actual dependency analysis yet.

### 5. Frontend Implementation

Implemented:

- TypeScript types generated from the backend OpenAPI schema.
- Typed API client with structured API error handling.
- Health endpoint integration.
- TanStack Query client configuration.
- Basic application routing and placeholder routes.
- Frontend API client tests.

Generated types are maintained at:

`frontend/src/api/generated/schema.ts`

### 6. API Contract Synchronization

Implemented:

- `scripts/export_openapi.py`
- `scripts/check_api_contract.py`

The contract check regenerates TypeScript definitions from the backend OpenAPI schema and checks whether they match the committed generated definitions.

This helps detect backend/frontend API contract drift.

### 7. Dependency Compatibility Fix

The initial Stage 2 implementation introduced a dependency conflict:

- Project TypeScript version: `6.0.3`
- `openapi-typescript@7.13.0` peer dependency: TypeScript `^5.x`

A clean `npm ci` initially failed with `ERESOLVE`.

The compatibility fix changed:

| Package | Previous version | Final version |
|---|---:|---:|
| TypeScript | `~6.0.3` | `~5.9.3` |
| openapi-typescript | `^7.13.0` | Unchanged |
| Testing Library React | `^16.3.0` | Unchanged |

`@testing-library/dom` was removed from direct dev dependencies because it is provided through `@testing-library/react` as a peer dependency.

The fix was implemented without `--force` or `--legacy-peer-deps`.

### 8. Verification Results

**Backend**

| Check | Result |
|---|---|
| Pytest | Passed, 4 tests |
| Ruff | Passed |
| MyPy | Passed, 14 source files |
| OpenAPI export | Passed |
| API contract tests | Passed |

**Frontend and integration**

| Check | Result |
|---|---|
| Clean `npm ci` after dependency fix | Passed |
| OpenAPI TypeScript generation | Passed |
| API contract consistency check | Passed |
| ESLint | Passed |
| Vitest | Passed, 2 files and 5 tests |
| Production build | Passed |
| Live health endpoint | Passed, HTTP 200 |
| CORS check | Passed for `http://localhost:5173` |
| `npm ls` dependency tree | Valid |

**Final dependency versions verified:**

- TypeScript: `5.9.3`
- openapi-typescript: `7.13.0`
- Testing Library React: `16.3.3`
- Testing Library DOM: `10.4.2`

The dependency compatibility fix was verified through:

1. Clean dependency installation using `npm ci`.
2. OpenAPI TypeScript generation.
3. API contract consistency check.
4. ESLint.
5. Vitest.
6. Production build.
7. Dependency tree inspection using `npm ls`.

### 9. Known Issues and Limitations

- Analysis submission, status, and report endpoints currently return `501 Not Implemented`. Their actual functionality is deferred to later stages.
- Frontend routes are placeholders; no complete dashboard has been implemented.
- GitHub Actions remote execution has not been independently verified.
- The Starlette deprecation warning concerning HTTPX and `TestClient` from Stage 1 remains.
- No package parsing, lockfile resolution, NetworkX graph construction, structural metrics, OSV integration, or SQLite persistence has been implemented.
- The separate Git commit status of the dependency compatibility fix must be recorded after checking the repository history.

### 10. Git Status

The initial Stage 2 implementation has been committed and pushed to:

https://github.com/adarshpatil-07/dependency-risk-analyzer

The TypeScript compatibility fix has been verified locally and approved.

Record its separate commit hash after confirming that it has been committed and pushed.

### 11. Final Outcome

Stage 2 establishes the API contract and frontend integration foundation.

The project now has:

- Versioned API routes.
- Structured Pydantic request and response schemas.
- Centralized API error handling.
- OpenAPI schema export.
- Generated TypeScript API types.
- A typed frontend API client.
- TanStack Query configuration.
- Basic frontend routing.
- Automated API contract consistency checking.
- Reproducible frontend dependency installation.

**Stage 2 is complete and accepted.**

---

### Stage 3: Safe Fixture and Lockfile Parsing

**Status:** Completed and Approved

**Estimated effort:** 8 hours

**Objective:** Implement bounded, validated parsing of `package.json` and npm `package-lock.json` v2/v3 files, with structured validation and manifest-lockfile consistency findings.

#### Implemented

- Added bounded JSON parsing and configurable upload limits.
- Added `package.json` parsing and dependency-section validation.
- Added `package-lock.json` v2/v3 parsing.
- Rejected unsupported lockfile versions and malformed input.
- Preserved installation paths so identical package versions at different paths remain distinct.
- Added handling for aliases, workspace links, file dependencies, optional dependencies, and incomplete metadata.
- Added manifest-lockfile consistency checks.
- Added peer dependency consistency checks with warning-level findings.
- Corrected direct dependency validation to require the installation at the expected root path (`node_modules/<declared-name>`), rather than accepting a matching package found only in a nested dependency path.
- Corrected alias validation to use the declared alias installation path.
- Rejected explicitly null dependency sections instead of silently treating them as empty.

#### Files added or modified

- `backend/app/parsing/`
- `backend/app/core/config.py`
- `backend/tests/fixtures/parsing/`
- `backend/tests/test_parsing.py`

#### Verification

- Backend tests: **103 passed**
- Ruff: Passed
- MyPy: Passed, 20 source files
- API contract check: Passed
- `git diff --check`: Existing trailing whitespace in `STAGE_RESULTS.md` still needs cleanup.
- Existing Starlette/httpx deprecation warning remains; no test failures.

#### Definition of Done

**Met.** Parsing, validation, consistency checks, regression coverage, and required local verification are complete.

**Implementation:** Initial Stage 3 work was pushed as a WIP commit. Final corrections and approval are ready for the follow-up commit.

**Next stage:** Stage 4, Installation-Instance Graph Builder.

---

## Stage 4: Installation-Instance Graph Builder

**Status:** Completed and Approved  
**Estimated Time:** 8 hours

### Implementation

Implemented the installation-instance dependency graph using NetworkX.

- Built a directed `nx.DiGraph` from the parsed npm lockfile.
- Used lockfile installation paths as unique node identities.
- Established edge direction from dependent package to dependency.
- Added root project representation.
- Implemented npm dependency resolution using nearest installation paths.
- Supported scoped packages, nested dependencies, aliases, and workspace links.
- Preserved dependency relationship metadata, including dependency types and version ranges.
- Merged multiple relationships between the same pair of nodes.
- Added structured diagnostics for missing dependencies, optional dependencies, peer dependencies, invalid names, and unresolved workspace links.
- Added deterministic graph construction and diagnostics.
- Ensured graph construction does not mutate the parsed lockfile.

### Code Review Corrections

Three issues were identified and corrected during review:

1. **Optional dependency precedence:** `optionalDependencies` now takes precedence over `dependencies` when both declare the same package.
2. **Chained workspace links:** Link metadata and dependency resolution now use the final resolved workspace target.
3. **Lockfile key validation:** Mixed-type installation-path keys are rejected through structured `GraphBuildError` validation before sorting.

Added regression tests for all three cases.

### Files Added

- `backend/app/graph/__init__.py`
- `backend/app/graph/models.py`
- `backend/app/graph/validation.py`
- `backend/app/graph/resolution.py`
- `backend/app/graph/builder.py`
- `backend/tests/test_graph_builder.py`

### Verification

| Check | Result |
|---|---|
| Backend pytest | 130 passed |
| Ruff | Passed |
| MyPy | Passed (25 source files) |
| API contract check | Passed |
| API contract changes | None |
| Dependency changes | None |

One existing Starlette/HTTPX deprecation warning remains.

### Scope Boundaries

Stage 4 implements graph construction only.

Not included:
- Structural graph metrics
- Risk findings or scoring
- OSV vulnerability integration
- SQLite persistence
- Analysis API integration
- Frontend graph visualization

**Review:** Approved after focused corrections and regression testing.

## Stage 5: Structural Metrics and Explainable Findings

**Status:** Completed and Approved  
**Estimated time:** 8 hours

### Implementation

Implemented structural dependency graph metrics and deterministic, explainable findings using NetworkX.

**Structural metrics**
- Direct dependency and direct dependent counts per installation instance.
- Transitive dependency and dependent counts, excluding the project root.
- Shortest dependency depth from the project root using BFS.
- Strongly connected components (SCCs) and dependency cycle detection.
- Longest dependency chain using the condensed DAG.
- Dominator-based exclusive reach for direct dependencies.
- `via_direct` attribution identifying root direct dependencies through which an installation is reachable.
- Self-edges are excluded from direct dependency/dependent counts while remaining detectable as cycles when present in an input graph.

**Graph validation**
- Enforces project-root reachability.
- Disconnected installation instances raise a structured `GraphBuildError`.
- Unreachable installations are treated as graph construction errors, not ordinary findings.
- Preserves installation-path identity for duplicate package versions and nested installations.

**Explainable findings**
- Duplicate installed versions, with resolved versions and installation paths.
- Dependency cycles, including multi-node cycles and genuine self-loops.
- Top five direct dependency chokepoints ranked by positive exclusive reach.
- Incomplete installation metadata and unavailable versions.
- Stable finding IDs, classifications, affected installation paths, and supporting evidence.
- Project root is excluded from duplicate-version direct-dependent evidence.
- No arbitrary depth or fan-in thresholds and no composite risk score.

**Bounded path evidence**
- Deterministic shortest-first simple-path search.
- Maximum of five evidence paths.
- Explicit work budget of 20,000 units.
- Budget exhaustion raises `PathSearchBudgetExceeded` and exposes partial paths explicitly rather than presenting them as complete evidence.

### Files created
- `backend/app/graph/metrics.py`
- `backend/app/graph/findings.py`
- `backend/app/graph/paths.py`
- `backend/tests/test_graph_metrics.py`
- `backend/tests/test_graph_findings.py`
- `backend/tests/test_graph_paths.py`

### Files modified
- `backend/app/graph/__init__.py`
- `backend/app/graph/builder.py`
- `backend/app/graph/validation.py`
- `backend/tests/test_graph_builder.py`
- `backend/tests/fixtures/parsing/optional_dev_lock.json`

### Verification
- Backend test suite: **160 passed**
- Ruff: passed
- MyPy: passed, no issues in 28 source files
- API contract check: passed
- `git diff --check`: passed
- Existing Starlette deprecation warning concerning HTTPX in `TestClient` remains.

### Scope
- No new dependencies.
- No API contract or schema changes.
- No frontend implementation.
- No OSV integration or SQLite persistence.
- Stage 6 was not started.

### Approval
Stage 5 implementation and review completed. Approved to proceed to Stage 6 after the Stage 5 changes are committed and pushed.

### Stage 6: OSV Integration

**Status:** Completed and Approved

**Implemented:**
- Integrated the OSV API using asynchronous HTTP requests.
- Added bounded concurrency, timeouts, retries, response-size limits, and pagination.
- Added npm package eligibility checks and exact-version vulnerability queries.
- Deduplicated queries by ecosystem, package name, and resolved version while preserving installation-instance mappings.
- Normalized advisory IDs, aliases, descriptions, references, timestamps, severity metadata, and fixed versions.
- Added conservative CVSS v2, v3, and v4 validation, including metric ordering and allowed-value checks.
- Preserved unknown severity when a reliable score is unavailable.
- Distinguished successful empty responses, skipped packages, and failed queries.
- Preserved partial results when individual queries or later pages fail.
- Added comprehensive offline tests for OSV integration, normalization, retries, malformed responses, concurrency, and CVSS validation.

**Final Verification:**
- Backend tests: **235 passed, 1 warning**
- Ruff: Passed
- MyPy: Passed
- `git diff --check`: Passed

**Review corrections:**
- Enforced FIRST-compliant CVSS v2 and v4 metric ordering.
- Allowed `S` for CVSS v4 `MSI` and `MSA`.
- Added regression tests for valid and invalid metric sequences.
- CVSS v3 validation remained unchanged.

**Scope:** Backend OSV integration only. No SQLite caching, analysis API orchestration, frontend integration, or Stage 7 implementation.

**Approval:** Reviewed and approved.

## Stage 7: SQLite Persistence and Lockfile Analysis API

**Status:** Completed  
**Implementation:** Completed and validated  
**Branch:** `main`

### Implemented

- SQLite persistence using WAL mode and foreign-key enforcement.
- Analysis creation, fingerprint-based deduplication, report persistence, and lifecycle management.
- API endpoints for analysis submission, status retrieval, and report retrieval.
- Bounded analysis execution with 2 running and 5 queued jobs.
- Request-body limits, per-client rate limiting, and a 120-second analysis deadline.
- Periodic expired-snapshot cleanup every 5 minutes, processing up to 100 records per batch.
- Serialized report size limit of 15 MiB (15,728,640 UTF-8 bytes).
- Graph response limit of 1,000 nodes, with explicit partial/truncated status when exceeded.
- Explainable graph diagnostics exposed through report findings.
- Correct handling of OSV failures, skipped packages, unknown severity, and incomplete analysis results.
- API contract and generated frontend types synchronized.

### Validation

- Backend tests: 295 passed.
- Ruff: passed.
- MyPy: passed, 41 source files.
- API contract validation: passed.
- OpenAPI export and frontend type generation: passed.
- Frontend production build: passed.
- `git diff --check`: passed.

One existing Starlette/HTTPX deprecation warning remains.

### Known limitations and deferred hardening

1. **Single-worker deployment requirement:** Admission controls, rate limiting, and body-read semaphores are process-local. The application currently requires a single Uvicorn worker. Multi-worker deployment requires coordinated admission control and startup recovery.
2. **Periodic cleanup interval:** Expired snapshots may remain in the database for up to approximately five minutes before the next cleanup cycle.
3. **Auxiliary database storage:** The 15 MiB limit applies to the serialized report and API response. Separate summary and metadata JSON columns are not included in that measurement.
4. **Rate-limit persistence:** Rate-limit state is in memory and resets when the application restarts.

These are documented operational and hardening limitations. They are deferred for the MVP and should be reviewed before production deployment.

### Next Stage

Proceed to **Stage 8: MVP React Dashboard Shell**.

Stage 7 changes remain subject to normal regression testing during subsequent development.

## Overall Project Progress

| Stage | Name | Status |
|---|---|---|
| 1 | Repository and Backend Foundation | Completed |
| 2 | API Contracts and Frontend Integration | Completed |
| 3 | Safe Fixture and Lockfile Parsing | completed |
| 4 | Installation-Instance Graph Builder | completed |
| 5 | Structural Metrics and Explainable Findings | completed |
| 6 | OSV Vulnerability Integration | completed |
| 7 | SQLite and Lockfile Analysis API | completed |
| 8 | MVP React Dashboard Shell | Not Started |
| 9 | Interactive Graph and Node Details | Not Started |
| 10 | Manifest Estimation and Package Lookup | Post-MVP |
| 11 | Hardening, Testing, and Deployment Preparation | Not Started |
| 12 | Deployment, Documentation, and Release | Not Started |

### Current Project Milestone

**Completed:** Repository foundation and API/frontend integration.

**Next:** Stage 7 code review and explicit approval.

The MVP critical path remains:

`Stage 1 → Stage 2 → Stage 3 → Stage 4 → Stage 5 → Stage 6 → Stage 7 → Stage 8 → Stage 9`

Stage 10 remains post-MVP and must not block the initial MVP release.

All future stages require review and explicit approval before implementation proceeds to the next stage.