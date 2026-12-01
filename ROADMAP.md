# Dependency Risk Analyzer: Development Roadmap

**Project status:** In Development  
**Current stage:** Stage 1 completed  
**Next stage:** Stage 2  
**Total stages:** 12  
**Estimated effort:** Approximately 95 focused hours  
**MVP completion:** Stage 9

---

## 1. Project overview

The Dependency Risk Analyzer is a web application designed to analyze npm project dependencies, visualize dependency relationships, identify known vulnerabilities and explain structural dependency risks.

The project prioritizes accuracy, explainability, resource efficiency and transparent handling of incomplete data.

### Primary objectives

- Analyze npm projects using `package.json` and `package-lock.json`.
- Build an accurate dependency graph.
- Identify known vulnerabilities through the OSV API.
- Calculate explainable structural dependency metrics.
- Visualize dependency relationships interactively.
- Present findings with supporting evidence rather than arbitrary risk scores.

---

## 2. Current repository status

### Stage 1: Completed

The initial repository and development foundation have been established.

**Backend**
- Python 3.11 project configuration.
- FastAPI application and health endpoint.
- Pydantic and Pydantic Settings.
- NetworkX and HTTPX dependencies.
- Pytest, Ruff and MyPy configuration.
- Initial backend health test.

**Frontend**
- Existing React, TypeScript and Vite scaffold preserved.
- Vitest configured with jsdom.
- React Testing Library and Jest DOM installed.
- Initial frontend test.
- `package-lock.json` generated and verified using `npm ci`.

**Repository**
- GitHub Actions CI workflow created.
- `.env.example` added.
- README updated with local setup instructions.
- `.gitignore` updated, including Python-generated files.
- Stage 1 changes committed and pushed to GitHub.

**Verification completed**
- Backend tests passed.
- Ruff passed.
- MyPy passed.
- Frontend tests passed.
- ESLint passed.
- Frontend production build passed.
- Editable backend installation passed.
- `npm ci` passed.
- Live FastAPI health endpoint verified.
- npm audit reported zero vulnerabilities at the time of verification.

**Known limitations**
- GitHub Actions execution has not yet been independently verified remotely.
- A Starlette deprecation warning was observed in the test environment.
- Application functionality has not yet been implemented.

<badge>Stage 1: Completed</badge>

---

## 3. Architecture and technical decisions

These decisions apply throughout development unless explicitly reviewed and changed.

### Accuracy-first MVP

The initial MVP is lockfile-first.

- Accept `package.json` and `package-lock.json`.
- Support package-lock v2 and v3.
- Use the lockfile as the authoritative source for resolved versions and dependency relationships.
- Do not estimate dependency resolution from `package.json` alone in the MVP.
- Reject unsupported or missing lockfiles with clear explanations.
- Manifest-only estimation and package lookup belong to Stage 10.

### Installation-instance graph identity

Graph nodes represent individual package installations, not just package name and version.

For example, these must remain separate graph nodes:

- `node_modules/foo`
- `node_modules/a/node_modules/foo`

Even if both contain the same package name and version, their dependency contexts may differ.

Use:
- Installation location for graph-node identity.
- Package name and version as package attributes.
- `(ecosystem, package_name, version)` for OSV query deduplication.

Do not use `name@version` as the graph uniqueness key.

### Explainable findings

- Do not introduce an arbitrary composite risk score.
- Every finding should have a recognizable rule, confidence and supporting evidence.
- Distinguish confirmed vulnerabilities from structural observations.
- Preserve uncertainty when information is unavailable.

### OSV uncertainty

- Failed OSV requests must never be presented as safe results.
- Distinguish checked, not checked and partially checked states.
- Unknown severity must remain unknown.
- Deduplicate vulnerability requests without merging installation nodes.

### Resource efficiency

Target environment:
- Intel Core i3-2328M, 2.20 GHz.
- 8 GB RAM.
- Intel HD 3000 integrated graphics.
- Windows 10.
- SSD available.

Avoid unnecessary Docker, Kubernetes, Redis, background infrastructure, local LLMs and resource-heavy services.

Measure actual performance on the target laptop.

### Technology stack

**Backend**
- Python 3.11
- FastAPI
- Pydantic
- NetworkX
- HTTPX
- SQLite
- Pytest, Ruff and MyPy

**Frontend**
- React
- TypeScript
- Vite
- Tailwind CSS
- TanStack Query
- React Router
- Cytoscape.js
- Vitest and React Testing Library

**External services**
- OSV API
- npm Registry API, primarily for post-MVP enrichment and estimation

---

# 4. Development stages

## Stage 1: Repository and Backend Foundation

<badge>Completed</badge>

**Estimated effort:** 6 hours

### Objective
Establish a reproducible development environment and testable backend/frontend foundations.

### Completed work
- Backend project structure and dependency manifests.
- FastAPI application and health endpoint.
- Python quality and test tooling.
- Frontend testing configuration.
- Frontend package lockfile.
- GitHub Actions workflow.
- Environment example and setup documentation.

### Acceptance criteria
- Backend starts locally.
- Health endpoint responds successfully.
- Backend tests, lint and type checks pass.
- Frontend tests, lint and production build pass.
- Dependencies can be installed reproducibly.

### Actual outcome
Stage 1 implementation was verified and pushed to GitHub. No dependency analysis functionality was implemented.

---

## Stage 2: API Contracts and Frontend Integration Setup

<badge color="info">Next</badge>

**Estimated effort:** 5 hours

### Objective
Establish a stable and type-safe communication contract between FastAPI and React before implementing analysis functionality.

### Work involved
- Define Pydantic request and response schemas.
- Define consistent API error responses.
- Establish API versioning under `/api/v1`.
- Configure and verify OpenAPI documentation.
- Generate TypeScript types from the backend OpenAPI schema.
- Create a typed frontend API client.
- Configure TanStack Query.
- Establish frontend routing where required.
- Add a contract consistency check.

### Likely files
- `backend/app/schemas/`
- `backend/app/api/`
- `scripts/`
- `frontend/src/api/`
- `frontend/src/routes/`
- `frontend/src/lib/`

### Deliverables
- Defined API request and response contracts.
- OpenAPI schema.
- Generated TypeScript types.
- Typed API client.
- Consistent error handling.
- Contract drift verification.

### Testing and verification
- OpenAPI generation.
- Generated TypeScript compilation.
- Valid and invalid API response tests.
- Frontend API client tests.
- Contract consistency check.

### Definition of done
- Backend schemas are the source of truth.
- Frontend does not manually duplicate backend response types.
- Generated types are reproducible.
- Frontend can communicate with the health endpoint through the established API client.
- No dependency parsing or graph functionality is implemented.

---

## Stage 3: Safe Fixture and Lockfile Parsing

**Estimated effort:** 8 hours

### Objective
Implement safe, bounded parsing of npm manifests and package-lock v2/v3.

### Work involved
- Parse `package.json`.
- Parse package-lock v2 and v3.
- Validate package names and installation paths.
- Implement file-size and entry-count limits.
- Handle aliases, links, workspaces and optional dependencies.
- Detect manifest and lockfile inconsistencies.
- Classify package specifications without resolving versions.
- Create real and synthetic test fixtures.
- Reject unsupported lockfile versions.

### Likely files
- `backend/app/parsing/package_json.py`
- `backend/app/parsing/lockfile.py`
- `backend/app/parsing/specs.py`
- `backend/tests/fixtures/`

### Deliverables
- Normalized manifest representation.
- Normalized lockfile representation.
- Defensive parsing and validation.
- Fixture-based test coverage.

### Testing and verification
- Valid and malformed manifests.
- Lockfile v2 and v3.
- Unsupported v1 and unknown versions.
- Nested and scoped packages.
- Aliases and workspace links.
- Invalid UTF-8 and BOM.
- Oversized inputs.
- Hostile package names and paths.

### Definition of done
- Malformed input returns documented errors rather than unexpected server failures.
- Parsing performs no network or filesystem operations.
- All supported lockfile cases have tests.
- Parser output is deterministic.

---

## Stage 4: Installation-Instance Graph Builder

**Estimated effort:** 8 hours

### Objective
Build an accurate dependency graph that preserves separate package installation locations.

### Work involved
- Implement lockfile ancestor-walk dependency resolution.
- Create installation-specific graph-node IDs.
- Preserve package name, version and installation path.
- Build a NetworkX directed graph.
- Handle dependency declaration types.
- Preserve optional and peer dependency information.
- Detect unresolved dependencies.
- Enforce graph invariants.

### Likely files
- `backend/app/resolution/`
- `backend/app/graph/builder.py`
- `backend/tests/property/`

### Deliverables
- Accurate lockfile-based dependency graph.
- Installation-instance node identity.
- Deterministic graph construction.
- Graph validation and data-quality findings.

### Testing and verification
- Nested duplicate versions.
- Hoisted and nested resolution.
- Scoped packages.
- Aliases and workspace links.
- Diamond dependency structures.
- Cycles.
- Missing optional dependencies.
- Unreachable-node detection.

### Definition of done
- Different installation locations never collide because of identical `name@version`.
- All valid graph nodes are reachable from the project root.
- Graph construction performs no external I/O.
- Resolver output is deterministic.

---

## Stage 5: Structural Metrics and Explainable Findings

**Estimated effort:** 8 hours

### Objective
Calculate meaningful structural dependency metrics and generate evidence-based findings.

### Work involved
- Breadth-first search depth.
- Strongly connected components.
- Graph condensation.
- Longest dependency chain.
- Fan-in and reachability.
- Dominator and exclusive-reach calculations.
- Direct dependency attribution (`via_direct`).
- Capped shortest-path calculations.
- Duplicate-version findings.
- Cycle findings.
- Finding classification and ordering.

### Likely files
- `backend/app/graph/metrics.py`
- `backend/app/graph/paths.py`
- `backend/app/risk/findings.py`
- `backend/app/risk/heuristics.py`

### Deliverables
- Structural graph metrics.
- Chokepoint identification.
- Explainable dependency paths.
- Findings with supporting evidence.

### Testing and verification
- Chain, diamond and cycle graph fixtures.
- Dominator property tests.
- Independent brute-force validation where appropriate.
- Shortest-path limits.
- Finding-ordering tests.
- Synthetic 5,000-node performance test.

### Definition of done
- No arbitrary composite risk score.
- Dominator calculations pass independent validation.
- Expensive calculations are bounded.
- Every finding includes a rule identifier, confidence and evidence.

---

## Stage 6: OSV Integration and Advisory Normalization

**Estimated effort:** 7 hours

### Objective
Integrate the OSV vulnerability database reliably.

### Work involved
- Implement HTTP client with appropriate timeouts and retries.
- Implement OSV batch queries and pagination.
- Deduplicate requests by `(ecosystem, package_name, version)`.
- Implement advisory fetching and normalization.
- Normalize CVSS severity and fixed versions.
- Handle withdrawn and malicious package records.
- Handle unknown severity.
- Define partial-analysis behavior.
- Add caching interfaces for later SQLite integration.

### Likely files
- `backend/app/clients/http.py`
- `backend/app/clients/osv.py`
- `backend/app/risk/advisories.py`
- `backend/app/risk/severity.py`

### Deliverables
- OSV integration.
- Normalized advisory data.
- Deduplicated queries.
- Explicit verification and failure states.

### Testing and verification
- Pagination.
- Batch chunking.
- Empty results.
- Duplicate installations.
- HTTP failures and retries.
- CVSS v3/v4.
- Unknown severity.
- Withdrawn and malicious records.
- Unsupported package types.

### Definition of done
- Failed OSV checks never appear as safe.
- Duplicate installations share vulnerability results without merging graph nodes.
- Unknown severity remains unknown.
- Partial results are explicitly represented.

---

## Stage 7: SQLite and Lockfile Analysis API

**Estimated effort:** 9 hours

**MVP contract:** Require both `package.json` and `package-lock.json`; analyze
exact versions from supported lockfiles only. Use the existing JSON analysis
routes. Manifest-only estimation remains deferred to Stage 10.

### Objective
Connect parsing, graph building, structural analysis and OSV into a complete backend workflow.

### Work involved
- Implement versioned SQLite persistence for analysis lifecycle and result snapshots.
- Implement 24-hour snapshot expiration and interrupted-job recovery.
- Implement bounded in-process analysis execution using the existing lifecycle contract.
- Implement the existing submission, status, and report endpoints.
- Connect the complete lockfile analysis pipeline.
- Handle identical submissions, pipeline failures, and partial OSV results.

Registry caches and additional graph/package endpoints are not required for this stage.

### Likely files
- `backend/app/db/`
- `backend/app/services/`
- `backend/app/api/routers/`
- `backend/app/api/deps.py`

### Deliverables
- Complete JSON submission-to-report workflow.
- Persistent analysis status and result snapshots.
- Analysis job lifecycle.
- Structured report JSON.

### Testing and verification
- Empty database startup.
- Duplicate submissions.
- Database concurrency.
- OSV timeout and partial failure.
- Failed and completed job states.
- End-to-end fixture upload.
- Graph response limits.
- Restart behavior.

### Definition of done
- A lockfile fixture produces a repeatable report.
- Empty database startup works.
- OSV failure produces partial results rather than false success.
- Lockfile analysis never estimates dependency versions.

---

## Stage 8: MVP React Dashboard Shell

**Estimated effort:** 9 hours

### Objective
Build the main user-facing interface around the completed backend API.

### Work involved
- Replace the default Vite scaffold.
- Implement application layout and routing.
- Add Tailwind CSS.
- Integrate React Query and the typed API client.
- Build project upload/dropzone.
- Add file validation and privacy notices.
- Implement analysis progress and retry states.
- Create overview, package and findings views.
- Add summary cards and chokepoint lists.
- Display data-quality and partial-analysis warnings.
- Add methodology information.

### Likely files
- `frontend/src/routes/`
- `frontend/src/features/upload/`
- `frontend/src/features/dashboard/`
- `frontend/src/features/findings/`
- `frontend/src/components/`

### Deliverables
- Upload workflow.
- Analysis progress interface.
- Dashboard overview.
- Package and findings views.
- Clear error and incomplete-data states.

### Testing and verification
- Upload validation.
- Loading and error states.
- Partial-analysis banners.
- Empty results.
- Advisory rendering safety.
- Polling termination.
- Component tests.

### Definition of done
- Users can upload the two required files and reach a dashboard.
- Polling stops when a job reaches a terminal state.
- Incomplete results are never presented as fully verified.
- The frontend consumes actual backend data.

---

## Stage 9: Interactive Graph and Node Details

**Estimated effort:** 8 hours

### Objective
Implement interactive dependency visualization and complete the first usable MVP.

### Work involved
- Integrate Cytoscape.js through a custom React hook.
- Implement a focused graph response.
- Add breadth-first graph layout.
- Add dependency scope and severity filters.
- Add graph search.
- Add path highlighting.
- Add node selection and expansion.
- Build a package details panel.
- Synchronize selected nodes and filters with URL state where appropriate.
- Optimize graph rendering for the target laptop.
- Add downloadable JSON report functionality.

### Likely files
- `frontend/src/features/graph/`
- `frontend/src/features/details/`
- `frontend/src/lib/`

### Deliverables
- Interactive dependency graph.
- Package detail view.
- Path and relationship exploration.
- Graph filtering and search.
- Downloadable report.

### Testing and verification
- 400-node rendering performance.
- Layout stability on node selection.
- Correct Cytoscape lifecycle cleanup.
- Filtering and expansion.
- Scoped package identities.
- Node detail evidence.
- Keyboard interaction.
- URL state behavior.

### Definition of done
- Graph rendering is acceptable on the target laptop.
- Unrelated nodes can be visually de-emphasized.
- Selection does not unnecessarily recalculate layout.
- Users can complete the workflow from upload to evidence inspection.

---

## Stage 10: Manifest Estimation and Package Lookup

**Estimated effort:** 12 hours

**Classification:** Post-MVP

### Objective
Add optional workflows for projects without lockfiles and individual package lookup.

### Work involved
- Implement npm semver adapter.
- Implement npm Registry client.
- Implement deterministic manifest-only dependency resolution.
- Add package search and version lookup.
- Add estimated-result classification.
- Add request, depth and node limits.
- Add calibration against real lockfiles.
- Clearly disclose resolution limitations.

### Likely files
- `backend/app/resolution/registry_resolver.py`
- `backend/app/resolution/semver_adapter.py`
- `backend/app/clients/npm_registry.py`
- `frontend/src/features/search/`
- `docs/calibration.md`

### Deliverables
- Manifest-only estimated analysis.
- Package search.
- Version selection.
- Calibration report.
- Explicit estimate warnings.

### Testing and verification
- Semver differential tests.
- Cycles and unresolved packages.
- Scoped package URLs.
- Missing and malformed registry responses.
- Request and depth limits.
- Deterministic repeated runs.
- Calibration against actual lockfiles.

### Definition of done
- Estimates are always visibly identified.
- Peer dependency limitations are documented.
- Registry failures are represented clearly.
- Estimates are never presented as exact lockfile results.

---

## Stage 11: Hardening, Testing and Deployment Preparation

**Estimated effort:** 9 hours

### Objective
Improve security, reliability, accessibility and test completeness.

### Work involved
- Complete backend security tests.
- Add appropriate rate limiting.
- Configure CORS and security headers.
- Add SSRF and redirect protections.
- Add static forbidden-import checks.
- Improve frontend accessibility.
- Complete loading, empty and error states.
- Add browser smoke tests where feasible.
- Complete CI integration.
- Add dependency and supply-chain checks.

### Likely files
- `backend/app/core/security.py`
- `backend/tests/security/`
- `frontend/tests/`
- `.github/workflows/ci.yml`

### Deliverables
- Complete test suite.
- Reliable CI.
- Security coverage.
- Browser smoke tests.
- Release candidate build.

### Testing and verification
- Backend unit and integration tests.
- Frontend lint, tests and build.
- Critical browser journeys.
- SSRF, oversized upload, XSS and malformed-input tests.
- Empty-database tests.
- Cache expiration tests.

### Definition of done
- Critical tests pass.
- CI does not depend on live npm or OSV requests.
- Security behavior is explicitly tested.
- Known limitations and unresolved warnings are documented.

---

## Stage 12: Deployment, Documentation and Release

**Estimated effort:** 6 hours

### Objective
Publish a working, documented and reviewer-ready project.

### Work involved
- Build and deploy the frontend.
- Deploy the backend using a lightweight Python service.
- Configure environment variables and CORS.
- Configure frontend routing fallback.
- Add static example snapshots.
- Complete architecture and methodology documentation.
- Update the main README.
- Prepare a demonstration workflow.
- Verify deployment cold starts and restart behavior.

### Likely files
- `docs/architecture.md`
- `docs/methodology.md`
- `docs/calibration.md`
- `public/examples/`
- `README.MD`
- Hosting configuration files.

### Deliverables
- Public frontend and backend.
- Working health endpoint.
- Static examples.
- Complete setup documentation.
- Deployment URLs.
- Demonstration-ready project.

### Testing and verification
- Clean-browser upload flow.
- Cold-start and health checks.
- Backend restart behavior.
- Static example availability.
- Frontend routing.
- Report download.
- Basic desktop and mobile rendering.

### Definition of done
- A reviewer can run or explore the project using clear instructions.
- The frontend and backend communicate correctly in production.
- Limitations are documented.
- Deployment does not require unnecessary infrastructure.

---

# 5. Timeline and effort summary

| Stage | Estimated hours | Status |
|---|---:|---|
| 1. Repository foundation | 6 | Completed |
| 2. API contracts | 5 | Next |
| 3. Lockfile parsing | 8 | Pending |
| 4. Graph builder | 8 | Pending |
| 5. Structural metrics | 8 | Pending |
| 6. OSV integration | 7 | Pending |
| 7. SQLite and analysis API | 9 | Pending |
| 8. Dashboard shell | 9 | Pending |
| 9. Interactive graph | 8 | Pending |
| 10. Manifest estimation | 12 | Post-MVP |
| 11. Hardening | 9 | Pending |
| 12. Deployment and release | 6 | Pending |
| **Total** | **95** | |

### Realistic calendar estimate

- Full-time with AI assistance: 3–4 weeks.
- 12–15 hours per week: 6–8 weeks.
- 6–8 hours per week: 10–12 weeks.

These are planning estimates, not deadlines.

---

# 6. Critical path

The primary MVP sequence is:

**Stage 1 → Stage 2 → Stage 3 → Stage 4 → Stage 5 → Stage 6 → Stage 7 → Stage 8 → Stage 9**

Stage 10 is post-MVP and must not delay the lockfile-based MVP.

Stages 11 and 12 prepare and publish the release. Hardening can begin with the completed MVP rather than requiring Stage 10 first.

### Highest-risk stages

1. Stage 4: installation-instance identity and dependency resolution.
2. Stage 5: dominator calculations and graph performance.
3. Stage 6: OSV pagination, deduplication and uncertainty handling.
4. Stage 7: analysis job lifecycle and SQLite behavior.
5. Stage 9: Cytoscape performance on the target laptop.
6. Stage 10: npm semver compatibility and registry behavior.

---

# 7. MVP completion criteria

The first genuine MVP is complete after Stage 9.

A user must be able to:

1. Upload `package.json` and `package-lock.json`.
2. Receive exact lockfile-based dependency graph data.
3. Query OSV for eligible logical package identities.
4. Inspect vulnerable and structurally interesting packages.
5. Understand direct dependency attribution.
6. Explore the interactive dependency graph.
7. Review structural chokepoints and dependency paths.
8. Download a JSON report.
9. Understand when information is incomplete, unavailable or unverified.

Manifest-only estimated resolution is not required for MVP completion.

---

# 8. AI coding-agent execution rules

These rules apply to Antigravity, VS Code Copilot and any other coding agent used in this project.

1. Read the technical specification and this roadmap before implementation.
2. Work only on the currently assigned stage.
3. Inspect existing code before creating or modifying files.
4. Respect established architecture and decisions.
5. Do not independently redesign the project.
6. Do not implement future-stage functionality.
7. Do not modify unrelated files.
8. Avoid unnecessary dependencies and resource-intensive services.
9. Run the verification commands required for the assigned stage.
10. Report actual test results, not assumed results.
11. List all created and modified files.
12. Document unresolved issues and technical decisions.
13. Do not commit or push unless explicitly instructed.
14. Stop after completing the assigned stage.

**Stage approval rule:** Every stage requires review and explicit approval before the next stage begins.

The coding agent must never automatically continue to the next stage.

---

# 9. Project progress log

| Stage | Status | Notes |
|---|---|---|
| Stage 1 | Completed | Foundation implemented, verified and pushed |
| Stage 2 | Next | API contracts and frontend integration |
| Stage 3 | Pending | Lockfile parsing |
| Stage 4 | Pending | Installation-instance graph |
| Stage 5 | Pending | Structural metrics |
| Stage 6 | Pending | OSV integration |
| Stage 7 | Pending | SQLite and analysis API |
| Stage 8 | Pending | Dashboard shell |
| Stage 9 | Pending | Interactive graph and MVP |
| Stage 10 | Post-MVP | Manifest estimation and package lookup |
| Stage 11 | Pending | Hardening and testing |
| Stage 12 | Pending | Deployment and release |

**Last updated:** 29 November 2026

Update this roadmap only when a stage status, scope, estimate or architectural decision actually changes. Record implementation details and test results separately in `STAGE_RESULTS.md`.