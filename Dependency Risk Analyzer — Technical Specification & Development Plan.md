# Dependency Risk Analyzer — Technical Specification & Development Plan

*Status: v1.0 planning draft · 28 Nov 2026 · planning only, no implementation code.*

**Legend.** **\[V\]** = checked against official documentation while writing this spec. **\[VERIFY\]** = assumption an implementer must confirm (usually with a contract test) before relying on it. Source URLs are listed in §6 and §12.

> **Stage 7 contract update:** The approved MVP submission requires both `package.json` and `package-lock.json`; the lockfile is authoritative and manifest-only estimation is deferred to Stage 10. The JSON analysis routes already defined by the backend are the Stage 7 API. Earlier optional-lockfile, simulated-mode, multipart-upload, and additional endpoint proposals below are not part of this stage.

## 1. Project overview and refined MVP

**What it is.** A web tool that takes an npm project (`package.json` plus optional `package-lock.json`) or one npm package name, builds the dependency graph, looks up known advisories in OSV, measures graph structure with NetworkX, and shows the result in a dashboard where every statement is traceable to its source: the lockfile, the npm registry, OSV, or a stated heuristic.

**Honest differentiation.** `npm audit`, Dependabot, Snyk, Socket and deps.dev already detect advisories. This project does not compete on detection. Its value is *explanation*: for every flagged package it shows the path from your root, which direct dependency brought it in, and how many packages exist only because of that direct dependency (dominator analysis). The UI states plainly that it is not a replacement for SCA tooling.

**MVP definition of done**

1. **Project analysis.** Upload `package.json` (+ lockfile). With a lockfile the tree is exact (*lockfile mode*). Without one the tree is estimated (*simulated mode*) and a banner says so.
2. **Package analysis.** Search npm, choose a version, get a simulated tree.
3. **Advisories.** OSV lookup per exact `name@version`: identifiers, severity, fixed versions, references, and the path from the root.
4. **Structure.** Counts, depth, duplicate versions, cycles, and *chokepoints* (direct dependencies ranked by how many packages exist only because of them).
5. **Interactive views.** Focused Cytoscape graph (≤400 visible nodes), packages table, findings list, details panel.
6. **Data-quality honesty.** Every result states its resolution mode, whether OSV lookups were complete, and whether limits truncated the graph.
7. **Deployed**, with a README that documents methodology and limitations.

**Deferred (not MVP):** yarn/pnpm lockfiles; lockfileVersion 1; `overrides`/`resolutions`; workspaces beyond treating `link` entries as local nodes; auto-peer-dependency simulation; ecosystem-wide reverse dependents; full-packument signals (last publish date, maintainer count); license analysis; SBOM export; accounts/history; AI summaries; upgrade suggestions; GitHub/CI integrations; other ecosystems; deps.dev integration (kept as a possible future `Resolver` implementation).

## 2. Requirements

### 2.1 Personas

| Persona | Need | Success looks like |
| --- | --- | --- |
| **P1 Package evaluator** (student/junior dev) | "What am I pulling in if I add `X`?" | Types a name, sees size of tree, known advisories, deprecated packages in under 30 s |
| **P2 Project owner** | "Which of my dependencies is the problem and why is it in my tree?" | Uploads files, sees flagged package, its path, and the direct dependency to act on |
| **P3 Reviewer/interviewer** | Judge engineering quality in a 60 s demo | Example gallery loads instantly; methodology page shows clear, defensible reasoning |

### 2.2 Functional requirements

| ID | Requirement | Priority |
| --- | --- | --- |
| FR-1 | Accept `package.json` (required) and `package-lock.json` (optional) via upload; validate type, size, structure | Must |
| FR-2 | Parse lockfileVersion 2 and 3 (`packages` map); reject v1/unknown with an actionable message | Must |
| FR-3 | Build exact graph from the lockfile without contacting the registry for resolution | Must |
| FR-4 | Without lockfile, build a simulated graph from registry metadata, labelled as an estimate | Must |
| FR-5 | Search packages by name (registry search) and analyze a chosen `name@version` | Must |
| FR-6 | Query OSV in batches for every registry-sourced `name@version`; handle pagination and failures | Must |
| FR-7 | Report advisories with IDs, aliases, severity (+ source of severity), fixed versions, references | Must |
| FR-8 | Report root→package path(s) and the direct dependencies through which each flagged package is reachable | Must |
| FR-9 | Compute structural metrics (§5) and list top chokepoints | Must |
| FR-10 | Report maintenance indicators (deprecated, behind latest, install scripts) within a request budget | Should |
| FR-11 | Report heuristic warnings and data-quality notes as separate finding classes | Must |
| FR-12 | Interactive graph: select, path highlight, expand neighbours, filter by scope/severity, search by name | Must |
| FR-13 | Packages table with sort/filter; details panel per package | Must |
| FR-14 | Download the full report as JSON | Should |
| FR-15 | Static example analyses that load without the backend | Should |
| FR-16 | Methodology page explaining each metric and finding class | Must |

### 2.3 Non-functional requirements

| ID | Requirement |
| --- | --- |
| NFR-1 | **Correctness over completeness:** never present "no data" as "safe"; never present a heuristic as a confirmed vulnerability |
| NFR-2 | **Performance:** lockfile analysis with ≤1,500 packages completes in ≤15 s warm-cache; simulated ≤60 s cold (limits in §10) |
| NFR-3 | **Resource use:** single process, one worker, ≤2 concurrent analyses, graph ≤5,000 nodes in memory, no background services |
| NFR-4 | **Security:** uploaded files are parsed as data only, never executed; no user-controlled outbound URLs (§10) |
| NFR-5 | **Privacy:** uploads are not stored; only derived name/version graphs are kept, for 24 h; the UI discloses that package names/versions are sent to registry.npmjs.org and api.osv.dev |
| NFR-6 | **Testability:** graph and risk logic are pure functions with no I/O |
| NFR-7 | **Reliability:** partial failures yield a result marked `partial`, never a silent gap |
| NFR-8 | **Accessibility/clarity:** severity never conveyed by colour alone; no heavy animation |
| NFR-9 | **Maintainability:** typed end to end (Pydantic → OpenAPI → generated TypeScript types); modules ≤ \~300 lines |
| NFR-10 | **Portability:** runs on Windows 10 without Docker; deployable on a free tier with an ephemeral disk |

### 2.4 Primary user journeys

1. **Evaluate a package (P1):** landing → type `express` → pick version (default `latest`) → progress screen → dashboard (summary, graph, flagged packages).
2. **Audit a project (P2):** landing → drop `package.json` + `package-lock.json` → progress → dashboard → click a flagged node → path highlighted, "introduced via `<direct dep>`", fixed versions shown → open advisory link.
3. **Audit without a lockfile (P2):** same, with a banner: *"Estimated tree — upload your lockfile for exact versions."*
4. **Demo (P3):** landing → example gallery → instant dashboard from a static snapshot.

## 3. System architecture

### 3.1 Responsibilities

| Layer | Responsible for | Explicitly not responsible for |
| --- | --- | --- |
| **React SPA** | Input UX, polling job status, rendering results, graph interaction, client-side pre-checks (type/size) | Parsing lockfiles, calling npm/OSV, any risk logic |
| **FastAPI routers** | HTTP contract, validation, rate limiting, error mapping | Business logic |
| **Service layer** | Orchestrating an analysis (parse → resolve → OSV → enrich → analyze → store), job lifecycle | Protocol details of external APIs |
| **Parsers** | Safe, bounded parsing of `package.json` and lockfile into typed models | Network access |
| **Resolvers** | Turn a manifest/lockfile into a resolved tree (`LockfileResolver`, `RegistryResolver`) | Risk interpretation |
| **Clients** | The only code that talks to npm registry and OSV (timeouts, retries, caching, host allowlist) | Business rules |
| **Graph layer** | Build `networkx.DiGraph`, compute metrics | I/O |
| **Findings engine** | Convert metrics + advisories + metadata into classified findings | Fetching data |
| **SQLite** | Disposable cache + 24 h result snapshots | Source of truth for anything retrievable from APIs |

### 3.2 Architecture diagram (Mermaid source — renders on GitHub)

```mermaid
flowchart LR
  subgraph Browser
    UI[React SPA<br/>Vite + TS + Tailwind]
    CY[Cytoscape.js<br/>graph view]
    UI --- CY
  end
  subgraph Backend["FastAPI - single process"]
    R[Routers /api/v1]
    S[Analysis service<br/>+ in-process job manager]
    P[Parsers<br/>package.json, lockfile]
    RS[Resolvers<br/>Lockfile / Registry]
    G[Graph layer<br/>NetworkX build + metrics]
    F[Findings engine]
    C[Clients<br/>npm registry, OSV]
    DB[(SQLite<br/>cache + snapshots)]
  end
  NPM[(registry.npmjs.org)]
  OSV[(api.osv.dev)]
  UI -->|REST JSON + polling| R
  R --> S
  S --> P --> RS
  RS --> C
  S --> G --> F
  F --> C
  C --> NPM
  C --> OSV
  C <--> DB
  S <--> DB
```

### 3.3 Data flow: input to report

1. SPA sends upload (multipart) or `{name, version}` to `POST /api/v1/analyses/...`.
2. Router validates size/type and rate limit, computes an input fingerprint (SHA-256 of normalized inputs + options + `ANALYSIS_VERSION`). A fresh identical snapshot is returned immediately.
3. Otherwise the service creates an analysis record (`queued`) and starts an `asyncio` task; response is `202 {analysis_id}`.
4. **Parse** (bounded, in memory). Phase = `parsing`.
5. **Resolve.** Lockfile present → `LockfileResolver` (no network). Otherwise → `RegistryResolver` (BFS over abbreviated packuments, cached, concurrency-limited). Phase = `resolving`, with `done/total`.
6. **Build graph** (`DiGraph`, package-version nodes) and classify scope.
7. **OSV**: `querybatch` for all eligible `name@version` (chunked, paginated), then `GET /v1/vulns/{id}` for IDs not already cached at the same `modified`. Phase = `advisories`.
8. **Enrich** maintenance flags: free in simulated mode (packuments already fetched); in lockfile mode, a prioritized budget of packument fetches (direct deps → flagged → highest exclusive reach). Phase = `enriching`.
9. **Analyze**: metrics, paths, findings. Phase = `analyzing`.
10. Persist gzip'd JSON snapshot (24 h TTL); mark `done` (or `partial` / `failed`).
11. SPA polls `GET /analyses/{id}` (1 s interval, backing off), then loads summary, graph (focused view), packages, details on demand.

### 3.4 Caching and database roles (summary; schema in §9)

| Cache | Key | TTL / validity | Purpose |
| --- | --- | --- | --- |
| In-process LRU (loaded snapshots) | analysis id | 5 entries | Avoid re-inflating graphs per request |
| `registry_cache` | package name | 6 h (404: 10 min) | Reduced packument projection, not raw JSON |
| `osv_query_cache` | name + version | 6 h | List of `{id, modified}` |
| `osv_vuln` | vuln id | Valid while `modified` matches querybatch result | Full advisory records |
| `analysis` | id / fingerprint | 24 h | Shareable snapshot |

All caches are **disposable**: an empty DB must never break correctness (§12).

## 4. Dependency data model and graph representation

### 4.1 Inputs

**`package.json` fields consumed:** `name`, `version`, `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`, `peerDependenciesMeta`, `bundleDependencies`/`bundledDependencies`. Everything else is ignored. Each dependency map must be `{string: string}`; names are validated against a strict pattern (§10). Parsing is plain JSON (`json.loads` on size-capped bytes); `RecursionError`/`ValueError` become `400`.

**Lockfile (`package-lock.json`) \[V\]:** `lockfileVersion` 2 = npm 7/8, 3 = npm 9+. The `packages` object maps locations to descriptors; the root project has key `""`; others use paths relative to the root such as `node_modules/foo/node_modules/bar`. Descriptor fields used: `version`, `resolved`, `integrity` (presence only), `link`, `dev`, `optional`, `devOptional`, `inBundle`, `hasInstallScript`, `dependencies`, `optionalDependencies`; plus, **\[VERIFY against real fixtures\]**, `peer`, `peerDependencies`, `peerDependenciesMeta`, `devDependencies` (root), and `name` on aliased entries. v2 also contains a legacy `dependencies` tree; **ignore it when `packages` exists** (npm itself does). v1 or missing `packages` → reject with: *"Regenerate with npm ≥ 7: `npm install --package-lock-only`."*

### 4.2 Declared range vs resolved version

- A **range** (`^4.17.0`) lives on the **edge** as `range`; a **resolved version** (`4.17.21`) lives on the **node**.
- Lockfile mode: resolved versions come from descriptors (exact, authoritative for that project).
- Simulated mode: resolved versions are *computed* (max satisfying version). They are estimates and every node/edge carries `resolution: "simulated"`.
- A `package.json` alone cannot give exact versions; the spec never claims otherwise.

### 4.3 Lockfile edge derivation (Node resolution rule)

For each descriptor at location `L` and each declared dependency name `N` (from `dependencies`, `optionalDependencies`, and — at root — `devDependencies`; peers if present):

1. Candidate = `L + "/node_modules/" + N` (for root `L=""`: `node_modules/N`).
2. If the candidate exists in `packages` → target found (if it has `link: true`, follow its `resolved` to the link target entry).
3. Else remove the last `node_modules/<pkg>` segment from `L` (a scoped package counts as one segment: `node_modules/@s/p`) and retry from step 1; stop after trying the root.
4. Not found: `optional` → expected, record `skipped_optional`; `peer` → record `peer_not_installed`; required → `data_quality` finding *"lockfile is incomplete for `N` under `L`"*.

A descriptor's real package name is its `name` field if present (aliases such as `npm:real@1`), otherwise the last path segment(s) after the final `node_modules/`.

### 4.4 Node identity and source types

- **Node id = `name@version`** (package-version level, not install-path level). Identical `name@version` installed at several paths collapses to one node with `install_count`. Trade-off: the graph models *logical* dependencies, which is what advisories and impact analysis need; it does not model `node_modules` placement.
- Different versions of one name are distinct nodes (duplicate-version finding, §5).
- **Source type** classification, from the lockfile `resolved`/`version` or the range string: `registry` (resolved host is `registry.npmjs.org`), `registry_other` (another host), `git`, `tarball` (http/file tarball), `file`, `link`/`workspace`, `alias`, `unknown`.
- **OSV eligibility rule:** only `registry` nodes with a valid semver version are sent to OSV. Everything else gets `osv_status: "skipped"` plus a reason. This prevents false matches (e.g., a private package that shares a public name) and avoids leaking private names.

### 4.5 Graph representation and decision

**`networkx.DiGraph`, edge direction = "depends on"** (`A → B` means A requires B). A `MultiDiGraph` is rejected: one parent can reach the same child through several declaration kinds (e.g. `dependencies` and `peerDependencies`), which we merge into one edge with a `kinds` set; `immediate_dominators`, `ancestors`, `descendants` and SCC condensation are simpler and faster on `DiGraph`, and nothing in the MVP needs parallel edges.

**Node attributes**

| Attr | Type | Notes |
| --- | --- | --- |
| `id` | str | `name@version` (graph key) |
| `name`, `version` | str | Scoped names kept verbatim (`@scope/pkg`) |
| `is_root` | bool | Exactly one root |
| `source` | enum | §4.4 |
| `scope` | `prod`/`optional`/`dev` | §4.6 |
| `resolution` | `lockfile`/`simulated`/`unresolved` |  |
| `install_count` | int | Lockfile mode only |
| `deprecated` | str \| None | Registry message, if checked |
| `has_install_script` | bool \| None | `None` = not checked |
| `latest_version` | str \| None | `dist-tags.latest`, if checked |
| `osv_status` | `ok`/`skipped`/`error`/`pending` | Never infer "safe" from `pending`/`error` |
| `advisory_ids` | list\[str\] | References into the advisory table (kept outside the graph) |

**Edge attributes**

| Attr | Type | Notes |
| --- | --- | --- |
| `kinds` | set of `prod`/`dev`/`optional`/`peer`/`peer_optional` | Merged declaration kinds |
| `range` | str | Declared range (first kind wins; others in `ranges` map) |
| `resolution` | `lockfile`/`simulated` |  |

Heavy data (advisory bodies, metadata) stays in side tables keyed by node id; the graph carries only what algorithms need.

### 4.6 Handling rules for hard cases

| Case | Rule |
| --- | --- |
| **Repeated names, different versions** | Separate nodes; `duplicate_versions` structural finding listing versions and dependents |
| **Scoped packages** | Name includes scope; URL path uses `%2F` for the slash (§6, **\[VERIFY\]** with a contract test) |
| **Dev dependencies** | Only the *root's* `devDependencies` are installed by npm; dependencies' dev deps are ignored. Root dev edges get `kind=dev` |
| **Optional dependencies** | Included, `kind=optional`; failure to resolve/install is expected. Lockfile lists optional deps for all platforms (e.g. per-OS binaries), so headline counts are shown with a scope breakdown, optional nodes filterable |
| **Peer dependencies** | Lockfile mode: edges derived like any other (npm ≥7 installs peers). Simulated mode: **not auto-resolved**; declared peers are listed as `declared_peers` on the node and a `data_quality` note explains why |
| **Scope computation** | `prod` = reachable from root via non-dev, non-optional edges; `optional` = reachable via non-dev edges but not `prod`; `dev` = the rest. Cross-check with lockfile `dev/optional/devOptional` flags; disagreement → `data_quality` finding |
| **Cycles** | Allowed in `DiGraph`. Depth uses BFS (cycle-safe). DAG-only metrics run on `nx.condensation`. SCCs of size >1 reported as `cycle` structural findings |
| **Missing metadata** (404, malformed packument, absent fields) | Node stays, `resolution: unresolved`, reason recorded, never dropped silently |
| **Bundled dependencies** (`inBundle`) | Node kept, flagged `bundled`; OSV still queried by name@version |
| **Lockfile/manifest drift** | Compare lockfile root `packages[""]` dependency names/ranges with uploaded `package.json`; mismatch → `data_quality` finding |
| **Non-registry specs** (`git+`, `file:`, `workspace:`, tarball URLs) | Leaf node with `source` ≠ `registry`; not expanded in simulated mode; `heuristic` finding |

### 4.7 Package analysis (Workflow B) — separate resolution pipeline: **yes**

Both workflows share one `Resolver` interface (`resolve(manifest) → ResolvedTree`). Implementations: `LockfileResolver` (offline, exact) and `RegistryResolver` (online, simulated). Workflow B and Workflow A-without-lockfile both use `RegistryResolver`.

**`RegistryResolver` algorithm (BFS, deterministic ordering):**

1. Root = chosen `name@version`, or the uploaded manifest as a pseudo-package. For a *published* package, consider only `dependencies` and `optionalDependencies` (consumers do not install its dev deps). For an uploaded project, add root `devDependencies`.
2. Queue `(parent_id, dep_name, range)`; skip names/ranges classified non-registry (leaf).
3. For each unique `dep_name`, fetch the **abbreviated packument** \[V\] (cached, concurrency-limited). Build a reduced projection (§6).
4. Select the version: dist-tag if the range is a tag; otherwise the maximum version satisfying the npm range, excluding prereleases unless the range opts in. Memoize `(name, range) → version` within the analysis.
5. Create/lookup node `name@version`; add edge; enqueue that version's `dependencies` + `optionalDependencies`.
6. Stop conditions (each recorded in `limits_hit`, never silent): `MAX_NODES`, `MAX_DEPTH`, `MAX_REGISTRY_REQUESTS`, wall-clock timeout.

**Known divergences from real `npm install` (documented in the UI/README, quantified by a calibration script — task T4.6):** npm's version picker has extra preferences (e.g. dist-tags, deprecation, engines) **\[VERIFY\]**; peer resolution is skipped; dedupe/placement differences can change which of several satisfying versions is chosen; `overrides` ignored; private registries unsupported.

## 5. NetworkX algorithms and risk methodology

### 5.1 Evaluation of candidate algorithms

| Algorithm / metric | Verdict | Reason |
| --- | --- | --- |
| BFS shortest-path depth (`nx.single_source_shortest_path_length`) | **Use** | Cycle-safe "how deep is it buried" |
| Longest chain on condensed DAG (`nx.condensation`, `nx.dag_longest_path_length`) | **Use** (cheap) | Worst-case chain length for the summary card |
| In-degree (`G.in_degree`) | **Use** | Raw count of direct dependents (fan-in) |
| `nx.ancestors` / `nx.descendants` | **Use** | Dependents (impact inside this tree) and transitive dependency count |
| **Dominators** (`nx.immediate_dominators`) → exclusive reach | **Use — the core insight** | Answers "what disappears if this package is removed?" |
| Strongly connected components (`nx.strongly_connected_components`) | **Use** | Cycle detection; prerequisite for DAG metrics |
| Shortest / k-shortest paths (`nx.shortest_path`, `nx.shortest_simple_paths` + `itertools.islice`) | **Use** | Evidence paths root → flagged package, k ≤ 5 |
| Betweenness centrality | **Defer** | Exact is O(V·E) (too slow in pure Python at 2–5k nodes); sampled (`k=`) gives noisy rankings; dominators + dependents answer the practical question better |
| Articulation points / bridges | **Reject** | Undirected notion; dominators are the correct rooted-directed equivalent |
| PageRank | **Reject** | Measures random-walk popularity, not removal impact or risk; in NetworkX 3.x it also pulls in SciPy **\[VERIFY\]**, a heavy dependency for a free host |
| Degree centrality (normalized) | **Reject** | Raw counts are more interpretable than normalized fractions |
| Weakly connected components | **Sanity check only** | A rooted tree is one component by construction; more than one signals a build bug |
| `nx.all_simple_paths` | **Reject** | Exponential; use k-shortest and "reachable via N direct deps" instead |
| Closeness / eigenvector | **Reject** | No interpretable meaning for dependency risk |

### 5.2 Selected algorithms

**A. Depth (BFS)** — *Measures:* minimum number of hops from the root. *Why:* deep packages are harder for the owner to influence and indicate long supply chains. *Interpret:* "depth 1" = direct dependency; compare within the same project, not across projects. *Cost:* O(V+E).

**B. Longest chain** — *Measures:* the longest dependency chain after collapsing cycles. *Why:* worst-case path length for a compromise or breakage to propagate. *Interpret:* a single number on the summary card, with the chain itself viewable. *Cost:* O(V+E).

**C. Fan-in (in-degree)** — *Measures:* number of distinct packages in the tree that directly require this node. *Why:* a heavily shared package affects many parents. *Interpret:* high fan-in plus an advisory means one upgrade can fix many paths. *Cost:* O(1) per node.

**D. Transitive dependents and dependencies (`ancestors`/`descendants`)** — *Measures:* `dependent_count` = packages that directly or indirectly require this node (blast radius **within the analyzed tree only**); `transitive_dep_count` = packages this node pulls in. *Why:* separates "heavy" packages (large `transitive_dep_count`) from "load-bearing" ones (large `dependent_count`). *Interpret:* this is *not* ecosystem-wide downstream impact; the UI label says "within this project". *Cost:* O(V+E) per node; for all nodes use reachability bitsets (Python ints) over the condensed DAG in topological order (O(V+E) big-int ops) once V exceeds \~1,500. *Naming note:* the brief's "downstream dependency counts" is split into these two unambiguous metrics.

**E. Dominators and exclusive reach (`nx.immediate_dominators(G, root)`)** — *Measures:* node *d* dominates *v* if every path root→*v* passes through *d*. `exclusive_reach(d)` = number of **other** nodes dominated by *d* = size of *d*'s subtree in the dominator tree minus 1. *Why:* for a direct dependency, this is exactly "how many packages would leave my tree if I dropped this one dependency" — the most actionable structural number available. For a vulnerable deep package it shows which single upstream package gates it. *Interpret:* high exclusive reach = costly to replace *and* a chokepoint for supply-chain compromise; ranking is relative (top 5), with no invented thresholds. Unreachable nodes are absent from the result and must be reported as a build bug. *Cost:* near-linear in practice (NetworkX implements an iterative dominator algorithm; **\[VERIFY\]** runtime on a 5,000-node fixture; budget ≤1 s). *Validation:* property test comparing dominator-subtree sizes with brute-force "delete node, recompute reachability" on random small graphs (task T2.5).

**F. `via_direct` attribution** — *Measures:* for each node, the set of the root's direct dependencies from which it is reachable (one reachability set per direct dependency; cost O(D·(V+E))). *Why:* tells the user which direct dependency to look at. *Interpret:* "reachable via 3 of your 14 direct dependencies" means a single upgrade of one may not fix it.

**G. Path evidence** — shortest path first, plus up to 4 more via `shortest_simple_paths` with a time/iteration cap. Never enumerate all paths.

### 5.3 Risk assessment methodology — five finding classes, no composite score

Findings are never merged into one number. Each carries `kind`, `rule_id`, `confidence`, `evidence`, and `source`.

| `kind` | `confidence` | Meaning | Source | Allowed wording |
| --- | --- | --- | --- | --- |
| `advisory` | **confirmed** | OSV lists an advisory whose affected data matches this *exact* `name@version` | OSV records | "Known advisory present (OSV)" — never "your app is vulnerable" (reachability/exploitability unknown) |
| `structural` | **measured** | Objective graph facts: duplicates, cycles, chokepoints, depth, fan-in | NetworkX on our graph | "Observation", not "risk" |
| `maintenance` | **registry fact** | `deprecated` message; N major versions behind `latest`; has install script | npm registry | "Indicator"; install scripts are a *signal*, not a defect |
| `heuristic` | **heuristic** | Non-registry source, wildcard/open-ended range on a direct dependency, prerelease in `prod` scope | Rule on declared data | "Warning"; rule text visible on the methodology page |
| `data_quality` | **meta** | Simulated resolution, lockfile drift/incomplete, truncation, OSV partial failure, packages not checked | Our pipeline | Always shown above results when present |

**Rules to prevent mislabeling**

1. Only `advisory` findings may use the words *vulnerability/vulnerable/CVE*.
2. `advisory` severity shows its source: `CVSS v3/v4 base score` computed from the OSV vector, or the database's own label (`database_specific.severity`), or `unknown`. `unknown` is displayed as unknown, never as low.
3. Malicious-package advisories (OSV `MAL-` IDs) are shown as a distinct category above severity buckets; they carry no CVSS.
4. Ordering is **lexicographic and explainable**: malicious → severity bucket (critical > high > medium > low > unknown) → `dependent_count` → name. No weights, no hidden score.
5. "No advisories" is shown as *"No known advisories in OSV at \<time>"* and is replaced by *"Not checked"* for any package with `osv_status` ≠ `ok`.
6. Structural findings use rank ("top 5 by exclusive reach"), not arbitrary thresholds. Any threshold that must exist (e.g. open-ended range detection) is documented in `docs/methodology.md` and shown in the UI tooltip.
7. Maintenance data never changes advisory severity.

## 6. External API integration specification

### 6.1 Shared HTTP client rules (both services)

| Rule | Value |
| --- | --- |
| Host allowlist | `registry.npmjs.org`, `api.osv.dev` only; base URLs come from config and are validated at startup; redirects to other hosts are refused |
| Headers | Descriptive `User-Agent: dependency-risk-analyzer/<version> (+<repo url>)`; `Accept-Encoding: gzip` |
| Timeouts | connect 5 s, read 20 s, total 30 s |
| Retries (GET and idempotent POST) | On 429, 502, 503, 504, connect/read timeouts: up to 3 retries, exponential backoff with jitter (\~0.5 s, 1 s, 2 s), honour `Retry-After`. No retry on 4xx other than 429 |
| Concurrency | Registry: semaphore 12. OSV: semaphore 4 |
| Response cap | Stream and abort above 15 MB (registry docs state full metadata can exceed 10 MB for some packages **\[V\]**) |
| Failure mapping | Client raises domain errors (`UpstreamUnavailable`, `UpstreamBadResponse`, `NotFound`); services decide whether that means "unresolved node", "partial analysis", or "failed analysis" |

### 6.2 npm Registry API

Base `https://registry.npmjs.org`. Official reference: `github.com/npm/registry` (`docs/REGISTRY-API.md`, `docs/responses/package-metadata.md`). **The docs state no rate limit \[VERIFY\]**, so the spec self-limits conservatively.

| # | Endpoint | Purpose | Parameters | Response fields used | Limitations / errors |
| --- | --- | --- | --- | --- | --- |
| R1 | `GET /{package}` with `Accept: application/vnd.npm.install-v1+json` **\[V\]** | Abbreviated packument: all versions and their dependency maps | `package` in path; scoped names URL-encode the slash (`@scope%2Fname`, **\[VERIFY\]** with a scoped-package contract test) | Top: `name`, `modified`, `dist-tags`, `versions`. Per version: `name`, `version`, `deprecated`, `dependencies`, `optionalDependencies`, `peerDependencies`, `peerDependenciesMeta`, `bundleDependencies`, `hasInstallScript`, `os`, `cpu`, `engines`, `dist` | No `time`, `license`, or `maintainers` (full document only). Can be multi-MB for packages with thousands of versions. `404` = unknown package. Missing `versions` = bad response |
| R2 | `GET /{package}/{version}` (`version` is a version or `latest`) **\[V\]** | Full manifest of one version (license, repository, homepage) | path params | Whatever the publisher put in package.json | Optional, lazy, only for the details panel. Not on the critical path |
| R3 | `GET /-/v1/search?text=&size=&from=` **\[V\]** | Package search for the search box | `text` (required), `size` (default 20, max 250), `from`; optional weights `quality`, `popularity`, `maintenance` in 0–1 | `objects[].package.{name, version, description}`, `total` | Fuzzy ranking; npm's `score` block is npm's own heuristic and is **not used** by this project's methodology. Self-limit: `size=8`, debounce 300 ms, min 2 chars, cache 10 min |

**Reduced packument projection (what we cache and keep in memory):** `name`, `modified`, `dist_tags`, and per version only `dependencies`, `optionalDependencies`, `peerDependencies`, `peerDependenciesMeta`, `deprecated`, `hasInstallScript`, `os`, `cpu`. Dropped: `devDependencies` (not installed for published packages), `dist`, `bin`, `funding`, `directories`. This bounds memory on an 8 GB laptop and a small free host.

**Not used in MVP:** the downloads API (`api.npmjs.org`), full packuments (`time`), deps.dev. Each can be added behind the same client/resolver interfaces later.

### 6.3 OSV API

Base `https://api.osv.dev`. Official docs: `google.github.io/osv.dev/api/`. **\[V\]** The API docs state no rate limits currently, and a 32 MiB response size limit on HTTP/1.1 (none on HTTP/2). The docs page for `querybatch` does **not** state a maximum number of queries per request **\[VERIFY\]**: configure a default chunk of 500 and halve adaptively on `400`/`413`.

| # | Endpoint | Purpose | Request | Response fields used | Limitations / errors |
| --- | --- | --- | --- | --- | --- |
| O1 | `POST /v1/querybatch` **\[V\]** | Which advisories affect each `name@version` | `{"queries":[{"package":{"name":"<npm name>","ecosystem":"npm"},"version":"<exact version>","page_token":"<optional>"}]}`. Use either `version` or a versioned `purl`, never both (`400`) | `results[]` aligned 1:1 with `queries`; each has `vulns[]` of `{id, modified}` only, and optionally `next_page_token` | **Pagination:** a query returning >1,000 vulns, or a batch returning >3,000 in total, yields tokens; re-send *only* those queries with `page_token` until none remain. IDs only: details need O2. Shape of an empty result (`{}` vs `{"vulns":[]}`) **\[VERIFY\]**: treat both as zero |
| O2 | `GET /v1/vulns/{id}` **\[V\]** | Full advisory record | `id` in path, **case-sensitive** (`GHSA-…`) | `id`, `aliases`, `summary`, `details`, `published`, `modified`, `withdrawn`, `severity[{type, score}]`, `affected[{package{name, ecosystem, purl}, ranges[{type, events[{introduced, fixed, last_affected, limit}]}], versions[], database_specific, ecosystem_specific}]`, `references[{type, url}]`, `database_specific`, `schema_version` | `404` for unknown id. Fetch only IDs whose cached copy has a different `modified` |
| O3 | `POST /v1/query` **\[V\]** | Single-package query (same parameters as O1, with pagination) | as O1, one query | Full records | Not used in MVP; listed for completeness |

### 6.4 Advisory normalization rules

**Severity.** In OSV, `severity[].score` is a *string* whose meaning depends on `type` (for `CVSS_V3` and `CVSS_V4` it is a vector such as `CVSS:3.1/AV:N/…`) **\[V\]**. Therefore:

1. For each entry of type `CVSS_V2`, `CVSS_V3` or `CVSS_V4`, compute the base score from the vector with the `cvss` library (supports CVSS 2, 3 and 4 **\[V\]**). Advisory score = highest parsed score; `source` = which version produced it.
2. Bucket by the FIRST qualitative bands: 0.1–3.9 low, 4.0–6.9 medium, 7.0–8.9 high, 9.0–10.0 critical.
3. If no vector parses, fall back to a qualitative label in `database_specific.severity` (GitHub-sourced records use a label such as `HIGH`/`MODERATE` **\[VERIFY in fixtures\]**) and mark `source: database_label`.
4. Otherwise `unknown`. A malformed vector never crashes the analysis; it yields `unknown` plus a debug log.

**Fixed versions.** From `affected[]` entries where `package.ecosystem == "npm"` and `package.name` equals the node's name, collect `fixed` events from `SEMVER`/`ECOSYSTEM` ranges. Display "Fixed in: …" and "Earliest fix above your version" (using the semver adapter for ordering). This is display-only: OSV, not our code, decides whether a version is affected. No fixed event → "No fix listed".

**Other fields.** Deduplicate by union of `id` and `aliases` (prefer the `GHSA-` id as primary, keep CVE as alias). Drop records with `withdrawn`. Treat `MAL-` ids as `malicious`. Keep only `http(s)` reference URLs. Truncate `details` to 4,000 chars and render as plain text (never inject HTML).

### 6.5 Avoiding false "vulnerable" and false "safe"

1. Query only exact resolved versions; never ranges. Strip a leading `v`/`=`; reject anything that is not a valid semver.
2. Apply the OSV eligibility rule (§4.4): registry-sourced nodes only.
3. Do not re-implement affected-range matching; trust OSV's server-side filtering by `version`.
4. Always follow `next_page_token`, otherwise results are silently truncated (a false "safe").
5. Any failed chunk marks its nodes `osv_status: error`; the analysis becomes `partial`; the UI says "Not checked", never "No advisories".
6. In simulated mode, label advisories "for the estimated version" and show the estimate banner.
7. Store `checked_at` on every analysis and display it next to "no advisories" claims.
8. An empty OSV result means *"no advisory known to OSV at that time"*, not proof of safety; the wording is fixed in the UI and methodology page.

**Sources:** docs.npmjs.com/cli/v10/configuring-npm/package-lock-json · github.com/npm/registry/blob/main/docs/responses/package-metadata.md · github.com/npm/registry/blob/main/docs/REGISTRY-API.md · google.github.io/osv.dev/api/ · google.github.io/osv.dev/post-v1-querybatch/ · google.github.io/osv.dev/get-v1-vulns/ · github.com/RedHatProductSecurity/cvss

## 7. Backend specification

### 7.1 Dependencies

Python 3.11+. Runtime: `fastapi`, `uvicorn`, `pydantic` v2, `pydantic-settings`, `python-multipart` (uploads), `httpx`, `networkx`, `cvss`, `semantic-version`. Dev: `pytest`, `pytest-asyncio`, `respx` (httpx mocking), `hypothesis` (graph property tests), `ruff`, `mypy`. **Excluded on purpose:** SciPy, NumPy, pandas, SQLAlchemy, Celery/Redis, Docker.

**Semver decision.** Use `semantic-version`'s `NpmSpec`, which documents support for the npm range grammar **\[V\]**, behind our own `semver_adapter` module so the library can be swapped. A newer zero-dependency alternative (`npm-semver`) exists but is at 0.1.x, so it is not chosen. **\[VERIFY\]** adapter correctness with a table-driven suite of ranges (`^0.x`, `~`, `||`, hyphen ranges, x-ranges, prerelease rules) whose expected results are generated once from the real `semver` npm package on the developer's machine.

### 7.2 Module responsibilities and interfaces (signatures are descriptive)

| Module | Public interface | Notes |
| --- | --- | --- |
| `parsing.package_json` | `parse_manifest(raw: bytes) -> ProjectManifest` | Validates types/names/limits; classifies each spec (registry-range, dist-tag, alias, git, tarball, file, workspace, link) |
| `parsing.lockfile` | `parse_lockfile(raw: bytes) -> LockfileModel` | v2/v3 only; entry-count cap; normalizes aliases |
| `resolution.base` | `Resolver` protocol: `async resolve(source, limits, progress) -> ResolvedTree` | `ResolvedTree` = nodes, edges, `unresolved[]`, `limits_hit[]`, `notes[]` |
| `resolution.lockfile_resolver` | implements `Resolver` | Pure, no network; §4.3 |
| `resolution.registry_resolver` | implements `Resolver` | §4.7; uses `NpmRegistryClient` |
| `resolution.semver_adapter` | `max_satisfying(versions, range)`, `compare(a, b)` | Only place that imports the semver library |
| `graph.builder` | `build_graph(tree) -> nx.DiGraph` | Sets scope, depth; asserts invariants (one root, all nodes reachable) |
| `graph.metrics` | `compute_metrics(G, root) -> GraphMetrics` | Pure; §5 |
| `graph.paths` | `evidence_paths(G, root, target, k) -> list[list[str]]` | k ≤ 5, iteration cap |
| `risk.advisories` | `normalize_osv(record, node) -> Advisory` | §6.4 |
| `risk.maintenance` | `maintenance_indicators(node, projection) -> list[Finding]` | deprecated / behind latest / install script |
| `risk.heuristics` | `heuristic_findings(manifest, G) -> list[Finding]` | Rules listed in §5.3 |
| `risk.findings` | `build_findings(...) -> list[Finding]` | Assigns `kind`, `confidence`, ordering rules |
| `clients.npm_registry` | `get_packument(name)`, `search(text, size)`, `get_version(name, version)` | Cache-through; reduced projection |
| `clients.osv` | `query_batch(pairs) -> dict`, `get_vuln(id) -> dict` | Chunking, pagination, cache-through |
| `services.analysis_service` | `start_project(...)`, `start_package(...)`, `get_status(id)`, `load_result(id)` | Orchestration (§3.3) |
| `services.job_manager` | `submit(coro) -> job`, `status(id)` | `asyncio` tasks, global semaphore (2), per-job timeout, in-memory state mirrored to SQLite on completion |
| `db.repositories` | typed functions per table | stdlib `sqlite3` via `asyncio.to_thread`, WAL, single-writer lock |

**Database access decision:** stdlib `sqlite3` with small repository functions and plain SQL rather than an ORM. Reasons: four tables, no relations, zero extra dependencies, fewer abstractions for coding agents to get wrong. "Database models" are Pydantic row models plus the DDL in §9.

### 7.3 API contract (`/api/v1`)

All bodies are JSON unless stated. Errors use one envelope: `{"error": {"code": str, "message": str, "details": object or null}}`.

| Method | Route | Request | Success response | Purpose |
| --- | --- | --- | --- | --- |
| GET | `/health` | none | `{status, version, uptime_s}` | Liveness + cold-start warm-up ping |
| GET | `/search/packages` | query `q` (2–214 chars), `size` (1–20, default 8) | `{results:[{name, version, description}], total}` | Search box |
| GET | `/packages/versions` | query `name` | `{name, dist_tags:{}, versions:[{version, deprecated}] }` (newest 50 + tags) | Version picker (name in query avoids path-encoding issues) |
| POST | `/analyses/package` | `{name: str, version: str or null, include_optional: bool=true}` | `202 {analysis_id, status, reused: bool}` | Workflow B |
| POST | `/analyses/project` | multipart: `package_json` (file, required), `package_lock` (file, optional), `include_dev` (bool, default true) | `202 {analysis_id, status, reused: bool}` | Workflow A |
| GET | `/analyses/{id}` | none | `AnalysisStatus` | Poll status; includes `summary` when `done`/`partial` |
| GET | `/analyses/{id}/graph` | query `view=focused` or `full`, `focus` (node id), `depth` (1–2), `max_nodes` (≤400 default) | `GraphResponse` | Graph elements; `focus` expands neighbours |
| GET | `/analyses/{id}/packages` | query `q`, `scope`, `severity`, `source`, `sort`, `order`, `page`, `page_size` | `PackagesPage` | Table |
| GET | `/analyses/{id}/node` | query `id` (`name@version`) | `PackageDetail` | Details panel (id in query because scoped names contain `/`) |
| GET | `/analyses/{id}/findings` | query `kind`, `package` | `FindingsResponse` | Findings tab |
| GET | `/analyses/{id}/report` | none | Full JSON with `Content-Disposition: attachment` | Download |
| DELETE | `/analyses/{id}` | none | `204` | Optional privacy control |

**Key schemas**

- **AnalysisStatus:** `id`, `status` (`queued`, `running`, `done`, `partial`, `failed`, `expired`), `phase` (`parsing`, `resolving`, `advisories`, `enriching`, `analyzing`), `progress {done, total}`, `created_at`, `expires_at`, `summary` (optional), `error` (optional envelope).
- **AnalysisSummary:** `target {kind, name, version}`, `resolution_mode`, `generated_at`, `osv_checked_at`, `counts {nodes, direct, transitive, by_scope, by_source}`, `depth {max, longest_chain}`, `advisories {packages_affected, total, by_bucket, malicious}`, `structural {duplicate_names, cycles, top_chokepoints[{id, exclusive_reach}]}`, `maintenance {deprecated, checked, unchecked}`, `quality {partial, truncated, limits_hit[], osv_unchecked, notes[]}`.
- **GraphNode:** `id`, `name`, `version`, `depth`, `scope`, `source`, `is_root`, `severity_bucket` (or null), `advisory_count`, `exclusive_reach`, `dependent_count`, `flags[]`. **GraphEdge:** `source`, `target`, `kinds[]`, `range`. **GraphResponse:** `nodes[]`, `edges[]`, `total_nodes`, `truncated`.
- **PackageDetail:** node fields + `advisories[]`, `paths[][]`, `via_direct[]`, `dependents` (first 50 + total), `dependencies`, `maintenance {deprecated, latest_version, major_behind, has_install_script}`, `findings[]`.
- **Advisory:** `id`, `aliases[]`, `summary`, `details_text`, `severity {bucket, score, source, vector}`, `fixed_versions[]`, `earliest_fix_above_installed`, `references[{type, url}]`, `published`, `modified`, `malicious`.
- **Finding:** `id`, `kind`, `rule_id`, `confidence`, `title`, `description`, `package_ids[]`, `evidence {}`, `source`.

**Error codes:** `invalid_upload` 400 · `payload_too_large` 413 · `invalid_package_name` 422 · `unsupported_lockfile` 422 · `package_not_found` 404 · `analysis_not_found` 404 · `analysis_expired` 410 · `rate_limited` 429 (with `Retry-After`) · `busy` 503 (job slots full) · `upstream_unavailable` 502 (synchronous endpoints only) · `internal_error` 500. A *job* that fails still returns `200` on `GET /analyses/{id}` with `status: failed` and an `error` object.

### 7.4 Cross-cutting backend design

- **Exceptions:** one `AppError(code, http_status, message, details)` hierarchy; global handlers produce the envelope; stack traces never reach clients; clients translate `httpx` exceptions into domain errors.
- **Configuration:** `pydantic-settings`, env prefix `DRA_`: `CORS_ORIGINS`, `DB_PATH`, `REGISTRY_BASE_URL`, `OSV_BASE_URL`, `MAX_PACKAGE_JSON_BYTES`, `MAX_LOCKFILE_BYTES`, `MAX_LOCKFILE_PACKAGES`, `MAX_NODES`, `MAX_DEPTH`, `MAX_REGISTRY_REQUESTS`, `REGISTRY_CONCURRENCY`, `OSV_CHUNK_SIZE`, `ANALYSIS_TIMEOUT_S`, `JOB_CONCURRENCY`, TTL values, `RATE_LIMIT_*`, `ANALYSIS_VERSION`. Defaults in §10.
- **Logging:** standard `logging`, JSON lines, includes analysis id, phase, durations, counts. Never log uploaded content, package lists from uploads, or client IPs beyond a truncated hash.
- **Typing contract:** FastAPI exports OpenAPI; a script generates TypeScript types so frontend and backend cannot drift.
- **Determinism:** sorted iteration everywhere (nodes, edges, findings) so snapshots and tests are stable.

## 8. Frontend specification

### 8.1 Technology decisions

Vite + React + TypeScript (strict) + Tailwind; `react-router`; `@tanstack/react-query` (polling, caching, retries); `cytoscape` **used directly through a small custom hook**. **Decision on `react-cytoscapejs`:** its last npm release (2.0.0) dates from September 2022 and Snyk classes it as inactive **\[V\]**; the wrapper adds little over a 60-line `useCytoscape` hook and risks peer-dependency friction with current React. Layout: built-in `breadthfirst` (directed, rooted at the project) for MVP **\[VERIFY\]** visual quality; `cytoscape-fcose` is the only extension allowed later. No component library; Tailwind utilities only. Types generated from backend OpenAPI (`openapi-typescript`, **\[VERIFY\]** current setup). Tailwind/Vite plugin setup follows the docs current at scaffold time.

### 8.2 Routes

`/` landing · `/analysis/:id` dashboard (`?tab=overview|graph|packages|findings&node=<id>` so views are linkable) · `/examples/:slug` same dashboard fed from `/examples/<slug>.json` (static, no backend) · `/methodology` · `*` not found.

### 8.3 Components

| Area | Component | Displays / does | Key states |
| --- | --- | --- | --- |
| Landing | `ModeTabs` | "Analyze a package" / "Analyze a project" | — |
|  | `PackageSearchBox` | Debounced (300 ms) search; name, version, description; keyboard navigation | idle, loading, no results, error |
|  | `VersionSelect` | Versions from `/packages/versions`; default `latest`; deprecated marker | loading, error |
|  | `ProjectDropzone` | Two slots (`package.json` required, lockfile optional); client pre-checks type and size; clear message if lockfile v1 is detected client-side | empty, ready, invalid |
|  | `PrivacyNotice` | One sentence: package names/versions are sent to npm and OSV; files are not stored | — |
|  | `ExampleGallery` | Cards from `/examples/index.json` | — |
|  | `ColdStartNotice` | Pings `/health` on load; "Waking the server, up to \~1 minute on free hosting" | hidden, waking, failed |
| Progress | `AnalysisProgress` | Phase stepper + `done/total`; failure with retry | running, failed |
| Dashboard | `AnalysisHeader` | Target, mode badge (`Lockfile` / `Estimated`), timestamps, copy link, Download JSON | — |
|  | `QualityBanner` | Data-quality notes (estimated tree, partial OSV, truncation, unchecked count) | none, info, warning |
|  | `SummaryCards` | Packages (direct/transitive), Advisories by bucket + malicious, Depth (max/longest chain), Duplicates, Cycles, Deprecated | loading |
| Overview tab | `ChokepointList` | Top 5 direct dependencies by exclusive reach, each with a one-line explanation | empty |
|  | `FlaggedPackagesList` | Packages with advisories, ordered per §5.3 rule 4, each with "introduced via" | empty = "No known advisories in OSV as of \<time>" |
| Graph tab | `GraphToolbar` | Search by name, scope filter (prod/optional/dev), severity filter, "only flagged + paths", layout re-run, reset | — |
|  | `GraphCanvas` | Cytoscape view of `GraphResponse` | loading, truncated notice |
|  | `GraphLegend` | Colour/shape/size meaning | — |
|  | `NodeDetailsPanel` | See §8.5 | loading, error |
| Packages tab | `PackagesTable` + `FilterBar` | Sortable columns: name, version, scope, depth, dependents, exclusive reach, advisories (max severity), deprecated; server-side paging | empty |
| Findings tab | `FindingsList` | Grouped by `kind`, each group headed by a one-sentence definition and its confidence label | empty |
| Shared | `SeverityBadge`, `ConfidenceTag`, `CopyButton`, `Skeleton`, `ErrorState` | Severity = icon + text + colour | — |

### 8.4 Graph behaviour

- **Default (focused) view**, computed by the backend: root, direct dependencies, every node with an advisory, the shortest path from the root to each flagged node, and the top-5 chokepoints; capped at 400 nodes by severity then reach, with a visible "showing N of M" notice.
- **Encoding:** colour = severity bucket (grey if none/unknown, with an "unknown" outline style, never green); size = clamped log of `exclusive_reach`; dashed border = non-registry or unresolved source; reduced opacity = dev scope; dashed edge = optional/dev.
- **Interactions:** click selects and opens the details panel; the shortest path to the root is highlighted and unrelated nodes dim; double-click or "Expand" calls `/graph?focus=<id>&depth=1`; filters hide/show without re-running layout; search centres and selects the match; keyboard: arrow keys move through the table; `Esc` clears selection.
- **Performance on integrated graphics:** `animate: false` for layouts; core options `hideEdgesOnViewport`, `textureOnViewport`, `pixelRatio: 1` **\[VERIFY on js.cytoscape.org\]**; label drawing limited by `min-zoomed-font-size`; memoized element arrays; no layout re-run on selection; measure initial render of 400 nodes on the target laptop (acceptance threshold in T6.1).

### 8.5 Details panel contents

Identity (name, version, scope, source, depth) · **Advisories** (id with link, aliases, severity with its source, summary, fixed versions, "earliest fix above yours", references) · **Why it is here** (shortest path, "reachable via N of M direct dependencies", direct dependents) · **Structure** (dependents, transitive dependencies, exclusive reach) · **Maintenance** (deprecated message, latest version, major versions behind, install script) · **Findings** for this package. Each block carries its confidence tag. Advisory text is rendered as plain text.

### 8.6 Quality bar

Professional, data-dense, no decorative animation. Empty, loading and error states for every async component. Every number links to a methodology anchor (tooltip text sourced from one shared glossary file).

## 9. SQLite schema

Stage 7 uses the standard-library `sqlite3` module, schema version 1, WAL mode,
`busy_timeout=5000`, `synchronous=NORMAL`, and foreign-key enforcement. The
lockfile-only workflow does not require npm registry caches, so Stage 7 keeps
only analysis lifecycle records and one-to-one result snapshots.

```sql
CREATE TABLE analyses (
  id                 TEXT PRIMARY KEY,
  kind               TEXT NOT NULL CHECK (kind = 'project'),
  input_fingerprint  TEXT NOT NULL,
  status             TEXT NOT NULL CHECK (
    status IN ('queued','running','done','partial','failed','expired')
  ),
  phase              TEXT,
  created_at         TEXT NOT NULL,
  updated_at         TEXT NOT NULL,
  expires_at         TEXT NOT NULL,
  options_json       TEXT NOT NULL,
  error_json         TEXT
);
CREATE INDEX analyses_status_idx ON analyses(status);
CREATE INDEX analyses_expiry_idx ON analyses(expires_at);
CREATE INDEX analyses_fingerprint_idx ON analyses(input_fingerprint, expires_at);

CREATE TABLE analysis_results (
  analysis_id   TEXT PRIMARY KEY REFERENCES analyses(id) ON DELETE CASCADE,
  summary_json  TEXT NOT NULL,
  report_json   TEXT NOT NULL,
  metadata_json TEXT NOT NULL
);
```

Result JSON uses stable key ordering. The report stores normalized nodes,
directed edges, summary metrics, findings, advisories, and per-node OSV status;
metadata stores full graph metrics, graph diagnostics, per-query OSV outcomes,
and submission options. Uploaded source files are never persisted. The report
and derived metadata are committed with the final status in one transaction;
failed jobs retain a sanitized error and no result snapshot.

Snapshots expire after 24 hours. Expiration removes the result while retaining
the status record; startup marks queued/running jobs interrupted by a restart
as failed. A normalized-input fingerprint allows an unexpired identical
analysis to reuse its active or completed snapshot. Database startup and
analysis writes must work on an empty database and remain correct if the
database file disappears (§12).

## 10. Security and reliability design

### 10.1 Threat model (short)

**Assets:** service availability, goodwill of the npm and OSV APIs, and users' dependency data. **Adversaries:** an anonymous uploader (malformed or huge files, hostile names), hostile content inside upstream data (package metadata, advisory text), and a scraper hammering the free-tier backend. **Out of scope for MVP:** authentication, multi-tenant isolation, protection against a determined distributed attacker.

### 10.2 Default limits (all configurable via `DRA_*`)

| Limit | Default | Behaviour when exceeded |
| --- | --- | --- |
| `package.json` size | 256 KB | `413 payload_too_large` |
| Lockfile size | 5 MB | `413` |
| Analysis JSON wire body | `6 × (manifest limit + lockfile limit) + 4 KB` | Stream-bounded ASGI buffering; `413` before JSON validation |
| Lockfile `packages` entries | 4,000 | `422 unsupported_lockfile` with count and limit |
| Direct dependencies in `package.json` | 300 | `422` |
| Name / range / version string length | 214 / 256 / 64 chars | Offending entry becomes an `invalid` leaf with a `data_quality` note |
| Simulated graph nodes | 1,500 | Stop expanding; `limits_hit: max_nodes`; analysis `partial` |
| Simulated depth | 30 | `limits_hit: max_depth` |
| Registry requests per analysis | 1,200 unique packuments | `limits_hit: max_registry_requests` |
| Maintenance enrichment (lockfile mode) | 150 packuments, priority order | Remaining nodes shown as "not checked" |
| Wall-clock per analysis | 120 s | Before resolution finished: `failed (timeout)`; after: `partial` |
| Concurrent jobs / queue depth | 2 / 5 | Further requests: `503 busy` with `Retry-After` |
| Request body | 33,034,240 wire bytes (derived from the decoded manifest/lockfile limits) | `413 payload_too_large` |
| Concurrent request-body reads | 2; each body is bounded by the request-body limit | Additional reads wait for a body slot |
| Rate limit per client | 6 analysis POST attempts/min; 120 other API requests/min | `429 rate_limited` |
| Graph response nodes | 1,000 hard cap | Over-cap reports are explicitly truncated and `partial` |
| Serialized analysis report | 15 MiB of UTF-8 JSON across the complete report | Mark failed; do not persist or return an oversized report |
| Periodic expiry cleanup | Every 5 minutes, at most 100 due analyses per transaction | Expired status is retained; eligible snapshots are deleted atomically |
| Optional-metric time budget | 5 s | Skip the optional metric and add a `data_quality` note |

Rate limiting and request-body buffering are process-local. Run one Uvicorn
worker: startup recovery is not coordinated across workers, and per-client rate
limits would otherwise be multiplied per process. Analysis queue admission is
serialized through SQLite. The in-memory sliding-window tracker retains at
most 4,096 client/category buckets and counts rejected creation attempts.
Application code uses the ASGI client address and never reads forwarded
headers. Behind a proxy, enable Uvicorn proxy headers only with an explicit
`--forwarded-allow-ips` allowlist containing the immediate trusted proxy, and
configure that proxy to replace client-supplied forwarded-address headers.

### 10.3 Upload validation

1. Only the two named multipart fields are read; extra parts are ignored. Extension/MIME checks are advisory only (client convenience).
2. Read at most *limit + 1* bytes and reject on overflow *before* parsing. Uploads are held in memory and discarded after parsing; any framework temp file is deleted in a `finally` block.
3. Decode as UTF-8 (BOM tolerated), `json.loads`, require an object root. `RecursionError`, `ValueError`, `UnicodeDecodeError` → `400 invalid_upload` with a generic message.
4. Validate structure with strict Pydantic models: dependency maps are `{str: str}`; unknown fields ignored; numbers/arrays where strings are expected → rejection with field path.
5. **Package names** must match a conservative pattern (optional `@scope/` prefix; letters, digits, `.`, `_`, `~`, `-`; ≤214 chars). Names that fail are never sent to any API and are shown as `invalid` leaves.
6. **Lockfile keys** (`packages` paths) are treated as opaque strings: never joined to a filesystem path, length-capped, and never used in a URL.
7. Version strings must parse as semver; range strings are length-capped before reaching the semver library (pathological-range performance **\[VERIFY\]** with a test).

### 10.4 Never execute anything from the upload

No `npm install`, no subprocesses, no `eval`, no archive extraction, no tarball download, no lifecycle scripts, no git operations. The deployed image has no npm binary. Enforcement: Ruff's bandit rules (`S`) in CI forbid `subprocess`/`os.system`/`eval`/`pickle` under `app/`, plus a test that greps the package for those imports.

### 10.5 SSRF prevention

- **No user-controlled URL is ever fetched.** Lockfile `resolved` fields are inspected as strings (host comparison only) and never requested.
- Outbound requests go only to the two configured HTTPS base URLs, enforced by an allowlist inside the HTTP client factory; redirects to any other host are refused.
- Request paths are built from *validated* names with percent-encoding (the scope slash becomes `%2F`); validated names cannot contain `?`, `#`, `..` or whitespace.
- Config-supplied base URLs must be `https` and are checked at startup.
- Test: lockfiles containing `resolved` values such as `http://169.254.169.254/…` or `file:///etc/passwd` produce zero outbound calls.

### 10.6 Denial-of-service controls (layered)

| Layer | Control |
| --- | --- |
| Input | Size, entry-count, string-length caps (§10.2); no compressed uploads (no decompression bombs) |
| Compute | Node/depth/request/time budgets; bitset DP instead of per-node `ancestors` on large graphs; `shortest_simple_paths` capped by k and iteration count; `all_simple_paths` never used; optional-metric time budget |
| Concurrency | Job semaphore, upstream semaphores, per-client rate limits, queue depth cap with `503` |
| Memory | Reduced packument projections only; bounded LRUs (snapshots: 5, projections: 200 entries); streamed upstream responses with a 15 MB abort |
| Upstream goodwill | Cache-first, conservative concurrency, descriptive User-Agent, backoff honouring `Retry-After` |
| Cache integrity | Cache keys from validated names only; upstream payloads parsed into typed projections before caching; never cache error bodies |

### 10.7 Output safety

- React escapes by default; **no `dangerouslySetInnerHTML`** anywhere. Advisory `details` (untrusted Markdown) is shown as plain text. A component test injects `<img src=x onerror=…>` and asserts it renders as text.
- Reference links: `http(s)` only, `target="_blank"` with `rel="noopener noreferrer"`.
- Backend: CORS limited to the configured frontend origin, no cookies, `X-Content-Type-Options: nosniff`, JSON-only responses; the report endpoint sets `Content-Disposition: attachment`.
- Frontend host sends a restrictive Content-Security-Policy (`default-src 'self'`, `connect-src 'self' <api origin>`, `img-src 'self' data:`, no remote scripts) **\[VERIFY\]** against the final build.

### 10.8 Sensitive data handling

- Uploaded files are not persisted. Only derived `name@version` graphs, advisories and findings are kept, for 24 h, in the snapshot table.
- Analysis ids are `secrets.token_urlsafe(16)` (128 bits): unguessable, but links are **unlisted, not private**; anyone holding a link can view the derived graph. The UI says so and offers delete (`DELETE /analyses/{id}`).
- **Privacy disclosure (UI + README):** *estimated* mode sends every package name found in your files to registry.npmjs.org and api.osv.dev; *lockfile* mode sends only packages whose `resolved` host is the public registry (private/internal packages are never looked up). Maintenance enrichment obeys the same eligibility rule.
- Logs contain analysis ids, phases, counts and durations only: no file contents, no package lists from uploads, no raw IPs (truncated hash only).
- No analytics, cookies or third-party scripts in the MVP.

### 10.9 Reliability behaviours

| Situation | Behaviour |
| --- | --- |
| OSV down or chunk fails | Structural analysis still delivered; affected nodes `osv_status: error`; status `partial`; UI says "Not checked" |
| Registry down (lockfile mode) | Analysis succeeds; enrichment skipped with a `data_quality` note |
| Registry down (simulated mode) | `failed` with a clear message and retry hint |
| Server restarts mid-job | On startup, rows still `queued`/`running` are marked `failed (server_restarted)`; clients see a restart message, not an endless spinner |
| Duplicate submissions | Fingerprint match within TTL returns the existing snapshot (`reused: true`) |
| Poison input (valid JSON, hostile content) | Fails validation or becomes `invalid` leaves; never a 500 |
| Unexpected exception in a phase | Job `failed` with `internal_error`, logged with analysis id; no stack trace to client |

### 10.10 Dogfooding and supply-chain hygiene

The project itself pins dependencies (compiled Python lock file; committed `package-lock.json`), runs `pip-audit` and `npm audit` in CI as non-blocking reports, enables Dependabot, and loads no CDN scripts. Its own frontend lockfile is analyzed and shipped as one of the example snapshots.

## 11. Testing strategy

### 11.1 Layers and tooling

| Layer | Tools | Scope | Where it runs |
| --- | --- | --- | --- |
| Unit (pure logic) | `pytest` | Parsers, resolvers, graph metrics, advisory normalization, findings, caches | Local + CI; target ≥85% coverage on `parsing/`, `resolution/`, `graph/`, `risk/` |
| Property-based | `hypothesis` | Graph algorithm correctness | Local + CI |
| API integration | `pytest` + FastAPI ASGI client + `respx` | Full request → job → result using recorded upstream fixtures | Local + CI |
| Contract (live) | `pytest -m live` | Real npm/OSV shape checks | Manual or scheduled CI, never gating |
| Frontend unit/component | Vitest + React Testing Library | Components, hooks, pure filter logic | Local + CI |
| E2E smoke | Playwright (3 flows, network routes intercepted with fixtures) | Critical user journeys | CI; optional locally (Chromium is heavy on the target laptop) |
| Calibration (non-gating) | script | Simulated vs real-lockfile overlap | Manual, results recorded in docs |

Local ergonomics for the dev laptop: `pytest -x -q -m "not slow and not live"` by default; Playwright only in CI; do not run Chromium, two dev servers and the editor's agent simultaneously.

### 11.2 Fixtures and determinism

- Harvest once on the developer machine (task T1.5): lockfiles (v2 and v3) from \~6 small-to-medium projects generated with real npm (`--package-lock-only`); \~40 reduced packuments; recorded OSV responses (querybatch results and full records) for three package versions that OSV currently reports advisories for, plus one with none, plus one `MAL-` record if available.
- Every fixture file carries a provenance note (command, date). Tests assert on recorded data, never on live data.
- CI unit/integration tests make **zero** live network calls (`respx` with `assert_all_called` and a default-deny fixture).

### 11.3 Unit and integration tests by area (critical cases)

**`package.json` parsing and spec classification**

- Valid minimal and full manifests; missing `name`/`version`; non-object root; BOM; invalid UTF-8; deeply nested JSON (→ 400, not 500).
- Dependency maps that are arrays or contain non-strings; invalid names (`../x`, `@scope`, `@/x`, empty, >214 chars, whitespace).
- Classification table: `^1.2.3`, `~1`, `*`, empty string, `latest`, `next`, `1.2.x`, `>=1 <2`, `1 - 2`, `a || b`, `npm:foo@^1`, `git+https://…#sha`, `github:user/repo`, `user/repo`, `file:../x`, `link:../x`, `workspace:*`, `https://x/y.tgz`.

**Lockfile parsing and `LockfileResolver`**

- v2 (with legacy `dependencies` tree ignored), v3, v1 rejected with the regenerate message, missing `packages`, root-only lockfile, entry-count cap.
- **Nested duplicates:** same name at two versions in different subtrees; the ancestor walk must pick the nearest `node_modules`, not the hoisted copy.
- **Scoped packages** in nested paths (`node_modules/a/node_modules/@s/p`).
- Aliases (`name` field differs from path), `link: true` workspaces, `inBundle`, `hasInstallScript`.
- Optional dependency absent from lockfile (expected) vs required dependency absent (`data_quality`).
- Peer present vs absent; dev edges only from root; scope computation when a node is reachable via both prod and dev paths.
- Cycles; same `name@version` at multiple paths merges into one node with `install_count`; lockfile/manifest drift detected.
- Non-registry `resolved` (git, tarball, other registry host) → `source` set, `osv_status: skipped`.

**`RegistryResolver` and semver adapter**

- Max satisfying version; caret on `0.x` and `0.0.x`; prerelease exclusion unless opted in; dist-tag ranges; alias; git spec stays a leaf.
- Packument 404 → unresolved node, analysis continues; no satisfying version → unresolved with reason; deprecated versions still resolvable.
- Cycle A→B→A terminates; each limit (nodes, depth, requests, time) yields `limits_hit` + `partial`; output is identical across repeated runs (deterministic ordering even with concurrency).
- Differential suite: ≥100 range/version pairs whose expected outcomes were generated from the real npm `semver` package.

**Graph builder, metrics, paths**

- Hand-built golden graphs: chain, tree, **diamond** (join node is not dominated by either branch), shared dependency, two-node cycle, root with no dependencies, self-edge ignored.
- Builder invariants: exactly one root; every node reachable from the root (violation = build error, never silently dropped).
- Dominators: `exclusive_reach` values on goldens; **property test** comparing dominator-subtree sizes with brute force "delete the node, recompute reachability" on random small graphs (task T2.5); `dependent_count` equals `len(nx.ancestors)`; BFS depth equals shortest-path length; condensation is acyclic.
- Paths: ordering by length, caps respected, unreachable target handled.
- Performance: a synthetic 5,000-node graph completes core metrics within budget (marked `slow`).

**OSV client**

- Result order matches query order; chunking when queries exceed the chunk size; **pagination** re-sends only queries that returned a token and merges results; adaptive halving on `400`/`413`; `5xx` retries then `osv_status: error` (analysis `partial`); both empty-result shapes accepted; result-count mismatch treated as an error.
- Cache: hit avoids network; changed `modified` triggers refetch of the record; expired entry refetched.

**Advisory normalization**

- CVSS v3 vector → score and bucket; v4 vector; v3 + v4 → highest wins and source recorded; malformed vector → `unknown`; only a database label → mapped bucket with `source: database_label`; no severity at all → `unknown` (**never** low).
- Withdrawn dropped; GHSA + CVE alias dedupe; `MAL-` flagged malicious; multiple introduced/fixed intervals; `affected` entries for other package names ignored; non-http reference URLs dropped; oversized `details` truncated.

**Findings engine**

- Only `advisory` findings may contain the words *vulnerab*/*CVE* (a test scans every finding template); ordering rule (malicious → severity → dependents → name); "No known advisories" vs "Not checked" selection by `osv_status`; simulated mode always emits the `data_quality` estimate finding; confidence tag matches kind.

**Database**

- Starts with an empty file; TTL expiry; negative caching of 404s; purge; concurrent writers under WAL; startup sweep of orphaned jobs; fingerprint reuse.

**API integration**

- Happy path for both workflows (upload fixtures; package analysis with recorded packuments); polling lifecycle; 413/400/422 cases; `busy` and `rate_limited`; scoped package id via the `node` query parameter; expired (`410`) and unknown (`404`) ids; `DELETE`; CORS; error envelope shape; OpenAPI snapshot test so contract changes force TypeScript type regeneration.

**Security**

- Oversize upload rejected before parsing; hostile names never produce outbound calls; `resolved` pointing at metadata/file URLs never fetched; cross-host redirect refused; long range strings handled within time; static check for forbidden imports.

**Frontend**

- `SeverityBadge`: unknown/none never rendered green; `QualityBanner` appears for estimated/partial/truncated; `PackageSearchBox` debounce and keyboard handling; `ProjectDropzone` validations; `AnalysisProgress` phases and failure; `PackagesTable` sort/filter/paging; exact empty-state wording; XSS test on advisory text; API client error mapping; `useCytoscape` creates once, updates elements without re-layout on selection, destroys on unmount.

**E2E (route-intercepted fixtures)**

1. Search → choose package → progress → dashboard → select flagged node → details panel shows path and fixed versions.
2. Upload `package.json` only → "Estimated" banner; with lockfile → no estimate banner.
3. Example gallery loads a static snapshot with the backend unreachable.

### 11.4 Write these tests first (before the code they cover)

Diamond dominators · nested-duplicate ancestor walk · scoped nested path · alias handling · non-registry never sent to OSV · OSV pagination · error ≠ "safe" · severity parsing with unknown ≠ low · withdrawn/alias dedupe · oversize/malformed uploads · zero outbound calls for hostile `resolved` URLs · correctness on an empty database · truncation is reported.

## 12. Deployment strategy

### 12.1 Frontend

Static build (`vite build`) on any free static host (Vercel, Netlify, Cloudflare Pages, GitHub Pages; confirm current free-tier terms when choosing). Required: SPA fallback rewrite to `index.html`, `VITE_API_BASE_URL` at build time, the CSP and security headers from §10.7, and `public/examples/*.json` so the demo works even if the backend is asleep. Build on the host, not on the laptop.

### 12.2 Backend

**Recommended: Render free web service** (native Python runtime, no Docker). Facts from Render's current free-tier documentation **\[V\]**:

- A free web service spins down after 15 minutes without inbound traffic; the next request waits for a restart.
- The filesystem is **ephemeral**: local files such as a SQLite database are lost on redeploy, restart or spin-down; free services cannot attach a persistent disk.
- 750 free instance hours per workspace per month; Render may restart a free service at any time.
- Free Render Postgres databases expire after 30 days, so they are not a fix for persistence.

Settings: build `pip install -r requirements.txt`; start `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips=<trusted-proxy-IP>` with **one worker** (rate limits and request-body buffering are process-local, and startup recovery is not worker-coordinated); health check `/api/v1/health`; environment variables from §7.4. Never use `--forwarded-allow-ips=*`; the proxy must overwrite client-supplied forwarded-address headers. Free-tier RAM is not verified here **\[VERIFY\]**: measure resident memory while analyzing a 4,000-package lockfile and lower the limits in §10.2 if needed.

| Option | Verdict | Notes |
| --- | --- | --- |
| Render free web service | **Use** | As above; cold starts and ephemeral disk accepted |
| Hugging Face Spaces (Docker) | **Not free** | Current Hub docs say Gradio/Docker Spaces need a paid plan to create; only static Spaces are free **\[V\]** |
| Serverless functions (e.g. Vercel Python) | **Poor fit** | In-process jobs plus polling need a long-lived process **\[VERIFY\]** if reconsidered |
| Google Cloud Run, Koyeb, Fly.io, Railway | **Unverified** | Terms change often; some need a billing method or Docker; check before choosing |

### 12.3 Is SQLite suitable for the first release?

Yes, **as a disposable cache and 24-hour snapshot store; no, as durable storage.** On the free tier the file can disappear at any time, so:

- The app must start and behave correctly with an empty database (tested).
- Share links (`/analysis/:id`) can break after a restart or spin-down; the SPA shows an "expired or server restarted" screen with a *Start new analysis* action. Static examples are unaffected.
- If durability is ever needed: a paid persistent disk, or an external SQLite-compatible/managed database (free-tier terms **\[VERIFY\]** at that time). Not an MVP requirement.

### 12.4 Cold-start mitigation

The landing page pings `/health` on load and shows `ColdStartNotice`; example snapshots are static; before a demo or recording, open the site a couple of minutes early. Expect tens of seconds for a cold start and measure it. A scheduled keep-alive ping is possible but check the provider's terms first.

### 12.5 CI/CD

GitHub Actions: backend (`ruff`, `mypy`, `pytest -m "not live and not slow"`), frontend (`tsc`, `eslint`, `vitest`, `vite build`), OpenAPI drift check (regenerate TS types; `git diff --exit-code`), optional Playwright job, `pip-audit` and `npm audit` (non-blocking). Deploy through each host's Git integration on `main`. No secrets are required (no API keys).

### 12.6 Local development on the target laptop

Python 3.11+ in a `venv` (`py -3.11 -m venv .venv`); plain `uvicorn` (no `uvloop` on Windows) with `--reload` limited to `app/`; Vite dev server; Node LTS. Keep one heavy process at a time (Chromium for Playwright is the heaviest). Use fixtures for most work so the laptop rarely hits the network.

## 13. Day-by-day development roadmap

**Planning assumptions.** Each task is sized for one coding-agent session plus your review and testing. Sizes: **S** ≈ 0.5 h, **M** ≈ 1 h, **L** ≈ 2 h. The plan totals ≈ 44 focused hours: **7 days at \~6 h/day**. AI assistance shortens typing, not debugging against real data, so the estimates are deliberately not optimistic. Tasks tagged *(optional)* are the first to drop if you fall behind (cut list at the end of this section).

**Parallelizable tasks** (separate agent sessions, no shared files): T1.3, T1.5, T3.1, T3.2, T4.2, T5.1.

### Day 1 — Foundations, contracts, parsing (≈ 5.5 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T1.1 | Repo scaffold: backend (pyproject, ruff, mypy, pytest config, app factory, `/api/v1/health`), frontend (Vite + TS strict + Tailwind + Vitest), CI workflow | M | — | Both apps start locally; CI green on an empty test suite |
| T1.2 | Config (`pydantic-settings`), limits, security helpers: package-name validator, size-capped reader, host allowlist | S | T1.1 | All invalid-name and oversize cases from §11.3 pass |
| T1.3 | Pydantic schemas (§7.3), error envelope, OpenAPI export script, TypeScript type generation | M | T1.1 | Generated `types.ts` compiles; CI drift check fails when the schema changes without regeneration |
| T1.4 | `package.json` parser and spec classifier | M | T1.2 | Classification table and malformed-input cases pass |
| T1.5 | **Fixture harvesting** on the dev machine: \~6 lockfiles (v2 and v3), \~40 reduced packuments, recorded OSV scenarios, provenance README | M | T1.1 | Fixtures load in tests; every file records the command and date used |
| T1.6 | Lockfile parser (v2/v3) | M | T1.2, T1.5 | v1 rejected with the regenerate message; alias/link/optional cases pass |

**End-of-day checkpoint:** parsers and fixtures exist; contracts generate types.

### Day 2 — Lockfile resolution, graph, metrics (≈ 6 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T2.1 | `LockfileResolver`: ancestor walk, source classification, scope flags, drift detection | L | T1.4, T1.6 | Nested-duplicate, scoped, alias, missing-optional, drift cases pass |
| T2.2 | Graph builder: `DiGraph`, node merge by `name@version`, scope computation, BFS depth, invariants | M | T2.1 | One root; all nodes reachable; no self-edges; violations raise build errors |
| T2.3 | Metrics A: counts, condensation, longest chain, SCCs, duplicates, dependents and transitive counts (bitset DP above \~1,500 nodes) | M | T2.2 | Golden-graph tests pass (chain, tree, diamond, cycle) |
| T2.4 | Metrics B: dominators, `exclusive_reach`, `via_direct`, top chokepoints | M | T2.3 | Diamond/chain/tree goldens pass; 5,000-node synthetic graph within the time budget (record the measured value) |
| T2.5 | Property tests: dominator subtree sizes vs brute-force deletion; ancestors; BFS depth | S | T2.4 | Hypothesis suite passes with a recorded seed |
| T2.6 | Path evidence (k-shortest with caps) | S | T2.2 | Ordering, cap and unreachable-target tests pass |

**Checkpoint:** a fixture lockfile → fully analyzed graph, verified by tests only.

### Day 3 — Upstream clients, advisories, findings (≈ 5.5 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T3.1 | HTTP client factory: allowlist, retries/backoff, response cap, User-Agent | S | T1.2 | `respx` tests: retry on 5xx/429, no retry on 404, cross-host redirect refused, oversize aborted |
| T3.2 | SQLite layer: DDL, migrations, repositories, TTL and purge | M | T1.1 | Starts on an empty file; TTL expiry; concurrent writers; purge tests pass |
| T3.3 | OSV client: chunking, pagination, adaptive halving, vuln cache keyed by `modified` | L | T3.1, T3.2, T1.5 | Every OSV-client case in §11.3 passes against recorded fixtures |
| T3.4 | Advisory normalizer: CVSS via `cvss`, buckets, fixed versions, aliases, withdrawn, `MAL-` | M | T1.5 | Table-driven cases pass; unknown severity never becomes low |
| T3.5 | Findings engine + heuristics (kinds, confidence, ordering, wording guard test) | M | T2.4, T3.4 | Wording and ordering tests pass; simulated mode emits the estimate finding |

**Checkpoint:** the whole analysis pipeline runs in tests from fixture lockfile to findings.

### Day 4 — First end-to-end API, registry resolution (≈ 6.5 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T3.6 | Job manager + analysis service (lockfile mode) + `POST /analyses/project` + `GET /analyses/{id}` | L | T2.\*, T3.3, T3.5, T1.3 | Integration test: upload fixtures → `done` → summary equals a golden JSON |
| T3.7 | Snapshot storage: gzip result, fingerprint reuse, expiry, startup sweep of orphaned jobs | S | T3.2, T3.6 | Reuse within TTL; restart marks stuck jobs `failed` |
| T4.1 | Registry client: abbreviated packument projection, search, versions; cache-through | M | T3.1, T3.2 | Scoped-name encoding test; projection omits dropped fields; 404 negative cache |
| T4.2 | Semver adapter + differential fixtures (expected values generated from the real `semver` package) | M | T1.1 | ≥100 range/version pairs match |
| T4.3 | `RegistryResolver`: BFS, memoization, limits, optional/peer rules, determinism | L | T4.1, T4.2 | Cycle, 404, no-satisfying-version, limit-hit cases pass; repeated runs identical |

**Checkpoint:** `curl` an upload and get a correct report; resolver works against recorded packuments.

### Day 5 — Remaining backend, frontend plumbing (≈ 6 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T4.4 | `POST /analyses/package`, `/search/packages`, `/packages/versions` | M | T4.3, T3.6 | Integration tests with mocked upstream pass |
| T4.5 | Read endpoints: `/graph` (focused view + `focus` expand), `/packages`, `/node`, `/findings`, `/report`, `DELETE` | L | T3.7, T2.6 | Focused view ≤400 nodes always includes every flagged node and its path; scoped ids work via query parameter |
| T4.6 | *(optional)* Calibration script: simulated vs real-lockfile package-set overlap for the sample projects | M | T4.3, T1.5 | Report committed to `docs/` with the measured numbers |
| T4.7 | Maintenance enrichment: deprecated, behind-latest, install script; free in simulated mode, prioritized budget in lockfile mode | M | T4.3, T3.6 | Budget respected; unchecked nodes labelled "not checked" |
| T5.1 | Frontend API client + react-query hooks + polling + error mapping from generated types | M | T1.3 | Polling stops on terminal states; error envelope mapped |

**Checkpoint:** every endpoint in §7.3 works against fixtures.

### Day 6 — Dashboard and graph canvas (≈ 6.5 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T5.2 | Landing: `ModeTabs`, `PackageSearchBox`, `VersionSelect`, `ProjectDropzone`, `PrivacyNotice`, `ColdStartNotice` | L | T5.1 | RTL tests: debounce, keyboard nav, file validation |
| T5.3 | `AnalysisProgress`, routing, failed/expired states | S | T5.1 | All states render; expired state offers *Start new analysis* |
| T5.4 | Dashboard shell: header, `QualityBanner`, `SummaryCards`, Overview (chokepoints, flagged packages) | M | T5.1, T4.5 | Exact empty-state wording; banner shown for estimated/partial/truncated |
| T5.5 | Packages table (sort/filter/paging) and Findings tab | M | T5.4 | Sorting, filtering, paging tests pass |
| T6.1 | `useCytoscape` hook + `GraphCanvas`: focused view, styles, `breadthfirst`, performance options | L | T5.4 | 400-node initial render within the target on the dev laptop (proposed target ≤ 3 s; record the measured value **\[VERIFY\]**); hook creates and destroys cleanly |

**Checkpoint:** a complete read-only dashboard from real API data.

### Day 7 — Interaction, hardening, deploy, docs (≈ 7.5 h)

| ID | Task and deliverable | Size | Depends on | Acceptance criteria |
| --- | --- | --- | --- | --- |
| T6.2 | Graph interactions: select, path highlight, expand, filters, search, URL sync | M | T6.1 | Selection never re-runs layout; `?node=` round-trips |
| T6.3 | `NodeDetailsPanel` (advisories, why-here, structure, maintenance) | M | T5.4, T4.5 | XSS test passes; fixed versions and paths displayed |
| T6.4 | Methodology page + glossary tooltips | S | T5.4 | Every summary metric links to an anchor |
| T6.5 | Example snapshot generator + gallery (include this project's own frontend lockfile) | M | T3.6, T4.3 | Gallery works with the backend stopped |
| T7.1 | Security test suite, rate limiter, CORS/CSP/nosniff headers | M | T4.5 | All §11.3 security cases pass |
| T7.2 | *(optional)* Playwright smoke tests (3 flows, intercepted network) | M | T6.2 | Green in CI |
| T7.3 | Deploy: Render backend, static frontend, env vars, CORS, health check, SPA rewrite | M | T7.1 | All three user journeys work from a clean browser on the public URLs |
| T7.4 | README (architecture, methodology summary, limitations, calibration numbers), demo script (60–90 s), portfolio entry | M | all | A reviewer can run it locally from the README in under 10 minutes |

**Critical path:** T1.2 → T1.4/T1.6 → T2.1 → T2.2 → T2.3 → T2.4 → T3.5 → T3.6 → T4.5 → T5.4 → T6.1 → T6.2 → T7.3. The two highest-variance tasks are **T4.3** (simulated resolver) and **T6.1/T6.2** (graph performance and UX).

### Cut list if you must finish in \~5 days (≈ 38 h at \~7.5 h/day)

Drop T4.6 and T7.2; ship 2 hand-generated examples instead of the generator (T6.5); keep T4.7 to the `deprecated` flag only; replace the version picker with a free-text field (skip `/packages/versions`); skip double-click expand in T6.2; shorten the README. **Never cut:** graph correctness tests (T2.5), the data-quality banner, SSRF/upload security tests, the wording rules, and the empty-database test.

## 14. Final architecture decisions and unresolved risks

### 14.1 Decision log

| # | Decision | Recommended | Alternatives | Trade-offs and justification |
| --- | --- | --- | --- | --- |
| D1 | Primary source for project graphs | **Lockfile-first**; simulate only without a lockfile | Always simulate from registry; require a lockfile | Lockfile = exact and offline, and matches what actually installs. Costs two code paths. Package.json alone cannot give exact versions, so simulation is labelled an estimate |
| D2 | Lockfile parsing vs registry metadata | Parse lockfile for resolution; use the registry only for enrichment and for no-lockfile cases | Registry for everything | Avoids hundreds of requests and divergence from the user's real tree |
| D3 | Separate pipeline for package search | **Shared `Resolver` interface, two implementations**; Workflow B and no-lockfile Workflow A share `RegistryResolver` | deps.dev resolved graph (one call per package) | deps.dev would cut risk and time, but your spec fixes npm + OSV as sources, maintenance data comes from the registry anyway, and an owned resolver is testable. Cost: roughly 1–1.5 extra days and a known divergence from real npm. Keep deps.dev as a possible third resolver |
| D4 | SQLite vs in-memory | **SQLite as disposable cache and 24 h snapshots**, plus small in-memory LRUs | Memory only | Memory-only is simpler but loses restart-safe caching during development and short-lived share links. Neither is durable on a free host |
| D5 | Graph algorithms | Depth, SCC/condensation, fan-in, dependents/transitive counts, **dominators**, k-shortest paths | PageRank, betweenness, closeness, articulation points | Each kept algorithm answers a user question; rejected ones add cost (SciPy, runtime) without interpretable meaning (§5.1) |
| D6 | Graph type | `DiGraph` with merged edge `kinds` | `MultiDiGraph` | Simpler, faster dominators/SCC; no parallel-edge need |
| D7 | Node identity | `name@version` | Install-path instances | Matches how advisories work; loses `node_modules` placement detail (kept as `install_count`) |
| D8 | Cytoscape binding | Direct `cytoscape` + custom hook | `react-cytoscapejs` | Wrapper's last release is from 2022 and flagged inactive; hook is small and under our control |
| D9 | Long-running work | In-process `asyncio` job + polling | Synchronous request; SSE; worker queue | Sync risks proxy/host timeouts; SSE needs keep-alive tuning on free hosts; queue/worker violates the "no background services" constraint |
| D10 | OSV usage | `querybatch` for IDs + cached `GET /v1/vulns/{id}` | `POST /v1/query` per package | Batching minimizes calls; `modified`-keyed cache avoids refetching |
| D11 | Severity | Compute from CVSS vectors with `cvss`; show source; fall back to label; else unknown | Show raw vector only; trust labels only | Numeric score plus provenance is explainable; unknown is never downgraded to low |
| D12 | DB access | stdlib `sqlite3` repositories | SQLAlchemy/SQLModel | Four tables, zero extra deps, fewer agent mistakes |
| D13 | Hosting | Static frontend host + Render free web service; ephemeral SQLite accepted | Paid disk/DB; Hugging Face Docker Spaces (not free) | Zero cost; accepted cold starts and expiring links |
| D14 | Product scope | Advisory *explanation*, not detection | Compete as a mini-SCA | Only the first is defensible in one week |

### 14.2 Is everything achievable in the time?

**Yes for 7 days at \~6 h/day; only with the cut list for 5 days.** Lockfile analysis, OSV integration and the dashboard are low-risk. The schedule risk is concentrated in two places: the simulated resolver (T4.3) and graph UX/performance on integrated graphics (T6.1/T6.2). **Fallback if behind at the end of Day 4:** ship the lockfile workflow end to end first, and limit package analysis to depth ≤ 6 / 600 nodes with a stronger "estimated" banner.

### 14.3 Unresolved risks and assumptions to verify

| # | Risk / assumption | Impact | How and when to verify |
| --- | --- | --- | --- |
| 1 | npm registry rate limits are not stated in the docs **\[VERIFY\]** | Throttling under a busy demo | Backoff + caching; watch for 429 in T4.1 contract tests; keep concurrency low |
| 2 | Scoped-package path encoding (`%2F`) | Failed lookups for every `@scope/pkg` | Live contract test in T4.1 |
| 3 | `querybatch` max batch size and empty-result shape not in the docs page | Batch errors or false "safe" | Live contract test in T3.3; adaptive halving already specified |
| 4 | `NpmSpec` vs real node-semver on edge cases (prereleases, `0.x`) | Wrong version picked in simulated mode | Differential suite in T4.2 |
| 5 | Real lockfiles contain fields beyond the documented set (`peer`, root `devDependencies`, peer metadata) | Mis-scoped nodes | Inspect fixtures in T1.5/T1.6; adjust parser |
| 6 | Simulated vs real npm divergence may be worse than expected | Misleading estimates | Calibration (T4.6); if overlap is poor, tighten banner wording and limit Workflow B depth |
| 7 | Dominator, condensation and bitset timings at 5,000 nodes on the i3-class laptop | Slow analyses | Measure in T2.4; tune limits |
| 8 | Cytoscape performance and `breadthfirst` readability at 400 nodes on integrated graphics | Poor demo | Measure in T6.1; reduce `max_nodes` or add `fcose` |
| 9 | Free-host RAM limit unknown | OOM kills on large lockfiles | Measure RSS in T7.3; lower limits |
| 10 | Free-tier terms change (Render, static hosts) | Deployment surprises | Re-read terms at T7.3 |
| 11 | OSV data quality: label vs CVSS mismatch, missing severities, messy fixed-version events | Confusing advisories | Fixture-driven tests in T3.4; show provenance |
| 12 | Our IP throttled by npm or OSV | All analyses fail | Cache, static examples, polite User-Agent, `busy` handling |
| 13 | npm's usage policies for automated access (docs include a crawler/replication policy) **\[VERIFY\]** | Compliance | Read the policy before launch; keep request volume low and cached |
| 14 | Unlisted share links hold derived dependency names | Privacy surprise | UI disclosure, 24 h TTL, delete endpoint |
| 15 | Library versions (React, Tailwind, Vite, Cytoscape, TanStack Query) change | Setup friction | Pin versions at scaffold time (T1.1); record them in the README |

### 14.4 Accepted limitations (to state in the README)

Estimated trees can differ from real installs; peer dependencies are not auto-resolved when estimating; only npm registry packages are checked against OSV; advisories do not imply exploitability; analyses and cache expire and may vanish on restart; first request after idle can take tens of seconds on the free tier.

## Appendix A — Proposed repository layout

```text
dependency-risk-analyzer/
  README.md
  docs/
    architecture.md        # this spec's §3 + diagram
    methodology.md         # §5.3 rules, thresholds, wording
    api.md                 # generated from OpenAPI + examples
    calibration.md         # T4.6 results
    adr/                   # one short file per decision D1..D14
  scripts/
    generate_types.sh      # OpenAPI -> frontend/src/api/types.ts
    make_examples.py       # T6.5 snapshot generator
    calibrate.py           # T4.6
  .github/workflows/ci.yml
  render.yaml              # optional blueprint
  backend/
    pyproject.toml
    requirements.txt       # compiled lock
    app/
      main.py              # app factory, middleware, routers
      config.py            # pydantic-settings
      api/
        errors.py          # AppError + handlers
        deps.py            # rate limit, service wiring
        routers/ health.py search.py analyses.py
      schemas/ analysis.py graph.py package.py findings.py errors.py
      services/ analysis_service.py job_manager.py
      parsing/ package_json.py lockfile.py specs.py
      resolution/ base.py lockfile_resolver.py registry_resolver.py semver_adapter.py
      clients/ http.py npm_registry.py osv.py
      graph/ builder.py metrics.py paths.py serialization.py
      risk/ advisories.py maintenance.py heuristics.py findings.py severity.py
      db/ connection.py schema.sql migrations/ repositories.py
      core/ limits.py security.py logging.py
    tests/
      unit/ integration/ property/ security/ contract/   # contract = live, opt-in
      fixtures/ lockfiles/ packuments/ osv/ README.md
  frontend/
    package.json  vite.config.ts  tsconfig.json  tailwind config
    public/ examples/ index.json *.json
    src/
      main.tsx  App.tsx
      routes/ Landing.tsx AnalysisPage.tsx Methodology.tsx
      api/ client.ts hooks.ts types.ts      # types.ts is generated
      features/
        search/ upload/ progress/ dashboard/ graph/ details/ findings/
      components/ SeverityBadge.tsx ConfidenceTag.tsx Skeleton.tsx ErrorState.tsx
      lib/ glossary.ts filters.ts format.ts
    tests/ unit/ e2e/
```

## Appendix B — Versions to pin at scaffold time (T1.1) **\[VERIFY\]**

Python 3.11 or 3.12; current Node LTS; the then-current stable majors of React, Vite, Tailwind, TypeScript, `@tanstack/react-query`, `react-router`, `cytoscape` 3.x, Vitest, Playwright; Python packages as in §7.1. Record exact versions in the README and let Dependabot propose upgrades. Do not copy version numbers from this document.

*End of specification.*
