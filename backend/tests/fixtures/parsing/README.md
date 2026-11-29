# Stage 3 Parsing Test Fixtures

Small, deterministic synthetic fixtures representing npm `package.json` and `package-lock.json` scenarios for Stage 3 parsing, validation, safety limits, and consistency tests.

| Fixture | Scenario |
|---|---|
| `valid_minimal_package.json` | Minimal valid manifest |
| `valid_v2_lock.json` | Valid lockfileVersion 2 with legacy `dependencies` tree |
| `valid_v3_package.json` / `valid_v3_lock.json` | Valid lockfileVersion 3 with scoped package, peer meta, bundled & install-script flags |
| `nested_duplicates_lock.json` | Nested installations and duplicate `name@version` at distinct `install_path`s |
| `aliases_package.json` / `aliases_lock.json` | npm alias (`npm:real-json@^2.0.0` and `name` override in lockfile) |
| `workspace_link_package.json` / `workspace_link_lock.json` | Workspace and `link: true` entries |
| `optional_dev_package.json` / `optional_dev_lock.json` | `dev`, `optional`, and `devOptional` entries |
| `missing_entry_lock.json` | Declared dependency missing from lockfile `packages` |
| `mismatch_package.json` | Root metadata and dependency spec mismatches against `valid_v3_lock.json` |
| `malformed.json` | Invalid JSON syntax |
| `unsupported_v1_lock.json` | Unsupported `lockfileVersion: 1` |
| `unknown_version_lock.json` | Unknown `lockfileVersion: 99` |
| `incomplete_metadata_lock.json` | Missing `version` and non-registry URL in `resolved` (no network access) |
| `invalid_metadata_package.json` | Hostile/invalid package name (`../evil-pkg`) |
