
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

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
