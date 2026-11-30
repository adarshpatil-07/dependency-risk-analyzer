from __future__ import annotations

import networkx as nx

from app.graph import build_structural_findings

ROOT = ""


def _graph(
    nodes: list[tuple[str, str, str | None]],
    edges: list[tuple[str, str]],
) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_node(
        ROOT,
        is_root=True,
        package_name="application",
        version="1.0.0",
    )
    for install_path, package_name, version in nodes:
        graph.add_node(
            install_path,
            is_root=False,
            package_name=package_name,
            version=version,
        )
    graph.add_edges_from(edges)
    return graph


def test_duplicate_version_finding_lists_paths_and_resolved_versions() -> None:
    first = "node_modules/a/node_modules/shared"
    second = "node_modules/shared"
    third = "node_modules/b/node_modules/shared"
    parent_a = "node_modules/a"
    parent_b = "node_modules/b"
    graph = _graph(
        [
            (parent_a, "a", "1.0.0"),
            (parent_b, "b", "1.0.0"),
            (first, "shared", "1.0.0"),
            (second, "shared", "2.0.0"),
            (third, "shared", "1.0.0"),
        ],
        [
            (ROOT, parent_a),
            (ROOT, parent_b),
            (ROOT, second),
            (parent_a, first),
            (parent_b, third),
        ],
    )

    findings = build_structural_findings(graph)

    duplicate_findings = [
        finding for finding in findings if finding.rule_id == "duplicate_versions"
    ]
    assert len(duplicate_findings) == 1
    finding = duplicate_findings[0]
    assert finding.rule_id == "duplicate_versions"
    assert finding.kind == "structural"
    assert finding.confidence == "measured"
    assert finding.package_ids == sorted([first, second, third])
    assert finding.evidence["versions"] == [
        {
            "version": "1.0.0",
            "install_paths": sorted([first, third]),
            "direct_dependent_installation_paths": {
                first: [parent_a],
                third: [parent_b],
            },
        },
        {
            "version": "2.0.0",
            "install_paths": [second],
            "direct_dependent_installation_paths": {second: []},
        },
    ]


def test_independent_cycle_findings_include_installation_identities() -> None:
    a = "node_modules/a"
    b = "node_modules/a/node_modules/b"
    c = "node_modules/c"
    d = "node_modules/c/node_modules/d"
    graph = _graph(
        [
            (a, "a", "1.0.0"),
            (b, "b", "1.0.0"),
            (c, "c", "2.0.0"),
            (d, "d", "2.0.0"),
        ],
        [(ROOT, a), (a, b), (b, a), (ROOT, c), (c, d), (d, c)],
    )

    findings = build_structural_findings(graph)
    cycles = [item for item in findings if item.rule_id == "dependency_cycle"]

    assert [tuple(item.package_ids) for item in cycles] == [(a, b), (c, d)]
    assert cycles[0].evidence["members"] == [
        {"install_path": a, "package_name": "a", "version": "1.0.0"},
        {"install_path": b, "package_name": "b", "version": "1.0.0"},
    ]


def test_singleton_cycle_requires_a_real_self_loop() -> None:
    self_loop = "node_modules/self"
    graph = _graph(
        [(self_loop, "self", "1.0.0"), ("node_modules/leaf", "leaf", "1.0.0")],
        [(ROOT, self_loop), (self_loop, self_loop), (ROOT, "node_modules/leaf")],
    )

    findings = build_structural_findings(graph)
    cycles = [item for item in findings if item.rule_id == "dependency_cycle"]

    assert len(cycles) == 1
    assert cycles[0].package_ids == [self_loop]
    assert cycles[0].evidence["self_loop"] is True


def test_chokepoint_findings_rank_only_positive_exclusive_reach() -> None:
    gate = "node_modules/gate"
    leaf = "node_modules/gate/node_modules/leaf"
    end = "node_modules/gate/node_modules/leaf/node_modules/end"
    short_gate = "node_modules/short-gate"
    short_leaf = "node_modules/short-gate/node_modules/leaf"
    no_exclusive_reach = "node_modules/shared"
    graph = _graph(
        [
            (gate, "gate", "1.0.0"),
            (leaf, "leaf", "1.0.0"),
            (end, "end", "1.0.0"),
            (short_gate, "short-gate", "1.0.0"),
            (short_leaf, "short-leaf", "1.0.0"),
            (no_exclusive_reach, "shared", "1.0.0"),
        ],
        [
            (ROOT, gate),
            (gate, leaf),
            (leaf, end),
            (ROOT, short_gate),
            (short_gate, short_leaf),
            (ROOT, no_exclusive_reach),
            (gate, no_exclusive_reach),
        ],
    )

    findings = build_structural_findings(graph)
    chokepoints = [
        item for item in findings if item.rule_id == "chokepoint_exclusive_reach"
    ]

    assert [item.package_ids for item in chokepoints    ] == [[gate], [short_gate]]
    assert [
        item.evidence["exclusive_reach"] for item in chokepoints
    ] == [2, 1]
    assert chokepoints[0].evidence["direct_dependency_path"] == [ROOT, gate]
    assert chokepoints[0].evidence["package"] == {
        "install_path": gate,
        "package_name": "gate",
        "version": "1.0.0",
    }


def test_unreachable_installations_are_not_normal_findings() -> None:
    orphan = "node_modules/orphan"
    graph = _graph([(orphan, "orphan", "1.0.0")], [])

    findings = build_structural_findings(graph)

    assert findings == ()


def test_findings_report_unknown_versions_without_duplicate_classification() -> None:
    one = "node_modules/pkg-a"
    two = "node_modules/pkg-b"
    graph = _graph(
        [(one, "same-name", None), (two, "same-name", "1.0.0")],
        [(ROOT, one), (ROOT, two)],
    )

    first = build_structural_findings(graph)
    second = build_structural_findings(graph)

    assert first == second
    assert [finding.rule_id for finding in first] == [
        "incomplete_installation_metadata"
    ]
    assert first[0].package_ids == [one]
    assert first[0].evidence["installations"][0]["reasons"] == [
        "version_unavailable"
    ]


def test_incomplete_lockfile_metadata_is_reported_with_its_source_notes() -> None:
    install_path = "node_modules/incomplete"
    graph = _graph(
        [(install_path, "incomplete", "1.0.0")],
        [(ROOT, install_path)],
    )
    graph.nodes[install_path]["incomplete_metadata"] = True
    graph.nodes[install_path]["metadata_notes"] = ["integrity is missing"]

    findings = build_structural_findings(graph)

    assert len(findings) == 1
    assert findings[0].rule_id == "incomplete_installation_metadata"
    assert findings[0].package_ids == [install_path]
    assert findings[0].evidence["installations"][0]["reasons"] == [
        "lockfile_metadata_incomplete"
    ]
    assert findings[0].evidence["installations"][0]["metadata_notes"] == [
        "integrity is missing"
    ]


def test_chokepoint_findings_are_capped_at_the_documented_top_five() -> None:
    nodes: list[tuple[str, str, str | None]] = []
    edges: list[tuple[str, str]] = []
    direct_ids: list[str] = []
    for direct_index in range(6):
        direct = f"node_modules/direct-{direct_index}"
        direct_ids.append(direct)
        nodes.append((direct, f"direct-{direct_index}", "1.0.0"))
        edges.append((ROOT, direct))
        previous = direct
        for depth in range(direct_index + 1):
            child = f"{direct}/node_modules/child-{depth}"
            nodes.append((child, f"child-{direct_index}-{depth}", "1.0.0"))
            edges.append((previous, child))
            previous = child
    graph = _graph(nodes, edges)

    findings = build_structural_findings(graph)
    chokepoints = [
        item for item in findings if item.rule_id == "chokepoint_exclusive_reach"
    ]

    assert len(chokepoints) == 5
    assert [item.package_ids[0] for item in chokepoints] == list(
        reversed(direct_ids[1:])
    )
