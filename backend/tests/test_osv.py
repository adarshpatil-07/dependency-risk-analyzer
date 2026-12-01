from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import httpx
import networkx as nx
import pytest

from app.graph import build_dependency_graph
from app.osv import OsvClient, OsvClientError, scan_osv
from app.osv.client import _retry_after_seconds
from app.osv.models import OsvPackageIdentity
from app.osv.normalization import normalize_vulnerabilities
from app.parsing.lockfile import parse_lockfile
from app.schemas.analysis import AdvisoryReference

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "parsing"


async def _no_sleep(_: float) -> None:
    await asyncio.sleep(0)


def _client(
    handler: Any,
    **options: Any,
) -> tuple[OsvClient, httpx.AsyncClient]:
    http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return (
        OsvClient(
            http_client=http_client,
            sleep=_no_sleep,
            **options,
        ),
        http_client,
    )


def _graph(packages: dict[str, dict[str, Any]]) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_node(
        "",
        package_name="project",
        version="1.0.0",
        is_root=True,
        source="unknown",
    )
    for path, attributes in packages.items():
        graph.add_node(path, install_path=path, is_root=False, **attributes)
    return graph


def _registry_package(
    name: str = "sample",
    version: str = "1.0.0",
    **metadata: Any,
) -> dict[str, Any]:
    return {
        "package_name": name,
        "version": version,
        "source": "registry",
        **metadata,
    }


def _response(
    request: httpx.Request,
    body: Any,
    *,
    status_code: int = 200,
) -> httpx.Response:
    return httpx.Response(status_code, json=body)


@pytest.mark.asyncio
async def test_registry_package_queries_exact_npm_identity_and_excludes_root() -> None:
    requests: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://api.osv.dev/v1/query"
        requests.append(json.loads(request.content))
        return _response(request, {})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert requests == [
        {
            "package": {"ecosystem": "npm", "name": "sample"},
            "version": "1.0.0",
        }
    ]
    assert result.unique_package_versions_queried == 1
    assert result.installation_instances_covered == 1
    assert [
        (instance.install_path, instance.status) for instance in result.instances
    ] == [("", "skipped"), ("node_modules/sample", "ok")]
    assert result.instances[0].skip_reason == "project_root"
    assert result.vulnerability_records_returned == 0


@pytest.mark.asyncio
async def test_expired_analysis_deadline_marks_osv_as_unchecked() -> None:
    requests: list[httpx.Request] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return _response(request, {"vulns": []})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
            deadline=asyncio.get_running_loop().time() - 1,
        )
    finally:
        await http_client.aclose()

    assert requests == []
    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == "analysis_timeout"
    assert result.instances[-1].status == "error"


@pytest.mark.asyncio
async def test_total_osv_response_budget_preserves_completed_page_results() -> None:
    vulnerability = {
        "id": "OSV-PARTIAL",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "sample"},
                "ranges": [],
            },
        ],
    }
    first_page = {
        "vulns": [vulnerability],
        "next_page_token": "next",
    }
    second_page = {"vulns": []}
    encoded_pages = [
        json.dumps(page, separators=(",", ":")).encode("utf-8")
        for page in (first_page, second_page)
    ]
    requests: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        requests.append(payload)
        body = encoded_pages[0] if "page_token" not in payload else encoded_pages[1]
        return httpx.Response(
            200,
            content=body,
            headers={"content-type": "application/json"},
        )

    client, http_client = _client(
        handler,
        max_response_bytes=4096,
        max_total_response_bytes=sum(map(len, encoded_pages)) - 1,
    )
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert len(requests) == 2
    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == "response_too_large"
    assert result.queries[0].advisory_ids == ("OSV-PARTIAL",)
    assert [advisory.id for advisory in result.advisories] == ["OSV-PARTIAL"]
    assert result.instances[-1].status == "error"


@pytest.mark.parametrize(
    ("path", "attributes", "expected_reason"),
    [
        ("node_modules/git-pkg", _registry_package(source="git"), "git_dependency"),
        ("node_modules/local-pkg", _registry_package(source="file"), "file_dependency"),
        (
            "node_modules/private-pkg",
            _registry_package(source="registry_other"),
            "non_npm_registry",
        ),
        (
            "node_modules/unknown-pkg",
            _registry_package(source="unknown"),
            "unknown_source",
        ),
        (
            "node_modules/missing-name",
            {"version": "1.0.0", "source": "registry"},
            "missing_package_name",
        ),
        (
            "node_modules/missing-version",
            {"package_name": "sample", "source": "registry"},
            "missing_resolved_version",
        ),
        (
            "node_modules/invalid-version",
            _registry_package(version="latest"),
            "invalid_resolved_version",
        ),
        (
            "node_modules/invalid-name",
            _registry_package(name="../sample"),
            "invalid_package_name",
        ),
    ],
)
@pytest.mark.asyncio
async def test_ineligible_installations_are_skipped_with_stable_reasons(
    path: str,
    attributes: dict[str, Any],
    expected_reason: str,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("Skipped package unexpectedly queried OSV.")

    client, http_client = _client(handler)
    try:
        result = await scan_osv(_graph({path: attributes}), client)
    finally:
        await http_client.aclose()

    instance = next(item for item in result.instances if item.install_path == path)
    assert instance.status == "skipped"
    assert instance.skip_reason == expected_reason
    assert result.queries == ()


@pytest.mark.asyncio
async def test_alias_uses_resolved_npm_identity_not_install_name() -> None:
    lockfile = parse_lockfile((FIXTURE_DIR / "aliases_lock.json").read_bytes())
    graph = build_dependency_graph(lockfile).graph
    requests: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return _response(request, {})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(graph, client)
    finally:
        await http_client.aclose()

    assert requests == [
        {
            "package": {"ecosystem": "npm", "name": "real-json"},
            "version": "2.1.0",
        }
    ]
    instance = next(
        item
        for item in result.instances
        if item.install_path == "node_modules/fast-json"
    )
    assert instance.package_name == "real-json"
    assert instance.status == "ok"


@pytest.mark.asyncio
async def test_alias_without_official_resolved_registry_identity_is_skipped() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("Unresolved alias unexpectedly queried OSV.")

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph(
                {
                    "node_modules/alias": _registry_package(
                        name="actual",
                        source="alias",
                        is_aliased=True,
                        package_resolved="https://packages.example.test/actual.tgz",
                    )
                }
            ),
            client,
        )
    finally:
        await http_client.aclose()

    instance = result.instances[-1]
    assert instance.status == "skipped"
    assert instance.skip_reason == "alias_identity_unresolved"


@pytest.mark.asyncio
async def test_duplicate_installations_share_one_query_and_map_all_instances() -> None:
    requests: list[dict[str, Any]] = []
    vulnerability = {"id": "OSV-1", "summary": "Example"}

    async def handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return _response(request, {"vulns": [vulnerability]})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph(
                {
                    "node_modules/sample": _registry_package(),
                    "node_modules/parent/node_modules/sample": _registry_package(),
                }
            ),
            client,
        )
    finally:
        await http_client.aclose()

    assert len(requests) == 1
    assert result.unique_package_versions_queried == 1
    assert result.installation_instances_covered == 2
    assert result.queries[0].install_paths == (
        "node_modules/parent/node_modules/sample",
        "node_modules/sample",
    )
    assert [
        instance.advisory_ids
        for instance in result.instances
        if instance.status == "ok"
    ] == [("OSV-1",), ("OSV-1",)]


@pytest.mark.asyncio
async def test_different_names_and_versions_create_distinct_queries() -> None:
    identities: list[dict[str, Any]] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        identities.append(json.loads(request.content))
        return _response(request, {"vulns": []})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph(
                {
                    "node_modules/a": _registry_package("sample", "1.0.0"),
                    "node_modules/a2": _registry_package("sample", "2.0.0"),
                    "node_modules/b": _registry_package("other", "1.0.0"),
                }
            ),
            client,
        )
    finally:
        await http_client.aclose()

    assert len(identities) == 3
    assert result.unique_package_versions_queried == 3
    assert [
        (query.identity.package_name, query.identity.version)
        for query in result.queries
    ] == [("other", "1.0.0"), ("sample", "1.0.0"), ("sample", "2.0.0")]


def test_normalization_preserves_cvss_label_aliases_and_references() -> None:
    records, malformed, withdrawn = normalize_vulnerabilities(
        (
            {
                "id": "GHSA-example",
                "aliases": ["CVE-2025-0001", "CVE-2025-0001"],
                "summary": "Example",
                "details": "Longer explanation",
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                ],
                "published": "2025-01-02T03:04:05Z",
                "modified": "2025-02-02T03:04:05Z",
                "references": [
                    {"type": "ADVISORY", "url": "https://example.test/a"},
                    {"type": "WEB", "url": "https://example.test/b"},
                ],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 0
    assert withdrawn == 0
    assert len(records) == 1
    advisory = records[0]
    assert advisory.id == "GHSA-example"
    assert advisory.aliases == ["CVE-2025-0001"]
    assert advisory.summary == "Example"
    assert advisory.details_text == "Longer explanation"
    assert advisory.severity.bucket == "unknown"
    assert advisory.severity.score is None
    assert advisory.severity.source == "CVSS_V3"
    assert advisory.severity.vector == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert advisory.references == [
        AdvisoryReference(
            type="ADVISORY",
            url="https://example.test/a",
        ),
        AdvisoryReference(
            type="WEB",
            url="https://example.test/b",
        ),
    ]
    assert advisory.published is not None
    assert advisory.modified is not None


def test_vector_without_numeric_score_and_missing_severity_remain_unknown() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-vector",
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                ],
            },
            {"id": "OSV-no-severity"},
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    by_id = {record.id: record for record in records}
    assert malformed == 0
    assert by_id["OSV-vector"].severity.bucket == "unknown"
    assert by_id["OSV-vector"].severity.score is None
    assert by_id["OSV-vector"].severity.source == "CVSS_V3"
    assert by_id["OSV-vector"].severity.vector.startswith("CVSS:")
    assert by_id["OSV-no-severity"].severity.bucket == "unknown"
    assert by_id["OSV-no-severity"].severity.score is None


@pytest.mark.parametrize(
    "vector",
    [
        "9.8",
        "CVSS:3.1/AV:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:A",
    ],
)
def test_malformed_cvss_v3_values_do_not_create_scores_or_severity(
    vector: str,
) -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-invalid-cvss",
                "severity": [{"type": "CVSS_V3", "score": vector}],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 1
    assert records[0].severity.bucket == "unknown"
    assert records[0].severity.score is None
    assert records[0].severity.vector is None


@pytest.mark.parametrize(
    ("severity_type", "vector"),
    [
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C"),
        (
            "CVSS_V2",
            "CVSS:2.0/AV:N/AC:L/Au:N/C:C/I:C/A:C/E:H/RL:W/RC:C/"
            "CDP:H/TD:H/CR:H/IR:H/AR:H",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/"
            "E:A/CR:H/IR:H/AR:H/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/"
            "MVA:H/MSC:H/MSI:H/MSA:H/S:P/AU:Y/R:A/V:D/RE:H/U:Red",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/"
            "MSC:N/MSI:S/MSA:S",
        ),
    ],
)
def test_valid_cvss_v2_and_v4_vectors_are_preserved(
    severity_type: str,
    vector: str,
) -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-valid-cvss",
                "severity": [{"type": severity_type, "score": vector}],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 0
    assert records[0].severity.bucket == "unknown"
    assert records[0].severity.score is None
    assert records[0].severity.source == severity_type
    assert records[0].severity.vector == vector


@pytest.mark.parametrize(
    ("severity_type", "vector"),
    [
        ("CVSS_V2", "AV:invalid"),
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P"),
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P/AV:A"),
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P/X:Y"),
        ("CVSS_V2", "9.8"),
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C/RL:W/E:H"),
        ("CVSS_V4", "CVSS:4.0/invalid"),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:invalid/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/"
            "SI:H/SA:H",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/"
            "SA:H/UNKNOWN:N",
        ),
        (
            "CVSS_V4",
            "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        ),
        ("CVSS_V4", "9.8"),
    ],
)
def test_malformed_cvss_v2_and_v4_vectors_are_not_severity_evidence(
    severity_type: str,
    vector: str,
) -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-invalid-cvss",
                "severity": [{"type": severity_type, "score": vector}],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 1
    assert records[0].severity.bucket == "unknown"
    assert records[0].severity.score is None
    assert records[0].severity.vector is None


def test_non_cvss_numeric_severity_metadata_remains_supported() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-numeric-score",
                "severity": [{"type": "OSV_SCORE", "score": "9.8"}],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 0
    assert records[0].severity.bucket == "critical"
    assert records[0].severity.score == 9.8


def test_affected_package_severity_is_scoped_to_its_package() -> None:
    records = (
        {
            "id": "OSV-package-severity",
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "alpha"},
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    ],
                },
                {
                    "package": {"ecosystem": "npm", "name": "beta"},
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:L",
                        }
                    ],
                },
            ],
        },
    )

    alpha, alpha_malformed, _ = normalize_vulnerabilities(
        records,
        package_name="alpha",
        installed_version="1.0.0",
    )
    beta, beta_malformed, _ = normalize_vulnerabilities(
        records,
        package_name="beta",
        installed_version="1.0.0",
    )

    assert alpha_malformed == beta_malformed == 0
    assert alpha[0].severity.vector == (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    assert beta[0].severity.vector == (
        "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:L"
    )
    assert alpha[0].severity.bucket == beta[0].severity.bucket == "unknown"


def test_database_severity_label_is_used_only_as_a_qualitative_fallback() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        ({"id": "OSV-label", "database_specific": {"severity": "MODERATE"}},),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 0
    assert records[0].severity.bucket == "medium"
    assert records[0].severity.source == "database_label"
    assert records[0].severity.score is None


def test_fixed_versions_and_earliest_fix_use_semver_ordering() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-fixed",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "sample"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "1.0.0"},
                                    {"fixed": "1.2.0"},
                                    {"introduced": "1.3.0"},
                                    {"fixed": "1.10.0"},
                                    {"introduced": "1.11.0"},
                                    {"fixed": "2.0.0"},
                                ],
                            }
                        ],
                    }
                ],
            },
        ),
        package_name="sample",
        installed_version="1.5.0",
    )

    assert malformed == 0
    assert records[0].fixed_versions == ["1.2.0", "1.10.0", "2.0.0"]
    assert records[0].earliest_fix_above_installed == "1.10.0"


def test_unparseable_fixed_version_is_preserved_without_earliest_fix_claim() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {
                "id": "OSV-weird-fix",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "sample"},
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "1.0.0"},
                                    {"fixed": "not-a-semver"},
                                ],
                            }
                        ],
                    }
                ],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 0
    assert records[0].fixed_versions == ["not-a-semver"]
    assert records[0].earliest_fix_above_installed is None


def test_no_fixed_versions_withheld_optional_fields_and_malicious_id() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {"id": "MAL-2025-1", "aliases": ["CVE-2025-1"]},
            {
                "id": "OSV-no-fix",
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "sample"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                    }
                ],
            },
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    by_id = {record.id: record for record in records}
    assert malformed == 0
    assert by_id["MAL-2025-1"].malicious is True
    assert by_id["MAL-2025-1"].severity.bucket == "unknown"
    assert by_id["MAL-2025-1"].summary is None
    assert by_id["OSV-no-fix"].fixed_versions == []
    assert by_id["OSV-no-fix"].earliest_fix_above_installed is None


def test_duplicate_ids_merge_aliases_references_and_skip_withdrawn_records() -> None:
    records, malformed, withdrawn = normalize_vulnerabilities(
        (
            {
                "id": "OSV-duplicate",
                "aliases": ["CVE-1"],
                "references": [{"type": "WEB", "url": "https://example.test/a"}],
            },
            {
                "id": "OSV-duplicate",
                "aliases": ["CVE-2"],
                "references": [{"type": "WEB", "url": "https://example.test/b"}],
            },
            {"id": "OSV-withdrawn", "withdrawn": "2025-01-01T00:00:00Z"},
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 0
    assert withdrawn == 1
    assert len(records) == 1
    assert records[0].aliases == ["CVE-1", "CVE-2"]
    assert [reference.url for reference in records[0].references] == [
        "https://example.test/a",
        "https://example.test/b",
    ]


def test_invalid_withdrawn_timestamp_does_not_hide_the_advisory() -> None:
    records, malformed, withdrawn = normalize_vulnerabilities(
        ({"id": "OSV-invalid-withdrawal", "withdrawn": "not-a-timestamp"},),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert malformed == 1
    assert withdrawn == 0
    assert [record.id for record in records] == ["OSV-invalid-withdrawal"]


def test_malformed_records_are_reported_without_dropping_valid_advisories() -> None:
    records, malformed, _ = normalize_vulnerabilities(
        (
            {"id": "OSV-valid"},
            {"summary": "Missing stable ID"},
            "not a record",
        ),
        package_name="sample",
        installed_version="1.0.0",
    )

    assert [record.id for record in records] == ["OSV-valid"]
    assert malformed == 2


@pytest.mark.parametrize(
    "affected",
    [
        {"ranges": []},
        {"package": {"name": "sample"}, "ranges": []},
        {"package": {"ecosystem": "npm"}, "ranges": []},
    ],
)
@pytest.mark.asyncio
async def test_missing_affected_package_identity_marks_query_error(
    affected: dict[str, Any],
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return _response(
            request,
            {"vulns": [{"id": "OSV-malformed-identity", "affected": [affected]}]},
        )

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == "malformed_vulnerability"
    assert result.queries[0].advisory_ids == ("OSV-malformed-identity",)
    assert [advisory.id for advisory in result.advisories] == [
        "OSV-malformed-identity"
    ]


@pytest.mark.asyncio
async def test_successful_empty_response_is_ok_and_pagination_is_followed() -> None:
    payloads: list[dict[str, Any]] = []

    async def empty_handler(request: httpx.Request) -> httpx.Response:
        return _response(request, {})

    empty_client, empty_http_client = _client(empty_handler)
    try:
        empty_result = await scan_osv(
            _graph({"node_modules/empty": _registry_package()}),
            empty_client,
        )
    finally:
        await empty_http_client.aclose()

    async def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        payloads.append(payload)
        if len(payloads) == 1:
            return _response(request, {"vulns": [], "next_page_token": "page-2"})
        return _response(request, {"vulns": [{"id": "OSV-page-2"}]})

    client, http_client = _client(handler)
    try:
        paged: list[Any] = []
        async for page in client.query_pages(
            OsvPackageIdentity("npm", "sample", "1.0.0")
        ):
            paged.extend(page)
    finally:
        await http_client.aclose()

    assert empty_result.queries[0].status == "ok"
    assert empty_result.queries[0].advisory_ids == ()
    assert paged == [{"id": "OSV-page-2"}]
    pagination_field = "page_token"
    assert payloads[1][pagination_field] == "page-2"


@pytest.mark.parametrize(
    ("status_code", "retries", "expected_calls", "expected_code"),
    [
        (400, 2, 1, "http_400"),
        (429, 0, 1, "http_429"),
        (500, 1, 2, "http_500"),
    ],
)
@pytest.mark.asyncio
async def test_http_errors_never_become_successful_empty_results(
    status_code: int,
    retries: int,
    expected_calls: int,
    expected_code: str,
) -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(status_code, text="upstream error")

    client, http_client = _client(handler, max_retries=retries)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert calls == expected_calls
    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == expected_code
    assert result.instances[-1].status == "error"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("NaN", None),
        ("Infinity", None),
        ("-Infinity", None),
        ("invalid", None),
        ("-1", 0.0),
        ("999999", 30.0),
        ("12.5", 12.5),
    ],
)
def test_retry_after_numeric_values_are_finite_and_bounded(
    header: str,
    expected: float | None,
) -> None:
    assert _retry_after_seconds(header) == expected


def test_retry_after_http_date_format_remains_supported() -> None:
    future = format_datetime(datetime.now(UTC) + timedelta(seconds=10), usegmt=True)
    delay = _retry_after_seconds(future)
    assert delay is not None
    assert 0 < delay <= 10
    assert _retry_after_seconds("Thu, 01 Jan 1970 00:00:00 GMT") == 0.0


@pytest.mark.parametrize(
    ("failure", "expected_code"),
    [
        ("connection", "connection_error"),
        ("timeout", "timeout"),
        ("invalid_json", "invalid_json"),
        ("invalid_encoding", "invalid_response_encoding"),
        ("unexpected_json", "unexpected_response"),
        ("unexpected_error_object", "unexpected_response"),
        ("unexpected_vulns", "unexpected_response"),
    ],
)
@pytest.mark.asyncio
async def test_transport_and_response_failures_are_explicit(
    failure: str,
    expected_code: str,
) -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        if failure == "connection":
            raise httpx.ConnectError("offline", request=request)
        if failure == "timeout":
            raise httpx.ReadTimeout("timeout", request=request)
        if failure == "invalid_json":
            return httpx.Response(200, content=b"{")
        if failure == "invalid_encoding":
            return httpx.Response(
                200,
                content=b"not-gzip",
                headers={"Content-Encoding": "gzip"},
            )
        if failure == "unexpected_json":
            return httpx.Response(200, json=[])
        if failure == "unexpected_error_object":
            return _response(request, {"error": "upstream failure"})
        return _response(request, {"vulns": {}})

    client, http_client = _client(handler, max_retries=0)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == expected_code
    assert result.instances[-1].status == "error"


@pytest.mark.asyncio
async def test_malformed_vulnerability_errors_query_but_keeps_valid_record() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return _response(request, {"vulns": [{"id": "OSV-valid"}, {"summary": "bad"}]})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == "malformed_vulnerability"
    assert result.queries[0].vulnerability_records_returned == 2
    assert result.queries[0].advisory_ids == ("OSV-valid",)
    assert [advisory.id for advisory in result.advisories] == ["OSV-valid"]


@pytest.mark.asyncio
async def test_withdrawn_vulnerabilities_are_counted_but_not_reported_as_active() -> (
    None
):
    async def handler(request: httpx.Request) -> httpx.Response:
        return _response(
            request,
            {
                "vulns": [
                    {
                        "id": "OSV-withdrawn",
                        "withdrawn": "2025-01-01T00:00:00Z",
                    },
                    {"id": "OSV-active"},
                ]
            },
        )

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert result.queries[0].vulnerability_records_returned == 2
    assert result.queries[0].withdrawn_records_excluded == 1
    assert result.queries[0].advisory_ids == ("OSV-active",)


@pytest.mark.asyncio
async def test_failed_query_keeps_other_successful_query_results() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if payload["package"]["name"] == "broken":
            return httpx.Response(500)
        return _response(request, {"vulns": [{"id": "OSV-ok"}]})

    client, http_client = _client(handler, max_retries=0)
    try:
        result = await scan_osv(
            _graph(
                {
                    "node_modules/a": _registry_package("broken"),
                    "node_modules/b": _registry_package("good"),
                }
            ),
            client,
        )
    finally:
        await http_client.aclose()

    by_name = {query.identity.package_name: query for query in result.queries}
    assert by_name["broken"].status == "error"
    assert by_name["good"].status == "ok"
    assert by_name["good"].advisory_ids == ("OSV-ok",)
    assert [advisory.id for advisory in result.advisories] == ["OSV-ok"]


@pytest.mark.asyncio
async def test_advisories_are_deduplicated_globally_and_aliases_are_preserved() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        package_name = json.loads(request.content)["package"]["name"]
        return _response(
            request,
            {
                "vulns": [
                    {
                        "id": "OSV-shared",
                        "aliases": [f"CVE-{package_name}"],
                    }
                ]
            },
        )

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph(
                {
                    "node_modules/a": _registry_package("alpha"),
                    "node_modules/b": _registry_package("beta"),
                }
            ),
            client,
        )
    finally:
        await http_client.aclose()

    assert len(result.advisories) == 1
    assert result.advisories[0].id == "OSV-shared"
    assert result.advisories[0].aliases == ["CVE-alpha", "CVE-beta"]


@pytest.mark.asyncio
async def test_shared_advisory_clears_ambiguous_package_specific_fixes() -> None:
    fixes = {"alpha": "1.5.0", "beta": "2.5.0"}

    async def handler(request: httpx.Request) -> httpx.Response:
        package_name = json.loads(request.content)["package"]["name"]
        return _response(
            request,
            {
                "vulns": [
                    {
                        "id": "OSV-shared-fix",
                        "affected": [
                            {
                                "package": {
                                    "ecosystem": "npm",
                                    "name": package_name,
                                },
                                "ranges": [
                                    {
                                        "type": "SEMVER",
                                        "events": [
                                            {"introduced": "1.0.0"},
                                            {"fixed": fixes[package_name]},
                                        ],
                                    }
                                ],
                                "database_specific": {
                                    "severity": "HIGH"
                                    if package_name == "alpha"
                                    else "LOW"
                                },
                            }
                        ],
                    }
                ]
            },
        )

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph(
                {
                    "node_modules/alpha": _registry_package("alpha"),
                    "node_modules/beta": _registry_package("beta"),
                }
            ),
            client,
        )
    finally:
        await http_client.aclose()

    assert len(result.advisories) == 1
    advisory = result.advisories[0]
    assert advisory.fixed_versions == []
    assert advisory.earliest_fix_above_installed is None
    assert advisory.severity.bucket == "unknown"
    assert advisory.severity.score is None


@pytest.mark.asyncio
async def test_concurrency_and_output_order_are_bounded_and_deterministic() -> None:
    active = 0
    maximum_active = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal active, maximum_active
        active += 1
        maximum_active = max(maximum_active, active)
        payload = json.loads(request.content)
        await asyncio.sleep(0.01 if payload["package"]["name"] != "a" else 0)
        active -= 1
        return _response(request, {"vulns": []})

    client, http_client = _client(handler)
    try:
        result = await scan_osv(
            _graph(
                {
                    f"node_modules/{name}": _registry_package(name)
                    for name in ("e", "d", "c", "b", "a")
                }
            ),
            client,
            concurrency=2,
        )
    finally:
        await http_client.aclose()

    assert maximum_active == 2
    assert [query.identity.package_name for query in result.queries] == [
        "a",
        "b",
        "c",
        "d",
        "e",
    ]
    assert [instance.install_path for instance in result.instances] == [
        "",
        "node_modules/a",
        "node_modules/b",
        "node_modules/c",
        "node_modules/d",
        "node_modules/e",
    ]


@pytest.mark.asyncio
async def test_records_from_later_pages_are_preserved_if_a_later_page_fails() -> None:
    calls = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return _response(
                request,
                {
                    "vulns": [{"id": "OSV-first-page"}],
                    "next_page_token": "next",
                },
            )
        return httpx.Response(503)

    client, http_client = _client(handler, max_retries=0)
    try:
        result = await scan_osv(
            _graph({"node_modules/sample": _registry_package()}),
            client,
        )
    finally:
        await http_client.aclose()

    assert result.queries[0].status == "error"
    assert result.queries[0].error_code == "http_503"
    assert result.queries[0].advisory_ids == ("OSV-first-page",)
    assert result.advisories[0].id == "OSV-first-page"


@pytest.mark.asyncio
async def test_response_size_and_page_limits_are_reported() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return _response(request, {"vulns": [], "next_page_token": "again"})

    client, http_client = _client(handler, max_pages=1)
    try:
        with pytest.raises(OsvClientError, match="page_limit_exceeded"):
            async for _ in client.query_pages(
                OsvPackageIdentity("npm", "sample", "1.0.0")
            ):
                pass
    finally:
        await http_client.aclose()

    async def large_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"vulns":[]}')

    large_client, large_http_client = _client(
        large_handler,
        max_response_bytes=4,
    )
    try:
        with pytest.raises(OsvClientError, match="response_too_large"):
            async for _ in large_client.query_pages(
                OsvPackageIdentity("npm", "sample", "1.0.0")
            ):
                pass
    finally:
        await large_http_client.aclose()
