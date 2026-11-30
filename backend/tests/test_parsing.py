"""
Stage 3 parsing tests: package.json, lockfile v2/v3, consistency,
input safety limits, spec classification, and determinism.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.api.errors import AppError
from app.parsing.consistency import check_manifest_lockfile_consistency
from app.parsing.limits import ParsingLimits, parse_bounded_json
from app.parsing.lockfile import parse_lockfile
from app.parsing.package_json import parse_manifest
from app.parsing.specs import (
    classify_resolved_source,
    classify_spec,
    validate_package_name,
)

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "parsing"


def _fixture(name: str) -> bytes:
    return (FIXTURE_DIR / name).read_bytes()


# ---------------------------------------------------------------------------
# Package name validation
# ---------------------------------------------------------------------------


class TestValidatePackageName:
    def test_simple_valid_name(self) -> None:
        assert validate_package_name("lodash") is True

    def test_scoped_valid_name(self) -> None:
        assert validate_package_name("@scope/core") is True

    def test_scoped_with_hyphen(self) -> None:
        assert validate_package_name("@my-scope/my-pkg") is True

    def test_empty_string_invalid(self) -> None:
        assert validate_package_name("") is False

    def test_too_long_invalid(self) -> None:
        assert validate_package_name("a" * 215, max_length=214) is False

    def test_exactly_max_length_valid(self) -> None:
        assert validate_package_name("a" * 214, max_length=214) is True

    def test_path_traversal_invalid(self) -> None:
        assert validate_package_name("../evil-pkg") is False

    def test_whitespace_invalid(self) -> None:
        assert validate_package_name("my pkg") is False

    def test_bare_at_sign_invalid(self) -> None:
        assert validate_package_name("@") is False

    def test_scope_missing_pkg_invalid(self) -> None:
        assert validate_package_name("@scope/") is False

    def test_multiple_slashes_invalid(self) -> None:
        assert validate_package_name("a/b/c") is False

    def test_question_mark_invalid(self) -> None:
        assert validate_package_name("pkg?name") is False

    def test_hash_invalid(self) -> None:
        assert validate_package_name("pkg#name") is False


# ---------------------------------------------------------------------------
# Spec classification
# ---------------------------------------------------------------------------


class TestClassifySpec:
    @pytest.mark.parametrize(
        "spec,expected",
        [
            ("^4.17.21", "registry_range"),
            ("~1.2.3", "registry_range"),
            ("*", "registry_range"),
            ("", "registry_range"),
            (">=1.0.0 <2.0.0", "registry_range"),
            ("1.2.3", "registry_range"),
            ("1 - 2", "registry_range"),
            ("latest", "dist_tag"),
            ("next", "dist_tag"),
            ("npm:real-json@^2.0.0", "alias"),
            ("workspace:*", "workspace"),
            ("file:../local", "file"),
            ("link:../local", "link"),
            ("git+https://github.com/org/repo.git", "git"),
            ("github:user/repo#sha", "git"),
            ("https://example.com/pkg.tgz", "tarball"),
        ],
    )
    def test_spec_classification(self, spec: str, expected: str) -> None:
        assert classify_spec(spec) == expected

    def test_oversized_spec_is_invalid(self) -> None:
        assert classify_spec("^" + "1" * 300, max_length=256) == "invalid"


# ---------------------------------------------------------------------------
# Source classification from resolved URL
# ---------------------------------------------------------------------------


class TestClassifyResolvedSource:
    def test_npmjs_registry(self) -> None:
        assert (
            classify_resolved_source(
                "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
            )
            == "registry"
        )

    def test_other_registry(self) -> None:
        assert (
            classify_resolved_source("https://verdaccio.example.com/pkg/-/pkg-1.0.0.tgz")
            == "registry_other"
        )

    def test_tarball_url(self) -> None:
        assert (
            classify_resolved_source("https://example.com/release/pkg-1.0.0.tgz")
            == "tarball"
        )

    def test_git_prefix(self) -> None:
        assert (
            classify_resolved_source("git+https://github.com/org/repo.git")
            == "git"
        )

    def test_file_scheme(self) -> None:
        assert classify_resolved_source("file:../local-pkg") == "file"

    def test_link_flag(self) -> None:
        assert classify_resolved_source(None, is_link=True) == "link"

    def test_alias_flag(self) -> None:
        assert classify_resolved_source(None, has_alias_name=True) == "alias"

    def test_none_resolved_unknown(self) -> None:
        assert classify_resolved_source(None) == "unknown"

    def test_hostile_metadata_url_classified_correctly(self) -> None:
        # Must not make network calls; just classifies the URL as registry_other
        result = classify_resolved_source("http://169.254.169.254/latest/meta-data/")
        assert result == "registry_other"


# ---------------------------------------------------------------------------
# Bounded JSON parser
# ---------------------------------------------------------------------------


class TestParseBoundedJson:
    def test_valid_json_parsed(self) -> None:
        raw = json.dumps({"name": "test"}).encode()
        result = parse_bounded_json(raw, max_bytes=1024, max_depth=10, label="test")
        assert result["name"] == "test"

    def test_oversized_raises_413(self) -> None:
        raw = b"x" * 100
        with pytest.raises(AppError) as exc_info:
            parse_bounded_json(raw, max_bytes=50, max_depth=10, label="test")
        assert exc_info.value.http_status == 413
        assert exc_info.value.code == "payload_too_large"

    def test_invalid_json_raises_400(self) -> None:
        with pytest.raises(AppError) as exc_info:
            parse_bounded_json(b"not json", max_bytes=1024, max_depth=10, label="test")
        assert exc_info.value.http_status == 400
        assert exc_info.value.code == "invalid_upload"

    def test_non_object_root_raises_400(self) -> None:
        with pytest.raises(AppError) as exc_info:
            parse_bounded_json(b"[1,2,3]", max_bytes=1024, max_depth=10, label="test")
        assert exc_info.value.http_status == 400
        assert exc_info.value.code == "invalid_upload"

    def test_deep_nesting_raises_400(self) -> None:
        # Build deeply nested dict
        nested: dict = {}
        cur = nested
        for _ in range(35):
            cur["x"] = {}
            cur = cur["x"]
        raw = json.dumps(nested).encode()
        with pytest.raises(AppError) as exc_info:
            parse_bounded_json(raw, max_bytes=100_000, max_depth=32, label="test")
        assert exc_info.value.http_status == 400
        assert exc_info.value.code == "invalid_upload"

    def test_bom_utf8_accepted(self) -> None:
        raw = b"\xef\xbb\xbf" + json.dumps({"name": "bom-test"}).encode()
        result = parse_bounded_json(raw, max_bytes=1024, max_depth=10, label="test")
        assert result["name"] == "bom-test"

    def test_invalid_utf8_raises_400(self) -> None:
        with pytest.raises(AppError) as exc_info:
            parse_bounded_json(b"\xff\xfe", max_bytes=1024, max_depth=10, label="test")
        assert exc_info.value.http_status == 400


# ---------------------------------------------------------------------------
# Manifest (package.json) parsing
# ---------------------------------------------------------------------------


class TestParseManifest:
    def test_minimal_valid_manifest(self) -> None:
        raw = _fixture("valid_minimal_package.json")
        manifest = parse_manifest(raw)
        assert manifest.name == "minimal-app"
        assert manifest.version == "1.0.0"
        assert "lodash" in manifest.dependencies
        assert manifest.dependencies["lodash"] == "^4.17.21"

    def test_v3_package_with_all_sections(self) -> None:
        raw = _fixture("valid_v3_package.json")
        manifest = parse_manifest(raw)
        assert manifest.name == "v3-app"
        assert "@scope/core" in manifest.dependencies
        assert "react" in manifest.peer_dependencies
        assert manifest.peer_dependencies_meta["react"] == {"optional": True}
        assert "tiny-helper" in manifest.bundled_dependencies

    def test_declared_list_includes_all_deps(self) -> None:
        raw = _fixture("valid_v3_package.json")
        manifest = parse_manifest(raw)
        sections = {d.section for d in manifest.declared}
        assert "prod" in sections
        assert "peer" in sections

    def test_spec_kinds_classified(self) -> None:
        raw = _fixture("aliases_package.json")
        manifest = parse_manifest(raw)
        fast_json_dep = next(d for d in manifest.declared if d.name == "fast-json")
        assert fast_json_dep.spec_kind == "alias"

    def test_optional_dev_sections(self) -> None:
        raw = _fixture("optional_dev_package.json")
        manifest = parse_manifest(raw)
        assert "express" in manifest.dependencies
        assert "vitest" in manifest.dev_dependencies
        assert "fsevents" in manifest.optional_dependencies

    def test_malformed_json_raises_400(self) -> None:
        raw = _fixture("malformed.json")
        with pytest.raises(AppError) as exc_info:
            parse_manifest(raw)
        assert exc_info.value.http_status == 400
        assert exc_info.value.code == "invalid_upload"

    def test_invalid_package_name_captured_as_warning(self) -> None:
        raw = _fixture("invalid_metadata_package.json")
        manifest = parse_manifest(raw)
        invalid = next(d for d in manifest.declared if d.name == "../evil-pkg")
        assert invalid.name_valid is False
        assert invalid.validation_issue is not None
        assert len(manifest.warnings) > 0

    def test_oversized_manifest_raises_413(self) -> None:
        big = json.dumps({"name": "x", "dependencies": {}}).encode() + b" " * 300_000
        limits = ParsingLimits(max_package_json_bytes=1024)
        with pytest.raises(AppError) as exc_info:
            parse_manifest(big, limits=limits)
        assert exc_info.value.http_status == 413

    def test_too_many_dependencies_raises_422(self) -> None:
        deps = {f"pkg-{i:04d}": "^1.0.0" for i in range(310)}
        raw = json.dumps({"name": "bloated", "dependencies": deps}).encode()
        limits = ParsingLimits(max_direct_dependencies=300)
        with pytest.raises(AppError) as exc_info:
            parse_manifest(raw, limits=limits)
        assert exc_info.value.http_status == 422

    def test_non_string_dep_value_raises_400(self) -> None:
        raw = json.dumps(
            {"name": "x", "dependencies": {"lodash": 42}}
        ).encode()
        with pytest.raises(AppError) as exc_info:
            parse_manifest(raw)
        assert exc_info.value.http_status == 400

    def test_non_object_dependencies_raises_400(self) -> None:
        raw = json.dumps(
            {"name": "x", "dependencies": ["lodash"]}
        ).encode()
        with pytest.raises(AppError) as exc_info:
            parse_manifest(raw)
        assert exc_info.value.http_status == 400

    def test_null_dependencies_raises_400(self) -> None:
        raw = json.dumps({"name": "x", "dependencies": None}).encode()
        with pytest.raises(AppError) as exc_info:
            parse_manifest(raw)
        assert exc_info.value.http_status == 400
        assert exc_info.value.code == "invalid_upload"

    def test_non_object_root_raises_400(self) -> None:
        with pytest.raises(AppError) as exc_info:
            parse_manifest(b'"just a string"')
        assert exc_info.value.http_status == 400

    def test_manifest_without_name_or_version_allowed(self) -> None:
        raw = json.dumps({"dependencies": {"chalk": "^5.0.0"}}).encode()
        manifest = parse_manifest(raw)
        assert manifest.name is None
        assert manifest.version is None
        assert "chalk" in manifest.dependencies

    def test_parsing_is_deterministic(self) -> None:
        raw = _fixture("valid_v3_package.json")
        result_a = parse_manifest(raw)
        result_b = parse_manifest(raw)
        assert result_a.model_dump() == result_b.model_dump()


# ---------------------------------------------------------------------------
# Lockfile parsing
# ---------------------------------------------------------------------------


class TestParseLockfile:
    def test_valid_v2_lockfile(self) -> None:
        raw = _fixture("valid_v2_lock.json")
        lock = parse_lockfile(raw)
        assert lock.lockfile_version == 2
        assert lock.name == "minimal-app"
        assert "" in lock.entries
        assert "node_modules/lodash" in lock.entries
        lodash = lock.entries["node_modules/lodash"]
        assert lodash.version == "4.17.21"
        assert lodash.source == "registry"
        assert lodash.has_integrity is True

    def test_valid_v3_lockfile(self) -> None:
        raw = _fixture("valid_v3_lock.json")
        lock = parse_lockfile(raw)
        assert lock.lockfile_version == 3
        assert "node_modules/@scope/core" in lock.entries
        core = lock.entries["node_modules/@scope/core"]
        assert core.package_name == "@scope/core"
        assert core.has_install_script is True
        assert core.source == "registry"

    def test_nested_duplicates_preserve_install_paths(self) -> None:
        raw = _fixture("nested_duplicates_lock.json")
        lock = parse_lockfile(raw)
        assert "node_modules/a/node_modules/shared" in lock.entries
        assert "node_modules/b/node_modules/shared" in lock.entries
        assert "node_modules/shared" in lock.entries
        # Same package name, different versions at different paths
        inner_a = lock.entries["node_modules/a/node_modules/shared"]
        inner_b = lock.entries["node_modules/b/node_modules/shared"]
        hoisted = lock.entries["node_modules/shared"]
        assert inner_a.version == "1.0.0"
        assert inner_b.version == "2.0.0"
        assert hoisted.version == "1.0.0"
        assert inner_a.install_path != inner_b.install_path

    def test_alias_entry_detected(self) -> None:
        raw = _fixture("aliases_lock.json")
        lock = parse_lockfile(raw)
        entry = lock.entries["node_modules/fast-json"]
        assert entry.package_name == "real-json"
        assert entry.is_aliased is True
        assert entry.source == "alias"

    def test_workspace_link_entries(self) -> None:
        raw = _fixture("workspace_link_lock.json")
        lock = parse_lockfile(raw)
        link_entry = lock.entries["node_modules/@monorepo/utils"]
        assert link_entry.link is True
        assert link_entry.source == "link"
        # The workspace local package itself is preserved
        assert "packages/utils" in lock.entries

    def test_optional_dev_devoptional_flags(self) -> None:
        raw = _fixture("optional_dev_lock.json")
        lock = parse_lockfile(raw)
        assert lock.entries["node_modules/vitest"].dev is True
        assert lock.entries["node_modules/fsevents"].optional is True
        assert lock.entries["node_modules/dev-opt-helper"].dev_optional is True

    def test_missing_entry_produces_warning_not_error(self) -> None:
        raw = _fixture("missing_entry_lock.json")
        lock = parse_lockfile(raw)
        # Parsing succeeds; lodash has no entry but parser doesn't fail on that
        assert "node_modules/lodash" not in lock.entries

    def test_v1_lockfile_raises_422(self) -> None:
        raw = _fixture("unsupported_v1_lock.json")
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw)
        assert exc_info.value.http_status == 422
        assert "lockfileVersion" in exc_info.value.message.lower() or \
               "lockfileversion" in exc_info.value.message.lower() or \
               "unsupported" in exc_info.value.message.lower()

    def test_unknown_version_lockfile_raises_422(self) -> None:
        raw = _fixture("unknown_version_lock.json")
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw)
        assert exc_info.value.http_status == 422
        assert exc_info.value.code == "unsupported_lockfile"

    def test_malformed_json_raises_400(self) -> None:
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(_fixture("malformed.json"))
        assert exc_info.value.http_status == 400

    def test_lockfile_without_packages_raises_422(self) -> None:
        raw = json.dumps(
            {"name": "x", "version": "1.0.0", "lockfileVersion": 3}
        ).encode()
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw)
        assert exc_info.value.http_status == 422
        assert exc_info.value.code == "unsupported_lockfile"

    def test_lockfile_without_root_entry_raises_422(self) -> None:
        raw = json.dumps(
            {
                "name": "x",
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/lodash": {"version": "4.17.21"}
                },
            }
        ).encode()
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw)
        assert exc_info.value.http_status == 422

    def test_oversized_lockfile_raises_413(self) -> None:
        big = _fixture("valid_v3_lock.json") + b" " * 6_000_000
        limits = ParsingLimits(max_lockfile_bytes=100_000)
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(big, limits=limits)
        assert exc_info.value.http_status == 413

    def test_too_many_packages_raises_422(self) -> None:
        packages: dict = {"": {"name": "x", "version": "1.0.0"}}
        for i in range(50):
            packages[f"node_modules/pkg-{i:04d}"] = {"version": "1.0.0"}
        raw = json.dumps(
            {"name": "x", "lockfileVersion": 3, "packages": packages}
        ).encode()
        limits = ParsingLimits(max_lockfile_packages=30)
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw, limits=limits)
        assert exc_info.value.http_status == 422
        assert exc_info.value.code == "unsupported_lockfile"

    def test_incomplete_metadata_recorded_as_note(self) -> None:
        raw = _fixture("incomplete_metadata_lock.json")
        lock = parse_lockfile(raw)
        entry = lock.entries["node_modules/mystery-pkg"]
        assert entry.incomplete_metadata is True
        assert any("version" in note.lower() for note in entry.metadata_notes)

    def test_non_object_descriptor_raises_422(self) -> None:
        raw = json.dumps(
            {
                "name": "x",
                "lockfileVersion": 3,
                "packages": {"": "not-an-object"},
            }
        ).encode()
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw)
        assert exc_info.value.http_status == 422

    def test_lockfile_v1_error_message_contains_regenerate_hint(self) -> None:
        raw = _fixture("unsupported_v1_lock.json")
        with pytest.raises(AppError) as exc_info:
            parse_lockfile(raw)
        assert "npm" in exc_info.value.message.lower()

    def test_parsing_is_deterministic(self) -> None:
        raw = _fixture("valid_v3_lock.json")
        result_a = parse_lockfile(raw)
        result_b = parse_lockfile(raw)
        assert result_a.model_dump() == result_b.model_dump()

    def test_root_entry_is_root(self) -> None:
        raw = _fixture("valid_v3_lock.json")
        lock = parse_lockfile(raw)
        assert lock.entries[""].is_root is True
        assert lock.entries["node_modules/@scope/core"].is_root is False

    def test_v2_ignores_legacy_dependencies_tree(self) -> None:
        # v2 has a legacy top-level `dependencies` tree; parsing uses `packages` only
        raw = _fixture("valid_v2_lock.json")
        lock = parse_lockfile(raw)
        # Should parse cleanly using `packages` map
        assert lock.lockfile_version == 2
        assert "node_modules/lodash" in lock.entries

    def test_scoped_package_name_extracted(self) -> None:
        raw = _fixture("valid_v3_lock.json")
        lock = parse_lockfile(raw)
        entry = lock.entries["node_modules/@scope/core"]
        assert entry.package_name == "@scope/core"

    def test_in_bundle_flag_preserved(self) -> None:
        raw = _fixture("valid_v3_lock.json")
        lock = parse_lockfile(raw)
        assert lock.entries["node_modules/tiny-helper"].in_bundle is True

    def test_has_install_script_flag_preserved(self) -> None:
        raw = _fixture("valid_v3_lock.json")
        lock = parse_lockfile(raw)
        assert lock.entries["node_modules/@scope/core"].has_install_script is True


# ---------------------------------------------------------------------------
# Manifest / lockfile consistency
# ---------------------------------------------------------------------------


class TestConsistency:
    @staticmethod
    def _check_dependency(
        name: str,
        spec: str,
        installed_entries: dict[str, dict[str, object]],
    ):
        manifest = parse_manifest(json.dumps({"dependencies": {name: spec}}))
        lock_data = {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {name: spec}},
                **installed_entries,
            },
        }
        lock = parse_lockfile(json.dumps(lock_data))
        return check_manifest_lockfile_consistency(manifest, lock)

    def test_direct_dependency_root_installation_is_accepted(self) -> None:
        result = self._check_dependency(
            "direct-package",
            "^1.0.0",
            {"node_modules/direct-package": {"version": "1.0.0"}},
        )
        assert not any(
            finding.code == "missing_lockfile_entry"
            and finding.package_name == "direct-package"
            for finding in result.findings
        )

    def test_nested_installation_does_not_satisfy_direct_dependency(self) -> None:
        result = self._check_dependency(
            "direct-package",
            "^1.0.0",
            {
                "node_modules/parent": {"version": "1.0.0"},
                "node_modules/parent/node_modules/direct-package": {
                    "version": "1.0.0"
                },
            },
        )
        finding = next(
            finding for finding in result.findings
            if finding.code == "missing_lockfile_entry"
        )
        assert finding.package_name == "direct-package"
        assert finding.severity == "error"

    def test_completely_missing_direct_installation_is_reported(self) -> None:
        result = self._check_dependency("direct-package", "^1.0.0", {})
        assert any(
            finding.code == "missing_lockfile_entry"
            and finding.package_name == "direct-package"
            and finding.severity == "error"
            for finding in result.findings
        )

    def test_alias_is_checked_under_its_declared_name(self) -> None:
        result = self._check_dependency(
            "friendly-name",
            "npm:real-package@^1.0.0",
            {
                "node_modules/friendly-name": {
                    "name": "real-package",
                    "version": "1.2.0",
                }
            },
        )
        assert not any(
            finding.code == "optional_or_alias_entry_absent"
            and finding.package_name == "friendly-name"
            for finding in result.findings
        )

    def test_nested_alias_target_does_not_satisfy_alias_installation(self) -> None:
        result = self._check_dependency(
            "friendly-name",
            "npm:real-package@^1.0.0",
            {
                "node_modules/parent": {"version": "1.0.0"},
                "node_modules/parent/node_modules/real-package": {
                    "version": "1.2.0"
                },
            },
        )
        assert any(
            finding.code == "missing_lockfile_entry"
            and finding.package_name == "friendly-name"
            and finding.severity == "error"
            for finding in result.findings
        )

    def test_consistent_minimal_pair(self) -> None:
        manifest = parse_manifest(_fixture("valid_minimal_package.json"))
        lock = parse_lockfile(_fixture("valid_v2_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        # Only expected warnings/info about installed entries
        assert result.error_count == 0

    def test_missing_lockfile_entry_flagged(self) -> None:
        manifest = parse_manifest(_fixture("valid_minimal_package.json"))
        lock = parse_lockfile(_fixture("missing_entry_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        codes = [f.code for f in result.findings]
        assert "missing_lockfile_entry" in codes
        assert not result.is_consistent

    def test_spec_mismatch_flagged(self) -> None:
        # mismatch_package.json specifies @scope/core: "^2.0.0" but
        # valid_v3_lock.json has "^1.2.0"
        manifest = parse_manifest(_fixture("mismatch_package.json"))
        lock = parse_lockfile(_fixture("valid_v3_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        spec_findings = [f for f in result.findings if f.code == "spec_mismatch"]
        assert len(spec_findings) > 0
        assert not result.is_consistent

    def test_root_name_mismatch_is_warning(self) -> None:
        manifest = parse_manifest(_fixture("mismatch_package.json"))
        lock = parse_lockfile(_fixture("valid_v3_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        name_warnings = [
            f for f in result.findings
            if f.code == "root_name_mismatch" and f.severity == "warning"
        ]
        assert len(name_warnings) > 0

    def test_workspace_link_produces_info_not_error(self) -> None:
        manifest = parse_manifest(_fixture("workspace_link_package.json"))
        lock = parse_lockfile(_fixture("workspace_link_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        ws_findings = [
            f for f in result.findings if f.code == "workspace_or_link_dependency"
        ]
        assert len(ws_findings) > 0
        assert all(f.severity == "info" for f in ws_findings)
        # Workspace link must not be an error
        assert result.is_consistent or result.error_count == 0

    def test_peer_dependencies_produce_info_not_error(self) -> None:
        manifest = parse_manifest(_fixture("valid_v3_package.json"))
        lock = parse_lockfile(_fixture("valid_v3_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        peer_findings = [
            f for f in result.findings if f.code == "peer_dependency_declared"
        ]
        assert len(peer_findings) > 0
        assert all(f.severity == "info" for f in peer_findings)

    @pytest.mark.parametrize(
        "lock_peer_dependencies",
        [{}, {"react": "^18.0.0"}],
        ids=["missing-from-root", "spec-mismatch"],
    )
    def test_peer_root_declaration_difference_is_warning(
        self,
        lock_peer_dependencies: dict[str, str],
    ) -> None:
        manifest = parse_manifest(
            json.dumps({"peerDependencies": {"react": "^19.0.0"}})
        )
        lock = parse_lockfile(
            json.dumps(
                {
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"peerDependencies": lock_peer_dependencies},
                    },
                }
            )
        )
        result = check_manifest_lockfile_consistency(manifest, lock)
        peer_findings = [
            finding for finding in result.findings
            if finding.section == "peer"
            and finding.code in {
                "missing_dependency_in_lockfile",
                "spec_mismatch",
            }
        ]
        assert len(peer_findings) == 1
        assert peer_findings[0].severity == "warning"
        assert result.error_count == 0

    def test_findings_are_sorted_by_severity_then_code(self) -> None:
        manifest = parse_manifest(_fixture("mismatch_package.json"))
        lock = parse_lockfile(_fixture("valid_v3_lock.json"))
        result = check_manifest_lockfile_consistency(manifest, lock)
        severity_order = {"error": 0, "warning": 1, "info": 2}
        for i in range(len(result.findings) - 1):
            a = result.findings[i]
            b = result.findings[i + 1]
            assert severity_order[a.severity] <= severity_order[b.severity]

    def test_consistency_is_deterministic(self) -> None:
        manifest = parse_manifest(_fixture("mismatch_package.json"))
        lock = parse_lockfile(_fixture("valid_v3_lock.json"))
        result_a = check_manifest_lockfile_consistency(manifest, lock)
        result_b = check_manifest_lockfile_consistency(manifest, lock)
        assert result_a.model_dump() == result_b.model_dump()
