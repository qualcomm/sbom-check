# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
# SPDX-License-Identifier: BSD-3-Clause
"""Qualcomm CycloneDX completeness profile and semantic integrity checks."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from pydantic import ValidationError

from cyclone_validator import SemanticValidator
from sbom_check.cli import main
from sbom_check.config.loader import ConfigLoader
from sbom_check.config.models import (
    _DEFAULT_CYCLONEDX_SEVERITIES,
    CYCLONEDX_CHECKS,
    CycloneDXRequirementsConfig,
    SbomCheckConfig,
)
from sbom_check.engine import SbomCheckEngine
from sbom_check.models import DocumentFormat, ProfileStatus, ValidationSeverity

FIXTURES = Path(__file__).parents[2] / "fixtures" / "cyclonedx"


def _complete() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "version": 1,
        "metadata": {
            "timestamp": "2026-01-01T00:00:00Z",
            "tools": {"components": [{"type": "application", "name": "gen"}]},
            "component": {
                "type": "application",
                "bom-ref": "app",
                "name": "app",
                "version": "1.0",
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:pypi/requests@2.32.0",
                "name": "requests",
                "version": "2.32.0",
                "supplier": {"name": "Python Software Foundation"},
                "purl": "pkg:pypi/requests@2.32.0",
            }
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["pkg:pypi/requests@2.32.0"]}],
    }


def _rules(result: Any) -> list[str]:
    return [message.rule_id for message in result.messages]


def _validate(document: dict[str, Any], **kwargs: Any) -> Any:
    return SbomCheckEngine(**kwargs).validate_dict(document)


def test_complete_document_passes_profile() -> None:
    result = _validate(_complete())

    assert result.messages == []
    assert result.overall_valid
    assert result.profile_status is ProfileStatus.PASSED
    assert result.profile_name == "Default SBOM Requirements"


def test_document_with_no_components_fails_with_specific_message() -> None:
    document = _complete()
    del document["components"]
    document["dependencies"] = []

    result = _validate(document)

    assert result.core_valid
    assert not result.overall_valid
    assert result.profile_status is ProfileStatus.FAILED
    assert _rules(result) == ["cyclonedx_completeness.no_components"]
    assert "no components" in result.messages[0].message
    assert "metadata alone" in result.messages[0].message


@pytest.mark.parametrize(
    "dependencies", [None, [], [{"ref": "app"}], [{"ref": "app", "dependsOn": []}]]
)
def test_components_without_dependency_graph_fail(dependencies: Any) -> None:
    document = _complete()
    if dependencies is None:
        del document["dependencies"]
    else:
        document["dependencies"] = dependencies

    result = _validate(document)

    assert _rules(result) == ["cyclonedx_completeness.missing_dependency_graph"]
    assert "depend" in result.messages[0].message


def test_duplicate_bom_refs_report_every_location() -> None:
    document = _complete()
    duplicate = deepcopy(document["components"][0])
    document["components"].append(duplicate)
    document["components"][0]["components"] = [deepcopy(duplicate)]

    result = SemanticValidator().validate(document, "1.6")

    assert not result.is_valid
    assert [message.rule_id for message in result.messages] == [
        "cyclonedx_semantic.duplicate_bom_ref"
    ]
    message = result.messages[0].message
    assert "pkg:pypi/requests@2.32.0" in message
    assert "$.components[0]" in message
    assert "$.components[0].components[0]" in message
    assert "$.components[1]" in message


def test_duplicate_between_component_and_metadata_component() -> None:
    document = _complete()
    document["components"][0]["bom-ref"] = "app"
    document["dependencies"] = [{"ref": "app", "dependsOn": ["app"]}]

    result = SemanticValidator().validate(document, "1.6")

    assert [message.rule_id for message in result.messages] == [
        "cyclonedx_semantic.duplicate_bom_ref"
    ]


def test_dangling_ref_and_depends_on_are_reported() -> None:
    document = _complete()
    document["dependencies"] = [
        {"ref": "ghost", "dependsOn": ["pkg:pypi/requests@2.32.0"]},
        {"ref": "app", "dependsOn": ["missing-a", "pkg:pypi/requests@2.32.0"]},
    ]

    result = SemanticValidator().validate(document, "1.6")

    assert not result.is_valid
    assert {(m.found_value, m.field_path) for m in result.messages} == {
        ("ghost", "$.dependencies[0].ref"),
        ("missing-a", "$.dependencies[1].dependsOn[0]"),
    }
    assert all(
        m.rule_id == "cyclonedx_semantic.dangling_dependency_ref"
        for m in result.messages
    )


def test_dependency_on_service_and_nested_component_resolves() -> None:
    document = _complete()
    document["services"] = [{"bom-ref": "svc", "name": "api"}]
    document["components"][0]["components"] = [
        {"type": "file", "bom-ref": "nested", "name": "x"}
    ]
    document["dependencies"].append({"ref": "svc", "dependsOn": ["nested"]})

    assert SemanticValidator().validate(document, "1.6").is_valid


def _tool_component(document: dict[str, Any]) -> str:
    document["metadata"]["tools"]["components"][0]["bom-ref"] = "gen"
    return "gen"


def _tool_service(document: dict[str, Any]) -> str:
    document["metadata"]["tools"]["services"] = [{"bom-ref": "gen-api", "name": "a"}]
    return "gen-api"


def _nested_tool_component(document: dict[str, Any]) -> str:
    document["metadata"]["tools"]["components"][0]["components"] = [
        {"type": "library", "bom-ref": "gen-lib", "name": "lib"}
    ]
    return "gen-lib"


def _formulation_component(document: dict[str, Any]) -> str:
    document["formulation"] = [
        {"components": [{"type": "application", "bom-ref": "gcc", "name": "gcc"}]}
    ]
    return "gcc"


def _formulation_service(document: dict[str, Any]) -> str:
    document["formulation"] = [{"services": [{"bom-ref": "ci", "name": "ci"}]}]
    return "ci"


@pytest.mark.parametrize(
    "add_target",
    [
        _tool_component,
        _tool_service,
        _nested_tool_component,
        _formulation_component,
        _formulation_service,
    ],
)
def test_dependency_on_tool_or_formulation_entry_resolves(add_target: Any) -> None:
    document = _complete()
    target = add_target(document)
    document["dependencies"].append({"ref": target, "dependsOn": ["app"]})
    document["dependencies"].append({"ref": "app", "dependsOn": [target]})

    result = _validate(document)

    assert result.core_valid, result.messages
    assert result.messages == []


def _formula_ref(document: dict[str, Any]) -> str:
    document["formulation"] = [{"bom-ref": "formula-1"}]
    return "formula-1"


def _vulnerability_ref(document: dict[str, Any]) -> str:
    document["vulnerabilities"] = [{"bom-ref": "vuln-1", "id": "CVE-2026-0001"}]
    return "vuln-1"


def _legacy_tool_name(document: dict[str, Any]) -> str:
    document["specVersion"] = "1.4"
    document["metadata"]["tools"] = [{"name": "gen"}]
    return "gen"


@pytest.mark.parametrize(
    "add_target", [_formula_ref, _vulnerability_ref, _legacy_tool_name]
)
def test_dependency_on_non_component_entry_is_dangling(add_target: Any) -> None:
    document = _complete()
    target = add_target(document)
    document["dependencies"].append({"ref": "app", "dependsOn": [target]})

    result = _validate(document)

    assert not result.core_valid
    assert [(m.rule_id, m.found_value) for m in result.messages] == [
        ("cyclonedx_semantic.dangling_dependency_ref", target)
    ]


def test_bom_ref_uniqueness_covers_only_the_boms_own_components() -> None:
    # A formulation or tool entry may describe a component the BOM also lists;
    # only metadata.component, components and services must be unique.
    document = _complete()
    requests = deepcopy(document["components"][0])
    document["metadata"]["tools"]["components"][0]["bom-ref"] = requests["bom-ref"]
    document["formulation"] = [{"components": [requests]}]

    assert _validate(document).messages == []


def test_dangling_provides_ref_is_reported() -> None:
    document = _complete()
    document["dependencies"].append(
        {"ref": "app", "provides": ["pkg:pypi/requests@2.32.0", "ghost-api"]}
    )

    result = SemanticValidator().validate(document, "1.6")

    assert [(m.rule_id, m.field_path, m.found_value) for m in result.messages] == [
        (
            "cyclonedx_semantic.dangling_dependency_ref",
            "$.dependencies[1].provides[1]",
            "ghost-api",
        )
    ]


@pytest.mark.parametrize(
    ("holders", "paths"),
    [
        (
            {
                "services": [
                    {"bom-ref": "svc", "name": "a"},
                    {"bom-ref": "svc", "name": "b"},
                ]
            },
            "$.services[0], $.services[1]",
        ),
        (
            {"services": [{"bom-ref": "pkg:pypi/requests@2.32.0", "name": "a"}]},
            "$.components[0], $.services[0]",
        ),
        (
            {
                "services": [
                    {
                        "bom-ref": "svc",
                        "name": "a",
                        "services": [{"bom-ref": "svc", "name": "b"}],
                    }
                ]
            },
            "$.services[0], $.services[0].services[0]",
        ),
    ],
)
def test_duplicate_bom_refs_across_services_are_reported(
    holders: dict[str, Any], paths: str
) -> None:
    document = _complete()
    document.update(deepcopy(holders))

    result = _validate(document)

    assert not result.core_valid
    assert _rules(result) == ["cyclonedx_semantic.duplicate_bom_ref"]
    assert f"used by 2 entries ({paths})" in result.messages[0].message


def test_provides_only_graph_is_reported_as_missing_dependency_graph() -> None:
    # 'provides' records what a component implements (e.g. in a CBOM), not
    # what it depends on, so it does not satisfy the dependency graph check.
    document = _complete()
    document["dependencies"] = [
        {"ref": "app", "provides": ["pkg:pypi/requests@2.32.0"]}
    ]

    result = _validate(document)

    assert result.core_valid
    assert _rules(result) == ["cyclonedx_completeness.missing_dependency_graph"]


def test_semantic_failures_are_hard_errors_even_with_relaxed_profile() -> None:
    document = _complete()
    document["dependencies"][0]["dependsOn"].append("ghost")
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        severities=dict.fromkeys(CYCLONEDX_CHECKS, "OFF")
    )

    result = _validate(document, config=config)

    assert not result.core_valid
    assert not result.overall_valid
    (dangling,) = (
        m
        for m in result.messages
        if m.rule_id == "cyclonedx_semantic.dangling_dependency_ref"
    )
    assert dangling.severity is ValidationSeverity.ERROR
    assert dangling.found_value == "ghost"
    assert "bom-ref" in (dangling.remediation or "")


@pytest.mark.parametrize(
    ("purl", "reason"),
    [
        ("pkg:maven/commons-lang3@3.14", "Namespace is required"),
        ("not-a-purl", "scheme"),
        ("pkg:qualcomm/", "name component"),
        ("N/A", "scheme"),
        (" pkg:pypi/requests@2.32.0", "scheme"),
    ],
)
@pytest.mark.parametrize("profile", ["default", "qualcomm_cyclonedx"])
def test_invalid_purl_is_error_with_vulnerability_explanation(
    purl: str, reason: str, profile: str
) -> None:
    document = _complete()
    document["components"][0]["purl"] = purl

    result = _validate(document, profile_name=profile)

    assert _rules(result) == ["cyclonedx_completeness.invalid_purl"]
    message = result.messages[0]
    assert message.severity is ValidationSeverity.ERROR
    assert reason in message.message
    assert "silently missed" in message.message
    assert result.core_valid
    assert result.profile_status is ProfileStatus.FAILED
    assert not result.overall_valid


@pytest.mark.parametrize(
    "purl",
    [
        "pkg:notarealtype/x@1",
        "pkg:qualcomm/a/b@1",
        "pkg:Qualcomm/a@1",
        # Registered in the purl spec, but packageurl has no rules for it.
        "pkg:yocto/meta/busybox@1.36.1",
    ],
)
def test_unrecognized_purl_type_is_info_and_does_not_claim_unregistered(
    purl: str,
) -> None:
    document = _complete()
    document["components"][0]["purl"] = purl
    purl_type = purl.split(":", 1)[1].split("/", 1)[0].lower()

    result = _validate(document)

    assert _rules(result) == ["cyclonedx_completeness.unrecognized_purl_type"]
    message = result.messages[0]
    assert message.severity is ValidationSeverity.INFO
    assert message.message == (
        f"Component 'requests@2.32.0' has a package URL (purl) of type "
        f"'{purl_type}', which sbom-check does not recognize, so the purl could "
        "not be checked against its ecosystem's rules. Vulnerability databases "
        "match components by purl; if the type is not registered, this "
        "component may be missed when the SBOM is scanned."
    )
    assert "Unexpected purl type" not in message.message
    assert message.remediation == (
        f"If '{purl_type}' is not a registered purl type "
        "(https://github.com/package-url/purl-spec/tree/main/types), use the "
        "registered type for the component's ecosystem, or 'generic' if it has "
        "none."
    )
    assert message.found_value == purl
    assert result.overall_valid


@pytest.mark.parametrize("severity", ["WARNING", "OFF"])
def test_unrecognized_purl_type_severity_is_configurable(severity: str) -> None:
    document = _complete()
    document["components"][0]["purl"] = "pkg:qualcomm/a@1"
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        severities={"unrecognized_purl_type": severity}
    )

    result = _validate(document, config=config)

    assert [(m.rule_id, m.severity.value) for m in result.messages] == (
        []
        if severity == "OFF"
        else [("cyclonedx_completeness.unrecognized_purl_type", severity)]
    )
    assert result.overall_valid


def test_missing_component_fields_name_the_component() -> None:
    document = _complete()
    component = document["components"][0]
    del component["supplier"]
    del component["purl"]

    result = _validate(document)

    assert sorted(m.field_path for m in result.messages) == [
        "$.components[0].purl",
        "$.components[0].supplier.name",
    ]
    assert all("'requests@2.32.0'" in m.message for m in result.messages)
    assert all(m.remediation for m in result.messages)


def test_nested_components_are_checked() -> None:
    document = _complete()
    document["components"][0]["components"] = [
        {"type": "file", "bom-ref": "nested", "name": "x"}
    ]
    document["dependencies"].append({"ref": "nested", "dependsOn": []})

    paths = {m.field_path for m in _validate(document).messages}

    assert "$.components[0].components[0].version" in paths


def test_components_nested_under_metadata_component_are_not_profile_checked() -> None:
    # Children of metadata.component take part in bom-ref uniqueness and
    # dependency resolution, but the completeness checks see only $.components.
    document = _complete()
    del document["components"]
    document["metadata"]["component"]["components"] = [
        {"type": "library", "bom-ref": "part", "name": "part", "purl": "pkg:x"}
    ]
    document["dependencies"] = [{"ref": "app", "dependsOn": ["part"]}]

    result = _validate(document)

    assert result.core_valid
    assert [(m.rule_id, m.field_path) for m in result.messages] == [
        ("cyclonedx_completeness.no_components", "$.components")
    ]

    document["components"] = [deepcopy(document["metadata"]["component"])]
    document["components"][0]["bom-ref"] = "part"
    del document["components"][0]["components"]

    assert "cyclonedx_semantic.duplicate_bom_ref" in _rules(_validate(document))


@pytest.mark.parametrize(
    "field", ["serialNumber", "version", "metadata.timestamp", "metadata.tools"]
)
def test_missing_document_fields(field: str) -> None:
    document = _complete()
    parent, _, leaf = field.rpartition(".")
    (document[parent] if parent else document).pop(leaf)

    result = _validate(document)

    assert _rules(result) == ["cyclonedx_completeness.missing_document_field"]
    assert result.messages[0].field_path == f"$.{field}"


@pytest.mark.parametrize("tools", [[], {}, {"components": [], "services": []}])
def test_empty_tools_count_as_missing(tools: Any) -> None:
    document = _complete()
    document["metadata"]["tools"] = tools

    assert _rules(_validate(document)) == [
        "cyclonedx_completeness.missing_document_field"
    ]


def test_legacy_tools_array_is_accepted() -> None:
    document = _complete()
    document["specVersion"] = "1.4"
    document["metadata"]["tools"] = [{"vendor": "x", "name": "gen", "version": "1"}]

    assert _validate(document).messages == []


def test_minimum_version_is_read_from_profile() -> None:
    document = _complete()
    document["specVersion"] = "1.4"
    document["metadata"]["tools"] = [{"name": "gen"}]
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        minimum_spec_version="1.5"
    )

    result = _validate(document, config=config)

    assert _rules(result) == ["cyclonedx_completeness.below_minimum_spec_version"]
    assert result.messages[0].severity is ValidationSeverity.ERROR
    assert not result.overall_valid


def test_lower_floor_with_warning_accepts_cyclonedx_1_2() -> None:
    document = _complete()
    document["specVersion"] = "1.2"
    document["metadata"]["tools"] = [{"name": "gen"}]
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        minimum_spec_version="1.3",
        severities={"below_minimum_spec_version": "WARNING"},
    )

    result = _validate(document, config=config)

    assert result.core_valid, result.messages
    assert _rules(result) == ["cyclonedx_completeness.below_minimum_spec_version"]
    assert result.messages[0].severity is ValidationSeverity.WARNING
    assert result.overall_valid


@pytest.mark.parametrize(
    ("severity", "overall_valid"),
    [("WARNING", True), ("ERROR", False)],
)
def test_cyclonedx_1_2_fixture_is_checked_by_the_profile(
    severity: str, overall_valid: bool
) -> None:
    # 1.2 has only the array form of metadata.tools; supplier is new in 1.2.
    document = json.loads((FIXTURES / "valid-1.2.json").read_text())
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        severities={"below_minimum_spec_version": severity}
    )

    result = _validate(document, config=config)

    assert result.core_valid, result.messages
    assert result.spec_version == "1.2"
    assert [(m.rule_id, m.severity.value) for m in result.messages] == [
        ("cyclonedx_completeness.below_minimum_spec_version", severity)
    ]
    assert result.overall_valid is overall_valid


def test_cyclonedx_1_2_fixture_missing_supplier_is_reported() -> None:
    document = json.loads((FIXTURES / "valid-1.2.json").read_text())
    del document["components"][1]["supplier"]
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        severities={"below_minimum_spec_version": "OFF"}
    )

    result = _validate(document, config=config)

    assert [(m.rule_id, m.field_path) for m in result.messages] == [
        (
            "cyclonedx_completeness.missing_component_field",
            "$.components[1].supplier.name",
        )
    ]


def test_profile_without_cyclonedx_section_keeps_hard_1_3_floor() -> None:
    document = _complete()
    document["specVersion"] = "1.2"

    result = _validate(document, profile_name="basic_spdx")

    assert _rules(result) == ["unsupported_version"]
    assert result.messages[0].message == (
        "CycloneDX 1.2 is accepted only by a profile with a "
        "cyclonedx_requirements section; profiles without one, such as this "
        "one, require CycloneDX 1.3 or newer."
    )
    assert result.document_format is DocumentFormat.CYCLONEDX
    assert result.spec_version == "1.2"
    assert result.profile_name == "Basic SPDX 2.3 Compliance"
    assert not result.core_valid
    assert not result.overall_valid
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE


def test_profile_without_cyclonedx_section_accepts_cyclonedx_1_3() -> None:
    document = json.loads((FIXTURES / "valid-1.3.json").read_text())

    result = _validate(document, profile_name="basic_spdx")

    assert result.messages == []
    assert result.overall_valid
    assert result.spec_version == "1.3"


def test_profile_without_cyclonedx_section_is_not_applicable() -> None:
    document = _complete()
    del document["components"]
    del document["dependencies"]

    result = _validate(document, profile_name="basic_spdx")

    assert result.overall_valid
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE


def test_severity_override_can_disable_or_relax_checks() -> None:
    document = _complete()
    document["components"][0]["purl"] = "not-a-purl"
    del document["components"][0]["supplier"]
    config = SbomCheckConfig.create_qualcomm_cyclonedx()
    config.cyclonedx_requirements = CycloneDXRequirementsConfig(
        severities={"invalid_purl": "WARNING", "missing_component_field": "OFF"}
    )

    result = _validate(document, config=config)

    assert _rules(result) == ["cyclonedx_completeness.invalid_purl"]
    assert result.messages[0].severity is ValidationSeverity.WARNING
    assert result.overall_valid


def test_severities_from_yaml_accept_unquoted_off_and_any_case(
    tmp_path: Path,
) -> None:
    override = tmp_path / "vendor.yaml"
    override.write_text(
        "metadata: {name: Vendor X, version: '1'}\n"
        "cyclonedx_requirements:\n"
        "  severities:\n"
        "    invalid_purl: OFF\n"
        "    no_components: off\n"
        "    missing_dependency_graph: warning\n"
        "    unrecognized_purl_type: Error\n"
    )

    config = ConfigLoader().load_with_profile("default", override)

    cdx = config.cyclonedx_requirements
    assert cdx is not None
    assert {check: cdx.severity(check) for check in CYCLONEDX_CHECKS} == {
        "missing_document_field": "ERROR",
        "missing_component_field": "ERROR",
        "no_components": "OFF",
        "missing_dependency_graph": "WARNING",
        "invalid_purl": "OFF",
        "unrecognized_purl_type": "ERROR",
        "below_minimum_spec_version": "ERROR",
    }


@pytest.mark.parametrize("severity", [True, "on", "FATAL", " ERROR", None, 0])
def test_unknown_severity_value_is_rejected(severity: Any) -> None:
    with pytest.raises(ValidationError, match=r"severities\.invalid_purl"):
        CycloneDXRequirementsConfig(severities={"invalid_purl": severity})


def test_default_document_fields_omit_fields_detection_requires() -> None:
    # Detection rejects a document without bomFormat or specVersion, so
    # listing them as profile requirements could never produce a finding.
    assert CycloneDXRequirementsConfig().document_required_fields == [
        "serialNumber",
        "version",
        "metadata.timestamp",
        "metadata.tools",
    ]


def test_partial_severities_fall_back_to_defaults() -> None:
    cdx = CycloneDXRequirementsConfig(severities={"no_components": "OFF"})

    assert {check: cdx.severity(check) for check in CYCLONEDX_CHECKS} == {
        "missing_document_field": "ERROR",
        "missing_component_field": "ERROR",
        "no_components": "OFF",
        "missing_dependency_graph": "ERROR",
        "invalid_purl": "ERROR",
        "unrecognized_purl_type": "INFO",
        "below_minimum_spec_version": "ERROR",
    }


def test_changing_one_configs_severities_leaves_the_defaults_alone() -> None:
    changed = CycloneDXRequirementsConfig()
    changed.severities["invalid_purl"] = "OFF"
    partial = CycloneDXRequirementsConfig(severities={})

    assert CycloneDXRequirementsConfig().severities["invalid_purl"] == "ERROR"
    assert partial.severity("invalid_purl") == "ERROR"
    with pytest.raises(TypeError):
        _DEFAULT_CYCLONEDX_SEVERITIES["invalid_purl"] = "OFF"  # type: ignore[index]


def test_unknown_severity_key_is_rejected() -> None:
    with pytest.raises(ValidationError, match="Unknown CycloneDX check"):
        CycloneDXRequirementsConfig(severities={"invalid_prul": "ERROR"})


def test_malformed_minimum_version_is_rejected() -> None:
    with pytest.raises(ValidationError, match="minimum_spec_version"):
        CycloneDXRequirementsConfig(minimum_spec_version="v1.3")


def test_qualcomm_cyclonedx_profile_is_selectable() -> None:
    loader = ConfigLoader()

    assert "qualcomm_cyclonedx" in loader.list_profiles()
    config = loader.load_profile("qualcomm_cyclonedx")
    assert config.cyclonedx_requirements is not None
    # SPDX side of this profile stays at basic validation.
    assert config.package_requirements.required_fields == []


def test_vendor_override_file_changes_only_what_it_lists(tmp_path: Path) -> None:
    override = tmp_path / "vendor.yaml"
    override.write_text(
        "metadata: {name: Vendor X, version: '1'}\n"
        "cyclonedx_requirements:\n"
        "  component_required_fields: [name, version, purl, bom-ref, type]\n"
        "  severities: {invalid_purl: WARNING}\n"
    )

    config = ConfigLoader().load_with_profile("default", override)

    cdx = config.cyclonedx_requirements
    assert cdx is not None
    assert "supplier.name" not in cdx.component_required_fields
    assert cdx.severity("invalid_purl") == "WARNING"
    assert cdx.severity("no_components") == "ERROR"
    assert cdx.minimum_spec_version == "1.3"
    # A partial override must not wipe the SPDX defaults it did not mention.
    assert "supplier" in config.package_requirements.required_fields
    assert "spdxVersion" in config.document_requirements.required_fields


def test_override_can_turn_cyclonedx_profile_off(tmp_path: Path) -> None:
    override = tmp_path / "off.yaml"
    override.write_text(
        "metadata: {name: Disabled, version: '1'}\ncyclonedx_requirements: null\n"
    )

    config = ConfigLoader().load_with_profile("default", override)

    assert config.cyclonedx_requirements is None


def test_representative_scancode_document_gets_actionable_messages() -> None:
    document = json.loads((FIXTURES / "representative-scancode-1.3.json").read_text())

    result = _validate(document)

    assert result.core_valid
    assert not result.overall_valid
    assert {m.field_path for m in result.messages} == {
        "$.components[0].supplier.name",
        "$.components[1].supplier.name",
    }
    assert all("supplier" in (m.remediation or "") for m in result.messages)


def test_scancode_metadata_only_document_fails_on_missing_content() -> None:
    document = json.loads((FIXTURES / "representative-scancode-1.3.json").read_text())
    del document["components"]
    del document["dependencies"]

    result = _validate(document)

    assert _rules(result) == ["cyclonedx_completeness.no_components"]


def test_severity_overrides_merge_per_check_across_layers(tmp_path: Path) -> None:
    first = tmp_path / "first.yaml"
    first.write_text(
        "metadata: {name: First, version: '1'}\n"
        "cyclonedx_requirements: {severities: {invalid_purl: WARNING}}\n"
    )
    config = ConfigLoader().load_with_profile(
        "default",
        first,
        overrides={
            "cyclonedx_requirements": {"severities": {"no_components": "WARNING"}}
        },
    )

    cdx = config.cyclonedx_requirements
    assert cdx is not None
    assert cdx.severity("invalid_purl") == "WARNING"
    assert cdx.severity("no_components") == "WARNING"
    assert cdx.severity("missing_dependency_graph") == "ERROR"


@pytest.mark.parametrize(("profile", "exit_code"), [("default", 1), ("basic_spdx", 0)])
def test_cli_exit_code_for_cyclonedx_depends_on_profile(
    profile: str, exit_code: int
) -> None:
    fixture = FIXTURES / "representative-scancode-1.3.json"

    result = CliRunner().invoke(main, ["--profile", profile, str(fixture)])

    assert result.exit_code == exit_code, result.output


def test_qualcomm_cyclonedx_template_round_trips(tmp_path: Path) -> None:
    loader = ConfigLoader()
    template = tmp_path / "qualcomm_cyclonedx.yaml"
    template.write_text(loader.generate_template("qualcomm_cyclonedx"))

    loaded = loader.load_from_file(template)

    assert loaded == loader.load_profile("qualcomm_cyclonedx")
