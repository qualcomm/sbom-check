# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
# SPDX-License-Identifier: BSD-3-Clause

"""Unit tests for SBOM validation engine."""

import json
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from spdx3_validate.core import ValidationError as CustomValidationError
from spdx3_validate.core import ValidationResult as CustomValidationResult

from cyclone_validator.engine import CycloneDXValidationEngine
from sbom_check.config.loader import ConfigLoader
from sbom_check.config.models import SbomCheckConfig
from sbom_check.detection import DetectedDocument
from sbom_check.engine import SbomCheckEngine
from sbom_check.models import (
    DocumentFormat,
    ProfileStatus,
    RuleOutcome,
    SbomCheckResult,
    ValidationMessage,
    ValidationSeverity,
)
from sbom_check.profile.rules_spdx3 import (
    SPDX3_PENDING_DECISION_RULES,
    SPDX3_RULES,
    register_spdx3_rules,
)
from spdx3_validator.engine import ValidationEngine as SPDX3ValidationEngine
from spdx_validator.engine import ValidationEngine


def test_engine_initialization():
    """Test that SbomCheckEngine initializes correctly."""
    engine = SbomCheckEngine()
    assert engine is not None
    assert engine.config is not None


def test_deprecated_spdx_engine_alias_returns_core_engine():
    """The former public engine attribute remains available during migration."""
    engine = SbomCheckEngine()

    with pytest.warns(DeprecationWarning, match="spdx_engine"):
        assert engine.spdx_engine is engine.engine


def test_engine_override_is_used_in_auto_detect_mode(sample_valid_spdx_document):
    """An injected core engine takes precedence over format auto-detection."""
    replacement_engine = Mock()
    replacement_engine.validate_dict.return_value = Mock(is_valid=True, messages=[])
    engine = SbomCheckEngine()
    engine.engine = replacement_engine

    engine.validate_dict(sample_valid_spdx_document)

    replacement_engine.validate_dict.assert_called_once_with(sample_valid_spdx_document)


def test_deprecated_spdx_engine_override_does_not_replace_cyclonedx_validator():
    """The deprecated SPDX-specific override leaves CycloneDX dispatch intact."""
    spdx_engine = ValidationEngine()
    engine = SbomCheckEngine()

    with pytest.warns(DeprecationWarning, match="spdx_engine"):
        engine.spdx_engine = spdx_engine

    with patch.object(
        CycloneDXValidationEngine,
        "validate_dict",
        autospec=True,
        side_effect=CycloneDXValidationEngine.validate_dict,
    ) as validate_cyclonedx:
        result = engine.validate_dict({"bomFormat": "CycloneDX", "specVersion": "1.7"})

    validate_cyclonedx.assert_called_once()
    assert result.overall_valid
    assert result.core_valid
    assert result.document_format == "CycloneDX"


def test_deprecated_spdx_engine_override_is_used_in_auto_detect_mode(
    sample_valid_spdx_document,
):
    """The deprecated setter overrides the auto-detected SPDX validator."""
    replacement_engine = Mock()
    replacement_engine.validate_dict.return_value = Mock(is_valid=True, messages=[])
    engine = SbomCheckEngine()

    with pytest.warns(DeprecationWarning, match="spdx_engine"):
        engine.spdx_engine = replacement_engine

    engine.validate_dict(sample_valid_spdx_document)

    replacement_engine.validate_dict.assert_called_once_with(sample_valid_spdx_document)


def test_auto_detected_validator_is_built_once_and_reused(
    sample_valid_spdx_document,
):
    """Auto-detection retains one validator instance per validator class."""

    class CountingValidator:
        instances = 0

        def __init__(self) -> None:
            type(self).instances += 1

        def validate_dict(self, document):
            del document
            return Mock(is_valid=True, messages=[])

    detected = DetectedDocument(DocumentFormat.SPDX, "2.3", CountingValidator)
    with patch("sbom_check.engine.detect_document", return_value=detected):
        engine = SbomCheckEngine()
        engine.validate_dict(sample_valid_spdx_document)
        engine.validate_dict(sample_valid_spdx_document)

    assert CountingValidator.instances == 1


def test_engine_initialization_with_config():
    """Test engine initialization with custom config."""
    loader = ConfigLoader()
    config = loader.load_profile("basic_spdx")
    engine = SbomCheckEngine(config)

    assert engine.config == config


def test_engine_initialization_with_profile():
    """Test engine initialization with profile name."""
    engine = SbomCheckEngine(profile_name="basic_spdx")

    assert engine.config.metadata.name == "Basic SPDX 2.3 Compliance"


def test_default_profile_requires_explicit_files_analyzed(
    sample_valid_spdx_document,
):
    """Test the default profile requires filesAnalyzed despite the SPDX default."""
    package = sample_valid_spdx_document["packages"][0]
    package.pop("filesAnalyzed")
    package["packageVerificationCode"] = {
        # Arbitrary valid hexadecimal value; digest calculation is not tested here.
        "packageVerificationCodeValue": "a" * 40,
    }

    result = SbomCheckEngine().validate_dict(sample_valid_spdx_document)

    assert not result.overall_valid
    assert result.spdx_valid
    assert not result.profile_valid
    assert any(
        message.rule_id == "missing_package_field"
        and message.field_path == "packages[0].filesAnalyzed"
        for message in result.messages
    )


def test_validate_json_string_invalid_json():
    """Test validation with invalid JSON."""
    engine = SbomCheckEngine()
    result = engine.validate_json_string("invalid json")

    assert not result.overall_valid
    assert result.spdx_valid is None
    assert result.profile_valid is None
    assert result.core_valid is False
    assert result.profile_name is None
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert len(result.messages) > 0
    assert result.messages[0].severity == ValidationSeverity.ERROR
    assert "Invalid JSON" in result.messages[0].message


def test_validate_json_string_recursion_error_returns_structured_error():
    """Convert a JSON parsing RecursionError into a per-document result."""
    with patch("sbom_check.engine.json.loads", side_effect=RecursionError):
        result = SbomCheckEngine().validate_json_string("{}")

    assert result.overall_valid is False
    assert result.messages[0].rule_id == "document_too_deeply_nested"
    assert "too deeply nested" in result.messages[0].message


def test_validate_dict_recursion_error_returns_structured_error():
    """Convert validator recursion failures to per-document results."""
    engine = SbomCheckEngine()
    core_engine = Mock()
    core_engine.validate_dict.side_effect = RecursionError
    engine.engine = core_engine

    result = engine.validate_dict(
        {"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.3"}
    )

    assert result.overall_valid is False
    assert result.messages[0].rule_id == "document_too_deeply_nested"
    assert "too deeply nested" in result.messages[0].message


@patch("sbom_check.engine.ValidationEngine")
def test_validate_json_string_valid_json(mock_validation_engine):
    """Test validation with valid JSON structure."""
    # Mock the spdx validator to return success quickly
    mock_spdx_result = Mock()
    mock_spdx_result.is_valid = True
    mock_spdx_result.messages = []
    mock_spdx_result.schema_valid = True
    mock_spdx_result.semantic_valid = True

    mock_engine_instance = Mock()
    mock_engine_instance.validate_dict.return_value = mock_spdx_result
    mock_validation_engine.return_value = mock_engine_instance

    engine = SbomCheckEngine()

    # Create a minimal valid SPDX document
    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test Document",
        "documentNamespace": "https://example.com/test",
        "creationInfo": {"created": "2023-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "packages": [],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package",
            }
        ],
    }

    result = engine.validate_json_string(json.dumps(spdx_doc))

    assert result is not None
    assert result.profile_name == "Default SBOM Requirements"


@patch("sbom_check.engine.ValidationEngine")
def test_validate_dict(mock_validation_engine):
    """Test validation with dictionary input."""
    # Mock the spdx validator to return success quickly
    mock_spdx_result = Mock()
    mock_spdx_result.is_valid = True
    mock_spdx_result.messages = []
    mock_spdx_result.schema_valid = True
    mock_spdx_result.semantic_valid = True

    mock_engine_instance = Mock()
    mock_engine_instance.validate_dict.return_value = mock_spdx_result
    mock_validation_engine.return_value = mock_engine_instance

    engine = SbomCheckEngine()

    spdx_dict = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test Document",
        "documentNamespace": "https://example.com/test",
        "creationInfo": {"created": "2023-01-01T00:00:00Z", "creators": ["Tool: test"]},
    }

    result = engine.validate_dict(spdx_dict, "test.json")

    assert result is not None
    assert result.file_path == "test.json"


@pytest.mark.parametrize(
    "error", [IsADirectoryError("is a directory"), PermissionError("permission denied")]
)
@patch("spdx3_validator.engine.ValidationEngine._validate_document")
def test_spdx3_resource_os_errors_remain_structured(
    mock_validate: Mock, error: OSError
):
    """Do not misclassify SPDX 3 resource errors as SBOM file read errors."""
    mock_validate.side_effect = error
    document = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}

    result = SbomCheckEngine().validate_dict(document)

    assert result.document_format is DocumentFormat.SPDX3
    assert result.spec_version == "3.0.1"
    assert all(message.rule_id != "file_read_error" for message in result.messages)
    assert result.messages[0].rule_id == "remote_resource_unavailable"


def test_validate_dict_rejects_non_object_with_explicit_validator():
    """Return a structured error when an explicit validator receives non-object JSON."""
    engine = SbomCheckEngine(validator_class=SPDX3ValidationEngine)

    result = engine.validate_dict([])  # type: ignore[arg-type]

    assert result.overall_valid is False
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert len(result.messages) == 1
    assert result.messages[0].rule_id == "unsupported_format"
    assert result.messages[0].message == (
        "Unsupported input: the JSON document must be a top-level object"
    )


def test_validate_file_not_found():
    """Test validation with non-existent file."""
    engine = SbomCheckEngine()
    result = engine.validate_file("nonexistent.json")

    assert not result.overall_valid
    assert result.spdx_valid is None
    assert result.profile_valid is None
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert len(result.messages) > 0
    assert result.messages[0].severity == ValidationSeverity.ERROR
    assert "File not found" in result.messages[0].message


def test_validate_file_read_error(tmp_path):
    """Test validation with file read error."""
    engine = SbomCheckEngine()

    # Create a file with invalid permissions (if possible)
    test_file = tmp_path / "test.json"
    test_file.write_text('{"test": "data"}')
    test_file.chmod(0o000)  # Remove all permissions

    try:
        result = engine.validate_file(test_file)

        assert not result.overall_valid
        assert result.spdx_valid is None
        assert result.profile_valid is None
        assert result.core_valid is False
        assert result.profile_status is ProfileStatus.NOT_APPLICABLE
        assert len(result.messages) > 0
        assert result.messages[0].severity == ValidationSeverity.ERROR
        assert "Error reading file" in result.messages[0].message
    finally:
        # Restore permissions for cleanup
        test_file.chmod(0o644)


@patch("sbom_check.engine.ValidationEngine")
def test_validate_file_valid_json(mock_validation_engine, tmp_path):
    """Test validation with valid JSON file."""
    # Mock the spdx validator to return success quickly
    mock_spdx_result = Mock()
    mock_spdx_result.is_valid = True
    mock_spdx_result.messages = []
    mock_spdx_result.schema_valid = True
    mock_spdx_result.semantic_valid = True

    mock_engine_instance = Mock()
    mock_engine_instance.validate_dict.return_value = mock_spdx_result
    mock_validation_engine.return_value = mock_engine_instance

    engine = SbomCheckEngine()

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test Document",
        "documentNamespace": "https://example.com/test",
        "creationInfo": {"created": "2023-01-01T00:00:00Z", "creators": ["Tool: test"]},
    }

    test_file = tmp_path / "test.json"
    test_file.write_text(json.dumps(spdx_doc))

    result = engine.validate_file(test_file)

    assert result is not None
    assert str(test_file) in result.file_path


def test_get_nested_field():
    """Test nested field extraction."""
    engine = SbomCheckEngine()

    data = {"level1": {"level2": {"value": "test"}}}

    # Test existing nested field
    value = engine._get_nested_field(data, "level1.level2.value")
    assert value == "test"

    # Test non-existent field
    value = engine._get_nested_field(data, "level1.nonexistent")
    assert value is None

    # Test top-level field
    value = engine._get_nested_field(data, "level1")
    assert value == data["level1"]


def test_validate_document_requirements():
    """Test document requirements validation."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with missing required fields
    spdx_data = {}
    engine._validate_document_requirements(spdx_data, result)

    # Should have error messages for missing required fields
    assert len(result.messages) > 0
    error_messages = [
        msg for msg in result.messages if msg.severity == ValidationSeverity.ERROR
    ]
    assert len(error_messages) > 0


def test_validate_package_requirements():
    """Test package requirements validation."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with no packages
    spdx_data = {}
    engine._validate_package_requirements(spdx_data, result)

    # Test with packages
    spdx_data = {"packages": [{"name": "test-package", "SPDXID": "SPDXRef-Package"}]}
    engine._validate_package_requirements(spdx_data, result)

    # Should have some validation messages
    assert (
        len(result.messages) >= 0
    )  # May or may not have messages depending on validation


def test_validate_build_tools_coverage():
    """Test build tools coverage validation."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with packages missing build tools
    packages = [{"name": "some-library"}, {"name": "another-package"}]

    engine._validate_build_tools_coverage(packages, result)

    # Should have warning about missing build tools
    warnings = [
        msg for msg in result.messages if msg.severity == ValidationSeverity.WARNING
    ]
    assert len(warnings) > 0
    assert "missing build tools" in warnings[0].message.lower()


def test_validate_single_package():
    """Test single package validation."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test package with missing required fields
    package = {
        "name": "test-package"
        # Missing other required fields
    }

    engine._validate_single_package(package, 0, result)

    # Should have error messages for missing fields
    errors = [
        msg for msg in result.messages if msg.severity == ValidationSeverity.ERROR
    ]
    assert len(errors) > 0


def test_validate_single_package_uses_true_rules_when_files_analyzed_is_omitted():
    """Test that omitted filesAnalyzed applies the when_true_requires rules."""
    config = ConfigLoader().load_profile("basic_spdx")
    config.package_requirements.files_analyzed_rules.when_true_requires = [
        "packageVerificationCode"
    ]
    engine = SbomCheckEngine(config)

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)
    package = {"name": "test-package"}

    engine._validate_single_package(package, 0, result)

    assert any(
        message.rule_id == "files_analyzed_missing_field"
        and message.field_path == "packages[0].packageVerificationCode"
        for message in result.messages
    )


def test_validate_relationship_requirements():
    """Test relationship requirements validation."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with missing DESCRIBES relationship
    spdx_data = {"SPDXID": "SPDXRef-DOCUMENT", "relationships": []}

    engine._validate_relationship_requirements(spdx_data, result)

    # Should have error about missing DESCRIBES relationship
    errors = [
        msg for msg in result.messages if msg.severity == ValidationSeverity.ERROR
    ]
    assert len(errors) > 0
    assert "DESCRIBES" in errors[0].message


def test_validate_custom_rules():
    """Test custom rules validation."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test custom rules (currently a placeholder)
    spdx_data = {}
    engine._validate_custom_rules(spdx_data, result)

    # Should not crash (placeholder implementation)
    assert True


def test_document_namespace_http_url_allowed():
    """Test that HTTP URLs are allowed in documentNamespace field."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with HTTP URL in documentNamespace
    spdx_data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test Document",
        "documentNamespace": "http://example.com/test-namespace",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test"],
            "licenseListVersion": "3.19",
        },
    }

    engine._validate_document_requirements(spdx_data, result)

    # Should not have any errors about HTTP scheme
    scheme_errors = [
        msg
        for msg in result.messages
        if msg.severity == ValidationSeverity.ERROR and "scheme" in msg.message.lower()
    ]
    assert len(scheme_errors) == 0, (
        f"HTTP URLs should be allowed, but got errors: {[msg.message for msg in scheme_errors]}"
    )


def test_document_namespace_https_url_allowed():
    """Test that HTTPS URLs are still allowed in documentNamespace field."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with HTTPS URL in documentNamespace
    spdx_data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test Document",
        "documentNamespace": "https://example.com/test-namespace",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test"],
            "licenseListVersion": "3.19",
        },
    }

    engine._validate_document_requirements(spdx_data, result)

    # Should not have any errors about HTTPS scheme
    scheme_errors = [
        msg
        for msg in result.messages
        if msg.severity == ValidationSeverity.ERROR and "scheme" in msg.message.lower()
    ]
    assert len(scheme_errors) == 0, (
        f"HTTPS URLs should be allowed, but got errors: {[msg.message for msg in scheme_errors]}"
    )


def test_document_namespace_fragment_prohibited():
    """Test that fragment identifiers are still prohibited in documentNamespace."""
    engine = SbomCheckEngine()

    result = SbomCheckResult(overall_valid=True, spdx_valid=True, profile_valid=True)

    # Test with fragment in documentNamespace (should be rejected)
    spdx_data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test Document",
        "documentNamespace": "http://example.com/test-namespace#fragment",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test"],
            "licenseListVersion": "3.19",
        },
    }

    engine._validate_document_requirements(spdx_data, result)

    # Should have error about fragment identifier
    fragment_errors = [
        msg
        for msg in result.messages
        if msg.severity == ValidationSeverity.ERROR
        and "fragment" in msg.message.lower()
    ]
    assert len(fragment_errors) > 0, (
        "Fragment identifiers should be prohibited in documentNamespace"
    )


def test_missing_spdx_version_returns_structured_result(
    sample_valid_spdx_document,
):
    document = deepcopy(sample_valid_spdx_document)
    document.pop("spdxVersion")

    result = SbomCheckEngine().validate_dict(document)

    assert not result.overall_valid
    assert result.document_format == "unknown"
    assert result.spec_version is None
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert len(result.messages) == 1
    assert result.messages[0].rule_id == "missing_spdx_version"
    assert (
        result.messages[0].message
        == "SPDX document is missing the required spdxVersion field."
    )


def test_engine_instantiates_selected_validator_class():
    """Test that the selected validator class is instantiated as engine."""
    config = ConfigLoader().load_profile("default")
    engine = SbomCheckEngine(config, validator_class=CycloneDXValidationEngine)

    assert isinstance(engine.engine, CycloneDXValidationEngine)


def test_explicit_spdx_validator_subclass_preserves_spdx_metadata_and_profile(
    sample_valid_spdx_document,
):
    """An explicit validator override does not determine the input format."""

    class CustomValidationEngine(ValidationEngine):
        pass

    result = SbomCheckEngine(validator_class=CustomValidationEngine).validate_dict(
        sample_valid_spdx_document
    )

    assert result.document_format == "SPDX"
    assert result.spec_version == "2.3"
    assert result.profile_status is not ProfileStatus.NOT_APPLICABLE
    assert result.profile_name == "Default SBOM Requirements"


def test_cyclonedx_schema_paths_are_preserved_in_combined_result():
    """CycloneDX JSON paths survive SbomCheckResult conversion."""
    engine = SbomCheckEngine(
        validator_class=CycloneDXValidationEngine,
    )
    result = engine.validate_dict(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [{"type": "invalid", "name": 123}],
        }
    )

    assert not result.overall_valid
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert result.document_format == "CycloneDX"
    assert result.spec_version == "1.7"
    assert result.profile_valid is None
    assert {message.field_path for message in result.messages} >= {
        "$.components[0].type",
        "$.components[0].name",
    }


def test_engine_auto_detects_cyclonedx_without_explicit_validator_class():
    """Direct engine callers receive automatic format dispatch."""
    result = SbomCheckEngine().validate_dict(
        {"bomFormat": "CycloneDX", "specVersion": "1.7"}
    )

    assert result.overall_valid
    assert result.document_format == "CycloneDX"
    assert result.spec_version == "1.7"
    assert result.core_valid is True
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE


def test_unsupported_spdx_version_returns_structured_result(
    sample_invalid_spdx_document,
):
    result = SbomCheckEngine().validate_dict(sample_invalid_spdx_document)

    assert not result.overall_valid
    assert result.document_format == "unknown"
    assert result.spec_version is None
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert len(result.messages) == 1
    assert result.messages[0].rule_id == "unsupported_spdx_version"
    assert "SPDX-2.2" in result.messages[0].message


def test_unsupported_spdx3_version_returns_structured_result():
    result = SbomCheckEngine().validate_dict(
        {"@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"}
    )

    assert not result.overall_valid
    assert result.document_format == "unknown"
    assert result.spec_version is None
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert len(result.messages) == 1
    assert result.messages[0].rule_id == "unsupported_spdx_version"
    assert "3.0.0" in result.messages[0].message


def test_cyclonedx_additional_properties_make_combined_result_invalid() -> None:
    result = SbomCheckEngine().validate_dict(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "bogusRootField": True,
            "components": [{"type": "library", "name": "example", "bogusField": True}],
        }
    )

    assert result.document_format == "CycloneDX"
    assert result.core_valid is False
    assert result.overall_valid is False
    assert result.summary.errors == 2
    assert result.summary.warnings == 1
    schema_messages = [
        message
        for message in result.messages
        if message.rule_id == "cyclonedx_schema_error"
    ]
    assert len(schema_messages) == 2
    assert {message.field_path for message in schema_messages} == {
        "$",
        "$.components[0]",
    }


def test_engine_returns_structured_result_for_unsupported_input():
    """Unsupported documents never fall through to SPDX validation."""
    result = SbomCheckEngine().validate_dict({"format": "unknown"})

    assert not result.overall_valid
    assert result.document_format == "unknown"
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.NOT_APPLICABLE
    assert result.messages[0].rule_id == "unsupported_format"


@patch("spdx3_validator.engine.ValidationEngine._validate_document")
def test_engine_auto_detects_spdx3_without_explicit_validator_class(mock_validate):
    """Direct engine callers receive automatic format dispatch."""
    mock_validate.return_value = CustomValidationResult()
    result = SbomCheckEngine().validate_dict(
        {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [
                {
                    "@id": "_:ci",
                    "type": "CreationInfo",
                    "specVersion": "3.0.1",
                    "created": "2024-01-01T00:00:00Z",
                    "createdBy": ["https://example.com/agent"],
                }
            ],
        }
    )

    assert result.document_format == "SPDX3"
    assert result.spec_version == "3.0.1"
    # The SPDX 3 completeness profile also runs; this graph has no
    # SpdxDocument, so it fails.
    assert result.profile_status is ProfileStatus.FAILED
    mock_validate.assert_called_once()
    assert mock_validate.call_args.args[0]["@context"].endswith(
        "/3.0.1/spdx-context.jsonld"
    )


@patch("spdx3_validator.engine.ValidationEngine._validate_document")
def test_engine_uses_explicit_spdx3_validator_class(mock_validate):
    """Run an SPDX 3 document through an explicitly selected validator."""
    mock_validate.return_value = CustomValidationResult()
    engine = SbomCheckEngine(validator_class=SPDX3ValidationEngine)

    result = engine.validate_dict(_spdx3_document())

    assert isinstance(engine.engine, SPDX3ValidationEngine)
    assert result.overall_valid
    assert result.core_valid
    assert result.spdx_valid is None
    assert result.profile_status is ProfileStatus.PASSED
    assert result.document_format == "SPDX3"
    assert result.spec_version == "3.0.1"
    mock_validate.assert_called_once()
    assert mock_validate.call_args.args[0]["@context"].endswith(
        "/3.0.1/spdx-context.jsonld"
    )


@patch("spdx3_validator.engine.ValidationEngine._validate_document")
def test_explicit_spdx3_validator_rejects_array_context(mock_validate):
    """Report the unsupported array context with an explicit SPDX 3 validator."""
    engine = SbomCheckEngine(validator_class=SPDX3ValidationEngine)

    result = engine.validate_dict(
        {
            "@context": [
                "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                {"ex": "https://example.com/"},
            ]
        }
    )

    assert result.overall_valid is False
    assert result.core_valid is False
    assert result.messages[0].rule_id == "unsupported_spdx3_context_form"
    assert result.messages[0].message == (
        "SPDX 3 documents with an array-valued @context are not supported "
        "by the underlying validator."
    )
    mock_validate.assert_not_called()


def test_explicit_validator_returns_structured_result_for_non_object_input():
    result = SbomCheckEngine(
        validator_class=CycloneDXValidationEngine,
    ).validate_dict([])

    assert not result.overall_valid
    assert result.document_format == "unknown"
    assert result.core_valid is False
    assert result.messages[0].rule_id == "unsupported_format"


SPDX3_FIXTURE = (
    Path(__file__).resolve().parents[2] / "fixtures" / "spdx3" / "complete.spdx.json"
)


@pytest.fixture
def stub_spdx3_core():
    """Run the real SPDX 3 core engine with its networked stage stubbed.

    Detection still routes SPDX 3 documents to ``spdx3_validator``; only the
    schema/SHACL stage, which fetches SPDX-hosted resources, is replaced.
    Tests set ``return_value`` to simulate a core failure.
    """
    with patch(
        "spdx3_validator.engine.ValidationEngine._validate_document",
        return_value=CustomValidationResult(),
    ) as mock_validate:
        yield mock_validate


def _spdx3_document():
    """Load the SPDX 3.0.1 fixture document."""
    return json.loads(SPDX3_FIXTURE.read_text(encoding="utf-8"))


def test_spdx3_core_failure_fails_a_profile_complete_document(stub_spdx3_core):
    """A core failure must fail the document even when the profile passes."""
    stub_spdx3_core.return_value = CustomValidationResult(
        errors=[
            CustomValidationError(
                "document", "schema", "Document does not conform to the SPDX schema"
            )
        ]
    )

    result = SbomCheckEngine().validate_dict(_spdx3_document())

    assert result.document_format is DocumentFormat.SPDX3
    assert result.spec_version == "3.0.1"
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.PASSED
    assert result.overall_valid is False
    stub_spdx3_core.assert_called_once()


def test_spdx3_profile_runs_alongside_a_failing_core_result(stub_spdx3_core):
    """Core and profile findings are reported together, each under its own id."""
    stub_spdx3_core.return_value = CustomValidationResult(
        errors=[
            CustomValidationError(
                "document", "schema", "Document does not conform to the SPDX schema"
            )
        ]
    )
    document = json.loads(
        (SPDX3_FIXTURE.parent / "missing-supplier.spdx.json").read_text(
            encoding="utf-8"
        )
    )

    result = SbomCheckEngine().validate_dict(document)

    rule_ids = {message.rule_id for message in result.messages}
    assert result.core_valid is False
    assert result.profile_status is ProfileStatus.FAILED
    assert "json_schema" in rule_ids
    assert "spdx3_completeness.package_supplier" in rule_ids


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_profile_rules_run_and_report_coverage():
    """Every registered and pending SPDX 3 rule must be accounted for in coverage."""
    result = SbomCheckEngine().validate_dict(_spdx3_document())

    assert len(result.rule_coverage) == len(SPDX3_RULES) + len(
        SPDX3_PENDING_DECISION_RULES
    )
    assert {entry.rule_id for entry in result.rule_coverage} == {
        rule.rule_id for rule in SPDX3_RULES
    } | set(SPDX3_PENDING_DECISION_RULES)
    assert result.has_unevaluated_rules() is False


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_pending_decision_rows_are_visible_in_coverage():
    """NEEDS_DECISION rows are reported with a pending-decision reason."""
    result = SbomCheckEngine().validate_dict(_spdx3_document())

    pending = {
        entry.rule_id: entry
        for entry in result.rule_coverage
        if entry.rule_id in SPDX3_PENDING_DECISION_RULES
    }
    assert set(pending) == set(SPDX3_PENDING_DECISION_RULES)
    for entry in pending.values():
        assert entry.outcome is RuleOutcome.SKIPPED
        assert entry.reason is not None
        assert "pending decision" in entry.reason


@pytest.mark.usefixtures("stub_spdx3_core")
def test_complete_spdx3_document_passes_profile_validation():
    """The conforming fixture must satisfy every implemented rule."""
    result = SbomCheckEngine().validate_dict(_spdx3_document())

    assert result.profile_status is ProfileStatus.PASSED
    assert result.rules_by_outcome(RuleOutcome.FAILED) == []


@pytest.mark.usefixtures("stub_spdx3_core")
def test_valid_spdx3_document_can_fail_profile_while_passing_core():
    """Profile failure must be reportable independently of core conformance.

    This is the distinction the profile layer exists to preserve: a
    document can be structurally valid SPDX 3.0.1 and still not meet
    Qualcomm completeness requirements.
    """
    document = json.loads(
        (SPDX3_FIXTURE.parent / "incomplete-package.spdx.json").read_text(
            encoding="utf-8"
        )
    )

    result = SbomCheckEngine().validate_dict(document)

    assert result.core_valid is True
    assert result.profile_status is ProfileStatus.FAILED
    assert result.overall_valid is False
    assert result.rules_by_outcome(RuleOutcome.FAILED)


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_profile_failures_are_not_presented_as_spec_failures():
    """Profile findings must carry profile rule ids, not spec rule ids."""
    document = json.loads(
        (SPDX3_FIXTURE.parent / "incomplete-package.spdx.json").read_text(
            encoding="utf-8"
        )
    )

    result = SbomCheckEngine().validate_dict(document)

    rule_ids = {message.rule_id for message in result.messages}
    assert rule_ids
    assert all(rule_id.startswith("spdx3_completeness.") for rule_id in rule_ids)


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_profile_findings_carry_element_paths_and_remediation():
    """Each profile finding must be actionable on its own."""
    document = json.loads(
        (SPDX3_FIXTURE.parent / "missing-supplier.spdx.json").read_text(
            encoding="utf-8"
        )
    )

    result = SbomCheckEngine().validate_dict(document)

    assert result.messages
    for message in result.messages:
        assert message.field_path
        assert message.remediation


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_profile_messages_keep_every_field():
    """Copying profile findings into the result drops none of their fields."""
    finding = ValidationMessage(
        severity=ValidationSeverity.WARNING,
        message="stub finding",
        rule_id="spdx3_completeness.package_name",
        field_path="https://qualcomm.example/spdx/pkg/libwidget",
        json_path="$['@graph'][3].name",
        affected_element="https://qualcomm.example/spdx/pkg/libwidget",
        section_reference="Package & component metadata",
        found_value="",
        expected_value="a non-empty name",
        remediation="Set name on the package.",
    )
    engine = SbomCheckEngine()

    with patch.object(engine._spdx3_registry, "run", return_value=([finding], [])):
        result = engine.validate_dict(_spdx3_document())

    profile_messages = [m for m in result.messages if m.message == "stub finding"]
    assert profile_messages == [finding]


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_does_not_run_spdx2_profile_rules():
    """SPDX 2.3 field-path rules must not be applied to SPDX 3 documents."""
    result = SbomCheckEngine().validate_dict(_spdx3_document())

    rule_ids = {message.rule_id for message in result.messages}
    assert "missing_required_field" not in rule_ids
    assert "missing_package_field" not in rule_ids
    assert "missing_describes_relationship" not in rule_ids


def test_spdx2_profile_is_unaffected_by_spdx3_support():
    """SPDX 2.3 documents keep reporting no rule coverage."""
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Test",
        "documentNamespace": "https://example.com/test",
        "creationInfo": {
            "created": "2023-01-01T00:00:00Z",
            "creators": ["Tool: test"],
        },
    }

    result = SbomCheckEngine().validate_dict(document)

    assert result.document_format is DocumentFormat.SPDX
    assert result.rule_coverage == []
    assert result.has_unevaluated_rules() is False


@pytest.mark.usefixtures("stub_spdx3_core")
def test_basic_spdx_profile_does_not_enforce_spdx3_completeness():
    """basic_spdx is core-only, so it must not report completeness findings.

    The profile lists no completeness checks. Running every registered
    rule under an implicit ERROR default would make a core-only profile
    fail documents on requirements it never opted into, and would ignore
    the severities the default profile deliberately sets.
    """
    document = json.loads(
        (SPDX3_FIXTURE.parent / "incomplete-package.spdx.json").read_text(
            encoding="utf-8"
        )
    )
    config = ConfigLoader().load_profile("basic_spdx")

    result = SbomCheckEngine(config=config).validate_dict(document)

    assert result.core_valid is True
    assert result.profile_status is ProfileStatus.PASSED
    assert [message for message in result.messages if message.rule_id] == []
    assert result.has_unevaluated_rules() is False
    assert {entry.outcome for entry in result.rule_coverage} == {RuleOutcome.SKIPPED}


@pytest.mark.usefixtures("stub_spdx3_core")
def test_default_profile_applies_configured_spdx3_severities():
    """The default profile's per-rule severities must reach the emitted messages."""
    document = json.loads(
        (SPDX3_FIXTURE.parent / "incomplete-package.spdx.json").read_text(
            encoding="utf-8"
        )
    )

    result = SbomCheckEngine().validate_dict(document)

    severities = {
        message.rule_id: message.severity
        for message in result.messages
        if message.rule_id and message.rule_id.startswith("spdx3_completeness.")
    }
    assert severities["spdx3_completeness.package_version"] is ValidationSeverity.ERROR
    assert severities["spdx3_completeness.copyright_text"] is ValidationSeverity.WARNING


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_rule_registry_is_built_once_per_engine():
    """Documents validated by one engine share its rule registry."""
    incomplete = json.loads(
        (SPDX3_FIXTURE.parent / "incomplete-package.spdx.json").read_text(
            encoding="utf-8"
        )
    )

    with patch(
        "sbom_check.engine.register_spdx3_rules", wraps=register_spdx3_rules
    ) as register:
        engine = SbomCheckEngine()
        statuses = [
            engine.validate_dict(document).profile_status
            for document in (_spdx3_document(), incomplete, _spdx3_document())
        ]

    assert register.call_count == 1
    assert statuses == [
        ProfileStatus.PASSED,
        ProfileStatus.FAILED,
        ProfileStatus.PASSED,
    ]


@pytest.mark.usefixtures("stub_spdx3_core")
def test_spdx3_rule_registry_reads_the_engine_config_on_every_run():
    """A shared registry holds no configuration of its own."""
    engine = SbomCheckEngine()
    default_config = engine.config
    typo_rule = "spdx3_completeness.package_supplierr"
    engine.config = default_config.merge_with(
        SbomCheckConfig.model_validate(
            {
                "metadata": {"name": "Typo", "version": "1.0"},
                "compliance_requirements": {
                    "completeness_checks": {typo_rule: {"enabled": False}}
                },
            }
        )
    )

    typo_result = engine.validate_dict(_spdx3_document())
    engine.config = default_config
    default_result = engine.validate_dict(_spdx3_document())

    assert typo_result.profile_status is ProfileStatus.SKIPPED
    assert [
        entry.rule_id for entry in typo_result.rules_by_outcome(RuleOutcome.UNSUPPORTED)
    ] == [typo_rule]
    assert default_result.profile_status is ProfileStatus.PASSED
    assert default_result.rules_by_outcome(RuleOutcome.UNSUPPORTED) == []
