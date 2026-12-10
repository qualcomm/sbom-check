Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.  
SPDX-License-Identifier: BSD-3-Clause

# SBOM-Check

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-green.svg)](LICENSE)

A multi-format SBOM validator supporting SPDX 2.3, SPDX 3.0.1, and CycloneDX JSON documents. SPDX 2.3 and CycloneDX documents receive configurable completeness requirements on top of core specification validation; SPDX 3.0.1 documents receive core schema and semantic validation.

## Features

- **Multi-format validation**: Automatic detection and validation of SPDX 2.3, SPDX 3.0.1, and CycloneDX JSON 1.2–1.7 documents
- **CLI Tools**: The `sbom-check`, `spdx-validate`, `sbom-spdx3-validate` and `cyclonedx-validate` commands are available
- **Configurable Requirements**: YAML-based configuration system with inheritance
- **Multiple Profiles**: Built-in profiles for different use cases (basic, default, automotive, etc.)
- **Rich Reporting**: Text and JSON output formats with detailed error messages
- **Schema Validation**: JSON Schema validation against the declared document format and version
- **Extensible**: Plugin system for custom validation rules

## SPDX 3.0.1 validation scope

SPDX 3.0.1 documents receive core SPDX validation only. This includes the
SPDX 3.0.1 schema and semantic SHACL validation provided by the SPDX 3
validator.

When using the combined `sbom-check` result, `profile_status` describes the
profile portion of validation:

- `passed`: the applicable profile completed without profile errors.
- `failed`: the applicable profile ran and reported profile errors.
- `not_applicable`: no profile was run. This is the expected value for SPDX
  3.0.1 documents.

`profile_status` is independent of the core SPDX result. For the combined
`SbomCheckResult`, use `overall_valid`, `core_valid`, `summary`, and the
validation messages to assess validation. `document_format` and `spec_version`
identify which core validator was used. A `not_applicable` profile status is
not itself a profile failure.

### Operational notes

- Validation requires outbound access to SPDX-hosted contexts, schemas, and SHACL
  resources. Schema and SHACL resources are cached per validation process, while
  the JSON-LD context is resolved for each input document. Schema and SHACL
  downloads use finite timeouts.
- CLI entry points set a 30-second default socket timeout for JSON-LD context
  resolution only when none is configured. Library engine calls leave the process
  socket default unchanged.
- Schema and SHACL resources are fetched with `requests`, which uses the `certifi` CA bundle by default; configure `REQUESTS_CA_BUNDLE` for custom CAs. JSON-LD context resolution uses the system CA store.
- SPDX 3.0.1 validation accepts only the canonical top-level SPDX context and
  rejects nested JSON-LD contexts before parsing. Restrict network and
  filesystem access when validating untrusted documents; network isolation is
  still recommended as defense in depth.
- Resource failures return an error with rule ID
  `remote_resource_unavailable`. They set `is_valid` to `false`, but leave
  `schema_valid` and `semantic_valid` as `null` because those checks were not
  evaluated. They are not SBOM content or semantic failures.
- In multi-file CLI runs, each worker reuses its first SPDX 3 remote-resource
  failure for subsequent SPDX 3 files assigned to that worker; local input checks
  still run. A transient timeout can therefore mark multiple files as
  `remote_resource_unavailable`. Re-run the batch after connectivity or resource
  availability is restored.
- Each input file is validated independently; merged or cross-document validation is not supported.
- An SPDX 3.0.1 document with an empty `@graph` is considered valid by the upstream validator. This is expected upstream behavior, but does not indicate that the document contains any SPDX elements.

## Quick Start

### Installation

Clone the repository:
```bash
git clone <repository-url>
```

Navigate to the project directory:
```bash
cd sbom-check
```

**Option 1: Use uv run (recommended - no installation needed)**

uv run automatically syncs dependencies and runs commands:
```bash
uv run sbom-check --help
```

**Option 2: Install dependencies first, then run**

Install with dev dependencies:
```bash
uv sync
```

Or install production dependencies only:
```bash
uv sync --no-dev
```

**Option 3: Install from the checked-out source with pip (local only)**
```bash
python -m pip install -e .
```

The project is not distributed through PyPI. Run this command from the trusted repository checkout; do not install the project from a package index by its distribution name. The `pyproject.toml` name identifies this local project for packaging and version metadata.

**Note:** All examples in this documentation use `uv run` commands. If you installed from the checkout with pip, simply omit the `uv run` prefix (e.g., use `sbom-check --help` instead of `uv run sbom-check --help`).

### Basic Usage

SBOM-Check: Comprehensive validation with configurable requirements
```bash
uv run sbom-check my-sbom.spdx.json
```

SPDX-Validate: Core SPDX 2.3 specification validation
```bash
uv run spdx-validate my-sbom.spdx.json
```

SPDX 3.0.1 validation with batch processing:
```bash
uv run sbom-spdx3-validate my-sbom.spdx.json
```

Validate multiple files:
```bash
uv run sbom-check file1.spdx.json file2.spdx.json file3.spdx.json
```

Validate directory of SBOM files:
```bash
uv run sbom-check sbom-directory/
```

JSON output for CI/CD:
```bash
uv run sbom-check --output-format json my-sbom.spdx.json
```

```bash
uv run spdx-validate --output-format json my-sbom.spdx.json
```

## CycloneDX JSON Validation

Validate a CycloneDX JSON document with the same command used for SPDX documents:

```bash
uv run sbom-check supplier-bom.cdx.json
```

SBOM-Check supports CycloneDX JSON versions 1.2 through 1.7. The document's `specVersion` selects the corresponding schema bundled with `cyclonedx-python-lib`; validation does not require network access. JSON Schema validation rejects additional properties as schema errors. These violations make the document invalid (`core_valid: false` and `overall_valid: false`). CycloneDX XML is not supported.

CycloneDX documents go through three layers. Each layer's findings have their own `rule_id` prefix, so you can tell them apart in text and JSON output:

| Layer | `rule_id` | Severity | Affects |
|---|---|---|---|
| Structural (JSON Schema) | `cyclonedx_schema_error` | Always ERROR | `core_valid` |
| Semantic integrity | `cyclonedx_semantic.duplicate_bom_ref`, `cyclonedx_semantic.dangling_dependency_ref` | Always ERROR | `core_valid` |
| Completeness profile | `cyclonedx_completeness.*` | Set by the profile | `profile_status` |

Semantic integrity covers the problems the schema cannot catch. A `bom-ref` must be unique across `metadata.component`, all components (including nested ones) and all services. Every dependency `ref`, `dependsOn` and `provides` entry must name one of them, or a component or service listed under `metadata.tools` (CycloneDX 1.5 and later) or `formulation`. Tool and formulation entries are not included in the uniqueness check, because they may describe a component the SBOM also lists.

### CycloneDX completeness profile

The `default` and `qualcomm_cyclonedx` profiles apply the Qualcomm CycloneDX completeness profile. `basic_spdx` does not, and reports `profile_status: "not_applicable"` for CycloneDX documents. The profile is set in the `cyclonedx_requirements` section of the configuration:

```yaml
cyclonedx_requirements:
  minimum_spec_version: "1.3"
  document_required_fields: [serialNumber, version, metadata.timestamp, metadata.tools]
  component_required_fields: [name, version, supplier.name, purl, bom-ref, type]
  severities:                       # ERROR, WARNING, INFO or OFF (any case)
    missing_document_field: ERROR
    missing_component_field: ERROR
    no_components: ERROR            # "creator metadata only" SBOMs
    missing_dependency_graph: ERROR # components present, but no dependsOn edges
    invalid_purl: ERROR             # ecosystem-aware Package URL check
    unrecognized_purl_type: INFO    # purl type has no validation rules in packageurl
    below_minimum_spec_version: ERROR
```

Required fields and purl checks apply to every component under `components`, including nested ones. `metadata.component` describes the product rather than one of its parts, so it is not checked. Components nested under it (`metadata.component.components`) are not checked yet either: they count for bom-ref uniqueness and dependency resolution, but get no required-field or purl checks, and a BOM that lists its parts only there is reported as `no_components`. `metadata.tools` accepts both the array form (before 1.5) and the object form (1.5 and later). A purl whose type packageurl has no rules for (an internal type such as `pkg:qualcomm/...`, or a registered type such as `yocto` that it does not cover yet) is reported by `unrecognized_purl_type`, not `invalid_purl`. By default, a purl that does not parse or breaks its ecosystem's rules fails the profile just as a missing one does, while an unrecognized type is only reported as INFO. A version below `minimum_spec_version` is reported at the configured severity, so a profile can accept CycloneDX 1.2 with a warning. A profile with no `cyclonedx_requirements` section rejects versions below 1.3.

#### Vendor overrides

Pass a vendor file with `--config` on top of a profile. The override changes only the settings it lists; everything else, including the profile's SPDX requirements, is kept. Sections and mappings such as `severities` are merged key by key, and a list such as `component_required_fields` replaces the profile's list. Each `field_validation` entry is one rule, so an override entry replaces the profile's rule for that field as a whole. An override can add or replace entries in a mapping but cannot remove them; to disable a CycloneDX check, set its severity to `OFF`.

```yaml
# vendor-x.yaml: Vendor X has no supplier data and still ships CycloneDX 1.2.
# The profile minimum stays 1.3; reporting it as a WARNING lets 1.2 through.
metadata: {name: "Vendor X", version: "1"}
cyclonedx_requirements:
  component_required_fields: [name, version, purl, bom-ref, type]
  severities: {below_minimum_spec_version: WARNING}
```

```bash
uv run sbom-check --profile qualcomm_cyclonedx --config vendor-x.yaml supplier-bom.cdx.json
```

Set `cyclonedx_requirements: null` in an override to turn the CycloneDX profile off.

Example JSON result for a document with no components (abridged: other fields and findings are omitted):

```json
{
  "document_format": "CycloneDX",
  "spec_version": "1.4",
  "overall_valid": false,
  "core_valid": true,
  "profile_status": "failed",
  "profile_name": "Default SBOM Requirements",
  "messages": [
    {
      "severity": "ERROR",
      "rule_id": "cyclonedx_completeness.no_components",
      "message": "The SBOM lists no components. Creator and tool metadata alone is not an SBOM: it must list the software it describes.",
      "field_path": "$.components",
      "remediation": "Regenerate the SBOM with every package, library and binary you ship listed as a component, each with its name, version, supplier and package URL (purl)."
    }
  ]
}
```

## Configuration Profiles

### Basic SPDX Profile
- Minimal SPDX 2.3 compliance validation only
- Uses spdx-validator with no additional requirements
- Suitable for basic compliance checking

### Qualcomm CycloneDX Profile (`qualcomm_cyclonedx`)
- Qualcomm CycloneDX completeness profile (see [CycloneDX completeness profile](#cyclonedx-completeness-profile))
- SPDX documents get basic SPDX 2.3 validation only

### Default Profile
- Comprehensive requirements based on enterprise SBOM standards
- Also applies the Qualcomm CycloneDX completeness profile to CycloneDX documents
- Includes build tools validation
- Enforces completeness and quality standards
- Document namespace validation
- External references requirements (PURL, CPE)
- Files analyzed business logic validation

## Configuration System

SBOM-Check uses YAML configuration files to define validation requirements:

```yaml
metadata:
  name: "My Custom Requirements"
  version: "1.0"
  description: "Custom SBOM validation requirements"

spdx_validation:
  enable_schema_validation: true
  enable_semantic_validation: true
  require_zero_validation_errors: true

document_requirements:
  required_fields:
    - spdxVersion
    - dataLicense
    - SPDXID
    - name
    - documentNamespace
  
  field_validation:
    spdxVersion:
      exact_value: "SPDX-2.3"
    documentNamespace:
      require_https_scheme: true
      prohibit_fragment: true

package_requirements:
  build_tools:
    require_build_tools: true
    examples: ["GCC", "Clang", "Maven", "CMake"]
  
  external_refs:
    required_types:
      - reference_type: "purl"
        reference_category: "PACKAGE-MANAGER"
        description: "Required for ALL packages"
```


## Integrated SPDX Validator

SBOM-Check includes an integrated spdx-validator library that provides:

- **Core SPDX 2.3 Validation**: JSON Schema validation against official SPDX specification
- **Standalone CLI**: `spdx-validate` command for direct SPDX validation
- **Standalone CycloneDX CLI**: `cyclonedx-validate` command for direct CycloneDX JSON schema validation
- **Library Integration**: Used internally by SBOM-Check for base validation
- **Unified Results**: Combined validation results with detailed error reporting

### Package verification codes

For SPDX 2.3 packages, an omitted `filesAnalyzed` property is treated as `true`,
matching the official validator behavior. This package verification code check
matches the official SPDX Java validator, which is stricter than the SPDX 2.3.1
specification text: it requires a `packageVerificationCode` when files are
analyzed or `filesAnalyzed` is omitted. The default profile is stricter and
requires `filesAnalyzed` to be present. In profiles that allow the property to
be omitted, packages must still provide a `packageVerificationCode` whose value
is a 40-character hexadecimal SHA-1 value (hex letters a-f may be upper- or
lowercase).
Packages with `filesAnalyzed: false` must not include a non-empty verification
code. For compatibility with the official validator, an explicitly empty
`packageVerificationCodeValue` is accepted in this case.

SBOM-Check always runs the integrated SPDX semantic validator, which already
enforces the package verification code requirement. Custom profiles therefore
should not add `packageVerificationCode` to
`files_analyzed_rules.when_true_requires` unless a separate profile-specific
message is intentional; otherwise the same missing code is reported by both
layers. The empty-value exception applies to the SPDX validator only: a custom
profile that lists `packageVerificationCode` in
`files_analyzed_rules.when_false_prohibits` rejects the field even when its
`packageVerificationCodeValue` is empty.

This means SBOMs that previously omitted both `filesAnalyzed` and
`packageVerificationCode` may now fail validation; add `filesAnalyzed: false` when
files were not analyzed, or provide the package verification code when they were.


## Exit Codes

- **0**: All validations passed
- **1**: Validation errors found
- **2**: Configuration or input file errors
- **3**: Internal application errors
- **4**: Validation could not run because a required remote SPDX resource was unavailable

## Examples

### Using Profiles

Use basic SPDX profile (minimal validation):
```bash
uv run sbom-check --profile basic_spdx my-sbom.spdx.json
```

List available profiles:
```bash
uv run sbom-check --list-profiles
```

### Custom Configuration

Generate configuration template:
```bash
uv run sbom-check --generate-config --profile default > company-requirements.yaml
```

Edit the configuration file to match your requirements, then use it for validation:
```bash
uv run sbom-check --config company-requirements.yaml my-sbom.spdx.json
```

### Directory Traversal and Multiple Files

Validate multiple individual files:
```bash
uv run sbom-check file1.spdx.json file2.spdx.json file3.spdx.json
```

Validate all SBOM files in a directory:
```bash
uv run sbom-check sbom-directory/
```

Recursively scan directories for SBOM files:
```bash
uv run sbom-check --recursive project-root/
```

Directory scans default to `*.{spdx,cdx}.json` so unrelated JSON files are ignored. Use `--pattern` to select a different file pattern when needed.

Use custom file pattern:
```bash
uv run sbom-check --pattern "*.json" --recursive project/
```

Mix files and directories:
```bash
uv run sbom-check main.spdx.json deps/ libs/external.spdx.json
```

Parallel processing for large numbers of files:
```bash
uv run sbom-check --jobs 8 --recursive large-project/
```

### Advanced SPDX Validation

Schema validation only:
```bash
uv run spdx-validate --schema-only my-sbom.spdx.json
```

Semantic constraint validation only:
```bash
uv run spdx-validate --semantic-only my-sbom.spdx.json
```

Validate multiple files in parallel:
```bash
uv run spdx-validate --recursive --jobs 4 ./sbom-directory/
```

Custom schema file:
```bash
uv run spdx-validate --schema-path custom-schema.json my-sbom.spdx.json
```

### CI/CD Integration

Run SBOM validation in your CI pipeline:
```bash
uv run sbom-check --output-format json --profile default *.spdx.json > validation-results.json
```

Check validation results and exit on failure:
```bash
if [ $? -ne 0 ]; then
  echo "SBOM validation failed"
  exit 1
fi
```


## CLI Tools

This project provides three complementary CLI tools:

### sbom-check
Comprehensive SBOM validation with configurable requirements and profiles.

```
Usage: sbom-check [OPTIONS] [PATHS]...

Options:
  --profile TEXT               Configuration profile to use (default: default)
  --config PATH                Custom configuration file to use
  --output-format [text|json]  Output format (default: text)
  -r, --recursive              Recursively scan directories for SBOM files
  --pattern TEXT               File pattern to match when scanning directories (default: *.{spdx,cdx}.json)
  -j, --jobs INTEGER           Number of parallel jobs for validation (default: number of CPU cores)
  --list-profiles              List available configuration profiles
  --generate-config            Generate a configuration template
  --validate-config PATH       Validate a configuration file
  --version                    Show the version and exit.
  --help                       Show this message and exit.
```

### cyclonedx-validate

Direct CycloneDX JSON schema validation for versions 1.2–1.7. Semantic integrity and Qualcomm completeness validation are not performed; use `sbom-check` for those.

```bash
uv run cyclonedx-validate --output-format json supplier-bom.cdx.json
```

### spdx-validate
Core SPDX 2.3 specification validation with schema and semantic constraint checking.

```
Usage: spdx-validate [OPTIONS] PATHS...

Options:
  --schema-only                Only perform JSON schema validation
  --semantic-only              Only perform semantic constraint validation
  --output-format [text|json]  Output format for validation results
  --schema-path PATH           Path to custom SPDX 2.3 JSON schema file
  -r, --recursive              Recursively scan directories for SPDX files
  --pattern TEXT               File pattern to match when scanning directories
  -j, --jobs INTEGER           Number of parallel jobs for validation
  --help                       Show this message and exit.
```

### sbom-spdx3-validate
Project CLI for SPDX 3.0.1 validation. It adds recursive file discovery, batch
processing, parallel jobs, normalized text or JSON output, and project-specific
diagnostics, including parsing upstream SHACL errors into more human-readable
messages, around the upstream SPDX 3 validator.

```
Usage: sbom-spdx3-validate [OPTIONS] PATHS...

Options:
  --output-format [text|json]  Output format for validation results
  -r, --recursive              Recursively scan directories for SPDX files
  --pattern TEXT               File pattern to match when scanning directories
  -j, --jobs INTEGER           Number of parallel jobs for validation
  --help                       Show this message and exit.
```

The `spdx3-validate` command is provided by the upstream `spdx3-validate`
dependency. It offers the dependency's native single-document interface,
including URL or standard-input support and SPDX version selection. Use
`sbom-spdx3-validate` when you need this project's batch-oriented CLI and
output format.

## Contributing

Please see [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Related Projects

- [SPDX Specification](https://spdx.github.io/spdx-spec/)

## License

This project is licensed under the BSD-3-Clause "New" or "Revised" License. See [LICENSE](LICENSE) for the full license text.
