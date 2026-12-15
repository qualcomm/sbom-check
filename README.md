Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.  
SPDX-License-Identifier: BSD-3-Clause

# SBOM-Check

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-green.svg)](LICENSE)

A multi-format SBOM validator supporting SPDX 2.3, SPDX 3.0.1, and CycloneDX JSON documents. SPDX 2.3 documents receive configurable completeness requirements; SPDX 3.0.1 documents receive core schema and semantic validation plus the proposed Qualcomm completeness rules (pending owner approval); CycloneDX documents currently receive structural schema validation. See [SPDX 3.0.1 Documents](#spdx-301-documents).

## Features

- **Multi-format validation**: Automatic detection and validation of SPDX 2.3, SPDX 3.0.1, and CycloneDX JSON 1.3–1.7 documents
- **CLI Tools**: The `sbom-check`, `spdx-validate`, `sbom-spdx3-validate` and `cyclonedx-validate` commands are available
- **Honest reporting**: A check that could not run is reported as unevaluated, never as a pass
- **Configurable Requirements**: YAML-based configuration system with inheritance
- **Multiple Profiles**: Built-in profiles for different use cases (basic, default, automotive, etc.)
- **Rich Reporting**: Text and JSON output formats with detailed error messages
- **Schema Validation**: JSON Schema validation against the declared document format and version
- **Extensible**: Plugin system for custom validation rules

## SPDX 3.0.1 validation scope

SPDX 3.0.1 documents receive two independent checks:

- **Core validation**: the SPDX 3.0.1 schema and semantic SHACL validation
  provided by the SPDX 3 validator. Its outcome is `core_valid`.
- **Profile validation**: the Qualcomm completeness rules for SPDX 3.0.1 (see
  [SPDX 3.0.1 Documents](#spdx-301-documents)). Its outcome is
  `profile_status`. The profile runs whether or not core validation passes,
  so a document that fails core validation still gets its completeness
  findings.

When using the combined `sbom-check` result, `profile_status` describes the
profile portion of validation:

- `passed`: the applicable profile completed without profile errors.
- `failed`: the applicable profile ran and reported profile errors.
- `skipped`: the profile reported no errors, but a rule the profile enables
  could not be evaluated (see `rule_coverage`). The document is not reported
  valid.
- `not_applicable`: no profile was run. This is the value for CycloneDX
  documents and for inputs rejected before validation.

`profile_status` is independent of the core SPDX result. For the combined
`SbomCheckResult`, use `overall_valid`, `core_valid`, `summary`, and the
validation messages to assess validation. `document_format` and `spec_version`
identify which core validator was used. `spdx_valid` is the legacy SPDX 2.3
core flag and stays `null` for SPDX 3.0.1 documents; use `core_valid`.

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

SBOM-Check supports CycloneDX JSON versions 1.3, 1.4, 1.5, 1.6, and 1.7. The document's `specVersion` selects the corresponding schema bundled with `cyclonedx-python-lib`; validation does not require network access. JSON Schema validation rejects additional properties as schema errors. These violations make the document invalid (`core_valid: false` and `overall_valid: false`). CycloneDX XML is not supported.

CycloneDX validation is currently limited to structural JSON Schema validation. SPDX-specific Qualcomm completeness and profile checks are not applied to CycloneDX documents. Results therefore report `profile_status: "not_applicable"`, with `core_valid` indicating schema status. CycloneDX semantic, completeness, and business validation are planned separately.

Example JSON result:

```json
{
  "document_format": "CycloneDX",
  "spec_version": "1.7",
  "overall_valid": true,
  "core_valid": true,
  "profile_status": "not_applicable",
  "spdx_valid": null,
  "profile_valid": null
}
```

## SPDX 3.0.1 Documents

SBOM-Check detects SPDX 3.0.1 JSON-LD documents by their `@context` and reports
them with `document_format: "SPDX3"`:

```bash
uv run sbom-check supplier-bom.spdx.json
```

Core validation and the Qualcomm completeness profile both run, and are
reported separately as `core_valid` and `profile_status` (see
[SPDX 3.0.1 validation scope](#spdx-301-validation-scope)). Core validation
needs the network resources listed under its operational notes; the
completeness profile runs offline.

**Qualcomm completeness rules are pending owner approval.** The requirement
mapping from SPDX 2.3 to SPDX 3.0.1 is proposed in
[`docs/spdx3-completeness-matrix.md`](docs/spdx3-completeness-matrix.md) and
awaits sign-off from the Qualcomm SBOM owners. Currently, `--profile default`
enables the 21 implemented rules (14 errors, 7 warnings). Whether they stay
enabled by default before approval is an open decision for those owners;
see the matrix's status section.

Rows the matrix marks `NEEDS_DECISION` are not implemented. They are not
skipped silently: each one appears in `rule_coverage` as `skipped` with a
pending-decision reason. If a profile enables one anyway, it is reported
`unsupported` and blocks, so an SPDX 3.0.1 document is never reported
complete on the strength of a check that never ran:

```json
{
  "document_format": "SPDX3",
  "spec_version": "3.0.1",
  "profile_status": "passed",
  "rule_coverage": [
    {
      "rule_id": "spdx3_completeness.package_purl",
      "outcome": "skipped",
      "reason": "pending decision: the requirement mapping awaits a decision by the Qualcomm SBOM owners, so this document was not checked against it"
    }
  ]
}
```

`rule_coverage` records every completeness rule that was considered, so a
consumer can distinguish a rule that passed from one that never ran. Outcomes
are `passed`, `failed`, `skipped` (disabled, not enabled by the profile, or
pending a decision), `not_applicable` (does not apply to this specification
version), and `unsupported` (no approved mapping, or evaluation failed). Only
`unsupported` blocks a document from being reported complete.

SPDX 2.3 profile rules are not applied to SPDX 3.0.1 documents. They read SPDX
2.3 JSON field paths such as `packages[]` and `relationships[]`, which do not
exist in the SPDX 3.0.1 object model.

### Completeness check configuration

Individual completeness rules are configured under
`compliance_requirements.completeness_checks`, keyed by rule ID:

```yaml
compliance_requirements:
  completeness_checks:
    spdx3_completeness.package_supplier:
      enabled: true
      severity: ERROR
      spdx_versions: ["3.0.1"]
      description: Package must identify its supplier
      remediation: Add a suppliedBy property referencing an Agent element.
```

| Field | Meaning |
|---|---|
| `enabled` | Whether the rule runs. A disabled rule is reported `skipped` and does not block. |
| `severity` | `ERROR`, `WARNING`, or `INFO`. Set per rule; a rule reports a finding and configuration decides how loud it is. |
| `spdx_versions` | Specification versions the rule applies to, as bare versions (`"2.3"`, `"3.0.1"`). |
| `description` | Vendor-facing description of the requirement. |
| `remediation` | Vendor-facing instruction for fixing a failure. A configured value replaces the rule's built-in text. The `default` profile sets none, so each finding carries the rule's own remediation for the specific problem found. |
| `supported` | Set `false` for a rule with no approved mapping. Reported `unsupported`, and blocks completeness. |

Completeness rules are opt-in per profile. A rule the active profile does not
list at all is reported `skipped` and does not block, so a core-only profile
such as `basic_spdx` enforces no completeness requirements. Use `--profile
default` to get the SPDX 3.0.1 completeness rules and their configured
severities.

The legacy boolean form is still accepted, so existing configuration keeps
working:

```yaml
compliance_requirements:
  completeness_checks:
    require_package_identifier: true
```

## Configuration Profiles

### Basic SPDX Profile
- Minimal SPDX 2.3 compliance validation only
- Uses spdx-validator with no additional requirements
- Suitable for basic compliance checking

### Default Profile
- Comprehensive requirements based on enterprise SBOM standards
- Includes build tools validation
- Enforces completeness and quality standards
- Document namespace validation
- External references requirements (PURL, CPE)
- Files analyzed business logic validation
- SPDX license-expression validation on package `licenseConcluded`/`licenseDeclared`
  (`validate_license_expressions`)

> **Behavior change:** as of this release the default profile validates package
> license expressions. Packages whose `licenseConcluded`/`licenseDeclared` contain
> free text (e.g. `"BSD"`, `"Public Domain"`) instead of a valid SPDX license
> expression now fail validation (ERROR, exit code `1`). A `LicenseRef-` is
> accepted only when declared in `hasExtractedLicensingInfos` and its id uses
> only letters, digits, `-` and `.`. License ids are
> checked against the official SPDX license list, bundled in `src/sbom_check/data/`
> as `licenses.json` and `exceptions.json` copied unchanged from the `json/`
> directory of [spdx/license-list-data](https://github.com/spdx/license-list-data)
> (the version is their `licenseListVersion` field; to update, copy both files
> from a newer tag). Deprecated ids such as `GPL-2.0` give a WARNING. Use the
> `basic_spdx` profile, or set `validate_license_expressions: false`, to opt out.
> A custom `--config` file turns the check off unless it sets
> `validate_license_expressions: true` explicitly.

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
  # Validate that package licenseConcluded/licenseDeclared are valid SPDX
  # license expressions (not free text). On by default in the default profile.
  validate_license_expressions: true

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

Direct CycloneDX JSON schema validation for versions 1.3–1.7. Semantic and Qualcomm completeness validation are not performed.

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
