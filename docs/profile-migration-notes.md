# Migration notes — SPDX 3.0.1 completeness profile

For maintainers of custom SBOM-Check configuration files. Covers what
changes when SPDX 3.0.1 completeness validation lands, and what you need to
do about it.

Requirements matrix:
[`spdx3-completeness-matrix.md`](spdx3-completeness-matrix.md).

## Summary

| If you… | You need to… |
|---|---|
| Validate only SPDX 2.3 documents | Nothing. Findings are unchanged; JSON output gains an empty `rule_coverage` list. |
| Have a custom config file | Nothing required. Existing files keep loading, including the legacy boolean `completeness_checks` shape. |
| Validate SPDX 3.0.1 documents with `--profile default` | Expect new completeness failures. See [Behaviour change](#behaviour-change). |
| Parse the JSON output | A new `rule_coverage` field, a new `profile_status` value (`skipped`), profile fields set for SPDX 3.0.1, and one bug fix. See [Output changes](#output-changes). |
| Use `--profile basic_spdx` | Nothing. It remains core-specification-only. |

## SPDX 2.3 is unchanged

Existing SPDX 2.3 profile rules keep their rule IDs, messages, and
severities. The new completeness rules are all scoped to
`spdx_versions: ["3.0.1"]`, so they never evaluate against a 2.3 document.

This was verified by diffing the CLI JSON output for the sample documents
in `examples/` before and after the change. The findings are identical. The
output differs in two ways that apply to every document:

- Every result now has a `rule_coverage` key. It is an empty list for
  SPDX 2.3 and CycloneDX documents.
- JSON is no longer word-wrapped or passed through the console's markup
  handling (see [JSON output is now parseable](#json-output-is-now-parseable)).

## Behaviour change

**SPDX 3.0.1 documents validated with `--profile default` now report
completeness failures that previously went unchecked.** The default profile
enables all twenty-one implemented rules — fourteen as errors, seven as
warnings. A document that previously reported no profile findings may now
fail.

Default-on is the **proposal** in matrix Open Question 1, not an approved
decision. The matrix's approval gate says no rule should ship enabled before
its row is approved, and the approval record is still empty. The Qualcomm
SBOM owners decide which applies. If they choose opt-in, these rules will be
shipped disabled instead and this section will change.

To opt out while you adjust, disable the rules in your own config:

```yaml
compliance_requirements:
  completeness_checks:
    spdx3_completeness.package_supplier:
      enabled: false
```

A disabled rule reports outcome `skipped` and does not block. To keep a rule
visible without blocking, downgrade it instead:

```yaml
compliance_requirements:
  completeness_checks:
    spdx3_completeness.copyright_text:
      severity: WARNING
```

## Configuration changes

### `completeness_checks` is now structured

`compliance_requirements.completeness_checks` was `dict[str, bool]` and read
by nothing. It is now a mapping of rule ID to a structured rule and is the
mechanism that drives completeness validation.

The legacy boolean form still loads and is coerced to `enabled`:

```yaml
# Still valid.
compliance_requirements:
  completeness_checks:
    require_package_identifier: true
```

Note that a legacy key only has an effect if it matches a real rule ID.
Keys such as `require_package_identifier` were never read before and are
still not read now, because no rule is registered under that name. They load
without error so your file keeps working; they do not silently become
active rules.

### Per-rule fields

| Field | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Whether the rule runs. Disabled rules report `skipped` and do not block. |
| `severity` | `ERROR` | `ERROR`, `WARNING`, or `INFO`. Overrides whatever the rule itself reports. |
| `spdx_versions` | `["2.3", "3.0.1"]` | Specification versions the rule applies to, as bare versions. |
| `description` | unset | Vendor-facing description of the requirement. |
| `remediation` | unset | Vendor-facing fix instruction. When set, it replaces the rule's built-in remediation text. The `default` profile leaves it unset on every rule, so a finding's remediation is the rule's own text for the specific problem found, such as a dangling or a wrong-type `dataLicense`. |
| `supported` | `true` | Set `false` for a requirement with no approved mapping. Reports `unsupported` and **blocks**. |

### Merging keeps your overrides narrow

A `completeness_checks` entry in your configuration changes only the fields
it sets. Every other field keeps the value from the profile you start from:

```yaml
metadata:
  name: Custom
  version: "1.0"
compliance_requirements:
  completeness_checks:
    # Stays a WARNING scoped to 3.0.1, with the profile's description and
    # the rule's own remediation; only `enabled` is set.
    spdx3_completeness.copyright_text: true
    # Only the remediation text changes.
    spdx3_completeness.package_cpe: {remediation: "Add the vendor CPE."}
```

Rules you do not name are left as the profile defines them. The "Default"
column above applies only to a rule id the profile does not list.

This field-level merge applies to `completeness_checks` entries only. Every
other section of a custom configuration file, such as
`package_requirements` or `spdx_validation`, still replaces the profile's
section with the file's values or the model defaults, as it did before this
change. A file that should only adjust completeness rules therefore also
changes those sections; copy them from `--generate-config` if you need the
profile's values.

## Output changes

### `rule_coverage` is new

Results now carry one entry per completeness rule considered, so a consumer
can distinguish a rule that passed from one that never ran:

```json
{
  "rule_coverage": [
    {
      "rule_id": "spdx3_completeness.package_supplier",
      "outcome": "failed",
      "severity": "ERROR",
      "description": "Package must identify its supplier",
      "reason": null
    }
  ]
}
```

Outcomes: `passed`, `failed`, `skipped` (disabled, not enabled by the
profile, or pending a decision), `not_applicable` (does not apply to this
specification version), and `unsupported` (no approved mapping, or the rule
could not be evaluated).

**Only `unsupported` blocks a document from being reported complete.** An
unevaluated required rule fails closed, because a document must never be
reported complete on the strength of a check that did not run.

### `profile_status` has a new value

`skipped` joins `passed`, `failed`, and `not_applicable`. It means the
profile reported no errors, but a rule the profile enables could not be
evaluated (its `rule_coverage` outcome is `unsupported`), so the document
is not reported valid. If you branch on this field, treat anything other
than `passed` as "not verified" rather than assuming `failed`.

### SPDX 3.0.1 results now carry profile fields

Before this change, SPDX 3.0.1 results had `profile_status:
"not_applicable"`, `profile_valid: null` and `profile_name: null`, because
no profile ran. The completeness profile now runs, so SPDX 3.0.1 results
report `profile_status` as `passed`, `failed` or `skipped`, set
`profile_valid` to a boolean, and name the profile in `profile_name`.
`profile_valid` only says that no profile rule reported an error: it can be
`true` while `profile_status` is `skipped` and `overall_valid` is `false`,
when `rule_coverage` has an `unsupported` entry (for example a rule that
could not be evaluated, or a configured rule ID that is not recognised), so
branch on `profile_status` or `overall_valid` rather than `profile_valid`.

`spdx_valid` does not change. It is the legacy SPDX 2.3 core flag and stays
`null` for SPDX 3.0.1 documents; read `core_valid` for the SPDX 3.0.1 core
result.

### JSON output is now parseable

JSON output was printed through the console renderer, which word-wrapped
long string values and injected newlines inside JSON strings. Any
sufficiently long message produced output that `json.loads` rejected; this
is reproducible on `main` with the bundled `sample-invalid.spdx.json`. The
renderer also treated bracketed text in messages as markup and dropped it,
for example the `[type=value_error, ...]` part of a schema error. JSON now
goes to stdout verbatim.

If you worked around this by stripping newlines or using the text output,
you can stop.

### Saved configuration files reload

`save_to_file` serialised enum values as Python object tags that
`yaml.safe_load` refuses to read, so a saved configuration containing a
severity could not be loaded back. Configuration is now serialised in JSON
mode. Files saved by an earlier build that contain
`!!python/object/apply` tags must be regenerated.

## SPDX 3.0.1 core and profile results are reported separately

SPDX 3.0.1 documents go through two independent checks, and both always
run:

- **Core validation** checks the document against the SPDX 3.0.1 JSON
  schema and SHACL model, using the SPDX 3 core validator. Its outcome is
  `core_valid`. It needs network access to SPDX-hosted resources; see the
  README's operational notes.
- **Profile validation** checks the Qualcomm completeness rules described
  here. Its outcome is `profile_status`, with per-rule detail in
  `rule_coverage`. It runs offline.

`overall_valid` is `true` only when both pass. The profile runs even when
core validation fails, including when core validation cannot fetch its
resources (`remote_resource_unavailable`), so completeness findings are
reported either way. To see profile results in isolation, read
`profile_status` and `rule_coverage` rather than `overall_valid`.

## Identifiers and the SPDX License List

Element ids, references and vocabulary values (`relationshipType`,
`externalIdentifierType`) are compared after JSON-LD compact-IRI expansion,
so `spdx:Foo` and `https://spdx.org/rdf/3.0.1/terms/Foo` are the same id. The
prefix used is the one the SPDX 3.0.1 context defines (`spdx:`), pinned in
`spdx3_model.py`. Remote contexts are never fetched, and relative ids are not
resolved against `@base`.

The adapter in `spdx3_model.py` also applies prefixes that a document defines
in an inline `@context`, but `sbom-check` never reaches that code today:
detection rejects any `@context` that is not a single SPDX 3.0.1 context URL string
(`unsupported_spdx3_context_form`) before validation runs. It only applies
when `Spdx3Document` is used directly.

A license reference of the form `https://spdx.org/licenses/<id>` resolves
only if `<id>` is a license or exception id on the SPDX License List.
Accepting exception ids is a known gap: an exception is a `LicenseAddition`,
not a license, but the bundled list does not mark which ids are exceptions.
Core validation rejects every such IRI as a `dataLicense` or relationship
target in any case, because it requires a typed license element in the
document. The list
is the one bundled with the `cyclonedx-python-lib` dependency
(`cyclonedx/schema/_res/spdx.SNAPSHOT.schema.json`; the license list version
is in its `$comment`, 3.28.0 for `cyclonedx-python-lib` 11.12.0). Validation
stays offline. To pick up a newer license list, upgrade
`cyclonedx-python-lib` in `uv.lock` (`uv lock --upgrade-package
cyclonedx-python-lib`) and rerun the tests.

## Rules pending a Qualcomm decision

Matrix rows marked `NEEDS_DECISION` are not implemented and ship no
configuration entry. So that they are not silently left out, each appears in
`rule_coverage` on every SPDX 3.0.1 run with outcome `skipped` and a reason
beginning `pending decision`. They do not block. If you enable one in your
own configuration, it is reported `unsupported` and blocks, because the check
you asked for cannot run. The five rows are `package_originator`,
`package_purl`, `build_tools_coverage`, `vulnerability_info` and
`provenance_info`.

Most consequential is
`spdx3_completeness.package_purl`: SPDX 3.0.1 permits both a
`software_packageUrl` property and an `ExternalIdentifier` of type
`packageUrl`, and a conforming document may use either. Requiring one would
reject documents using the other, so the choice is left to the SBOM owners
(matrix Open Question 5).

If your organisation needs PURL enforcement before that is settled, add a
custom rule rather than assuming a shape.
