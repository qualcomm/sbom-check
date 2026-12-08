# SPDX 3.0.1 test fixtures

Documents used to exercise the Qualcomm SPDX 3.0.1 completeness profile.
Except for `dangling-supplier.spdx.json`, each passes SPDX 3.0.1 core
(schema and SHACL) validation, so a profile failure here reflects a Qualcomm
completeness requirement rather than an SPDX specification violation. A
dangling `suppliedBy` reference is also a SHACL class violation, so that
fixture fails core validation as well.

| Fixture | Purpose |
|---|---|
| `complete.spdx.json` | Satisfies every implemented completeness rule. Profile validation must pass. |
| `incomplete-package.spdx.json` | Package carries only `name` and `creationInfo` — no version, download location, supplier, licence or identifier. |
| `missing-supplier.spdx.json` | Package states no `suppliedBy` at all. |
| `dangling-supplier.spdx.json` | Package states `suppliedBy`, but the referenced `Agent` element is absent from the graph. Distinct from stating no supplier. |
| `no-describes.spdx.json` | Document neither declares `rootElement` nor has a `describes` relationship, leaving the package unreachable. |
| `lifecycle-scoped-relationships.spdx.json` | Like `complete.spdx.json`, but every relationship is a `LifecycleScopedRelationship` and the document uses a `describes` relationship instead of `rootElement`. Profile validation must pass. |
| `package-and-agent-subclasses.spdx.json` | A `software_Package`, an `ai_AIPackage` and a `dataset_DatasetPackage` linked by `dependsOn`, created by a `SoftwareAgent` and supplied by an `Organization` and a `Person`. Profile validation must pass. |

Property and relationship names follow the normative SPDX 3.0.1 model:
`suppliedBy` is a direct property on the package, while licence links are
`Relationship` elements using `hasConcludedLicense` / `hasDeclaredLicense`.
