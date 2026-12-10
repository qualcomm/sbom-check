# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
# SPDX-License-Identifier: BSD-3-Clause

"""Relationship and reachability completeness rules for SPDX 3.0.1."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sbom_check.profile.rules_spdx3._common import (
    _DEPENDENCY_RELATIONSHIP_TYPES,
    _MULTI_PACKAGE_THRESHOLD,
    _SPDX_3_0_1,
    _as_str_list,
    _document_view,
    _message,
)
from sbom_check.profile.spdx3_model import (
    COLLECTION_TYPES,
    PACKAGE_TYPES,
    Spdx3Document,
)

if TYPE_CHECKING:
    from sbom_check.models import ValidationMessage
    from sbom_check.profile.registry import RuleContext
    from sbom_check.profile.spdx3_model import Spdx3Element, Spdx3Relationship


class DocumentDescribesRule:
    """The document's ``rootElement`` or ``describes`` link must resolve."""

    rule_id = "spdx3_completeness.document_describes"
    description = (
        "The SpdxDocument must have a rootElement, or a Relationship of type "
        "describes originating from it, that resolves to an element in the "
        "document."
    )
    spdx_versions = _SPDX_3_0_1

    def evaluate(self, document: Any, context: RuleContext) -> list[ValidationMessage]:
        """Evaluate document-describes completeness.

        Args:
            document: The raw SPDX 3.0.1 JSON-LD document.
            context: The rule context; caches the parsed document view.

        Returns:
            list[ValidationMessage]: An empty list if at least one
            ``rootElement`` value or ``describes`` relationship target
            resolves to an element in the ``@graph``. Otherwise one
            finding, worded differently for "nothing is declared",
            "something is declared but none of it resolves", and "none of
            it resolves and a target is defined more than once".
        """
        doc = _document_view(document, context)
        if (spdx_doc := doc.spdx_document()) is None:
            return []
        targets = [
            *(
                doc.canonical_id(root)
                for root in _as_str_list(spdx_doc.get("rootElement"))
            ),
            *(
                to_id
                for rel in doc.relationships_from(spdx_doc.element_id, "describes")
                for to_id in rel.to_ids
            ),
        ]
        if any(doc.element_by_id(target) is not None for target in targets):
            return []
        path = spdx_doc.element_path()
        declared = bool(targets) or doc.has_relationship(
            spdx_doc.element_id, "describes"
        )
        if declared and any(doc.is_duplicate_id(target) for target in targets):
            return [
                _message(
                    rule_id=self.rule_id,
                    message=(
                        f"SpdxDocument {path} declares a rootElement or "
                        "describes relationship, but none of its targets "
                        "resolves: each is missing or names an id that is "
                        "defined more than once in the document."
                    ),
                    field_path=path,
                    remediation=(
                        "Point rootElement, or the describes relationship's "
                        "to, at an element defined exactly once in the "
                        "document's @graph: keep a single definition of a "
                        "duplicated id, and add or correct a missing one."
                    ),
                    section_reference="Relationships",
                    found_value=targets,
                )
            ]
        if declared:
            return [
                _message(
                    rule_id=self.rule_id,
                    message=(
                        f"SpdxDocument {path} declares a rootElement or "
                        "describes relationship, but none of its targets is "
                        "present in the document."
                    ),
                    field_path=path,
                    remediation=(
                        "Point rootElement, or the describes relationship's "
                        "to, at an element defined in the document's @graph."
                    ),
                    section_reference="Relationships",
                    found_value=targets or None,
                )
            ]
        return [
            _message(
                rule_id=self.rule_id,
                message=(
                    f"SpdxDocument {path} declares neither a rootElement nor "
                    "a describes relationship."
                ),
                field_path=path,
                remediation=(
                    "Set rootElement on the SpdxDocument, or add a "
                    "Relationship element with relationshipType describes "
                    "originating from the document."
                ),
                section_reference="Relationships",
            )
        ]


#: Relationship types that relate one software artifact to another: the
#: SPDX 3.0.1 successors of the 2.3 relationship pairs such as CONTAINS /
#: CONTAINED_BY and GENERATES / GENERATED_FROM, plus ``configures``. Only
#: these are followed backwards. The other types have an element that many
#: unrelated artifacts share at one end -- a license, vulnerability, agent or
#: Tool -- and walking back from it would connect those artifacts to each
#: other. ``usesTool``, ``trainedOn`` and ``testedOn`` can relate two
#: packages, but their target is typically a toolchain or dataset that many
#: packages share, so they are left out on purpose.
_ARTIFACT_RELATIONSHIP_TYPES = frozenset(
    {
        "ancestorOf",
        "configures",
        "contains",
        "copiedTo",
        "dependsOn",
        "descendantOf",
        "expandsTo",
        "generates",
        "hasAddedFile",
        "hasDataFile",
        "hasDeletedFile",
        "hasDependencyManifest",
        "hasDistributionArtifact",
        "hasDocumentation",
        "hasDynamicLink",
        "hasExample",
        "hasInput",
        "hasMetadata",
        "hasOptionalComponent",
        "hasOptionalDependency",
        "hasOutput",
        "hasPrerequisite",
        "hasProvidedDependency",
        "hasRequirement",
        "hasSpecification",
        "hasStaticLink",
        "hasTest",
        "hasTestCase",
        "hasVariant",
        "modifiedBy",
        "packagedBy",
        "patchedBy",
    }
)


class NoIsolatedElementsRule:
    """Every software artifact must be reachable from the ``SpdxDocument``.

    The checked types are ``software_Package`` (with its subclasses
    ``ai_AIPackage`` and ``dataset_DatasetPackage``), ``software_File`` and
    ``software_Snippet`` -- the SPDX 3.0.1 counterparts of the 2.3
    packages, files and snippets the 2.3 isolated-element requirement is
    about. Other element types are exempt on purpose, because SPDX 3.0.1
    links them through properties rather than ``Relationship`` chains and
    a relationship walk would report valid documents: agents are reached
    via ``createdBy``/``suppliedBy``/``originatedBy``, licenses via
    ``dataLicense`` and license-set ``member``, ``CreationInfo`` via
    ``creationInfo``, and ``SpdxDocument`` and ``Relationship`` elements
    are the root and the edges of the walk themselves.

    A reachable collection reaches its own ``rootElement`` entries, so the
    common ``SpdxDocument -> software_Sbom -> package`` layout is
    connected. ``element`` lists are membership, not links, and are not
    followed: the ``SpdxDocument`` usually lists every element there.

    ``Relationship`` edges are followed forwards, and artifact edges
    backwards too. SPDX 3.0.1 dropped the 2.3 reverse relationship types,
    so many edges point toward the described artifact: 2.3 ``bin
    GENERATED_FROM src`` is 3.0.1 ``src generates bin``, and ``src`` is
    reachable when ``bin`` is. An edge is followed backwards only when
    its type relates two artifacts (``_ARTIFACT_RELATIONSHIP_TYPES``:
    ``generates``, ``contains``, ``dependsOn``, ``hasInput``, ...) and it
    points to an element defined once in the ``@graph``. Packages often
    share one license, vulnerability, ``Tool`` or agent, so an edge such
    as ``hasConcludedLicense``, ``hasAssociatedVulnerability`` or
    ``usesTool`` into a shared element is not walked back to the other
    packages using it. Forward edges are still followed from every
    reachable element, so a reachable vulnerability reaches the packages
    it ``affects``.
    """

    rule_id = "spdx3_completeness.no_isolated_elements"
    description = (
        "Every package (software_Package or a subclass), software_File and "
        "software_Snippet element must be reachable from the SpdxDocument via "
        "rootElement, a chain of Relationship elements (artifact "
        "relationships such as generates followed in either direction), or "
        "the rootElement of a reachable collection."
    )
    _CHECKED_TYPES = (*PACKAGE_TYPES, "software_File", "software_Snippet")
    spdx_versions = _SPDX_3_0_1

    def evaluate(self, document: Any, context: RuleContext) -> list[ValidationMessage]:
        """Evaluate graph reachability from the SpdxDocument.

        Args:
            document: The raw SPDX 3.0.1 JSON-LD document.
            context: The rule context; caches the parsed document view.

        Returns:
            list[ValidationMessage]: One finding per package, file or
            snippet element that is not reachable from the ``SpdxDocument``
            through ``rootElement`` plus a walk of ``Relationship``
            edges (artifact edges in both directions) and of the
            ``rootElement`` of every
            reachable collection (``software_Sbom``, ``Bom``,
            ``Bundle``); otherwise an empty list. A collection's
            ``element`` membership list is not followed.
        """
        doc = _document_view(document, context)
        if (spdx_doc := doc.spdx_document()) is None:
            return []

        reachable = self._reachable_ids(doc, spdx_doc)

        messages: list[ValidationMessage] = []
        for element in doc.elements_of_type(*self._CHECKED_TYPES):
            if element.element_id is not None and element.element_id in reachable:
                continue
            path = element.element_path()
            messages.append(
                _message(
                    rule_id=self.rule_id,
                    message=f"Element {path} is not reachable from the SpdxDocument.",
                    field_path=path,
                    remediation=(
                        "List this element under rootElement, or link it "
                        "into the document via a chain of Relationship "
                        "elements connecting it to the SpdxDocument."
                    ),
                    section_reference="Relationships",
                )
            )
        return messages

    @staticmethod
    def _reachable_ids(doc: Spdx3Document, spdx_doc: Spdx3Element) -> set[str]:
        """Collect the ids reachable from the SpdxDocument.

        Args:
            doc: The document adapter.
            spdx_doc: The SpdxDocument element the walk starts from.

        Returns:
            set[str]: Ids reached through rootElement, relationships
            (artifact relationships in either direction), and the
            rootElement of reachable collections. Relationships of other
            types, or pointing to an id that does not resolve or is
            duplicated, are not followed backwards.
        """
        reachable: set[str] = set()
        queue: list[str] = []

        def visit(element_id: str) -> None:
            if element_id not in reachable:
                reachable.add(element_id)
                queue.append(element_id)

        if spdx_doc.element_id is not None:
            visit(spdx_doc.element_id)
        for root in _as_str_list(spdx_doc.get("rootElement")):
            visit(doc.canonical_id(root))

        while queue:
            current = queue.pop()
            for rel in doc.relationships_from(current):
                for to_id in rel.to_ids:
                    visit(to_id)
            if (element := doc.element_by_id(current)) is None:
                continue
            # SPDX 3.0.1 has no reverse relationship types, so an artifact
            # edge into a reachable element connects its source too.
            for rel in doc.relationships_to(current):
                if (
                    rel.from_id is not None
                    and rel.relationship_type in _ARTIFACT_RELATIONSHIP_TYPES
                ):
                    visit(rel.from_id)
            # A reachable collection, such as an software_Sbom listed as the
            # document's rootElement, reaches its own root elements.
            if element.is_type(*COLLECTION_TYPES):
                for root in _as_str_list(element.get("rootElement")):
                    visit(doc.canonical_id(root))
        return reachable


class DependencyRelationshipsRule:
    """A multi-package document must relate its packages to each other.

    The matrix's structural mapping is clear -- a flat list of 2.3
    relationship entries becomes ``Relationship`` elements with
    ``relationshipType`` ``contains`` or ``dependsOn`` -- but enforcing
    it by default is new: 2.3 never enforced this, since
    ``RelationshipRequirementsConfig.required_relationships`` ships
    empty in ``create_default()``. A document with zero or one package
    has nothing to relate and passes; a document with two or more
    packages must have at least one ``contains`` or ``dependsOn``
    relationship whose ``from`` resolves to a package and whose ``to``
    includes a different package. Relationships with no target, dangling
    endpoints, or non-package endpoints do not count. This is reported
    once at the document level, not once per package.
    """

    rule_id = "spdx3_completeness.dependency_relationships"
    description = (
        "A document with two or more packages must have at least one "
        "contains or dependsOn Relationship from a package to a different "
        "package."
    )
    spdx_versions = _SPDX_3_0_1

    def evaluate(self, document: Any, context: RuleContext) -> list[ValidationMessage]:
        """Evaluate dependency-relationship completeness.

        Args:
            document: The raw SPDX 3.0.1 JSON-LD document.
            context: The rule context; caches the parsed document view.

        Returns:
            list[ValidationMessage]: A single document-level finding if
            two or more packages exist and no ``contains``/``dependsOn``
            relationship links one package to a different package;
            otherwise an empty list.
        """
        doc = _document_view(document, context)
        packages = doc.packages()
        if len(packages) < _MULTI_PACKAGE_THRESHOLD:
            return []
        if any(
            self._links_packages(doc, relationship)
            for relationship in doc.relationships()
        ):
            return []
        if (spdx_doc := doc.spdx_document()) is not None:
            path = spdx_doc.element_path()
        else:
            path = "@graph"
        return [
            _message(
                rule_id=self.rule_id,
                message=(
                    "Document declares multiple packages but has no contains "
                    "or dependsOn relationship from one package to another, "
                    "so it does not convey how the components relate to each "
                    "other."
                ),
                field_path=path,
                remediation=(
                    "Add a Relationship element with relationshipType "
                    "contains or dependsOn from one package to another."
                ),
                section_reference="Relationships",
            )
        ]

    @staticmethod
    def _links_packages(doc: Spdx3Document, relationship: Spdx3Relationship) -> bool:
        """Check whether a relationship links a package to a different package.

        Args:
            doc: The document adapter used to resolve endpoints.
            relationship: The relationship to inspect.

        Returns:
            bool: True if it is ``contains``/``dependsOn``, its ``from``
            resolves to a package, and some ``to`` resolves to a package
            with a different id.
        """
        if relationship.relationship_type not in _DEPENDENCY_RELATIONSHIP_TYPES:
            return False
        source = doc.element_by_id(relationship.from_id)
        if source is None or not source.is_type(*PACKAGE_TYPES):
            return False
        for to_id in relationship.to_ids:
            if to_id == relationship.from_id:
                continue
            target = doc.element_by_id(to_id)
            if target is not None and target.is_type(*PACKAGE_TYPES):
                return True
        return False
