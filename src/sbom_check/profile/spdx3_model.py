# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
# SPDX-License-Identifier: BSD-3-Clause

"""Typed adapter over raw SPDX 3.0.1 JSON-LD documents.

This module converts a raw SPDX 3.0.1 ``@graph`` document into a typed,
queryable element graph so that profile rules can be written against a
stable API instead of performing raw JSON-LD traversal. No validation
rules or :class:`~sbom_check.models.ValidationMessage` construction live
here; this is pure data access and must never raise on malformed input.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable

_SPDX_IRI_PREFIX = "https://spdx.org/rdf/3.0.1/terms/"
_SPDX_PREFIX = "spdx:"
# Prefix definitions of the SPDX 3.0.1 JSON-LD context, pinned from
# https://spdx.org/rdf/3.0.1/spdx-context.jsonld (SPDX 3.0.1). That context
# defines exactly one prefix; its other entries are terms naming SPDX
# classes, properties and vocabulary members, not element ids. Remote
# contexts are never fetched.
_SPDX_CONTEXT_PREFIXES: dict[str, str] = {"spdx": _SPDX_IRI_PREFIX}
# JSON-LD 1.1 section 4.2.2: a simple term definition is usable as a
# prefix when its IRI ends in one of these gen-delim characters.
_PREFIX_IRI_ENDINGS = (":", "/", "?", "#", "[", "]", "@")
_BLANK_NODE_PREFIX = "_"

# SPDX 3.0.1 class hierarchy (spdx-model.ttl rdfs:subClassOf), as short
# names. The adapter matches each class together with all of its
# subclasses, so rules that ask for a package, an agent or a relationship
# also see the specialised forms.
#: ``Agent`` and its subclasses. ``Tool`` is an ``Element``, not an ``Agent``.
AGENT_TYPES: tuple[str, ...] = ("Agent", "Organization", "Person", "SoftwareAgent")
#: ``software_Package`` and its subclasses.
PACKAGE_TYPES: tuple[str, ...] = (
    "software_Package",
    "ai_AIPackage",
    "dataset_DatasetPackage",
)
#: ``ElementCollection`` and its subclasses.
COLLECTION_TYPES: tuple[str, ...] = (
    "ElementCollection",
    "Bundle",
    "Bom",
    "SpdxDocument",
    "software_Sbom",
)
#: ``Relationship`` and its subclasses.
RELATIONSHIP_TYPES: tuple[str, ...] = (
    "Relationship",
    "LifecycleScopedRelationship",
    "security_VulnAssessmentRelationship",
    "security_CvssV2VulnAssessmentRelationship",
    "security_CvssV3VulnAssessmentRelationship",
    "security_CvssV4VulnAssessmentRelationship",
    "security_EpssVulnAssessmentRelationship",
    "security_ExploitCatalogVulnAssessmentRelationship",
    "security_SsvcVulnAssessmentRelationship",
    "security_VexVulnAssessmentRelationship",
    "security_VexAffectedVulnAssessmentRelationship",
    "security_VexFixedVulnAssessmentRelationship",
    "security_VexNotAffectedVulnAssessmentRelationship",
    "security_VexUnderInvestigationVulnAssessmentRelationship",
)
_MIN_NAMESPACED_PARTS = 2


def _normalize_type(raw_type: str) -> str:
    """Normalize a single SPDX type spelling to its short prefixed form.

    Args:
        raw_type: A type value as it appears in the raw document: a
            short prefixed form (``software_Package``), a full IRI
            (``https://spdx.org/rdf/3.0.1/terms/Software/Package``), or
            a ``spdx:``-prefixed form (``spdx:Software/Package``).

    Returns:
        str: The short prefixed form, e.g. ``software_Package`` or
        ``Agent``. Unrecognized spellings are returned unchanged.
    """
    value = raw_type
    if value.startswith(_SPDX_IRI_PREFIX):
        value = value[len(_SPDX_IRI_PREFIX) :]
    elif value.startswith(_SPDX_PREFIX):
        value = value[len(_SPDX_PREFIX) :]
    else:
        return value

    if not (parts := [part for part in value.split("/") if part]):
        return raw_type

    name = parts[-1]
    if len(parts) >= _MIN_NAMESPACED_PARTS:
        namespace = parts[-2]
        if namespace.lower() == "core":
            return name
        return f"{namespace.lower()}_{name}"
    return name


def _normalize_vocab_value(raw_value: Any) -> str | None:
    """Normalize an SPDX vocabulary value to its short enumeration name.

    Vocabulary-valued properties such as ``relationshipType`` and
    ``externalIdentifierType`` are IRI-valued in the SPDX 3.0.1 model, so
    a conforming document may spell ``describes`` as the short JSON-LD
    term, as a ``spdx:``-prefixed name, or as the fully expanded
    ``.../Core/RelationshipType/describes`` IRI. Rules compare against the
    short name, so every spelling is reduced to it here. Callers expand
    document-defined prefixes before calling this.

    Args:
        raw_value: The raw vocabulary value, expected to be a string; any
            other type yields None.

    Returns:
        str | None: The short enumeration name (e.g. ``describes``), or
        None when ``raw_value`` is not a string.
    """
    if not isinstance(raw_value, str):
        return None
    value = raw_value
    if value.startswith(_SPDX_IRI_PREFIX):
        value = value[len(_SPDX_IRI_PREFIX) :]
    elif value.startswith(_SPDX_PREFIX):
        value = value[len(_SPDX_PREFIX) :]
    else:
        return value

    if not (parts := [part for part in value.split("/") if part]):
        return raw_value
    return parts[-1]


def _is_prefix_iri(value: Any) -> bool:
    """Check whether a term definition's IRI makes the term usable as a prefix.

    Args:
        value: The IRI a simple term definition maps to.

    Returns:
        bool: True if ``value`` is a string ending in a gen-delim character.
    """
    return isinstance(value, str) and value.endswith(_PREFIX_IRI_ENDINGS)


def _expand_iri(value: str, prefixes: dict[str, str]) -> str:
    """Expand a compact IRI (``prefix:suffix``) against known prefixes.

    Args:
        value: The IRI as written in the document.
        prefixes: Prefix name to IRI mapping.

    Returns:
        str: The expanded IRI. Values that are not compact IRIs with a
        known prefix -- absolute IRIs (``https://...``), blank-node ids
        (``_:b0``), ``urn:`` values and plain strings -- are returned
        unchanged.
    """
    prefix, separator, suffix = value.partition(":")
    if not separator or prefix == _BLANK_NODE_PREFIX or suffix.startswith("//"):
        return value
    if (iri := prefixes.get(prefix)) is None:
        return value
    return iri + suffix


def _expand_vocab(raw_value: Any, prefixes: dict[str, str]) -> Any:
    """Expand a compact-IRI vocabulary value, passing non-strings through.

    Args:
        raw_value: The raw vocabulary value.
        prefixes: Prefix name to IRI mapping.

    Returns:
        Any: The expanded string, or ``raw_value`` unchanged if it is not
        a string.
    """
    if not isinstance(raw_value, str):
        return raw_value
    return _expand_iri(raw_value, prefixes)


def _context_prefixes(raw_context: Any) -> dict[str, str]:
    """Build the prefix map for a document from its ``@context``.

    Starts from the pinned SPDX 3.0.1 context prefixes and layers on the
    prefixes the document defines inline, in order, as JSON-LD does.
    Context references by URL are not fetched: the SPDX 3.0.1 context is
    already covered by the pinned map, and any other remote context is
    ignored.

    Inline prefixes only take effect when the adapter is used directly.
    ``sbom_check.detection`` rejects any ``@context`` that is not a single
    string before validation, so documents validated through
    :class:`~sbom_check.engine.SbomCheckEngine` only ever use the pinned
    SPDX 3.0.1 prefixes.

    Args:
        raw_context: The raw ``@context`` value: a URL string, an inline
            context dict, a list of those, or absent.

    Returns:
        dict[str, str]: Prefix name to IRI mapping.
    """
    prefixes = dict(_SPDX_CONTEXT_PREFIXES)
    contexts = raw_context if isinstance(raw_context, list) else [raw_context]
    for context in contexts:
        if not isinstance(context, dict):
            continue
        for term, definition in context.items():
            if (
                not isinstance(term, str)
                or term.startswith("@")
                or ":" in term
                or "/" in term
            ):
                continue
            if definition is None:
                prefixes.pop(term, None)
                continue
            iri: Any = definition
            if isinstance(definition, dict):
                if definition.get("@prefix") is not True:
                    continue
                iri = definition.get("@id")
            elif not _is_prefix_iri(definition):
                continue
            if isinstance(iri, str):
                prefixes[term] = _expand_iri(iri, prefixes)
    return prefixes


def _coerce_type_list(raw_value: Any) -> list[str]:
    """Coerce a raw ``type``/``@type`` value into a list of raw type strings.

    Args:
        raw_value: The raw value of a ``type`` or ``@type`` property,
            which may be a string, a list of strings, or absent/None.

    Returns:
        list[str]: Raw (un-normalized) type strings, empty if none found.
    """
    if raw_value is None:
        return []
    if isinstance(raw_value, str):
        return [raw_value]
    if isinstance(raw_value, list):
        return [item for item in raw_value if isinstance(item, str)]
    return []


def _as_id_list(raw_value: Any) -> list[str]:
    """Coerce a raw IRI-valued property into a list of IRI strings.

    Args:
        raw_value: A raw property value that may be a single IRI
            string, a list of IRI strings (with possible non-string
            noise), or absent/None.

    Returns:
        list[str]: The IRI strings found, in order, empty if none.
    """
    if raw_value is None:
        return []
    if isinstance(raw_value, str):
        return [raw_value]
    if isinstance(raw_value, list):
        return [item for item in raw_value if isinstance(item, str)]
    return []


@dataclass(frozen=True)
class Spdx3Element:
    """A single element parsed from an SPDX 3.0.1 ``@graph`` entry."""

    element_id: str | None
    element_type: str | None
    element_types: tuple[str, ...]
    raw: dict[str, Any]
    graph_index: int

    def get(self, prop: str, default: Any = None) -> Any:
        """Read a raw property from this element.

        Args:
            prop: The property name as it appears in the raw JSON-LD.
            default: The value to return when the property is absent.

        Returns:
            Any: The raw property value, or ``default`` if absent.
        """
        return self.raw.get(prop, default)

    def element_path(self) -> str:
        """Return a stable path for this element for use in messages.

        Args:
            None.

        Returns:
            str: The element id if present, otherwise ``@graph[<index>]``.
        """
        if self.element_id:
            return self.element_id
        return f"@graph[{self.graph_index}]"

    def is_type(self, *types: str) -> bool:
        """Check whether this element has any of the given normalized types.

        Args:
            *types: One or more normalized short type names to test for.

        Returns:
            bool: True if any of ``types`` is among this element's
            normalized ``element_types``.
        """
        return any(candidate in self.element_types for candidate in types)


@dataclass(frozen=True)
class Spdx3Relationship:
    """A typed view of a ``Relationship`` element."""

    from_id: str | None
    relationship_type: str | None
    to_ids: tuple[str, ...]
    element: Spdx3Element


@dataclass(frozen=True)
class Spdx3ExternalIdentifier:
    """A typed view of an ``ExternalIdentifier`` element or inline value."""

    identifier_type: str | None
    identifier: str | None
    raw: dict[str, Any]


@dataclass(frozen=True)
class _AgentResolution:
    """Internal result of resolving an agent-valued property."""

    agent: Spdx3Element | None
    reference_is_dangling: bool


def _element_id_of(raw: Any, prefixes: dict[str, str]) -> str | None:
    """Extract the expanded id (``spdxId`` or ``@id``) from a raw element dict.

    Args:
        raw: The candidate raw element, expected to be a dict.
        prefixes: Prefix map used to expand a compact IRI id.

    Returns:
        str | None: The expanded element id if present and a string,
        else None.
    """
    if not isinstance(raw, dict):
        return None
    for key in ("spdxId", "@id"):
        value = raw.get(key)
        if isinstance(value, str):
            return _expand_iri(value, prefixes)
    return None


def _element_types_of(raw: Any, prefixes: dict[str, str]) -> tuple[str, ...]:
    """Extract and normalize all types from a raw element dict.

    Args:
        raw: The candidate raw element, expected to be a dict.
        prefixes: Prefix map used to expand compact IRI types.

    Returns:
        tuple[str, ...]: Normalized type names, in document order.
    """
    if not isinstance(raw, dict):
        return ()
    raw_types = _coerce_type_list(raw.get("type")) or _coerce_type_list(
        raw.get("@type")
    )
    return tuple(_normalize_type(_expand_iri(t, prefixes)) for t in raw_types)


def _build_element(
    raw: Any, graph_index: int, prefixes: dict[str, str]
) -> Spdx3Element | None:
    """Build a :class:`Spdx3Element` from a raw ``@graph`` entry.

    Args:
        raw: The candidate raw entry from ``@graph``.
        graph_index: The entry's position in ``@graph``.
        prefixes: Prefix map used to expand the id and types.

    Returns:
        Spdx3Element | None: The built element, or None if ``raw`` is
        not a dict.
    """
    if not isinstance(raw, dict):
        return None
    types = _element_types_of(raw, prefixes)
    element_type = types[0] if types else None
    return Spdx3Element(
        element_id=_element_id_of(raw, prefixes),
        element_type=element_type,
        element_types=types,
        raw=raw,
        graph_index=graph_index,
    )


def _build_relationship(
    element: Spdx3Element, prefixes: dict[str, str]
) -> Spdx3Relationship:
    """Build a typed relationship view with expanded endpoints.

    Args:
        element: A ``Relationship`` element.
        prefixes: Prefix map used to expand ``from``, ``to`` and
            ``relationshipType``.

    Returns:
        Spdx3Relationship: The relationship, with ``from``/``to`` expanded
        to full IRIs and ``relationshipType`` reduced to its short name.
    """
    from_value = element.get("from")
    return Spdx3Relationship(
        from_id=(
            _expand_iri(from_value, prefixes) if isinstance(from_value, str) else None
        ),
        relationship_type=_normalize_vocab_value(
            _expand_vocab(element.get("relationshipType"), prefixes)
        ),
        to_ids=tuple(
            _expand_iri(to_id, prefixes) for to_id in _as_id_list(element.get("to"))
        ),
        element=element,
    )


def _index_relationships(
    relationships: tuple[Spdx3Relationship, ...],
    keys_of: Callable[[Spdx3Relationship], tuple[str, ...]],
) -> dict[str, tuple[Spdx3Relationship, ...]]:
    """Index relationships by the ids a key function picks from each.

    Args:
        relationships: The relationships to index, in document order.
        keys_of: Returns the ids to index one relationship under, such
            as its ``from`` id or its ``to`` ids.

    Returns:
        dict[str, tuple[Spdx3Relationship, ...]]: Each id mapped to the
        relationships listing it, in document order. A relationship is
        listed once per id even if ``keys_of`` repeats the id.
    """
    index: dict[str, list[Spdx3Relationship]] = {}
    for relationship in relationships:
        for key in dict.fromkeys(keys_of(relationship)):
            index.setdefault(key, []).append(relationship)
    return {key: tuple(value) for key, value in index.items()}


@dataclass(frozen=True)
class Spdx3Document:
    """A typed, queryable view over a parsed SPDX 3.0.1 JSON-LD document.

    Lookups by id and by relationship source and target are served from
    indexes built once per document. Rules are run per element, so linear
    scans here would make a whole validation run quadratic in graph size.

    Element ids and IRI references are expanded against the document's
    prefixes (see :meth:`canonical_id`) before they are indexed, looked
    up or compared, so ``spdx:Foo`` and its expanded IRI are the same id.
    """

    elements: tuple[Spdx3Element, ...] = field(default_factory=tuple)
    _by_id: dict[str, Spdx3Element] = field(
        default_factory=dict, repr=False, compare=False
    )
    _relationships: tuple[Spdx3Relationship, ...] = field(
        default_factory=tuple, repr=False, compare=False
    )
    _relationships_by_from: dict[str, tuple[Spdx3Relationship, ...]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _relationships_by_to: dict[str, tuple[Spdx3Relationship, ...]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _duplicates: dict[str, tuple[Spdx3Element, ...]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _prefixes: dict[str, str] = field(
        default_factory=lambda: dict(_SPDX_CONTEXT_PREFIXES),
        repr=False,
        compare=False,
    )

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> Spdx3Document:
        """Build a document adapter from a raw SPDX 3.0.1 JSON-LD dict.

        Args:
            document: The raw parsed JSON document, expected to have an
                ``@graph`` list. Malformed shapes degrade gracefully to
                an empty document rather than raising.

        Returns:
            Spdx3Document: The adapted document. Never raises.
        """
        graph = document.get("@graph") if isinstance(document, dict) else None
        if not isinstance(graph, list):
            return cls(elements=())
        prefixes = _context_prefixes(document.get("@context"))

        elements: list[Spdx3Element] = []
        for index, entry in enumerate(graph):
            if (built := _build_element(entry, index, prefixes)) is not None:
                elements.append(built)

        # An id defined more than once is ambiguous: picking either
        # definition would let a reference be satisfied by an element the
        # producer may not have meant. Such ids are recorded as duplicates
        # for the identifier rules to report and are left out of the index,
        # so no reference can resolve through them.
        by_id_all: dict[str, list[Spdx3Element]] = {}
        for element in elements:
            if element.element_id is not None:
                by_id_all.setdefault(element.element_id, []).append(element)
        by_id = {
            element_id: defs[0]
            for element_id, defs in by_id_all.items()
            if len(defs) == 1
        }
        duplicates = {
            element_id: tuple(defs)
            for element_id, defs in by_id_all.items()
            if len(defs) > 1
        }

        relationships = tuple(
            _build_relationship(element, prefixes)
            for element in elements
            if element.is_type(*RELATIONSHIP_TYPES)
        )

        return cls(
            elements=tuple(elements),
            _by_id=by_id,
            _relationships=relationships,
            _relationships_by_from=_index_relationships(
                relationships,
                lambda rel: () if rel.from_id is None else (rel.from_id,),
            ),
            _relationships_by_to=_index_relationships(
                relationships, lambda rel: rel.to_ids
            ),
            _duplicates=duplicates,
            _prefixes=prefixes,
        )

    def canonical_id(self, value: str) -> str:
        """Expand an id or IRI reference to the form used for lookups.

        Compact IRIs are expanded against the pinned SPDX 3.0.1 context
        prefixes and any prefixes the document's own inline ``@context``
        defines. Relative IRIs are not resolved against ``@base``.

        Args:
            value: An id or IRI reference as written in the document.

        Returns:
            str: The expanded IRI, or ``value`` unchanged if it is not a
            compact IRI with a known prefix.
        """
        return _expand_iri(value, self._prefixes)

    def types_of(self, raw: dict[str, Any]) -> tuple[str, ...]:
        """Normalize the types of an inline (non-``@graph``) node.

        Uses the same normalization as ``@graph`` elements, so an inline
        node typed with a full IRI or a ``spdx:``-prefixed name matches
        the short type names rules test for.

        Args:
            raw: The raw inline node.

        Returns:
            tuple[str, ...]: Normalized type names, in document order.
        """
        return _element_types_of(raw, self._prefixes)

    def duplicate_ids(self) -> dict[str, tuple[Spdx3Element, ...]]:
        """List ids defined by more than one ``@graph`` entry.

        Args:
            None.

        Returns:
            dict[str, tuple[Spdx3Element, ...]]: Each duplicated id mapped
            to every element defining it, in document order. Duplicated
            ids never resolve through :meth:`element_by_id`.
        """
        return dict(self._duplicates)

    def is_duplicate_id(self, element_id: str | None) -> bool:
        """Check whether an id or IRI reference names a duplicated id.

        Args:
            element_id: The id or reference to check, expanded as
                :meth:`element_by_id` does. None is never a duplicate.

        Returns:
            bool: True if more than one ``@graph`` entry defines the id,
            so a reference to it does not resolve although its
            definitions are present.
        """
        if not element_id:
            return False
        return self.canonical_id(element_id) in self._duplicates

    def elements_of_type(self, *types: str) -> list[Spdx3Element]:
        """List all elements matching any of the given normalized types.

        Args:
            *types: One or more normalized short type names.

        Returns:
            list[Spdx3Element]: Matching elements, in document order.
        """
        return [element for element in self.elements if element.is_type(*types)]

    def element_by_id(self, element_id: str | None) -> Spdx3Element | None:
        """Look up an element by its id.

        Args:
            element_id: The element id to look up. None always misses.

        Returns:
            Spdx3Element | None: The matching element, or None if not
            found, if ``element_id`` is None, or if the id is defined
            more than once (see :meth:`duplicate_ids`).
        """
        if not element_id:
            return None
        return self._by_id.get(self.canonical_id(element_id))

    def packages(self) -> list[Spdx3Element]:
        """List all package elements.

        Args:
            None.

        Returns:
            list[Spdx3Element]: All ``software_Package`` elements and
            elements of its subclasses (``ai_AIPackage``,
            ``dataset_DatasetPackage``), in document order.
        """
        return self.elements_of_type(*PACKAGE_TYPES)

    def files(self) -> list[Spdx3Element]:
        """List all ``software_File`` elements.

        Args:
            None.

        Returns:
            list[Spdx3Element]: All file elements, in document order.
        """
        return self.elements_of_type("software_File")

    def spdx_document(self) -> Spdx3Element | None:
        """Return the single ``SpdxDocument`` element, if present.

        Args:
            None.

        Returns:
            Spdx3Element | None: The first ``SpdxDocument`` element
            found, or None if there isn't one.
        """
        documents = self.elements_of_type("SpdxDocument")
        return documents[0] if documents else None

    def creation_info_for(self, element: Spdx3Element) -> Spdx3Element | None:
        """Resolve an element's ``creationInfo`` reference.

        Args:
            element: The element whose ``creationInfo`` property should
                be resolved.

        Returns:
            Spdx3Element | None: The referenced ``CreationInfo``
            element. If the raw value is a nested dict rather than a
            reference, it is wrapped and returned directly. None when
            absent, when the reference is dangling, or when the value
            does not have type ``CreationInfo``: another element that
            happens to carry ``created`` or ``specVersion`` fields must
            not stand in for creation metadata.
        """
        value = element.get("creationInfo")
        resolved: Spdx3Element | None = None
        if isinstance(value, dict):
            resolved = _build_element(value, element.graph_index, self._prefixes)
        elif isinstance(value, str):
            resolved = self.element_by_id(value)
        if resolved is None or not resolved.is_type("CreationInfo"):
            return None
        return resolved

    def creation_info_is_wrong_type(self, element: Spdx3Element) -> bool:
        """Check whether ``creationInfo`` names an element that is not CreationInfo.

        Args:
            element: The element whose ``creationInfo`` should be checked.

        Returns:
            bool: True if ``creationInfo`` is an inline dict, or a
            reference resolving to a present element, whose type is not
            ``CreationInfo``. False when absent, dangling, or correct.
        """
        value = element.get("creationInfo")
        target: Spdx3Element | None = None
        if isinstance(value, dict):
            target = _build_element(value, element.graph_index, self._prefixes)
        elif isinstance(value, str):
            target = self.element_by_id(value)
        return target is not None and not target.is_type("CreationInfo")

    def agents(self) -> list[Spdx3Element]:
        """List all agent-like elements.

        Args:
            None.

        Returns:
            list[Spdx3Element]: All ``Agent``, ``Organization``,
            ``Person``, and ``SoftwareAgent`` elements, in document order.
        """
        return self.elements_of_type(*AGENT_TYPES)

    def relationships(self) -> list[Spdx3Relationship]:
        """List all ``Relationship`` elements as typed views.

        Args:
            None.

        Returns:
            list[Spdx3Relationship]: All relationships, in document order.
        """
        return list(self._relationships)

    def relationships_from(
        self, from_id: str | None, relationship_type: str | None = None
    ) -> list[Spdx3Relationship]:
        """List relationships originating from a given element id.

        Args:
            from_id: The id of the element the relationship must
                originate from.
            relationship_type: If given, further filter to
                relationships with this exact ``relationshipType``.

        Returns:
            list[Spdx3Relationship]: Matching relationships, in
            document order. Empty when ``from_id`` is None.
        """
        if not from_id:
            return []
        matches = list(self._relationships_by_from.get(self.canonical_id(from_id), ()))
        if relationship_type is not None:
            matches = [
                rel for rel in matches if rel.relationship_type == relationship_type
            ]
        return matches

    def relationships_to(self, to_id: str | None) -> list[Spdx3Relationship]:
        """List relationships whose ``to`` includes a given element id.

        Args:
            to_id: The id of the element the relationship must point to.

        Returns:
            list[Spdx3Relationship]: Matching relationships, in document
            order, each listed once even if ``to`` repeats the id. Empty
            when ``to_id`` is None.
        """
        if not to_id:
            return []
        return list(self._relationships_by_to.get(self.canonical_id(to_id), ()))

    def has_relationship(self, from_id: str | None, relationship_type: str) -> bool:
        """Check whether a relationship of the given type exists from an element.

        Args:
            from_id: The id of the element the relationship must
                originate from.
            relationship_type: The exact ``relationshipType`` to look for.

        Returns:
            bool: True if at least one such relationship exists.
        """
        return bool(self.relationships_from(from_id, relationship_type))

    def external_identifiers(
        self, element: Spdx3Element
    ) -> list[Spdx3ExternalIdentifier]:
        """Resolve an element's ``externalIdentifier`` property.

        Args:
            element: The element whose external identifiers should be
                resolved.

        Returns:
            list[Spdx3ExternalIdentifier]: The resolved external
            identifiers. Handles a single inline dict, a list of inline
            dicts, and a list of IRI strings referencing top-level
            ``ExternalIdentifier`` elements (any mix thereof).
        """
        if (raw_value := element.get("externalIdentifier")) is None:
            return []
        items: list[Any] = raw_value if isinstance(raw_value, list) else [raw_value]

        result: list[Spdx3ExternalIdentifier] = []
        for item in items:
            if isinstance(item, dict):
                result.append(self._external_identifier_from_dict(item))
            elif (
                isinstance(item, str)
                and (resolved := self.element_by_id(item)) is not None
            ):
                result.append(self._external_identifier_from_dict(resolved.raw))
        return result

    def _external_identifier_from_dict(
        self, raw: dict[str, Any]
    ) -> Spdx3ExternalIdentifier:
        """Build an external identifier view from an inline dict.

        Args:
            raw: The raw ``ExternalIdentifier`` dict.

        Returns:
            Spdx3ExternalIdentifier: The typed view of ``raw``, with
            ``externalIdentifierType`` reduced to its short enumeration
            name (``cpe23``) whichever IRI spelling the document used.
        """
        identifier_value = raw.get("identifier")
        return Spdx3ExternalIdentifier(
            identifier_type=_normalize_vocab_value(
                _expand_vocab(raw.get("externalIdentifierType"), self._prefixes)
            ),
            identifier=(
                identifier_value if isinstance(identifier_value, str) else None
            ),
            raw=raw,
        )

    def _resolve_agent_reference(
        self, element: Spdx3Element, prop: str
    ) -> _AgentResolution:
        """Resolve an agent-valued property, distinguishing absent from dangling.

        Args:
            element: The element carrying the agent-valued property.
            prop: The property name (e.g. ``suppliedBy``, ``originatedBy``).

        Returns:
            _AgentResolution: The resolved agent (if any) and whether a
            stated reference names no element in the document. A
            reference to an id defined more than once is not dangling
            (see :meth:`is_duplicate_id`).
        """
        value = element.get(prop)
        if isinstance(value, dict):
            built = _build_element(value, element.graph_index, self._prefixes)
            return _AgentResolution(agent=built, reference_is_dangling=False)
        if isinstance(value, str):
            if (resolved := self.element_by_id(value)) is None:
                return _AgentResolution(
                    agent=None, reference_is_dangling=not self.is_duplicate_id(value)
                )
            return _AgentResolution(agent=resolved, reference_is_dangling=False)
        return _AgentResolution(agent=None, reference_is_dangling=False)

    def resolve_agent(self, element: Spdx3Element, prop: str) -> Spdx3Element | None:
        """Resolve an agent-valued property to its Agent element.

        Args:
            element: The element carrying the agent-valued property
                (e.g. ``suppliedBy``, ``originatedBy``).
            prop: The property name to resolve.

        Returns:
            Spdx3Element | None: The resolved agent element. None both
            when the property is absent and when it is stated but
            unresolvable; use :meth:`reference_is_dangling` and
            :meth:`is_duplicate_id` to tell those cases apart.
        """
        return self._resolve_agent_reference(element, prop).agent

    def reference_is_dangling(self, element: Spdx3Element, prop: str) -> bool:
        """Check whether an agent-valued property is stated but unresolvable.

        Args:
            element: The element carrying the agent-valued property.
            prop: The property name to check.

        Returns:
            bool: True if ``prop`` holds an IRI reference that does not
            resolve to any present element. False when the property is
            absent entirely, resolves successfully, or names an id
            defined more than once (see :meth:`is_duplicate_id`).
        """
        return self._resolve_agent_reference(element, prop).reference_is_dangling
