"""Partial configuration documents with explicit presence and closed alternatives."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Network
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, ClassVar, Final, Literal, Self

from pydantic import (
    MISSING,
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from pyvelo.config.compiler.keys import DocumentKind, Kind, Symbol
from pyvelo.config.compiler.source import SourceDoc
from pyvelo.config.model.address_group import Domain
from pyvelo.config.model.common import Name, RuleName
from pyvelo.config.problems import DocumentError, Problem
from pyvelo.core.json import Json, whole

if TYPE_CHECKING:
    from pyvelo.config.yaml import YamlPath


def _alias(value: str) -> str:
    if value in {"items", "position", "exact", "include", "exclude", "ensure", "state"}:
        raise ValueError("reserved operation name")
    return value


type Alias = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]*$"), AfterValidator(_alias)
]
type _Label = Annotated[str, StringConstraints(min_length=1, pattern=r"\S")]
type Ensure = Literal["existing", "present", "absent"]
type Authority = Literal["partial", "complete"]
type _Map[K, V] = Annotated[Mapping[K, V], AfterValidator(MappingProxyType)]
type _Rows[T] = Annotated[tuple[T, ...], Field(strict=False)]


class _Input(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        hide_input_in_errors=True,
    )


class _Header(_Input):
    version: Annotated[Literal[2], BeforeValidator(whole)]
    key: Alias
    part: Alias = "main"


class Selector(_Input):
    """An exact name in the scope of its inventory kind."""

    name: _Label


class Target(_Input):
    """Connection selection and reference-only inventory."""

    connection: _Label
    enterprise: _Label
    inventory: _Map[Kind, _Map[Alias, Selector]] | MISSING = MISSING


class TargetPart(_Header):
    """The workspace and its selectors."""

    kind: Literal["Target"]
    spec: Target


@dataclass(frozen=True, slots=True)
class Complete:
    """The managed fields and construction requirements of one schema revision."""

    revision: int
    required: tuple[Symbol, ...]
    empty_sets: tuple[Symbol, ...]
    require_entries: bool


class _Resource(_Header):
    complete: ClassVar[Complete | None] = None
    ensure: Ensure | MISSING = MISSING
    authority: Authority | MISSING = MISSING

    @model_validator(mode="after")
    def _exclusive_removal(self) -> Self:
        if self.ensure == "absent" and (
            self.authority is not MISSING or "spec" in self.model_fields_set
        ):
            raise ValueError("retirement excludes field contributions and authority")
        return self


def _network(value: Json | IPv4Network) -> IPv4Network:
    if isinstance(value, IPv4Network):
        return value
    if not isinstance(value, str) or "/" not in value:
        raise ValueError("expected an IPv4 prefix")
    return IPv4Network(value)


type _Prefix = Annotated[IPv4Network, BeforeValidator(_network)]
type _Domain = Annotated[Domain, AfterValidator(str.lower)]


class ExactSet[T](_Input):
    """All members of an unordered collection."""

    exact: _Rows[T]


class PartialSet[T](_Input):
    """Independent positive and negative membership assertions."""

    include: _Rows[T] | MISSING = MISSING
    exclude: _Rows[T] | MISSING = MISSING

    @model_validator(mode="after")
    def _disjoint(self) -> Self:
        if (
            self.include is not MISSING
            and self.exclude is not MISSING
            and set(self.include).intersection(self.exclude)
        ):
            raise ValueError("a member cannot be both included and excluded")
        return self


type Entries[T] = ExactSet[T] | PartialSet[T]


class Group(_Input):
    """Independently authored name, network prefixes and domains."""

    name: Name | MISSING = MISSING
    addresses: Entries[_Prefix] | MISSING = MISSING
    domains: Entries[_Domain] | MISSING = MISSING


class GroupPart(_Resource):
    """A contribution to an IPv4 address group."""

    complete: ClassVar[Complete | None] = Complete(
        revision=2,
        required=("name",),
        empty_sets=("addresses", "domains"),
        require_entries=True,
    )
    kind: Literal["AddressGroup"]
    spec: Group = Field(default_factory=Group)


class _Clear(_Input):
    state: Literal["clear"]


class _Vlan(_Input):
    address: _Clear | MISSING = MISSING
    pool: _Clear | MISSING = MISSING


class _Edge(_Input):
    vlans: _Map[Alias, _Vlan] | MISSING = MISSING


class EdgePart(_Resource):
    """Explicit removal of local VLAN settings."""

    kind: Literal["Edge"]
    spec: _Edge = Field(default_factory=_Edge)


class _Destination(_Input):
    address_group: Alias


class _Match(_Input):
    family: Literal["ipv4"] | MISSING = MISSING
    destination: _Destination | MISSING = MISSING


class Rule(_Input):
    """Authored fields of an outbound rule."""

    name: RuleName | MISSING = MISSING
    match: _Match | MISSING = MISSING
    action: Literal["allow", "drop"] | MISSING = MISSING


class _KeyedRule(Rule):
    key: Alias


class Remove(_Input):
    """Exclusive removal of one keyed child."""

    ensure: Literal["absent"]


class Before(_Input):
    """Precede the named rule."""

    before: Alias


class After(_Input):
    """Follow the named rule."""

    after: Alias


type Position = Literal["first", "last"] | Before | After


class ExactRules(_Input):
    """The entire sequence, with partial fields on each retained rule."""

    exact: _Rows[_KeyedRule]

    @model_validator(mode="after")
    def _unique_keys(self) -> Self:
        if len({row.key for row in self.exact}) != len(self.exact):
            raise ValueError("repeated rule key")
        return self


class RuleEdits(_Input):
    """Rule membership, individual fields and independent position constraints."""

    items: _Map[Alias, Rule | Remove] | MISSING = MISSING
    position: _Map[Alias, Position] | MISSING = MISSING


class _Firewall(_Input):
    outbound: ExactRules | RuleEdits | MISSING = MISSING


class _Segment(_Input):
    firewall: _Firewall | MISSING = MISSING


class _Profile(_Input):
    segments: _Map[Alias, _Segment] | MISSING = MISSING


class ProfilePart(_Resource):
    """A profile's segment-local outbound policy."""

    kind: Literal["Profile"]
    spec: _Profile = Field(default_factory=_Profile)


type Resource = GroupPart | ProfilePart | EdgePart
type Header = TargetPart | Resource
_HEADERS: Final[Mapping[DocumentKind, type[Header]]] = {
    "Target": TargetPart,
    "Profile": ProfilePart,
    "Edge": EdgePart,
    "AddressGroup": GroupPart,
}


def complete_contract(kind: Kind, revision: int) -> Complete | None:
    """Find a declaration only when the entire managed surface is still covered."""
    if kind == "Segment":
        return None
    model = _HEADERS[kind]
    if not issubclass(model, _Resource):
        return None
    contract = model.complete
    if contract is None or revision != contract.revision:
        return None
    body = model.model_fields["spec"].annotation
    if not isinstance(body, type) or not issubclass(body, _Input):
        return None
    paths = {*contract.required, *contract.empty_sets}
    return contract if paths == set(body.model_fields) else None


@dataclass(frozen=True, slots=True)
class Part:
    """A validated contribution and the document that supplies its coordinates."""

    header: Header
    source: SourceDoc = field(repr=False)


def parse_part(doc: SourceDoc) -> Part:
    """Validate a contribution without inferring membership from defaults."""
    data = doc.data
    kind = data.get("kind")
    model = next((model for tag, model in _HEADERS.items() if tag == kind), None)
    if model is None:
        raise DocumentError(
            (Problem(doc.file, f"document {doc.document}", "unsupported kind"),)
        )
    try:
        return Part(model.model_validate(data), doc)
    except ValidationError as error:
        problems: list[Problem] = []
        for detail in error.errors(
            include_input=False, include_context=False, include_url=False
        ):
            path: YamlPath = ()
            for step in detail["loc"]:
                if (*path, step) in doc.positions:
                    path = (*path, step)
            origin = doc.origin(path)
            location = (
                f"document {doc.document}, line {origin.line}, column {origin.column}"
            )
            problems.append(Problem(doc.file, location, detail["type"]))
    raise DocumentError(tuple(problems))


def editor_schema(kind: DocumentKind) -> Json:
    """Generate the editor contract from the authoring model."""
    return _HEADERS[kind].model_json_schema()
