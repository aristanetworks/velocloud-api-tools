from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from ipaddress import IPv6Address, IPv6Interface
from typing import Literal

from pyvelo.engine.json import ABSENT, Value
from pyvelo.engine.json import Json as Json  # noqa: PLC0414 (re-exported for the importers of annotations)

type LayerName = Literal["edge", "profile", "composed"]
type Role = Literal["hub", "bridge", "backhaul"]


@dataclass(frozen=True, slots=True)
class Default:
    json: Json
    layers: tuple[LayerName, ...] | None = None


def declared_default(annotations: Iterable[object], layer: LayerName | None) -> Value:
    """The Default *annotations* declare for *layer*, else their layer-free one."""
    found = tuple(a for a in annotations if isinstance(a, Default))
    for default in found:
        if default.layers is not None and layer in default.layers:
            return default.json
    for default in found:
        if default.layers is None:
            return default.json
    return ABSENT


@dataclass(frozen=True, slots=True)
class NoDefault:
    pass


@dataclass(frozen=True, slots=True)
class AbsentWhen:
    """Values that read as the field left out, on a field whose default is absent."""

    values: tuple[Json, ...]


@dataclass(frozen=True, slots=True)
class ResetOnRemove:
    json: Value = ABSENT
    replacement: str = "state a replacement or delete the item"


@dataclass(frozen=True, slots=True)
class Equivalent:
    name: str
    canon: Callable[[Json], Json] = field(compare=False)
    sent_as_stated: bool = False
    shown: Callable[[Json], Json] | None = field(default=None, compare=False)


def ipv6_text(value: Json) -> Json:
    """An IPv6 address or prefix in compressed lower-case form; else the value."""
    if not isinstance(value, str) or ":" not in value:
        return value
    try:
        if "/" in value:
            return IPv6Interface(value).with_prefixlen
        return str(IPv6Address(value))
    except ValueError:
        return value


IPV6_TEXT = Equivalent("ipv6", ipv6_text)
EMPTY_IS_ABSENT = AbsentWhen(("",))
EMPTY_IS_NULL = Equivalent(
    "empty_is_null", lambda v: None if v == "" else v, sent_as_stated=True
)


@dataclass(frozen=True, slots=True)
class Readded:
    layers: tuple[LayerName, ...] | None = None


@dataclass(frozen=True, slots=True)
class OwnOrder:
    pass


DEAD_FIELD = (
    "the Edge ignores this field, so a change to it would do nothing; leave it out"
)


@dataclass(frozen=True, slots=True)
class ServerOwned:
    pass


@dataclass(frozen=True, slots=True)
class Dead:
    pass


@dataclass(frozen=True, slots=True)
class DerivedFrom:
    fields: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FixedOnceStored:
    record: str
    selects_record: bool = True


@dataclass(frozen=True, slots=True)
class MostItems:
    count: int | None = None
    least: int = 0


@dataclass(frozen=True, slots=True)
class NewItemId:
    identity: bool = True


@dataclass(frozen=True, slots=True)
class Secret:
    pass


@dataclass(frozen=True, slots=True)
class PairedBy:
    paths: tuple[str, ...]
    renamed: str | None = None


@dataclass(frozen=True, slots=True)
class Generated:
    field: str
    values: tuple[Json, ...]
    absent: bool = False


@dataclass(frozen=True, slots=True)
class BelongsTo:
    list: str
    by: str


@dataclass(frozen=True, slots=True)
class AddedHolds:
    value: Json


type LayerKind = Literal[
    "structural", "inheritable", "edge_only", "profile_only", "additive", "unconverted"
]


@dataclass(frozen=True, slots=True)
class Presence:
    null_inherits: bool = False
    inherit_on_owned_omission: bool = False
    profile_base: bool = False
    """An edge copy of the section starts from the profile's value, not its Default."""


@dataclass(frozen=True, slots=True)
class Flag:
    flag: str
    inherit_as: Json | None = None
    absent_local: bool = False
    inherit_removes: bool = False
    profile_base: bool = False
    """An edge copy of the section starts from the profile's value, not its Default."""


@dataclass(frozen=True, slots=True)
class ProfileItemsReturn:
    """A profile item missing from the edge's list comes back at the next change."""

    moved_to: str | None = None


@dataclass(frozen=True, slots=True)
class ProfileRefreshes:
    """The VCO copies the profile item's value into its edge item at every change."""


@dataclass(frozen=True, slots=True)
class EmptyOmitted:
    """An edge list left empty is written absent, as the UI saves it."""


@dataclass(frozen=True, slots=True)
class KeepBy:
    """Paths an inheriting item keeps, chosen by its profile copy's value at *at*."""

    at: str
    clears: tuple[str, ...]
    kinds: tuple[tuple[Json, tuple[str, ...]], ...]
    within: str | None = None
    missing: Json = None


@dataclass(frozen=True, slots=True)
class LayerFlag:
    shown: bool
    keep: tuple[str, ...] = ()
    keep_by: tuple[KeepBy, ...] = ()
    inherits: tuple[str, ...] | None = None
    drop_without: str | None = None
    inherit_form: tuple[str, ...] | None = None
    derived_off_by: str | None = None


type Encoding = Presence | Flag


@dataclass(frozen=True, slots=True)
class Layering:
    kind: LayerKind
    encoding: Encoding | None = None

    @property
    def from_default(self) -> bool:
        """Whether an edge copy is built from the Default, never the profile."""
        return self.kind == "inheritable" and not (
            self.encoding is not None and self.encoding.profile_base
        )


def declared_layer_kind(marker: object) -> Literal["flag"] | LayerKind | None:
    """Read the layer declaration shared by the typed SDK and engine."""
    if isinstance(marker, LayerFlag):
        return "flag"
    return marker.kind if isinstance(marker, Layering) else None


@dataclass(frozen=True, slots=True)
class CopiedToEdge:
    """The UI copies this profile-only value into the edge on every edge save."""


@dataclass(frozen=True, slots=True)
class Member:
    group: str
    anchor: bool = False


@dataclass(frozen=True, slots=True)
class Resolve:
    name: str
    rule: Callable[[object], bool] = field(compare=False)


@dataclass(frozen=True, slots=True)
class FixedList:
    editable: tuple[str, ...]
    derived_from: str | None = None


@dataclass(frozen=True, slots=True)
class RefersTo:
    set: str
    none: tuple[Json, ...] = ()
    scope: str | None = None
    segment_at: str | None = None
    beside: str | None = None
    beside_none: tuple[Json, ...] = (-1,)
    beside_first: bool = False
    at: str | None = None
    if_loaded: bool = False
    refused_if_stated: bool = False
    per_segment: bool = False


@dataclass(frozen=True, slots=True)
class Provides:
    set: str
    key: str | None
    scope: str | None = None
    segment_at: str | None = None
    under: str | None = None
    none: tuple[Json, ...] = ()
    skip: Callable[[Json, Json, str | None], bool] | None = field(
        default=None, compare=False
    )


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    fn: Callable[[Json], tuple[tuple[str, Mapping[str, Json]], ...]] = field(
        compare=False
    )
    holder: bool = False
    layer: LayerName | None = None
    refused_if_stated: bool = False


@dataclass(frozen=True, slots=True)
class UsedOnlyWhen:
    field: str
    values: tuple[Json, ...] = ()
    unless: tuple[Json, ...] = ()
    required: bool = False
    above: int = 0
    section: bool = False


@dataclass(frozen=True, slots=True)
class OnlyOnGlobalSegment:
    pass


@dataclass(frozen=True, slots=True)
class Related:
    rule: Literal["at_most", "at_least_times", "differ", "member_of"]
    fields: tuple[str, ...]
    factor: int = 1
    none: tuple[Json, ...] = ()
    why: str | None = None


@dataclass(frozen=True, slots=True)
class Membership:
    """Each item's *members* names the rows of list *of* whose *by* holds its *key*."""

    members: str
    key: str
    of: str
    named_by: str
    by: str
    layer: LayerName = "edge"


@dataclass(frozen=True, slots=True)
class Unique:
    paths: tuple[str, ...]
    scope: Literal["configuration", "segment"]
    segment_at: str | None = None


@dataclass(frozen=True, slots=True)
class RefRow:
    name: str | None
    row_only: bool
    identity: type | None = None
    attribute: str | None = None
    row: str | None = None
    value: str | None = None
    scope: str | None = None
    level: str | None = None
    types: tuple[str, ...] | None = None
    match_item: bool = False


@dataclass(frozen=True, slots=True)
class HubRole:
    role: Role
    enable_needs: Role | None = None
    disable_removes: tuple[Role, ...] = ()


@dataclass(frozen=True, slots=True)
class SharedAcross:
    modules: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class InheritedItems:
    pass


@dataclass(frozen=True, slots=True)
class SegmentBinding:
    reader: Literal["enclosing_item"]


@dataclass(frozen=True, slots=True)
class Requires:
    template: str
    blocks_delete: bool = True
    at_write: bool = False


@dataclass(frozen=True, slots=True)
class AlsoChanges:
    modules: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Names:
    identity: type
    attribute: str | None
    exported_by_name: bool = False


type Annotation = (
    Default
    | NoDefault
    | AbsentWhen
    | ResetOnRemove
    | LayerFlag
    | Equivalent
    | Readded
    | OwnOrder
    | ServerOwned
    | Dead
    | DerivedFrom
    | FixedOnceStored
    | MostItems
    | NewItemId
    | Secret
    | PairedBy
    | Generated
    | BelongsTo
    | AddedHolds
    | ProfileItemsReturn
    | EmptyOmitted
    | ProfileRefreshes
    | Layering
    | CopiedToEdge
    | Member
    | Resolve
    | FixedList
    | RefersTo
    | Provides
    | Check
    | UsedOnlyWhen
    | OnlyOnGlobalSegment
    | Related
    | Membership
    | Unique
    | RefRow
    | HubRole
    | SharedAcross
    | InheritedItems
    | SegmentBinding
    | Requires
    | AlsoChanges
    | Names
)

OWNERS: Mapping[type, str] = {
    Default: "pyvelo.engine.normalize",
    NoDefault: "pyvelo.engine.normalize",
    AbsentWhen: "pyvelo.engine.normalize",
    ResetOnRemove: "pyvelo.engine.layers",
    LayerFlag: "pyvelo.engine.layers",
    ServerOwned: "pyvelo.engine.normalize",
    Dead: "pyvelo.engine.normalize",
    DerivedFrom: "pyvelo.engine.normalize",
    FixedOnceStored: "pyvelo.engine.normalize",
    MostItems: "pyvelo.engine.validate",
    NewItemId: "pyvelo.engine.normalize",
    Equivalent: "pyvelo.engine.normalize",
    Readded: "pyvelo.engine.normalize",
    OwnOrder: "pyvelo.engine.normalize",
    PairedBy: "pyvelo.engine.pairing",
    Generated: "pyvelo.engine.reading",
    BelongsTo: "pyvelo.engine.reading",
    AddedHolds: "pyvelo.engine.reading",
    ProfileItemsReturn: "pyvelo.engine.reading",
    EmptyOmitted: "pyvelo.engine.normalize",
    ProfileRefreshes: "pyvelo.engine.reading",
    Layering: "pyvelo.engine.layers",
    CopiedToEdge: "pyvelo.engine.layers",
    Member: "pyvelo.engine.layers",
    Resolve: "pyvelo.engine.layers",
    FixedList: "pyvelo.engine.validate",
    RefersTo: "pyvelo.engine.validate",
    Provides: "pyvelo.engine.validate",
    Check: "pyvelo.engine.validate",
    UsedOnlyWhen: "pyvelo.engine.validate",
    OnlyOnGlobalSegment: "pyvelo.engine.validate",
    Related: "pyvelo.engine.validate",
    Membership: "pyvelo.engine.validate",
    Unique: "pyvelo.engine.validate",
    RefRow: "pyvelo.engine.derive",
    HubRole: "pyvelo.engine.roles",
    SharedAcross: "pyvelo.engine.segments",
    InheritedItems: "pyvelo.engine.segments",
    SegmentBinding: "pyvelo.engine.requires",
    Requires: "pyvelo.engine.requires",
    AlsoChanges: "pyvelo.engine.requires",
    Names: "pyvelo.engine.names",
    Secret: "pyvelo.engine.secrets",
}
