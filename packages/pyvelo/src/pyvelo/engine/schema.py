import dataclasses
import functools
import operator
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType, NoneType
from typing import (
    Annotated,
    Any,
    Literal,
    NamedTuple,
    NewType,
    TypeAliasType,
    TypeIs,
    cast,
    get_args,
    get_origin,
)

from pydantic import MISSING as MISSING  # noqa: PLC0414 (re-exported for the engine modules)
from pydantic import BaseModel as BaseModel  # noqa: PLC0414 (re-exported for the engine modules)
from pydantic import (
    Discriminator,
    RootModel,
    TypeAdapter,
    ValidationError,
)
from pydantic._internal._config import ConfigWrapper
from pydantic.alias_generators import to_camel
from pydantic.fields import FieldInfo
from pydantic_core import CoreSchema, PydanticUndefined, SchemaValidator

from pyvelo.client.enums.configuration import PYTHON_MODULE_NAMES
from pyvelo.client.models import enterprise
from pyvelo.client.models.configuration import (
    ControlPlaneData,
    DeviceSettingsData,
    FirewallData,
    ImageUpdateData,
    ManagementPlaneData,
    QosData,
    WanData,
)
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.device_settings import (
    DeviceSegment,
    EdgeToEdgeDetail,
    EdgeToEdgeHub,
    NetflowCollector,
    NetflowCollectorFilter,
    RoutedInterfaceAddressingV6,
    RoutedInterfaceDhcpServer,
    SegmentVpn,
)
from pyvelo.client.models.configuration.device_settings.lan import (
    LanSettings,
    LanWiredInterface,
)
from pyvelo.client.models.configuration.device_settings.root import ModelInterfaces
from pyvelo.client.models.configuration.device_settings.segment import (
    BgpNeighbor,
    NsdEdgeRoute,
    NsdVcgRoute,
    SegmentBgp,
    SegmentCss,
    SegmentEdgeDirect,
    SegmentNetflow,
)
from pyvelo.client.models.configuration.qos import QosRuleAction
from pyvelo.client.models.configuration.qos.rule import BackhaulEdge
from pyvelo.client.models.enterprise.rows import Creates, EnterpriseObjects
from pyvelo.core import (
    Layered,
    VcoModel,
    discriminator_of,
    field_kind,
    get_key_spec,
    is_value_type,
    kind_reader,
    list_kind,
    union_members,
    unwrap_annotated,
    wire_name,
)
from pyvelo.core import fields as markers
from pyvelo.core import layers as core_layers
from pyvelo.core.identity import AddressGroupIdentity as AddressGroupIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import BgpFilterIdentity as BgpFilterIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import HubIdentity as HubIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import HubService as HubService  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import IdpsIdentity as IdpsIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import LicenseIdentity as LicenseIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import LinkClassIdentity as LinkClassIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import (
    MaliciousIpFilteringIdentity as MaliciousIpFilteringIdentity,  # noqa: PLC0414 (re-exported for the engine modules)
)
from pyvelo.core.identity import NetworkServiceIdentity as NetworkServiceIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import ProfileIdentity as ProfileIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import (
    SecurityServiceGroupIdentity as SecurityServiceGroupIdentity,  # noqa: PLC0414 (re-exported for the engine modules)
)
from pyvelo.core.identity import SegmentIdentity as SegmentIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import ServiceGroupIdentity as ServiceGroupIdentity  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.core.identity import (
    UrlCategoryFilteringIdentity as UrlCategoryFilteringIdentity,  # noqa: PLC0414 (re-exported for the engine modules)
)
from pyvelo.core.identity import (
    UrlReputationFilteringIdentity as UrlReputationFilteringIdentity,  # noqa: PLC0414 (re-exported for the engine modules)
)
from pyvelo.core.layers import Composed, Edge, Profile, inner_adapter
from pyvelo.core.owned import Owned as Owned  # noqa: PLC0414 (re-exported for the engine modules)
from pyvelo.engine import checks
from pyvelo.engine.annotations import (
    OWNERS,
    AlsoChanges,
    Annotation,
    Check,
    CopiedToEdge,
    Default,
    DerivedFrom,
    FixedList,
    FixedOnceStored,
    Flag,
    HubRole,
    InheritedItems,
    Json,
    LayerFlag,
    Layering,
    Member,
    Names,
    NewItemId,
    NoDefault,
    OwnOrder,
    Presence,
    Provides,
    RefersTo,
    RefRow,
    Requires,
    Resolve,
    Secret,
    SegmentBinding,
    ServerOwned,
    SharedAcross,
    declared_default,
)
from pyvelo.engine.json import ABSENT, Value, is_dict
from pyvelo.engine.order import components


class SchemaError(TypeError):
    pass


@dataclass(frozen=True, slots=True)
class Keyed:
    key: tuple[str, ...]
    alt: str | None = None
    label: str | None = None
    fold_case: bool = False
    renames: bool = False
    lasting: bool = False
    alt_form: Literal["uuid"] | None = None
    optional: tuple[str, ...] = ()
    positional_fallback: bool = False


@dataclass(frozen=True, slots=True)
class Positional:
    declared: bool = True


@dataclass(frozen=True, slots=True)
class ByValue:
    pass


@dataclass(frozen=True, slots=True)
class Whole:
    pass


type Identity = Keyed | Positional | ByValue | Whole
type Node = Scalar | Opaque | List | Tuple | Map | Union | Object


@dataclass(frozen=True, kw_only=True)
class _Item:
    item_annotation: object | None = dataclasses.field(
        default=None, compare=False, repr=False
    )

    # Item annotations can differ even when their nodes have the same shape.
    # Cache on the individual node to keep those validators independent.
    @functools.cached_property
    def item_adapter(self) -> TypeAdapter[object]:
        return TypeAdapter[object](_node_type(cast("Node", self)))  # pyright: ignore[reportArgumentType] (a type built at run time)

    @functools.cached_property
    def item_validator(self) -> SchemaValidator:
        return SchemaValidator(
            cast("CoreSchema", _document_schema(self.item_adapter.core_schema)),
            _use_prebuilt=False,
        )


@dataclass(frozen=True, slots=True)
class Scalar(_Item):
    types: tuple[object, ...]


@dataclass(frozen=True, slots=True)
class Opaque(_Item):
    pass


@dataclass(frozen=True, slots=True)
class List(_Item):
    item: Node
    identity: Identity
    item_nullable: bool = False


@dataclass(frozen=True, slots=True)
class Tuple(_Item):
    items: tuple[Node, ...]


@dataclass(frozen=True, slots=True)
class Map(_Item):
    key: Scalar
    value: Node
    value_nullable: bool = False


@dataclass(frozen=True, slots=True)
class Tag:
    field: str | None
    read: Callable[[Json], int | None] = dataclasses.field(compare=False)


@dataclass(frozen=True, slots=True)
class Union(_Item):
    variants: tuple[Node, ...]
    tag: Tag | None


@dataclass(frozen=True, slots=True)
class Field:
    attr: str
    wire: str
    keys: tuple[str, ...]
    node: Node
    required: bool
    nullable: bool
    annotations: tuple[Annotation, ...]
    _found: dict[type, object] = dataclasses.field(
        default_factory=dict, init=False, repr=False, compare=False
    )

    def annotation[A](self, kind: type[A]) -> A | None:
        found = self._found
        if kind not in found:
            found[kind] = next(
                (a for a in self.annotations if isinstance(a, kind)), None
            )
        return cast("A | None", found[kind])

    def held_key(self, value: Mapping[str, object]) -> str | None:
        return next((k for k in (self.wire, *self.keys) if k in value), None)

    def held_value(self, value: Mapping[str, Json]) -> Value:
        key = self.held_key(value)
        return ABSENT if key is None else value[key]


@dataclass(frozen=True, slots=True)
class Group:
    name: str
    anchor: str
    members: tuple[str, ...]


@dataclass(frozen=True)
class Object(_Item):
    cls: type[BaseModel]

    @functools.cached_property
    def fields(self) -> tuple[Field, ...]:
        found = tuple(
            _read_field(self.cls, attr, fi)
            for attr, fi in self.cls.model_fields.items()
        )
        _check_inherit_forms(f"{self.cls.__module__}.{self.cls.__qualname__}", found)
        return found

    @functools.cached_property
    def groups(self) -> tuple[Group, ...]:
        members: dict[str, list[str]] = {}
        anchors: dict[str, list[str]] = {}
        for field in self.fields:
            for member in field.annotations:
                if isinstance(member, Member):
                    members.setdefault(member.group, []).append(field.attr)
                    if member.anchor:
                        anchors.setdefault(member.group, []).append(field.attr)
        where = f"{self.cls.__module__}.{self.cls.__qualname__}"
        for name in members:
            if len(anchors.get(name, ())) != 1:
                raise SchemaError(
                    f"{where}: the group {name!r} needs one anchor member"
                )
        return tuple(
            Group(name, anchors[name][0], tuple(members[name]))
            for name in sorted(members)
        )

    @functools.cached_property
    def _by_attr(self) -> dict[str, Field]:
        return {f.attr: f for f in self.fields}

    @functools.cached_property
    def by_wire_or_key(self) -> dict[str, Field]:
        found: dict[str, Field] = {}
        for field in self.fields:
            _ = found.setdefault(field.wire, field)
        for field in self.fields:
            for key in field.keys:
                _ = found.setdefault(key, field)
        return found

    def field(self, attr: str) -> Field:
        return self._by_attr[attr]

    def by_attr(self, attr: str) -> Field | None:
        return self._by_attr.get(attr)

    def by_key(self, key: str) -> Field | None:
        return self.by_wire_or_key.get(key)


def section_flag(field: Field) -> LayerFlag | None:
    layering = field.annotation(Layering)
    encoding = None if layering is None else layering.encoding
    if not isinstance(encoding, Flag) or not isinstance(field.node, Object):
        return None
    selector = field.node.by_key(encoding.flag)
    return None if selector is None else selector.annotation(LayerFlag)


def node_variants(node: Node) -> tuple[Node, ...]:
    return node.variants if isinstance(node, Union) else (node,)


def node_objects(node: Node) -> list[Object]:
    return [v for v in node_variants(node) if isinstance(v, Object)]


def _children(node: Node) -> tuple[Node, ...]:
    match node:
        case List():
            return (node.item,)
        case Map():
            return (node.value,)
        case Tuple():
            return node.items
        case Union():
            return node.variants
        case _:
            return ()


def any_below(node: Node, hit: Callable[[Node], bool]) -> bool:
    """Whether *hit* matches *node* or any node below it."""

    def visit(current: Node, active: frozenset[type[BaseModel]]) -> bool:
        if not isinstance(current, Object):
            return hit(current) or any(
                visit(child, active) for child in _children(current)
            )
        if current.cls in active:
            return False
        inner = active | {current.cls}
        return hit(current) or any(visit(field.node, inner) for field in current.fields)

    return visit(node, frozenset())


def _carries(found: Field, kinds: tuple[type, ...]) -> bool:
    return any(isinstance(a, kinds) for a in found.annotations)


def _below(node: Node, kinds: tuple[type, ...], seen: frozenset[type]) -> bool:
    if not isinstance(node, Object):
        return any(_below(n, kinds, seen) for n in _children(node))
    if node.cls in seen:
        return False
    inner = seen | {node.cls}
    return any(_carries(f, kinds) or _below(f.node, kinds, inner) for f in node.fields)


@functools.cache
def reaches(node: Node, kinds: tuple[type, ...]) -> bool:
    return _below(node, kinds, frozenset())


@functools.cache
def fields_reaching(node: Object, kinds: tuple[type, ...]) -> tuple[Field, ...]:
    return tuple(f for f in node.fields if _carries(f, kinds) or reaches(f.node, kinds))


def _has_required_items(node: Node) -> bool:
    return (
        isinstance(node, List)
        and isinstance(node.identity, Positional)
        and any(f.required for obj in node_objects(node.item) for f in obj.fields)
    )


@functools.cache
def required_items_below(node: Node) -> bool:
    """Whether a positional list of items with required fields is at or below *node*."""
    return any_below(node, _has_required_items)


@functools.cache
def schema_of(cls: type[BaseModel]) -> Object:
    origin = cls.__pydantic_generic_metadata__["origin"]
    return Object(cls) if origin is None else schema_of(origin)


_LIST_IDENTITIES: dict[str, Identity] = {
    "positional": Positional(),
    "undeclared": Positional(declared=False),
    "value": ByValue(),
    "untyped": Whole(),
}


class _Read(NamedTuple):
    node: Node
    nullable: bool
    missing: bool


def _read_field(cls: type[BaseModel], attr: str, fi: FieldInfo) -> Field:
    where = f"{cls.__module__}.{cls.__qualname__}.{attr}"
    if not _is_model(cls):
        raise SchemaError(f"{where}: not a VcoModel")
    read = _read(_with_field_discriminator(fi), where, _field_identity(fi))
    keys = dict.fromkeys(
        key
        for key in (
            attr,
            fi.serialization_alias,
            fi.validation_alias,
            to_camel(attr),
        )
        if isinstance(key, str) and key
    )
    return Field(
        attr=attr,
        wire=wire_name(cls, attr),
        keys=tuple(keys),
        node=read.node,
        required=fi.is_required() and not read.missing,
        nullable=read.nullable,
        annotations=_annotations(cls, attr, fi, where, read.node),
    )


_LAYERED_ONLY: tuple[type, ...] = (
    core_layers.Default,
    core_layers.Authority,
)
_SHARED: tuple[type, ...] = (
    markers.WireOmit,
    markers.Alias,
    markers.KeyField,
    markers.KeySpec,
    markers.Positional,
    markers.ServerOwned,
    markers.NewItemId,
    markers.Secret,
    markers.FixedList,
    markers.RefersTo,
    markers.Provides,
    markers.OwnsRef,
    markers.RefOnly,
    markers.HubRole,
    markers.Resolvable,
    markers.NameOf,
)


def _check_markers(where: str, found: tuple[object, ...], *, layered: bool) -> None:
    for marker in found:
        kind = marker if isinstance(marker, type) else type(marker)
        if not kind.__module__.startswith("pyvelo.core") or kind.__name__[0] == "_":
            continue
        if not layered and issubclass(kind, _LAYERED_ONLY):
            raise SchemaError(
                f"{where}: {kind.__qualname__} on a class that is not layered"
            )
        if not issubclass(kind, (*_LAYERED_ONLY, *_SHARED)):
            raise SchemaError(f"{where}: {kind.__qualname__} has no annotation")


def _dump(cls: type[VcoModel], attr: str, value: object) -> Json:
    adapter = inner_adapter(cls, attr)
    return cast(
        "Json", adapter.dump_python(value, mode="json", by_alias=True, warnings=False)
    )


ENGINE_DEFAULTS: Mapping[tuple[type[BaseModel], str], Json] = MappingProxyType(
    {
        # Edge: an absent allowConditionalBh reads as true
        (QosRuleAction, "allow_conditional_bh"): True,
    }
)


ENGINE_REF_ROWS: Mapping[tuple[type[BaseModel], str], RefRow] = MappingProxyType(
    {
        (QosRuleAction, "edge_to_data_center_route_action"): RefRow(
            "deviceSettings:vpn:dataCenter",
            row_only=False,
            identity=NetworkServiceIdentity,
            attribute="logical_id",
            row="logicalId",
            value="routeCfg.logicalId",
            scope="segment",
        ),
        (QosRuleAction, "edge_to_cloud_route_action"): RefRow(
            "deviceSettings:dataCenter",
            row_only=False,
            identity=NetworkServiceIdentity,
            attribute="logical_id",
            row="logicalId",
            value="routeCfg.logicalId",
            scope="segment",
            types=("cloudSecurityService", "cloudWebSecurityPolicy", "dataCenter"),
        ),
    }
)


ENGINE_OBJECT_REF_ROWS: Mapping[tuple[type[BaseModel], str], RefRow] = MappingProxyType(
    {
        (NetflowCollector, "logical_id"): RefRow(
            "deviceSettings:segment:netflowCollectors",
            row_only=False,
            identity=NetworkServiceIdentity,
            attribute="logical_id",
            row="logicalId",
            scope="segment",
        ),
        (NetflowCollectorFilter, "logical_id"): RefRow(
            "deviceSettings:segment:netflowFilters",
            row_only=False,
            identity=NetworkServiceIdentity,
            attribute="logical_id",
            row="logicalId",
            scope="segment",
        ),
    }
)


ENGINE_UNSENT_REF_ROWS: Mapping[tuple[type[BaseModel], str], RefRow] = MappingProxyType(
    {
        (RoutedInterfaceAddressingV6, "tag_logical_id"): RefRow(
            "deviceSettings:interface:prefixTag",
            row_only=False,
            identity=NetworkServiceIdentity,
            attribute="logical_id",
            row="logicalId",
        ),
    }
)


SEGMENT_MODULES: tuple[str, ...] = ("deviceSettings", "QOS", "firewall")

ENGINE_SEGMENT_LISTS: Mapping[tuple[type[BaseModel], str], tuple[Annotation, ...]] = (
    MappingProxyType(
        {
            (cls, "segments"): (
                SharedAcross(SEGMENT_MODULES),
                InheritedItems(),
                SegmentBinding("enclosing_item"),
            )
            for cls in (DeviceSettingsData, QosData, FirewallData)
        }
    )
)


COMPOSED_EDGE_CHECKS: tuple[Callable[[Json], checks.Broken], ...] = (
    checks.ha_on_switched_access_port,
    checks.segment_edge_needs_wan_overlay,
    checks.bfd_local_address_owned,
    checks.static_route_interface_needed,
)
COMPOSED_PROFILE_CHECKS: tuple[Callable[[Json, Json], checks.Broken], ...] = (
    checks.ospf_area_known,
    checks.edge_nat_needs_profile_nat,
)
COMPOSED_FIREWALL_CHECKS: tuple[Callable[[Json, Json], checks.Broken], ...] = (
    checks.one_to_one_nat_needs_wan_overlay,
)


ENGINE_CHECKS: Mapping[tuple[type[BaseModel], str], tuple[Check, ...]] = (
    MappingProxyType(
        {
            (DeviceSegment, "vpn"): tuple(
                Check(fn.__name__, fn)
                for fn in (
                    checks.hub_list_needs_flag,
                    checks.hub_repeated,
                    checks.bridge_needs_hub,
                    checks.hub_not_on_hub_list,
                    checks.hubs_need_vpn,
                )
            ),
            **{
                key: (Check(fn.__name__, fn, holder=True),)
                for key, fn in (
                    ((NsdEdgeRoute, "advertise"), checks.zero_route_not_advertised),
                    ((NsdVcgRoute, "advertise"), checks.zero_route_not_advertised),
                    ((LanWiredInterface, "vlan_ids"), checks.access_port_one_vlan),
                    ((SegmentCss, "enabled"), checks.css_enabled_needs_provider),
                    (
                        (RoutedInterfaceDhcpServer, "enabled"),
                        checks.dhcp_server_enabled_needs_pool,
                    ),
                    (
                        (DeviceSettingsData, "segments"),
                        checks.radius_needs_global_authentication,
                    ),
                    ((BgpNeighbor, "local_ip"), checks.multihop_with_local_ip),
                    (
                        (SegmentNetflow, "enabled"),
                        checks.netflow_enabled_needs_collector,
                    ),
                    (
                        (DeviceSegment, "hub_interconnect"),
                        checks.interconnect_needs_hub_and_no_dynamic,
                    ),
                    ((SegmentBgp, "filters"), checks.bgp_filter_family),
                )
            },
            (LanSettings, "management"): (
                Check(
                    checks.lan_management_needs_ipv4.__name__,
                    checks.lan_management_needs_ipv4,
                    layer="edge",
                    refused_if_stated=True,
                ),
            ),
            **{
                (QosRuleAction, wire): (
                    Check(
                        checks.backhaul_edges_on_cloud_action_only.__name__,
                        checks.backhaul_edges_on_cloud_action_only,
                    ),
                )
                for wire in (
                    "edge_to_edge_route_action",
                    "edge_to_data_center_route_action",
                )
            },
            (BgpNeighbor, "max_hop"): (
                Check("invalid_bgp_max_hop", checks.invalid_bgp_max_hop),
            ),
            (SegmentEdgeDirect, "enabled"): (
                Check(
                    checks.edge_direct_off_with_providers.__name__,
                    checks.edge_direct_off_with_providers,
                    holder=True,
                    layer="profile",
                ),
            ),
            (DeviceSegment, "edge_direct"): (
                Check(
                    checks.edge_direct_bgp_needs_segment_bgp.__name__,
                    checks.edge_direct_bgp_needs_segment_bgp,
                    holder=True,
                    layer="edge",
                ),
            ),
            (DeviceSettingsData, "models"): tuple(
                Check(fn.__name__, fn)
                for fn in (checks.models_block_known, checks.models_block_ports)
            ),
            **{
                (cls, "routed_interfaces"): tuple(
                    Check(fn.__name__, fn, holder=True)
                    for fn in (
                        checks.lag_members,
                        checks.port_in_one_list,
                        checks.subinterface_needs_segment,
                        checks.secondary_ip_follows_parent,
                    )
                )
                for cls in (DeviceSettingsData, ModelInterfaces)
            },
        }
    )
)


_HUB_EDGE_ON_SEGMENT = Requires(
    "edges[$item].profile -> device_settings.segments[$segment]"
)


def _listed_beside_hub(role: str) -> tuple[Requires, ...]:
    return (
        _HUB_EDGE_ON_SEGMENT,
        Requires(f"hub_roles[$item, $config, $segment, {role}]", blocks_delete=False),
        Requires("hub_lists[$item, $config, $segment, hub]", at_write=True),
    )


ENGINE_REQUIRES: Mapping[tuple[type[BaseModel], str], tuple[Requires, ...]] = (
    MappingProxyType(
        {
            (EdgeToEdgeHub, "vpn_hubs"): (
                _HUB_EDGE_ON_SEGMENT,
                Requires(
                    "hub_roles[$item, $config, $segment, hub]", blocks_delete=False
                ),
            ),
            (EdgeToEdgeDetail, "vpn_hubs"): _listed_beside_hub("bridge"),
            (SegmentVpn, "backhaul_edges"): _listed_beside_hub("backhaul"),
            (BackhaulEdge, "edge_logical_id"): (
                Requires("hub_roles[$value, $config, $segment, hub]"),
            ),
        }
    )
)

ENGINE_HUB_ROLES: Mapping[str, HubRole] = MappingProxyType(
    {
        "hub": HubRole("hub", disable_removes=("backhaul", "bridge")),
        "backhaul": HubRole("backhaul", enable_needs="hub"),
        "bridge": HubRole("bridge", enable_needs="hub"),
    }
)


ENGINE_FIXED_ONCE_STORED: Mapping[tuple[type[BaseModel], str], FixedOnceStored] = (
    MappingProxyType(
        {
            (SegmentMetadata, "name"): FixedOnceStored("segment"),
            (SegmentMetadata, "segment_id"): FixedOnceStored("segment"),
        }
    )
)


def _own_default(cls: type[VcoModel], attr: str, fi: FieldInfo) -> Default | None:
    if (cls, attr) in ENGINE_DEFAULTS:
        return Default(ENGINE_DEFAULTS[cls, attr])
    found = field_kind(fi)
    value: object
    if found.kind is core_layers.Kind.INHERITABLE:
        display = next(
            (m for m in found.metadata if isinstance(m, core_layers.Default)), None
        )
        if display is None:
            return None
        value = display.make()
    elif fi.default is not PydanticUndefined:
        value = fi.default
    elif fi.default_factory is not None and not fi.default_factory_takes_validated_data:
        value = cast("Callable[[], object]", fi.default_factory)()
    else:
        return None
    if value is MISSING:
        return None
    return Default(
        _dump(cls, attr, value),
        ("profile", "composed") if found.kind is core_layers.Kind.INHERITABLE else None,
    )


def _layering(
    where: str, kind: core_layers.Kind, found: tuple[object, ...]
) -> Layering:
    written = [m for m in found if isinstance(m, Layering)]
    if len(written) > 1:
        raise SchemaError(f"{where}: more than one Layering")
    layering = written[0] if written else Layering(kind.value)
    if layering.kind != kind.value:
        raise SchemaError(
            f"{where}: Layering({layering.kind!r}) on a field of kind {kind.value!r}"
        )
    if (layering.encoding is None) == (kind is core_layers.Kind.INHERITABLE):
        raise SchemaError(
            f"{where}: an encoding is declared for an inheritable field and only there"
        )
    flag = layering.encoding
    if isinstance(flag, Flag) and flag.presence_wins and flag.inherit_removes:
        raise SchemaError(
            f"{where}: a Flag declares both presence_wins (a present copy runs "
            "whatever its flag says) and inherit_removes (the flag selects); "
            "declare one"
        )
    return layering


def _layered_annotations(fi: FieldInfo, where: str) -> list[Annotation]:
    found = field_kind(fi)
    out: list[Annotation] = [_layering(where, found.kind, found.metadata)]
    members = [m for m in found.metadata if isinstance(m, Member)]
    if members and found.kind is not core_layers.Kind.INHERITABLE:
        raise SchemaError(f"{where}: Member on a field that is not inheritable")
    out.extend(members)
    out.extend(
        Resolve(m.rule.__qualname__, m.rule)
        for m in found.metadata
        if isinstance(m, core_layers.Authority)
    )
    return out


type _Reader = Callable[[FieldInfo], Annotation | None]


def _flag(test: Callable[[FieldInfo], bool], annotation: Annotation) -> _Reader:
    return lambda fi: annotation if test(fi) else None


def _marker[T](
    read: Callable[[FieldInfo], T | None], build: Callable[[T], Annotation]
) -> _Reader:
    def reader(fi: FieldInfo) -> Annotation | None:
        found = read(fi)
        return None if found is None else build(found)

    return reader


def _scope(*, per_segment: bool) -> str | None:
    return "segment" if per_segment else None


def _owned_row(owns: markers.OwnsRef[Any]) -> RefRow:
    return RefRow(
        owns.name,
        row_only=False,
        identity=owns.identity,
        attribute=owns.attribute,
        row=owns.row,
        value=owns.value,
        scope=_scope(per_segment=owns.per_segment),
        level=None if owns.level is None else owns.level.value,
    )


_MARKER_READERS: tuple[_Reader, ...] = (
    _flag(markers.is_server_owned, ServerOwned()),
    _flag(markers.is_new_item_id, NewItemId()),
    _flag(markers.is_secret, Secret()),
    _marker(markers.get_fixed_list, lambda m: FixedList(m.editable, m.derived_from)),
    _marker(
        markers.get_refers_to,
        lambda m: RefersTo(
            m.name, cast("tuple[Json, ...]", m.none), _scope(per_segment=m.per_segment)
        ),
    ),
    _marker(
        markers.get_provides,
        lambda m: Provides(m.name, m.key, _scope(per_segment=m.per_segment)),
    ),
    _marker(markers.get_owns_ref, _owned_row),
    _marker(
        markers.get_ref_only,
        lambda m: RefRow(m.default, row_only=True, match_item=m.match_item),
    ),
    _marker(markers.get_hub_role, lambda m: ENGINE_HUB_ROLES[m.role]),
    _marker(
        markers.get_resolvable,
        lambda m: Names(m.identity_type, m.attribute, m.exported_by_name),
    ),
    _marker(markers.get_name_of, lambda m: Names(m, None)),
)


def _read_markers(readers: tuple[_Reader, ...], fi: FieldInfo) -> list[Annotation]:
    return [found for read in readers if (found := read(fi)) is not None]


def _written_annotations(
    fi: FieldInfo, where: str, node: Node, *, layered: bool
) -> list[Annotation]:
    read_by_layering = (Layering, Member) if layered else ()
    out = [
        cast("Annotation", m)
        for m in field_kind(fi).metadata
        if isinstance(m, tuple(OWNERS)) and not isinstance(m, read_by_layering)
    ]
    if any(isinstance(m, OwnOrder) for m in out) and not isinstance(node, List):
        raise SchemaError(f"{where}: OwnOrder on a field that is not a list")
    _check_defaults(where, out)
    return out


def _check_derived(
    cls: type[BaseModel], where: str, found: tuple[Annotation, ...]
) -> None:
    for derived in (a for a in found if isinstance(a, DerivedFrom)):
        unknown = [attr for attr in derived.fields if attr not in cls.model_fields]
        if unknown or not derived.fields:
            raise SchemaError(f"{where}: DerivedFrom names no field of it: {unknown}")


def _inherit_form(field: Field) -> tuple[str, ...]:
    flag = field.annotation(LayerFlag)
    return () if flag is None or flag.inherit_form is None else flag.inherit_form


def _names_a_flag(fields: tuple[Field, ...], wires: list[str]) -> bool:
    head, *rest = wires
    field = next((f for f in fields if f.wire == head), None)
    if field is None:
        return False
    if not rest:
        node = field.node
        return isinstance(node, Scalar) and node.types == (bool,)
    return isinstance(field.node, Object) and _names_a_flag(field.node.fields, rest)


def _declares_form(cls: type[BaseModel]) -> bool:
    return any(
        isinstance(m, LayerFlag) and m.inherit_form is not None
        for fi in cls.model_fields.values()
        for m in fi.metadata
    )


def _check_inherit_forms(where: str, fields: tuple[Field, ...]) -> None:
    for field in fields:
        named = [
            d for d in _inherit_form(field) if not _names_a_flag(fields, d.split("."))
        ]
        if named:
            raise SchemaError(
                f"{where}.{field.attr}: inherit_form names no flag: {named}"
            )
        objects = (
            field.node.variants if isinstance(field.node, Union) else (field.node,)
        )
        if any(isinstance(obj, Object) and _declares_form(obj.cls) for obj in objects):
            raise SchemaError(
                f"{where}.{field.attr}: inherit_form on an object that is not a list"
                " item"
            )


def _check_copied(where: str, found: tuple[Annotation, ...]) -> None:
    copied = any(isinstance(a, CopiedToEdge) for a in found)
    if copied and Layering("profile_only") not in found:
        raise SchemaError(f"{where}: CopiedToEdge on a field that is not profile_only")


def _check_copies_default(where: str, found: tuple[Annotation, ...]) -> None:
    copies = any(
        isinstance(a, Layering)
        and isinstance(a.encoding, Presence)
        and a.encoding.copies_default
        for a in found
    )
    if copies and not is_dict(declared_default(found, "profile")):
        raise SchemaError(
            f"{where}: an edge copy built from its Default declares no object Default"
            " on the profile layer"
        )


def _overlap(a: Default, b: Default) -> bool:
    return a.layers is None or b.layers is None or bool(set(a.layers) & set(b.layers))


def _check_defaults(where: str, written: list[Annotation]) -> None:
    defaults = [m for m in written if isinstance(m, Default)]
    if defaults and any(isinstance(m, NoDefault) for m in written):
        raise SchemaError(f"{where}: Default beside NoDefault")
    flags = [m for m in written if isinstance(m, LayerFlag)]
    if defaults and flags:
        raise SchemaError(f"{where}: Default on a LayerFlag field")
    if any((f.keep or f.keep_by) and f.inherits for f in flags):
        raise SchemaError(f"{where}: LayerFlag with both keep and inherits")
    for n, first in enumerate(defaults):
        if any(_overlap(first, other) for other in defaults[n + 1 :]):
            raise SchemaError(f"{where}: Defaults for overlapping layers")


def _annotations(
    cls: type[BaseModel], attr: str, fi: FieldInfo, where: str, node: Node
) -> tuple[Annotation, ...]:
    if not _is_model(cls):
        raise SchemaError(f"{where}: not a VcoModel")
    layered = issubclass(cls, Layered)
    _check_markers(where, field_kind(fi).metadata, layered=layered)
    own = _own_default(cls, attr, fi)
    out: list[Annotation] = []
    if layered:
        out.extend(_layered_annotations(fi, where))
    written = _written_annotations(fi, where, node, layered=layered)
    if own is not None and not any(
        isinstance(m, Default | NoDefault | LayerFlag) for m in written
    ):
        out.append(own)
    if (cls, attr) in ENGINE_REF_ROWS:
        out.append(ENGINE_REF_ROWS[cls, attr])
    if (cls, attr) in ENGINE_OBJECT_REF_ROWS:
        out.append(ENGINE_OBJECT_REF_ROWS[cls, attr])
    if (cls, attr) in ENGINE_UNSENT_REF_ROWS:
        out.append(ENGINE_UNSENT_REF_ROWS[cls, attr])
    if (cls, attr) in ENGINE_FIXED_ONCE_STORED:
        out.append(ENGINE_FIXED_ONCE_STORED[cls, attr])
    out.extend(ENGINE_SEGMENT_LISTS.get((cls, attr), ()))
    out.extend(ENGINE_CHECKS.get((cls, attr), ()))
    out.extend(ENGINE_REQUIRES.get((cls, attr), ()))
    out.extend(_read_markers(_MARKER_READERS, fi))
    out.extend(written)
    if any(isinstance(m, LayerFlag) for m in written):
        out.append(NoDefault())
    _check_derived(cls, where, tuple(out))
    _check_copied(where, tuple(out))
    _check_copies_default(where, tuple(out))
    return tuple(out)


def _with_field_discriminator(fi: FieldInfo) -> object:
    tp = field_kind(fi).inner_type
    declared = (fi.discriminator, *fi.metadata)
    found = next((m for m in declared if isinstance(m, str | Discriminator)), None)
    if found is None or discriminator_of(tp) is not None:
        return tp
    return Annotated[
        tp, found if isinstance(found, Discriminator) else Discriminator(found)
    ]


def _field_identity(fi: FieldInfo) -> Identity | None:
    kind = list_kind(fi)
    if kind == "keyed":
        spec = get_key_spec(fi)
        return (
            None
            if spec is None
            else Keyed(
                spec.paths,
                spec.alt,
                spec.label,
                spec.fold_case,
                spec.renames,
                spec.lasting,
                spec.alt_form,
                spec.optional,
                markers.is_positional(fi),
            )
        )
    return _LIST_IDENTITIES.get(kind) if kind is not None else None


def _strip(tp: object, where: str) -> object:
    while True:
        inner = unwrap_annotated(tp)
        if isinstance(inner, NewType):
            inner = inner.__supertype__
        elif isinstance(inner, TypeAliasType):
            if inner.__type_params__:
                raise SchemaError(f"{where}: generic alias {inner!r}")
            inner = inner.__value__
        elif isinstance(get_origin(inner), TypeAliasType):
            raise SchemaError(f"{where}: generic alias {inner!r}")
        elif isinstance(inner, type) and issubclass(inner, RootModel):
            inner = inner.model_fields["root"].annotation
        if inner is tp:
            return tp
        tp = inner


def _is_union(tp: object) -> bool:
    return union_members(tp) != (tp,)


class _Split(NamedTuple):
    others: list[object]
    nullable: bool
    missing: bool


def _split(tp: object, where: str) -> _Split:
    others: list[object] = []
    nullable = missing = False
    for member in union_members(_strip(tp, where)):
        stripped = _strip(member, where)
        if stripped is NoneType:
            nullable = True
        elif stripped is MISSING:
            missing = True
        elif _is_union(stripped) and discriminator_of(member) is None:
            inner = _split(stripped, where)
            others.extend(inner.others)
            nullable = nullable or inner.nullable
            missing = missing or inner.missing
        else:
            others.append(member)
    return _Split(others, nullable, missing)


def _contains_model(tp: object) -> bool:
    if isinstance(tp, type):
        return issubclass(tp, BaseModel)
    if isinstance(tp, TypeAliasType):
        return _contains_model(tp.__value__)
    if isinstance(tp, NewType):
        return _contains_model(tp.__supertype__)
    if get_origin(tp) is Annotated:
        return _contains_model(get_args(tp)[0])
    return any(_contains_model(arg) for arg in get_args(tp))


def _read(tp: object, where: str, identity: Identity | None = None) -> _Read:
    found = _read_shape(tp, where, identity)
    # A model-free item can use its declared type intact, including named
    # aliases and each branch of a nullable or heterogeneous union. Object
    # items keep the engine's existing model/dict API.
    if not isinstance(found.node, Object | Opaque) and not _contains_model(tp):
        return found._replace(node=dataclasses.replace(found.node, item_annotation=tp))
    return found


def _read_shape(tp: object, where: str, identity: Identity | None) -> _Read:
    others, nullable, missing = _split(tp, where)
    if not others:
        if nullable:
            return _Read(Scalar(()), nullable=True, missing=missing)
        raise SchemaError(f"{where}: {tp!r} holds no value")
    if len(others) == 1:
        if _is_union(_strip(others[0], where)):
            inner = _read(others[0], where, identity)
            return _Read(
                inner.node, nullable or inner.nullable, missing or inner.missing
            )
        return _Read(_read_one(others[0], where, identity), nullable, missing)
    stripped = [_strip(other, where) for other in others]
    if all(_is_scalar(s) for s in stripped):
        return _Read(Scalar(tuple(stripped)), nullable, missing)
    keyed = identity if isinstance(identity, Keyed) else None
    variants = tuple(_read(other, where, keyed).node for other in others)
    return _Read(Union(variants, _tag_of(tp, variants)), nullable, missing)


def _is_model(tp: object) -> TypeIs[type[VcoModel]]:
    return isinstance(tp, type) and issubclass(tp, VcoModel)


def _is_scalar(tp: object) -> bool:
    if get_origin(tp) is Literal:
        return True
    return (
        isinstance(tp, type)
        and tp not in (object, list, dict, tuple, Any)
        and not issubclass(tp, BaseModel)
    )


def _is_opaque(tp: object) -> bool:
    return tp is Any or tp is object or tp is list or tp is dict or tp is tuple


def _read_one(tp: object, where: str, identity: Identity | None) -> Node:
    tp = _strip(tp, where)
    origin = get_origin(tp)
    args = get_args(tp)
    if _is_opaque(tp):
        return Opaque()
    if _is_model(tp):
        return schema_of(tp)
    if origin is list or (origin is tuple and len(args) == 2 and args[1] is Ellipsis):  # noqa: PLR2004
        return _read_list(args[0], where, identity)
    if origin is tuple:
        return _read_tuple(args, where)
    if origin is dict:
        return _read_map(args, where)
    if _is_scalar(tp):
        return Scalar((tp,))
    raise SchemaError(f"{where}: unhandled annotation {tp!r}")


def _read_list(item_type: object, where: str, identity: Identity | None) -> List:
    item = _read(item_type, where)
    if isinstance(item.node, Opaque):
        return List(item.node, Whole(), item.nullable)
    return List(item.node, identity or _nested_identity(item.node), item.nullable)


def _read_tuple(args: tuple[object, ...], where: str) -> Node:
    if not args:
        return Opaque()
    items: list[Node] = []
    for arg in args:
        item = _read(arg, where)
        if item.nullable:
            raise SchemaError(f"{where}: a nullable tuple item {arg!r}")
        items.append(item.node)
    return Tuple(tuple(items))


def _read_map(args: tuple[object, ...], where: str) -> Node:
    if not args:
        return Opaque()
    key_type, value_type = args
    key = _read(key_type, where).node
    if not isinstance(key, Scalar):
        raise SchemaError(f"{where}: a map key that is not a scalar {key_type!r}")
    value = _read(value_type, where)
    return Map(key, value.node, value.nullable)


def _nested_identity(item: Node) -> Identity:
    if isinstance(item, Object) or (
        isinstance(item, Union) and all(isinstance(v, Object) for v in item.variants)
    ):
        return Positional(declared=False)
    if isinstance(item, Scalar) and all(is_value_type(t) for t in item.types):
        return ByValue()
    return Whole()


def _tag_of(tp: object, variants: tuple[Node, ...]) -> Tag | None:
    models = tuple(
        v.cls for v in variants if isinstance(v, Object) and _is_model(v.cls)
    )
    reader = kind_reader(tp, models)
    if reader is None:
        return None
    index = {v.cls: n for n, v in enumerate(variants) if isinstance(v, Object)}
    discriminator = discriminator_of(tp)

    def read(value: Json) -> int | None:
        try:
            found = reader(value)
        except (AttributeError, KeyError, TypeError, ValueError):
            return None
        return None if found is None else index.get(found)

    return Tag(discriminator if isinstance(discriminator, str) else None, read)


def _enterprise_models() -> tuple[type[BaseModel], ...]:
    named = (getattr(enterprise, name) for name in enterprise.__all__)
    return tuple(obj for obj in named if _is_model(obj))


ROOTS: tuple[type[BaseModel], ...] = (
    DeviceSettingsData,
    QosData,
    FirewallData,
    WanData,
    ControlPlaneData,
    ImageUpdateData,
    ManagementPlaneData,
    *_enterprise_models(),
)

OBJECTS_ROOT: type[BaseModel] = EnterpriseObjects
CREATES_ROOT: type[BaseModel] = Creates


MODULE_ROOTS: Mapping[str, type[BaseModel]] = MappingProxyType(
    {
        "deviceSettings": DeviceSettingsData,
        "QOS": QosData,
        "firewall": FirewallData,
        "WAN": WanData,
        "controlPlane": ControlPlaneData,
        "imageUpdate": ImageUpdateData,
        "managementPlane": ManagementPlaneData,
    }
)

VCO_GENERATED: frozenset[str] = frozenset(
    {"controlPlane", "imageUpdate", "managementPlane"}
)

WRITTEN_ROOTS: Mapping[str, type[BaseModel]] = MappingProxyType(
    {m: cls for m, cls in MODULE_ROOTS.items() if m not in VCO_GENERATED}
)


ENGINE_ALSO_CHANGES: Mapping[type[BaseModel], AlsoChanges] = MappingProxyType(
    {DeviceSettingsData: AlsoChanges(("QOS", "firewall"))}
)


def check_also_changes(table: Mapping[type[BaseModel], AlsoChanges]) -> None:
    named = {cls: module for module, cls in MODULE_ROOTS.items()}
    edges: dict[str, tuple[str, ...]] = {}
    for cls, also in table.items():
        if cls not in named:
            raise SchemaError(f"AlsoChanges on {cls.__qualname__}, not a module root")
        unknown = [m for m in also.modules if m not in MODULE_ROOTS]
        if unknown:
            raise SchemaError(f"AlsoChanges names no module {unknown[0]!r}")
        edges[named[cls]] = also.modules
    joined = components(list(edges), lambda m: edges.get(m, ()))
    for module, also in edges.items():
        caught = [m for m in also if m == module or joined.get(m) == joined[module]]
        if caught:
            raise SchemaError(f"AlsoChanges cycle: {module} -> {caught[0]}")


check_also_changes(ENGINE_ALSO_CHANGES)


def also_changed_by(module: str) -> tuple[str, ...]:
    cls = MODULE_ROOTS.get(module)
    found = None if cls is None else ENGINE_ALSO_CHANGES.get(cls)
    return () if found is None else found.modules


def module_of(root: Object) -> str | None:
    return next(
        (name for name, cls in MODULE_ROOTS.items() if schema_of(cls).cls is root.cls),
        None,
    )


MODULE_NAMES: Mapping[str, str] = MappingProxyType(
    {
        python: vco.value
        for vco, python in PYTHON_MODULE_NAMES.items()
        if vco.value in MODULE_ROOTS
    }
)


_LAYER_CLASSES: Mapping[str | None, type] = MappingProxyType(
    {"edge": Edge, "profile": Profile, None: Composed}
)


def _parser(
    cls: type[BaseModel], layer: Literal["edge", "profile"] | None
) -> type[BaseModel]:
    if issubclass(cls, Layered):
        return cast("type[BaseModel]", cast("Any", cls)[_LAYER_CLASSES[layer]])
    return cls


def is_layered(cls: type[BaseModel]) -> bool:
    return issubclass(cls, Layered)


_CLASS_LAYERS: Mapping[type, Literal["edge", "profile", "composed"]] = MappingProxyType(
    {Edge: "edge", Profile: "profile", Composed: "composed"}
)


def class_layer(cls: type[BaseModel]) -> Literal["edge", "profile", "composed"] | None:
    """The layer a parametrized ``Layered`` class names; None when it names none."""
    args: tuple[object, ...] = cls.__pydantic_generic_metadata__["args"]
    return next(
        (_CLASS_LAYERS[a] for a in args if isinstance(a, type) and a in _CLASS_LAYERS),
        None,
    )


def _document_schema(part: Any) -> Any:
    """Copy a core schema, unwrapping stored-input conversions at any depth."""
    if isinstance(part, dict):
        if part.get("type") == "function-before" and part.get("metadata", {}).get(
            "pyvelo_stored_input"
        ):
            inner = _document_schema(part["schema"])
            # A named type alias can put its definition on the outer validator.
            return {**inner, "ref": part["ref"]} if "ref" in part else inner
        if isinstance(part.get("type"), str):
            # Defaults, metadata and literal values are application data. Walk
            # only child schemas, including the maps of model fields and union tags.
            return {
                key: _document_schema(value)
                if key.endswith("schema")
                or key in {"fields", "choices", "definitions", "steps"}
                else value
                for key, value in part.items()
            }
        return {k: _document_schema(v) for k, v in part.items()}
    if isinstance(part, list):
        return [_document_schema(item) for item in part]
    if isinstance(part, tuple):
        return tuple(_document_schema(item) for item in part)
    return part


@functools.cache
def _document_validator(
    cls: type[BaseModel], attr: str | None = None
) -> SchemaValidator:
    if attr is None:
        schema = cls.__pydantic_core_schema__
    else:
        schema = inner_adapter(cls, attr).core_schema
    # Nested model classes already have typed wire validators. Rebuild from
    # the document schema so their stored conversions cannot be reused.
    return SchemaValidator(
        cast("CoreSchema", _document_schema(schema)),
        ConfigWrapper(cls.model_config).core_config(None),
        _use_prebuilt=False,
    )


def check_value(
    root: Object, value: Json, layer: Literal["edge", "profile"] | None
) -> tuple[tuple[tuple[str | int, ...], str], ...]:
    try:
        _ = _document_validator(_parser(root.cls, layer)).validate_python(value)
    except ValidationError as error:
        return tuple((tuple(e["loc"]), e["type"]) for e in error.errors())
    return ()


type _Errors = tuple[tuple[tuple[str | int, ...], str], ...]


class FieldValueError(ValueError):
    errors: _Errors

    def __init__(self, errors: _Errors) -> None:
        super().__init__(errors)
        self.errors = errors


def _refusals(error: ValidationError) -> FieldValueError:
    return FieldValueError(tuple((tuple(e["loc"]), e["type"]) for e in error.errors()))


def _value_json(
    adapter: TypeAdapter[object],
    value: object,
    validator: SchemaValidator | None = None,
) -> Json:
    try:
        held = (validator or adapter).validate_python(value)
    except ValidationError as error:
        raise _refusals(error) from None
    return cast(
        "Json",
        adapter.dump_python(
            held, mode="json", by_alias=True, exclude_unset=True, warnings=False
        ),
    )


def read_field(owner: Object, field: Field, value: Json) -> object:
    try:
        return _document_validator(owner.cls, field.attr).validate_python(value)
    except ValidationError as error:
        raise _refusals(error) from None


def field_json(
    owner: Object,
    field: Field,
    value: object,
    layer: Literal["edge", "profile"] | None = None,
) -> Json:
    if value is None and field.nullable:
        return None
    cls = _parser(owner.cls, layer)
    return _value_json(
        inner_adapter(cls, field.attr), value, _document_validator(cls, field.attr)
    )


def read_item(node: Node, value: Json) -> object:
    try:
        held = node.item_validator.validate_python(value)
    except ValidationError as error:
        raise _refusals(error) from None
    return held.value if isinstance(held, Enum) else held


def _node_type(node: Node) -> object:  # noqa: PLR0911 (one result per node shape)
    if node.item_annotation is not None:
        return node.item_annotation
    match node:
        case Scalar(types=types):
            return functools.reduce(operator.or_, types)
        case Opaque() | Object():
            return Any
        case List(item=item):
            return list[_node_type(item)]  # pyright: ignore[reportGeneralTypeIssues] (a type built at run time)
        case Tuple(items=items):
            return tuple[tuple(_node_type(i) for i in items)]  # pyright: ignore[reportGeneralTypeIssues] (a type built at run time)
        case Map(key=key, value=value):
            return dict[_node_type(key), _node_type(value)]  # pyright: ignore[reportGeneralTypeIssues] (a type built at run time)
        case Union(variants=variants):
            return functools.reduce(operator.or_, (_node_type(v) for v in variants))


_OPAQUE_ITEM = Opaque()


def item_json(node: Node, value: object) -> Json:
    objects = node_objects(node)
    if isinstance(value, BaseModel):
        if not any(isinstance(value, o.cls) for o in objects):
            raise FieldValueError((((), "model_type"),))
        return _value_json(_OPAQUE_ITEM.item_adapter, value)
    if objects and len(objects) == len(node_variants(node)):
        raise FieldValueError((((), "model_type"),))
    return _value_json(node.item_adapter, value, node.item_validator)


def model_of(
    root: Object, value: Json, layer: Literal["edge", "profile"] | None
) -> BaseModel:
    return _parser(root.cls, layer).model_validate(value)
