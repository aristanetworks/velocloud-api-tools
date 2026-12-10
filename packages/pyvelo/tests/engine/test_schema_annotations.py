from typing import Annotated, Any, cast

import pytest
from pydantic import MISSING, Field
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    SegmentOspf,
)
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.models.configuration.qos.segment import CosMapping, QosSegment
from pyvelo.core import (
    Authority,
    Inheritable,
    Layered,
    VcoModel,
    get_key_spec,
)
from pyvelo.core import Default as DisplayDefault
from pyvelo.core.layers import Edge
from pyvelo.engine.annotations import (
    AlsoChanges,
    CopiedToEdge,
    Default,
    Equivalent,
    Flag,
    LayerFlag,
    Layering,
    Member,
    NoDefault,
    OwnOrder,
    Presence,
    Readded,
    Resolve,
    SegmentBinding,
    ServerOwned,
)
from pyvelo.engine.layers import is_marker
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    ROOTS,
    Keyed,
    List,
    Map,
    Opaque,
    Scalar,
    SchemaError,
    Union,
    check_also_changes,
    node_variants,
    schema_of,
)

from .schema_support import MARKER_READERS, reachable_classes


def test_an_inheritable_field_has_its_layering_and_display_default() -> None:
    field = schema_of(FirewallData).field("syslog_forwarding")
    layering = field.annotation(Layering)
    assert layering is not None
    assert layering.kind == "inheritable"
    assert layering.encoding == Presence(null_inherits=True)
    assert field.annotation(Default) is not None


def test_the_firewall_groups_have_their_anchors_and_members() -> None:
    groups = {g.name: (g.anchor, g.members) for g in schema_of(FirewallData).groups}
    assert groups == {
        "atp": ("atp_enabled", ("atp_enabled", "security_features")),
        "network_protection": (
            "network_protection_settings",
            ("network_protection_settings", "network_protection_settings_v6"),
        ),
        "stateful": (
            "stateful_firewall_settings",
            (
                "stateful_firewall_enabled",
                "stateful_firewall_settings",
                "stateful_firewall_settings_v6",
            ),
        ),
    }


def test_the_qos_layering_is_as_declared() -> None:
    assert schema_of(QosData).field("qoe").annotation(Layering) == _PRESENT
    cos = schema_of(QosSegment).field("cos_mapping").annotation(Layering)
    assert cos == Layering("inheritable", Presence())
    assert is_marker(schema_of(CosMapping).field("override"))


_PRESENT = Layering("inheritable", Presence(null_inherits=True))


class _NeedsA(VcoModel):
    a: int


def _a_needed() -> _NeedsA:
    return _NeedsA(a=1)


class _Optional(VcoModel):
    a: int = 0


def _layered(**fields: object) -> type[Layered[Edge]]:
    return cast(
        "type[Layered[Edge]]",
        type(
            "_Declared",
            (Layered[Edge],),
            {
                "__annotations__": dict(fields),
                **{name: Field(default=...) for name in fields},
            },
        ),
    )


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        (
            {
                "x": Annotated[
                    Inheritable[bool], _PRESENT, Member("g"), DisplayDefault(False)
                ]
            },
            r"group 'g' needs one anchor",
        ),
        (
            {
                "x": Annotated[
                    Inheritable[bool],
                    _PRESENT,
                    Member("g", anchor=True),
                    DisplayDefault(False),
                ],
                "y": Annotated[
                    Inheritable[bool],
                    _PRESENT,
                    Member("g", anchor=True),
                    DisplayDefault(False),
                ],
            },
            r"group 'g' needs one anchor",
        ),
        (
            {"x": Annotated[int, CopiedToEdge()]},
            r"_Declared\.x: CopiedToEdge on a field that is not profile_only",
        ),
        (
            {"x": Annotated[int, Member("g", anchor=True)]},
            r"_Declared\.x: Member on a field that is not inheritable",
        ),
        (
            {"x": Annotated[Inheritable[bool], DisplayDefault(False)]},
            r"_Declared\.x: an encoding is declared for an inheritable field",
        ),
        (
            {
                "x": Annotated[
                    Inheritable[bool], Layering("edge_only"), DisplayDefault(False)
                ]
            },
            r"_Declared\.x: Layering\('edge_only'\) on a field of kind 'inheritable'",
        ),
        (
            {"x": Annotated[int, Layering("structural", Presence())]},
            r"_Declared\.x: an encoding is declared for an inheritable field",
        ),
        (
            {
                "x": Annotated[
                    Inheritable[_NeedsA],
                    Layering("inheritable", Presence()),
                    NoDefault(),
                    DisplayDefault(factory=_a_needed),
                ]
            },
            r"_Declared\.x: an edge copy built from its Default declares no object",
        ),
        (
            {
                "x": Annotated[
                    Inheritable[_NeedsA],
                    Layering("inheritable", Presence()),
                    Default({"a": 1}, ("edge", "composed")),
                    DisplayDefault(factory=_a_needed),
                ]
            },
            r"_Declared\.x: an edge copy built from its Default declares no object",
        ),
        (
            {
                "x": Annotated[
                    Inheritable[_NeedsA],
                    Layering("inheritable", Flag("override")),
                    Default({"a": 1}, ("edge", "composed")),
                    DisplayDefault(factory=_a_needed),
                ]
            },
            r"_Declared\.x: an edge copy built from its Default declares no object",
        ),
        (
            {
                "x": Annotated[
                    Inheritable[_Optional | MISSING],
                    Layering("inheritable", Presence()),
                    DisplayDefault(MISSING),
                ]
            },
            r"_Declared\.x: an edge copy built from its Default declares no object",
        ),
    ],
)
def test_a_layering_declaration_that_is_wrong_is_refused(
    fields: dict[str, object], message: str
) -> None:
    with pytest.raises(SchemaError, match=message):
        _ = schema_of(_layered(**fields)).groups


def test_authority_becomes_resolve() -> None:
    fields = schema_of(FirewallData).fields
    assert [f.attr for f in fields if f.annotation(Resolve)] == ["firewall_enabled"]


def test_a_qos_rule_id_is_server_owned() -> None:
    assert (
        schema_of(QosRule).field("rule_logical_id").annotation(ServerOwned)
        == ServerOwned()
    )


def test_an_old_world_class_has_written_layering() -> None:
    fields = [
        f
        for cls in reachable_classes((DeviceSettingsData,))
        for f in schema_of(cls).fields
    ]
    layerings = {f.annotation(Layering) for f in fields} - {None}
    assert {found.kind for found in layerings if found is not None} == {
        "edge_only",
        "profile_only",
        "inheritable",
    }


def test_every_marker_is_translated() -> None:
    for cls in reachable_classes(ROOTS):
        for name, fi in cls.model_fields.items():
            if get_key_spec(fi) is not None:
                node = schema_of(cls).field(name).node
                lists = [arm for arm in node_variants(node) if isinstance(arm, List)]
                assert lists, (cls, name)
                assert all(isinstance(arm.identity, Keyed) for arm in lists), (
                    cls,
                    name,
                )
            for reader, kind in MARKER_READERS:
                if reader(fi):
                    assert schema_of(cls).field(name).annotation(kind) is not None, (
                        cls,
                        name,
                        kind,
                    )


class _LayeredOnPlain(VcoModel):
    value: Annotated[bool, Authority(lambda _: True)] = False


class _UnknownCoreMarker(VcoModel):
    value: Annotated[int, type("Unknown", (), {"__module__": "pyvelo.core.fake"})()] = 0


class _AnyInAUnion(VcoModel):
    value: int | Any


def test_a_layered_marker_on_a_plain_class_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_LayeredOnPlain\.value: Authority"):
        _ = schema_of(_LayeredOnPlain).fields


def test_an_unknown_core_marker_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_UnknownCoreMarker\.value: Unknown"):
        _ = schema_of(_UnknownCoreMarker).fields


def test_any_in_a_union_is_not_a_scalar() -> None:
    node = schema_of(_AnyInAUnion).field("value").node
    assert isinstance(node, Union)
    assert [type(v) for v in node.variants] == [Scalar, Opaque]


class _Passthrough(VcoModel):
    ids: Annotated[list[int], OwnOrder(), Readded(("edge",))] = Field(
        default_factory=list
    )
    name: Annotated[str, Equivalent("fold", lambda v: v)] = ""


class _OwnOrderOnAScalar(VcoModel):
    value: Annotated[int, OwnOrder()] = 0


def test_a_display_default_is_for_the_profile_and_composed_layers() -> None:
    default = schema_of(FirewallData).field("syslog_forwarding").annotation(Default)
    assert default is not None
    assert default.layers == ("profile", "composed")


def test_a_pydantic_default_is_for_every_layer() -> None:
    default = schema_of(QosRule).field("name").annotation(Default)
    assert default is None or default.layers is None


def test_ecmp_and_ospf_v6_are_readded() -> None:
    assert schema_of(DeviceSegment).field("ecmp").annotation(Readded) == Readded(
        ("profile",)
    )
    assert schema_of(SegmentOspf).field("v6_detail").annotation(Readded) == Readded()


def test_an_engine_annotation_on_a_field_follows_the_translated_ones() -> None:
    fields = schema_of(_Passthrough)
    assert fields.field("ids").annotations[-2:] == (OwnOrder(), Readded(("edge",)))
    assert fields.field("name").annotation(Equivalent) == Equivalent(
        "fold", lambda v: [v]
    )
    assert fields.field("ids").annotation(Default) == Default([])
    assert fields.field("ids").annotations.index(Default([])) < fields.field(
        "ids"
    ).annotations.index(OwnOrder())


def test_own_order_on_a_field_that_is_not_a_list_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_OwnOrderOnAScalar\.value: OwnOrder"):
        _ = schema_of(_OwnOrderOnAScalar).fields


def test_a_map_of_anything_is_a_map() -> None:
    nodes = [f.node for cls in reachable_classes(ROOTS) for f in schema_of(cls).fields]
    assert any(isinstance(n, Map) and isinstance(n.value, Opaque) for n in nodes)


def test_every_module_has_its_root() -> None:
    assert set(MODULE_ROOTS) == {
        "deviceSettings",
        "QOS",
        "firewall",
        "WAN",
        "controlPlane",
        "imageUpdate",
        "managementPlane",
    }
    assert all(cls in ROOTS for cls in MODULE_ROOTS.values())


@pytest.mark.parametrize("cls", [DeviceSettingsData, QosData, FirewallData])
def test_the_three_segment_lists_bind_the_segment(cls: type[VcoModel]) -> None:
    found = schema_of(cls).field("segments").annotation(SegmentBinding)
    assert found == SegmentBinding("enclosing_item")


def test_a_cycle_of_also_changes_is_refused_at_load() -> None:
    with pytest.raises(SchemaError, match="cycle"):
        check_also_changes(
            {
                DeviceSettingsData: AlsoChanges(("QOS",)),
                QosData: AlsoChanges(("deviceSettings",)),
            }
        )


class _Layered(VcoModel):
    size: Annotated[int, Default(1, ("edge", "composed")), Default(2, ("profile",))] = 0
    plain: Annotated[int, Default(5)] = 3
    dropped: Annotated[int, NoDefault()] = 4
    flagged: Annotated[bool, LayerFlag(shown=True)] = False


class _Overlapping(VcoModel):
    size: Annotated[
        int, Default(1, ("edge", "composed")), Default(2, ("profile", "composed"))
    ] = 0


class _Unscoped(VcoModel):
    size: Annotated[int, Default(1), Default(2, ("profile",))] = 0


class _DefaultBesideNoDefault(VcoModel):
    size: Annotated[int, Default(1), NoDefault()] = 0


class _DefaultOnAFlag(VcoModel):
    flag: Annotated[bool, LayerFlag(shown=True), Default(json=True)] = False


class _KeepAndInherits(VcoModel):
    flag: Annotated[bool, LayerFlag(shown=True, keep=("a",), inherits=("b",))] = False


def test_a_written_default_replaces_the_python_default() -> None:
    fields = schema_of(_Layered)
    assert [a for a in fields.field("plain").annotations if isinstance(a, Default)] == [
        Default(5)
    ]
    assert [a for a in fields.field("size").annotations if isinstance(a, Default)] == [
        Default(1, ("edge", "composed")),
        Default(2, ("profile",)),
    ]


def test_no_default_drops_the_python_default() -> None:
    field = schema_of(_Layered).field("dropped")
    assert field.annotation(NoDefault) == NoDefault()
    assert field.annotation(Default) is None


def test_a_layer_flag_takes_no_default() -> None:
    field = schema_of(_Layered).field("flagged")
    assert field.annotation(LayerFlag) == LayerFlag(shown=True)
    assert field.annotation(Default) is None


@pytest.mark.parametrize("cls", [_Overlapping, _Unscoped])
def test_overlapping_layer_defaults_are_refused(cls: type[VcoModel]) -> None:
    with pytest.raises(SchemaError, match=rf"{cls.__name__}\.size"):
        _ = schema_of(cls).fields


def test_a_default_beside_no_default_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_DefaultBesideNoDefault\.size"):
        _ = schema_of(_DefaultBesideNoDefault).fields


def test_a_default_on_a_layer_flag_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_DefaultOnAFlag\.flag"):
        _ = schema_of(_DefaultOnAFlag).fields


def test_a_layer_flag_keeps_or_inherits_not_both() -> None:
    with pytest.raises(SchemaError, match=r"_KeepAndInherits\.flag"):
        _ = schema_of(_KeepAndInherits).fields


class _Cleared(VcoModel):
    override: bool = False


class _FormItem(VcoModel):
    override: Annotated[
        bool, LayerFlag(shown=False, inherit_form=("dhcp.override",))
    ] = False
    dhcp: _Cleared = Field(default_factory=_Cleared)


class _FormList(VcoModel):
    items: list[_FormItem] = Field(default_factory=list)


class _FormField(VcoModel):
    item: _FormItem = Field(default_factory=_FormItem)


class _FormNamingNothing(VcoModel):
    override: Annotated[
        bool, LayerFlag(shown=False, inherit_form=("dhcp.missing",))
    ] = False
    dhcp: _Cleared = Field(default_factory=_Cleared)


class _FormNamingNoFlag(VcoModel):
    override: Annotated[bool, LayerFlag(shown=False, inherit_form=("dhcp",))] = False
    dhcp: _Cleared = Field(default_factory=_Cleared)


def test_an_inherit_form_on_a_list_item_naming_its_flags_loads() -> None:
    assert schema_of(_FormList).fields


@pytest.mark.parametrize(
    ("cls", "message"),
    [
        (_FormField, r"_FormField\.item: inherit_form on an object that is not a list"),
        (_FormNamingNothing, r"_FormNamingNothing\.override: inherit_form names"),
        (_FormNamingNoFlag, r"_FormNamingNoFlag\.override: inherit_form names"),
    ],
)
def test_an_inherit_form_that_is_wrong_is_refused(
    cls: type[VcoModel], message: str
) -> None:
    with pytest.raises(SchemaError, match=message):
        _ = schema_of(cls).fields


@pytest.mark.parametrize(
    "x",
    [
        Annotated[
            Inheritable[_Optional | MISSING],
            Layering("inheritable", Presence()),
            NoDefault(),
            DisplayDefault(MISSING),
        ],
        Annotated[
            Inheritable[_NeedsA],
            Layering("inheritable", Flag("override", profile_base=True)),
            DisplayDefault(factory=_a_needed),
        ],
    ],
    ids=["no-default", "profile-base"],
)
def test_an_inheritable_object_without_a_profile_default_is_declared_so(
    x: object,
) -> None:
    _ = schema_of(_layered(x=x)).groups
