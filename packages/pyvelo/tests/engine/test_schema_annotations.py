from typing import Annotated, Any, cast

import pytest
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
    FirewallData,
    QosData,
)
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.core import ByPresence, EdgeLocal, Layered, VcoModel, get_key_spec
from pyvelo.core.layers import Edge
from pyvelo.engine.annotations import (
    Default,
    Layering,
    LegacyContextDefault,
    LegacyEdgeLocal,
    LegacyNormalizer,
    LegacyOverrideFlag,
    Presence,
    Resolve,
    ServerOwned,
)
from pyvelo.engine.schema import (
    ROOTS,
    Keyed,
    List,
    Opaque,
    Scalar,
    SchemaError,
    Union,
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


def test_the_stateful_group_and_its_members() -> None:
    groups = {g.name: g for g in schema_of(FirewallData).groups}
    assert groups["stateful"].anchor == "stateful_firewall_settings"
    assert "stateful_firewall_enabled" in groups["stateful"].members


def test_authority_becomes_resolve() -> None:
    fields = schema_of(FirewallData).fields
    assert [f.attr for f in fields if f.annotation(Resolve)] == ["firewall_enabled"]


def test_a_qos_rule_id_is_server_owned() -> None:
    assert (
        schema_of(QosRule).field("rule_logical_id").annotation(ServerOwned)
        == ServerOwned()
    )


def test_an_old_world_class_has_legacy_markers_and_no_layering() -> None:
    fields = [
        f
        for cls in reachable_classes((DeviceSettingsData,))
        for f in schema_of(cls).fields
    ]
    assert any(f.annotation(LegacyOverrideFlag) for f in fields)
    assert not any(f.annotation(Layering) for f in fields)


def test_a_layered_class_has_no_legacy_markers() -> None:
    fields = [
        f
        for cls in reachable_classes((QosData, FirewallData))
        if issubclass(cls, Layered)
        for f in schema_of(cls).fields
    ]
    legacy = (
        LegacyOverrideFlag,
        LegacyEdgeLocal,
        LegacyContextDefault,
        LegacyNormalizer,
    )
    assert not any(f.annotation(kind) for f in fields for kind in legacy)


def test_every_marker_is_translated() -> None:
    for cls in reachable_classes(ROOTS):
        for name, fi in cls.model_fields.items():
            if get_key_spec(fi) is not None:
                assert isinstance(
                    cast("List", schema_of(cls).field(name).node).identity, Keyed
                )
            for reader, kind in MARKER_READERS:
                if reader(fi):
                    assert schema_of(cls).field(name).annotation(kind) is not None, (
                        cls,
                        name,
                        kind,
                    )


def test_a_context_default_that_cannot_be_built_is_absent() -> None:
    found = (
        schema_of(DeviceSettingsData)
        .field("radio_settings")
        .annotation(LegacyContextDefault)
    )
    assert found is not None
    assert found.profile_absent
    assert found.profile is None
    assert found.edge_absent


class _LegacyOnLayered(Layered[Edge]):
    value: Annotated[int, EdgeLocal()] = 0


class _LayeredOnPlain(VcoModel):
    value: Annotated[bool, ByPresence()] = False


class _UnknownCoreMarker(VcoModel):
    value: Annotated[int, type("Unknown", (), {"__module__": "pyvelo.core.fake"})()] = 0


class _AnyInAUnion(VcoModel):
    value: int | Any


def test_a_legacy_marker_on_a_layered_class_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_LegacyOnLayered\.value: EdgeLocal"):
        _ = schema_of(_LegacyOnLayered).fields


def test_a_layered_marker_on_a_plain_class_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_LayeredOnPlain\.value: ByPresence"):
        _ = schema_of(_LayeredOnPlain).fields


def test_an_unknown_core_marker_is_refused() -> None:
    with pytest.raises(SchemaError, match=r"_UnknownCoreMarker\.value: Unknown"):
        _ = schema_of(_UnknownCoreMarker).fields


def test_any_in_a_union_is_not_a_scalar() -> None:
    node = schema_of(_AnyInAUnion).field("value").node
    assert isinstance(node, Union)
    assert [type(v) for v in node.variants] == [Scalar, Opaque]
