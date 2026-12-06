"""Tests for LAN data model annotations."""

import pytest
from pydantic import ValidationError
from pyvelo.client.models.configuration.device_settings.lan import (
    EdgeManagementTraffic,
    LanInterfaceBase,
    LanNetwork,
    LanWiredInterface,
)


def test_override_none_coerced_to_false() -> None:
    n = LanNetwork.model_validate({"name": "test", "vlanId": 1, "override": None})
    assert n.override is False


def test_a_stored_port_mode_falls_back_and_is_audited() -> None:
    audit: list[dict[str, object]] = []
    port = LanWiredInterface.model_validate(
        {"name": "GE1", "portMode": "unknown", "override": None},
        context={"audit": audit, "patch": True},
    )
    assert (port.port_mode, port.override) == ("access", False)
    assert [(e["field"], e["bad_value"], e["action"]) for e in audit] == [
        ("port_mode", "unknown", "set_to_default")
    ]


@pytest.mark.parametrize("cls", [LanInterfaceBase, EdgeManagementTraffic])
def test_a_stored_null_override_is_rejected_where_the_wire_requires_a_bool(
    cls: type[LanInterfaceBase | EdgeManagementTraffic],
) -> None:
    with pytest.raises(ValidationError) as refusal:
        cls.model_validate({"override": None})
    assert [
        (e["loc"], e["type"])
        for e in refusal.value.errors()
        if e["loc"] == ("override",)
    ] == [(("override",), "bool_type")]
