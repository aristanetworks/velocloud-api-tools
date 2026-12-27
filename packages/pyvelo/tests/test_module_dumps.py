"""How the configuration models dump what they read."""

from typing import get_args

import pytest
from pyvelo.client.models.configuration.device_settings.lan import LanSettings
from pyvelo.client.models.configuration.device_settings.root import (
    DeviceSettingsData,
    ModelInterfaces,
    ModelLanInterfaces,
)
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.core import Owned, VcoModel
from pyvelo.core.base import field_models
from pyvelo.core.field_kind import Edge, Profile


def _serializes_as_any(annotation: object) -> bool:
    """Whether *annotation* holds a ``SerializeAsAny()`` at any depth."""
    # Typed as an alias of Annotated, SerializeAsAny is no class to isinstance.
    metadata: tuple[object, ...] = getattr(annotation, "__metadata__", ())
    return any(type(m).__name__ == "SerializeAsAny" for m in metadata) or any(
        _serializes_as_any(arg) for arg in get_args(annotation)
    )


def test_the_logging_flag_dumps_in_snake_case() -> None:
    for data in (
        FirewallData[Edge](firewall_logging_enabled=Owned(False)),
        FirewallData[Profile](firewall_logging_enabled=False),
    ):
        assert data.model_dump(by_alias=True)["firewall_logging_enabled"] is False
    segment = FirewallSegment[Edge].model_validate(
        {
            "segment": {"segmentId": 0, "name": "Global Segment"},
            "firewall_logging_enabled": True,
        }
    )
    dumped = segment.model_dump(by_alias=True, mode="json")
    assert dumped["firewall_logging_enabled"] is True


@pytest.mark.parametrize(
    ("model", "name"),
    [
        (LanSettings, "interfaces"),
        (ModelLanInterfaces, "interfaces"),
        (DeviceSettingsData, "routed_interfaces"),
        (ModelInterfaces, "routed_interfaces"),
    ],
)
def test_an_interface_is_dumped_by_its_own_kind(
    model: type[VcoModel], name: str
) -> None:
    field_info = model.model_fields[name]
    assert len(field_models(field_info)) > 1
    assert _serializes_as_any(field_info.annotation)
