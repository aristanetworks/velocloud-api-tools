"""How the configuration models dump what they read."""

import importlib
import pkgutil
from typing import get_args

import pyvelo.client.models.configuration as configuration_models
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.core import Owned, VcoModel
from pyvelo.core.base import list_item_type
from pyvelo.core.field_kind import Edge, Profile
from pyvelo.core.fields import get_key_spec


def _library_models() -> set[type[VcoModel]]:
    found: set[type[VcoModel]] = set()
    prefix = configuration_models.__name__ + "."
    for info in pkgutil.walk_packages(configuration_models.__path__, prefix):
        for value in vars(importlib.import_module(info.name)).values():
            if isinstance(value, type) and issubclass(value, VcoModel):
                found.add(value)
    return found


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


def test_a_keyed_list_of_several_kinds_of_item_is_dumped_by_each_items_kind() -> None:
    unions = {
        f"{model.__name__}.{name}": field_info.annotation
        for model in _library_models()
        for name, field_info in model.model_fields.items()
        if get_key_spec(field_info) is not None
        and (items := list_item_type(field_info)) is not None
        and len(items.variants) > 1
    }
    assert "DeviceSettingsData.routed_interfaces" in unions
    assert "LanSettings.interfaces" in unions
    assert [name for name, ann in unions.items() if not _serializes_as_any(ann)] == []
