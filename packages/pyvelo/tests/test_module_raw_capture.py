import copy
import json

import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.models.configuration import FirewallData
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.firewall import FirewallSegment
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleBase,
    ConfigurationModuleList,
    EdgeConfiguration,
    FirewallConfigurationModule,
    GenericConfigurationModule,
    QosConfigurationModule,
    new_edge_module,
)
from pyvelo.core import Owned
from pyvelo.core.field_kind import Edge
from pyvelo.testing import make_module_json

FW_RAW = {
    "segments": [
        {
            "segment": {"segmentId": 0, "name": "Global Segment"},
            "outbound": [],
            "futureKey": 1,
        }
    ],
    "syslog_forwarding": False,
    "futureTopLevel": [1, 2.5, None],
}


def test_capture_from_json_through_the_discriminated_union() -> None:
    rows = [
        make_module_json("firewall", FW_RAW),
        make_module_json("QOS", {"segments": []}, module_id=2),
    ]
    modules = ConfigurationModuleList[Edge].model_validate_json(json.dumps(rows)).root
    assert isinstance(modules[0], FirewallConfigurationModule)
    assert modules[0].raw_data == FW_RAW
    assert modules[0].raw_mode == "json"
    assert modules[0].raw_refs is MISSING
    assert modules[0].is_new is False
    assert isinstance(modules[1], QosConfigurationModule)


def test_capture_from_python_dicts_is_a_copy() -> None:
    row = make_module_json("firewall", copy.deepcopy(FW_RAW))
    cfg = EdgeConfiguration.model_validate(
        {"name": "Edge Specific Profile", "modules": [row]}
    )
    row["data"]["segments"].clear()
    assert cfg.firewall.raw_data == FW_RAW
    assert cfg.firewall.raw_mode == "python"


def test_keyword_construction_snapshots_its_own_dump() -> None:
    data = FirewallData[Edge](segments=[], firewall_enabled=Owned(True))
    mod = FirewallConfigurationModule[Edge].model_validate(
        {**make_module_json("firewall", {}), "data": data}
    )
    assert mod.raw_data == data.model_dump(mode="json", by_alias=True)
    data.firewall_enabled.set_local(False)
    assert isinstance(mod.raw_data, dict)
    assert mod.raw_data["firewall_enabled"] is True


def test_models_nested_in_plain_containers_are_dumped_to_json() -> None:
    segment = FirewallSegment[Edge](segment=SegmentMetadata(name="Global Segment"))
    dumped = segment.model_dump(mode="json", by_alias=True)
    mod = FirewallConfigurationModule[Edge].model_validate(
        make_module_json("firewall", {"segments": [segment]})
    )
    assert mod.raw_data == {"segments": [dumped]}
    assert type(mod.raw_data["segments"][0]) is dict  # pyright: ignore[reportIndexIssue]
    assert mod.data.segments[0].segment.name == "Global Segment"


def test_unserializable_input_still_reports_the_field_error() -> None:
    with pytest.raises(ValidationError) as exc:
        FirewallConfigurationModule[Edge].model_validate(
            make_module_json("firewall", {"segments": [object()]})
        )
    (error,) = exc.value.errors()
    assert error["type"] == "model_type"
    assert error["loc"] == ("data", "segments", 0)


def test_explicit_missing_refs_is_captured_as_missing() -> None:
    row = {**make_module_json("QOS", {"segments": []}), "refs": MISSING}
    mod = QosConfigurationModule[Edge].model_validate(row)
    assert mod.raw_refs is MISSING
    assert mod.raw_data == {"segments": []}


def test_round_trip_through_dict_of_a_module_keeps_raw_data() -> None:
    mod = QosConfigurationModule[Edge].model_validate(
        make_module_json("QOS", {"segments": []})
    )
    again = type(mod).model_validate(dict(mod))
    assert again.raw_data == {"segments": []}
    assert again.raw_refs is MISSING
    assert again.raw_mode == "python"


def test_existing_instance_keeps_its_snapshot() -> None:
    mod = FirewallConfigurationModule[Edge].model_validate(
        make_module_json("firewall", FW_RAW)
    )
    cfg = EdgeConfiguration(name="Edge Specific Profile", modules=[mod])
    assert cfg.modules is not MISSING
    assert cfg.modules[0] is mod
    assert copy.deepcopy(mod).raw_data == FW_RAW
    rebuilt = EdgeConfiguration.model_construct(**dict(cfg))
    assert rebuilt.firewall.raw_data == FW_RAW


def test_capture_tolerates_missing_and_untyped() -> None:
    row = make_module_json("firewall", {})
    del row["data"]
    bare = ConfigurationModuleBase.model_validate(row)
    assert bare.raw_data is MISSING
    assert bare.raw_refs is MISSING
    qos = QosConfigurationModule[Edge].model_validate(
        make_module_json("QOS", {"segments": []}, refs={})
    )
    assert qos.raw_refs == {}
    generic = GenericConfigurationModule.model_validate(
        make_module_json("analyticsSettings", {"anything": [1]})
    )
    assert generic.raw_data == {"anything": [1]}


def test_new_edge_module() -> None:
    mod = new_edge_module(ConfigurationModuleName.FIREWALL, configuration_id=10)
    assert isinstance(mod, FirewallConfigurationModule)
    assert (mod.is_new, mod.raw_data, mod.configuration_id) == (
        True,
        {"segments": []},
        10,
    )
    assert mod.data.segments == []
    assert new_edge_module(ConfigurationModuleName.QOS, 10).raw_data == {"segments": []}
    with pytest.raises(ValueError, match="device_settings"):
        new_edge_module(ConfigurationModuleName.DEVICE_SETTINGS, 10)
