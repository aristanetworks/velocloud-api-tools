from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.effective import effective
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.schema import schema_of

DS = schema_of(DeviceSettingsData)

NTP_EDGE: dict[str, Json] = {
    "override": True,
    "enabled": True,
    "servers": [{"server": "a"}],
}
NTP_PROFILE: dict[str, Json] = {"override": True, "enabled": False, "servers": []}
ZSCALER_EDGE: dict[str, Json] = {
    "override": True,
    "enabled": True,
    "cloud": "edge.example",
}
ZSCALER_PROFILE: dict[str, Json] = {
    "override": True,
    "enabled": False,
    "cloud": "profile",
}


def at(*wires: str) -> Path:
    return Path(tuple(FieldStep(w) for w in wires))


def _edge(**extra: Json) -> dict[str, Json]:
    return {"lan": {"networks": []}, "segments": [], **extra}


def test_an_edge_with_no_profile_is_its_own_effective_view() -> None:
    edge = _edge(ntp=NTP_EDGE, zscaler={"config": ZSCALER_EDGE})

    seen = effective(DS, edge, None, "edge840")

    assert seen.value == edge
    assert seen.origin(Path()) == "edge"
    assert seen.origin(at("ntp", "servers")) == "edge"
    assert seen.origin(at("zscaler", "config")) == "edge"


def test_a_presence_section_the_edge_lacks_runs_the_profiles() -> None:
    seen = effective(DS, _edge(), _edge(ntp=NTP_PROFILE), "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["ntp"] == NTP_PROFILE
    assert seen.origin(at("ntp")) == "profile"
    assert seen.origin(at("ntp", "enabled")) == "profile"


def test_a_presence_section_the_edge_holds_is_the_edges() -> None:
    profile = _edge(ntp={**NTP_PROFILE, "profileOnlyKey": 1})

    seen = effective(DS, _edge(ntp=NTP_EDGE), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["ntp"] == NTP_EDGE
    assert seen.origin(at("ntp", "enabled")) == "edge"


def test_a_selector_object_with_its_flag_true_is_the_edges() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "IP"}},
        zscaler={"config": ZSCALER_EDGE},
    )
    profile = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "MAC"}},
        zscaler={"config": ZSCALER_PROFILE},
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {
        "networks": [],
        "visibility": {"override": True, "mode": "IP"},
    }
    assert seen.value["zscaler"] == {"config": ZSCALER_EDGE}
    assert seen.origin(at("lan", "visibility")) == "edge"
    assert seen.origin(at("zscaler", "config", "cloud")) == "edge"


def test_a_selector_object_with_its_flag_false_runs_the_profiles() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": False, "mode": "IP"}},
        zscaler={"config": {**ZSCALER_EDGE, "override": False}},
    )
    profile = _edge(
        lan={"networks": [], "visibility": {"override": True, "mode": "MAC"}},
        zscaler={"config": ZSCALER_PROFILE},
    )

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {
        "networks": [],
        "visibility": {"override": True, "mode": "MAC"},
    }
    assert seen.value["zscaler"] == {"config": ZSCALER_PROFILE}
    assert seen.origin(at("lan", "visibility", "mode")) == "profile"
    assert seen.origin(at("lan", "networks")) == "edge"
    assert seen.origin(at("zscaler", "config")) == "profile"


def test_a_selector_flag_false_with_no_profile_section_runs_the_default() -> None:
    edge = _edge(zscaler={"config": {**ZSCALER_EDGE, "override": False}})

    seen = effective(DS, edge, _edge(zscaler={}), "edge840")

    assert isinstance(seen.value, dict)
    zscaler = seen.value["zscaler"]
    assert isinstance(zscaler, dict)
    assert zscaler["config"] == {
        "override": True,
        "enabled": False,
        "vendor": "zscaler",
        "cloud": "",
        "provider": {"ref": None, "logicalId": None},
        "location": {"name": None},
        "subLocations": [],
    }
    assert seen.origin(at("zscaler", "config")) == "default"


def test_a_selector_flag_false_with_no_profile_parent_runs_the_default() -> None:
    edge = _edge(
        lan={"networks": [], "visibility": {"override": False, "mode": "IP"}},
        zscaler={"config": {**ZSCALER_EDGE, "override": False}},
    )
    profile: dict[str, Json] = {"segments": []}

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["lan"] == {"networks": []}
    zscaler = seen.value["zscaler"]
    assert isinstance(zscaler, dict)
    config = zscaler["config"]
    assert isinstance(config, dict)
    assert config["override"] is True
    assert config["cloud"] == ""
    assert seen.origin(at("zscaler", "config")) == "default"
    assert seen.origin(at("lan", "networks")) == "edge"


def test_a_root_section_only_one_layer_holds_is_that_layers() -> None:
    edge = _edge(autoSimSwitchover={"enabled": True})
    profile = _edge(snmp={"port": 161}, ha={"enabled": False})

    seen = effective(DS, edge, profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["autoSimSwitchover"] == {"enabled": True}
    assert seen.value["snmp"] == {"port": 161}
    assert seen.value["ha"] == {"enabled": False}
    assert seen.origin(at("autoSimSwitchover")) == "edge"
    assert seen.origin(at("ha", "enabled")) == "profile"


def test_a_null_wireless_link_management_runs_the_profiles() -> None:
    profile = _edge(wirelessLinkManagement={"limitControlTrafficFrequency": True})

    seen = effective(DS, _edge(wirelessLinkManagement=None), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["wirelessLinkManagement"] == {
        "limitControlTrafficFrequency": True
    }
    assert seen.origin(at("wirelessLinkManagement")) == "profile"


def test_the_profile_is_seen_through_the_edges_model_block() -> None:
    profile = _edge(
        models={"edge840": {"routedInterfaces": [{"name": "GE3"}]}},
        routedInterfaces=[{"name": "GE9"}],
    )

    seen = effective(DS, _edge(), profile, "edge840")

    assert isinstance(seen.value, dict)
    assert seen.value["routedInterfaces"] == [{"name": "GE3"}]
    assert "models" not in seen.value
