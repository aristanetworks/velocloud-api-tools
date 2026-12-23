import json
from typing import Any, Final

from manage_segment_helpers import GLOBAL, descriptor
from manage_testing import make_module_json
from pyvelo.client.schemas.configuration import EnterpriseConfigurationProfile
from ui_bases import PROFILE_FILE, EdgeFamily, ui_module, ui_segment_entry

FAMILIES: Final[tuple[EdgeFamily, ...]] = ("edge6X0", "virtual", "edge7105g")
VOICE: Final = (4, "Voice", "44444444-4444-4444-8444-444444444444", 504)


def _profile() -> dict[str, Any]:
    return json.loads(PROFILE_FILE.read_text())


def test_loaders_return_independent_copies() -> None:
    module = ui_module("deviceSettings")
    module["segments"].clear()
    assert ui_module("deviceSettings")["segments"]
    entry = ui_segment_entry("QOS", descriptor(GLOBAL))
    entry["segment"]["name"] = "changed"
    changed = ui_segment_entry("QOS", descriptor(GLOBAL))
    assert changed["segment"]["name"] != "changed"


def test_profile_segments_follow_the_given_descriptors() -> None:
    given = [descriptor(GLOBAL), descriptor(VOICE)]
    for module in ("deviceSettings", "QOS", "firewall"):
        built = ui_module(module, [ui_segment_entry(module, d) for d in given])
        assert [e["segment"] for e in built["segments"]] == given


def test_ui_module_replaces_only_segments() -> None:
    marker = {"segment": descriptor(GLOBAL), "outbound": []}
    built = ui_module("firewall", [marker])
    base = _profile()["firewall"]
    assert built["segments"] == [marker]
    assert {k: v for k, v in built.items() if k != "segments"} == {
        k: v for k, v in base.items() if k != "segments"
    }


def test_ui_module_keeps_only_the_model_of_the_family() -> None:
    base = _profile()["deviceSettings"]["models"]
    for family in FAMILIES:
        built = ui_module("deviceSettings", family=family)
        assert built["models"] == {family: base[family]}


def test_ui_module_keeps_the_named_models_in_base_order() -> None:
    base = _profile()["deviceSettings"]["models"]
    built = ui_module("deviceSettings", models=["edge840", "edge510"])
    assert list(built["models"]) == [k for k in base if k in {"edge840", "edge510"}]
    assert built["models"] == {k: base[k] for k in built["models"]}


def test_ui_module_returns_independent_copies() -> None:
    module = ui_module("QOS")
    module["segments"].clear()
    assert ui_module("QOS")["segments"]


def test_profile_base_validates_as_a_configuration() -> None:
    rows = [
        make_module_json(name, data, module_id=index)
        for index, (name, data) in enumerate(_profile().items(), start=1)
    ]
    EnterpriseConfigurationProfile.model_validate(
        {"name": "P", "id": 100, "modules": rows}
    )
