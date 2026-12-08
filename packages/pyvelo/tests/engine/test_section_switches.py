from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.document import Context, named, plan_edits, read_document, target
from pyvelo.engine.json import ABSENT, Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of
from pyvelo.engine.validate import violations

ROOT = schema_of(DeviceSettingsData)
SCOPE = Scope("profile", "deviceSettings")
CTX = Context(SCOPE)
GLOBAL: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}


def _stored(ospf: Json) -> Json:
    return {"segments": [{"segment": GLOBAL, "ospf": ospf}]}


STORED = _stored({"enabled": False, "areas": [{"id": 1}]})


def _one(value: Json, key: str) -> dict[str, Json]:
    assert is_dict(value)
    found = value[key]
    assert is_list(found)
    item = found[0]
    assert is_dict(item)
    return item


def _ospf_of(value: Json) -> dict[str, Json]:
    found = _one(value, "segments")["ospf"]
    assert is_dict(found)
    return found


def _complete(segment: Json) -> Json:
    return {"_form": "complete", "segments": [segment]}


def _addressing(value: Json, interfaces: str, detail: str) -> dict[str, Json]:
    assert is_dict(value)
    models = value["models"]
    assert is_dict(models)
    found = _one(models["edge6X0"], interfaces)[detail]
    assert is_dict(found)
    addressing = found["addressing"]
    assert is_dict(addressing)
    return addressing


STALE_TAG: Json = {
    "models": {
        "edge6X0": {
            "routedInterfaces": [
                {
                    "name": "GE3",
                    "segmentId": -1,
                    "v6Detail": {"addressing": {"type": "STATIC", "tag": "t1"}},
                }
            ]
        }
    }
}


def test_an_export_drops_a_switched_off_section() -> None:
    exported = named(ROOT, STORED, SCOPE)
    assert "ospf" not in _one(exported, "segments")


def test_a_complete_document_keeps_a_switched_off_section_as_stored() -> None:
    document = _complete({"segment": {"segment_id": 0}})
    value = target(ROOT, document, STORED, ctx=CTX)
    assert _ospf_of(value)["areas"] == [{"id": 1}]


def test_a_complete_document_turning_a_section_on_defaults_what_it_leaves_out() -> None:
    document = _complete({"segment": {"segment_id": 0}, "ospf": {"enabled": True}})
    value = target(ROOT, document, STORED, ctx=CTX)
    assert _ospf_of(value)["enabled"] is True
    assert _ospf_of(value)["areas"] == []


def test_a_patch_turning_a_section_on_keeps_its_stored_values() -> None:
    document: Json = {
        "segments": [{"segment": {"segment_id": 0}, "ospf": {"enabled": True}}]
    }
    value = target(ROOT, document, STORED, ctx=CTX)
    assert _ospf_of(value)["areas"] == [{"id": 1}]


def test_a_switched_off_section_exported_reads_back_without_edits() -> None:
    exported = named(ROOT, STORED, SCOPE)
    reading = read_document(ROOT, exported, STORED, ctx=CTX)
    assert plan_edits(ROOT, STORED, reading, SCOPE) == ()


def test_a_field_condition_left_out_reads_its_fallback() -> None:
    document: Json = {
        "_form": "complete",
        "models": {
            "edge6X0": {
                "routed_interfaces": [
                    {"name": "GE3", "v6_detail": {"addressing": {"type": "STATIC"}}}
                ]
            }
        },
    }
    value = target(ROOT, document, STALE_TAG, ctx=CTX)
    assert _addressing(value, "routedInterfaces", "v6Detail").get("tag") is None


def test_a_field_condition_with_a_stale_value_is_exported() -> None:
    exported = named(ROOT, STALE_TAG, SCOPE)
    assert _addressing(exported, "routed_interfaces", "v6_detail")["tag"] == "t1"


def _interface_ospf(*, enabled: bool) -> Json:
    interface: Json = {
        "name": "GE3",
        "segmentId": 0,
        "ospf": {"enabled": enabled, "area": [1, 2]},
    }
    ospf: Json = {"enabled": True, "areas": [{"id": 1}, {"id": 2}]}
    return {
        "segments": [{"segment": GLOBAL, "ospf": ospf}],
        "models": {"edge6X0": {"routedInterfaces": [interface]}},
    }


def test_validate_skips_a_field_whose_condition_is_false_as_before() -> None:
    on = violations(ROOT, _interface_ospf(enabled=True), SCOPE, stored=ABSENT)
    assert [v.rule for v in on] == ["too_many_items"]
    assert violations(ROOT, _interface_ospf(enabled=False), SCOPE, stored=ABSENT) == ()


def test_a_complete_document_turning_a_section_off_keeps_its_stored_values() -> None:
    stored = _stored({"enabled": True, "areas": [{"id": 1}], "defaultRoutes": "ALWAYS"})
    document = _complete({"segment": {"segment_id": 0}, "ospf": {"enabled": False}})
    ospf = _ospf_of(target(ROOT, document, stored, ctx=CTX))
    assert ospf["enabled"] is False
    assert ospf["areas"] == [{"id": 1}]
    assert ospf["defaultRoutes"] == "ALWAYS"


def _off_area_named(*, enabled: bool) -> Json:
    interface: Json = {
        "name": "GE3",
        "segmentId": 0,
        "ospf": {"enabled": enabled, "area": [1]},
    }
    return {
        "segments": [
            {"segment": GLOBAL, "ospf": {"enabled": False, "areas": [{"id": 1}]}}
        ],
        "models": {"edge6X0": {"routedInterfaces": [interface]}},
    }


def test_validate_counts_the_areas_a_switched_off_section_provides() -> None:
    for enabled in (True, False):
        data = _off_area_named(enabled=enabled)
        assert violations(ROOT, data, SCOPE, stored=ABSENT) == ()


def test_validate_skips_a_switched_off_section_as_before() -> None:
    repeated: Json = {"enabled": False, "areas": [{"id": 1}, {"id": 1}]}
    assert violations(ROOT, _stored(repeated), SCOPE, stored=ABSENT) == ()
