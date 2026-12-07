from typing import cast

import pytest
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, read_document
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, check_value, schema_of
from pyvelo.engine.template_files import loaded

DEVICE = schema_of(MODULE_ROOTS["deviceSettings"])
WAN = schema_of(MODULE_ROOTS["WAN"])
DEVICE_SCOPES = [
    Scope(layer="edge", module="deviceSettings"),
    Scope(layer="profile", module="deviceSettings"),
]
EDGE_WAN = Scope(layer="edge", module="WAN")
V4 = "device_settings/templates/bgp_neighbor.json"
V6 = "device_settings/templates/bgp_v6_neighbor.json"
LINK = "wan/templates/link.json"


def stored_bgp() -> dict[str, Json]:
    return {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "bgp": {
                    "enabled": True,
                    "ASN": "65000",
                    "neighbors": [],
                    "v6Detail": {"neighbors": []},
                },
            }
        ]
    }


def bgp_document(v4: dict[str, Json], v6: dict[str, Json]) -> Json:
    return {
        "segments": {
            "Global Segment": {
                "bgp": {
                    "neighbors": {"10.0.0.2": {"_op": "add", **v4}},
                    "v6Detail": {"neighbors": {"2001:db8::2": {"_op": "add", **v6}}},
                }
            }
        }
    }


def bgp_of(value: Json) -> dict[str, Json]:
    assert is_dict(value)
    segments = value["segments"]
    assert is_list(segments)
    segment = segments[0]
    assert is_dict(segment)
    bgp = segment["bgp"]
    assert is_dict(bgp)
    return bgp


def neighbors_of(bgp: Json) -> list[dict[str, Json]]:
    assert is_dict(bgp)
    found = bgp["neighbors"]
    assert is_list(found)
    return cast("list[dict[str, Json]]", found)


def without_id(item: dict[str, Json]) -> dict[str, Json]:
    return {k: v for k, v in item.items() if k != "id"}


def added_neighbors(
    scope: Scope, v4: dict[str, Json], v6: dict[str, Json]
) -> tuple[dict[str, Json], dict[str, Json]]:
    document = bgp_document(v4, v6)
    value = read_document(DEVICE, document, stored_bgp(), ctx=Context(scope)).value
    bgp = bgp_of(value)
    (four,) = neighbors_of(bgp)
    (six,) = neighbors_of(bgp["v6Detail"])
    return four, six


def added_link(stated: dict[str, Json]) -> dict[str, Json]:
    document: Json = {"links": {"+": {"_op": "add", **stated}}}
    value = read_document(WAN, document, {"links": []}, ctx=Context(EDGE_WAN)).value
    assert is_dict(value)
    links = value["links"]
    assert is_list(links)
    (link,) = links
    assert is_dict(link)
    return link


@pytest.mark.parametrize("scope", DEVICE_SCOPES, ids=lambda s: str(s.layer))
def test_an_added_bgp_neighbor_is_the_template_with_the_stated_values_on_top(
    scope: Scope,
) -> None:
    four, six = added_neighbors(scope, {"neighborAS": "65002"}, {"neighborAS": "65003"})
    assert without_id(four) == {
        **loaded(V4).rule,
        "neighborIp": "10.0.0.2",
        "neighborAS": "65002",
    }
    assert without_id(six) == {
        **loaded(V6).rule,
        "neighborIp": "2001:db8::2",
        "neighborAS": "65003",
    }


@pytest.mark.parametrize("scope", DEVICE_SCOPES, ids=lambda s: str(s.layer))
def test_a_stated_bgp_neighbor_value_wins_over_the_template(scope: Scope) -> None:
    stated: dict[str, Json] = {
        "neighborAS": "65002",
        "maxHop": "3",
        "defaultRouteFilterIds": [],
    }
    four, _ = added_neighbors(scope, stated, {"neighborAS": "65003"})
    assert four["maxHop"] == "3"
    assert four["defaultRouteFilterIds"] == []
    assert four["inboundFilter"] == {"ids": []}


@pytest.mark.parametrize("scope", DEVICE_SCOPES, ids=lambda s: str(s.layer))
def test_added_bgp_neighbors_pass_the_schema_and_a_second_run_plans_nothing(
    scope: Scope,
) -> None:
    document = bgp_document({"neighborAS": "65002"}, {"neighborAS": "65003"})
    ctx = Context(scope)
    first = read_document(DEVICE, document, stored_bgp(), ctx=ctx).value
    errors = check_value(DEVICE, first, scope.layer)
    assert [e for e in errors if e[0][:1] == ("segments",)] == []
    again: Json = {
        "segments": {
            "Global Segment": {
                "bgp": {
                    "neighbors": {"10.0.0.2": {"neighborAS": "65002"}},
                    "v6Detail": {"neighbors": {"2001:db8::2": {"neighborAS": "65003"}}},
                }
            }
        }
    }
    second = read_document(DEVICE, again, first, ctx=ctx).value
    assert diff(DEVICE, first, second, scope) == ()


def test_an_added_wan_link_is_the_template_with_the_stated_values_on_top() -> None:
    stated: dict[str, Json] = {
        "name": "Backup",
        "interfaces": ["GE3"],
        "mode": "PRIVATE",
    }
    link = added_link(stated)
    assert link == {**loaded(LINK).rule, **stated}
    assert link["discovery"] == "USER_DEFINED"
    assert link["mode"] == "PRIVATE"


def test_an_added_wan_link_passes_the_schema() -> None:
    link = added_link({"name": "Backup", "interfaces": ["GE3"]})
    assert check_value(WAN, {"links": [link]}, "edge") == ()


def test_a_wan_link_already_stored_gains_nothing_from_the_template() -> None:
    held: dict[str, Json] = {
        "internalId": "00000000-0000-0000-0000-000000000001",
        "addressingVersion": "IPv4",
        "name": "Backup",
        "type": "WIRED",
        "interfaces": ["GE3"],
    }
    document: Json = {"links": {"Backup": {"MTU": 1400}}}
    value = read_document(WAN, document, {"links": [held]}, ctx=Context(EDGE_WAN)).value
    assert value == {"links": [{**held, "MTU": 1400}]}
