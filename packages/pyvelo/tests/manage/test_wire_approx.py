import copy
import re
from typing import Any, Final

import pytest
from lab_pairs import NORMALISATIONS
from lab_stages import stage_json
from put_frames import PUT_FRAMES
from pyvelo.manage.flatten import starts_with
from pyvelo.core.json import Json, is_dict, is_list
from wire_approx import (
    FIRST_SAVES,
    KINDS,
    OWNED,
    comparable,
    differences,
    first_save_paths,
    module_at,
)

FIRST_SAVE_PATHS: Final = {
    ("Profile", "deviceSettings"): (
        "analyticsSettings",
        "analyticsSettingsOverride",
        "clientConnector",
        "clientConnectorOverride",
        "ha",
        "lan/interfaces",
        "lan/managementTraffic",
        "ntp",
        "ntpServer",
        "routedInterfaces",
        "segments/*/authOverride",
        "segments/*/bfd",
        "snmp",
        "tacacs",
        "vnfs",
        "wan",
        "wirelessLinkManagement",
        "zscaler",
    ),
    ("Profile", "firewall"): (),
    ("Profile", "QOS"): ("qoe",),
    ("Edge", "deviceSettings"): (
        "autoSimSwitchover",
        "ha/wanmacoverride",
        "lan/visibility",
        "segments/*/analyticsSettings",
        "segments/*/routes/nsd",
        "segments/*/routes/nsdV6",
    ),
}
RESAVE: Final = ("31-network-service", "32-baseline-s3a")
UNCHANGED: Final = ("27-delete-box-rule", "28-default-rules-undeletable")
ACTION_KEY: Final = re.compile(
    r"data\.segments\.\d+\.(rules|defaults)\.\d+\.action\.\w+"
)
DEFAULT_IP_VERSION: Final = re.compile(
    r"data\.segments\.\d+\.defaults\.\d+\.match\.ipVersion"
)


def every_module(stage: str) -> dict[tuple[str, str, str], dict[str, Json]]:
    found: Any = stage_json(stage)
    return {
        (kind, name, module): row
        for kind in KINDS.values()
        for name, entry in found[kind].items()
        for module, row in entry["modules"].items()
    }


def values_at(value: Json, path: tuple[str, ...]) -> dict[tuple[str, ...], Json]:
    if not path:
        return {(): value}
    head, *rest = path
    if head == "*":
        entries: Any = value if is_list(value) else []
        named = {str(e["segment"]["name"]): e for e in entries}
        return {
            (name, *inner): found
            for name, entry in named.items()
            for inner, found in values_at(entry, tuple(rest)).items()
        }
    if not is_dict(value) or head not in value:
        return {}
    return {(head, *k): v for k, v in values_at(value[head], tuple(rest)).items()}


def resolves(value: Json, dotted: str) -> bool:
    at = value
    for key in dotted.split("."):
        if is_dict(at) and key in at:
            at = at[key]
        elif is_list(at) and key.isdigit() and int(key) < len(at):
            at = at[int(key)]
        else:
            return False
    return True


@pytest.mark.parametrize(("kind", "module"), FIRST_SAVE_PATHS)
def test_first_save_paths_are_the_captured_ones(kind: str, module: str) -> None:
    expected = {tuple(p.split("/")) for p in FIRST_SAVE_PATHS[kind, module]}
    assert first_save_paths(kind, module) == expected


def test_first_save_paths_hold_no_owned_path() -> None:
    for kind, name, module, before, after in FIRST_SAVES:
        paths = first_save_paths(kind, module)
        assert not [p for p in paths for o in OWNED if starts_with(p, o)]
        frames = [
            frame
            for (frame_kind, _), frame in PUT_FRAMES.items()
            if (frame_kind, frame.module) == (kind, module)
        ]
        for stage in (before, after):
            data: Any = module_at(kind, name, module, stage)["data"]
            for frame in frames:
                rest = frame.rest(data)
                for path in paths:
                    assert values_at(data, path) == values_at(rest, path), path


def test_resaves_differ_only_in_what_approx_removes() -> None:
    before, after = every_module(RESAVE[0]), every_module(RESAVE[1])
    assert before.keys() == after.keys()
    assert any(before[k] != after[k] for k in before)
    assert {k: differences(before[k], after[k]) for k in before} == {
        k: [] for k in before
    }


@pytest.mark.parametrize("normalisation", NORMALISATIONS, ids=lambda n: n[3][:2])
def test_normalisations_are_the_ui_key_set_resaves(normalisation: Any) -> None:
    kind, name, module, before, after = normalisation
    old = module_at(kind, name, module, before)
    new = module_at(kind, name, module, after)
    found = differences(old, new)
    allowed = (
        (ACTION_KEY, DEFAULT_IP_VERSION) if after.startswith("30") else (ACTION_KEY,)
    )
    assert found
    assert [p for p in found if not any(r.fullmatch(p) for r in allowed)] == []
    left, right = comparable(old), comparable(new)
    assert [p for p in found if resolves(left, p) == resolves(right, p)] == []


def test_a_stage_with_no_module_difference() -> None:
    assert every_module(UNCHANGED[0]) == every_module(UNCHANGED[1])


def test_approx_sees_a_changed_lease() -> None:
    data = module_at("Profile", "ut1-spoke", "deviceSettings", "10-vlans")["data"]
    changed: Any = copy.deepcopy(data)
    changed["lan"]["networks"][0]["dhcp"]["leaseTimeSeconds"] += 60
    assert differences(data, changed) == ["lan.networks.0.dhcp.leaseTimeSeconds"]


def test_approx_matches_routed_rows_by_name() -> None:
    edge = module_at("Edge", "ut1-spoke-1", "deviceSettings", "32-baseline-s3a")
    reordered: Any = copy.deepcopy(edge)
    reordered["data"]["routedInterfaces"].reverse()
    assert differences(edge, reordered) == []


def test_approx_matches_profile_routed_rows_by_name() -> None:
    profile = module_at("Profile", "ut1-spoke", "deviceSettings", "12-ge2-trunk")
    earlier: Any = module_at(
        "Profile", "ut1-spoke", "deviceSettings", "11-spoke-prune-models"
    )
    block = earlier["data"]["models"]["edge6X0"]
    order = [row["name"] for row in block["routedInterfaces"]]
    reordered: Any = copy.deepcopy(profile)
    rows = reordered["data"]["models"]["edge6X0"]["routedInterfaces"]
    rows.sort(key=lambda row: order.index(row["name"]))
    changed = copy.deepcopy(reordered)
    changed["data"]["models"]["edge6X0"]["routedInterfaces"][0]["disabled"] = True
    assert reordered != profile
    assert differences(profile, reordered) == []
    assert differences(profile, changed) == [
        "data.models.edge6X0.routedInterfaces.GE3.disabled"
    ]


def test_approx_holds_a_profile_vlan_without_override_unoverridden() -> None:
    profile = module_at("Profile", "ut1-spoke", "deviceSettings", "10-vlans")
    resaved: Any = copy.deepcopy(profile)
    corporate = resaved["data"]["lan"]["networks"][0]
    assert corporate["name"] == "Corporate"
    del corporate["override"]
    assert differences(profile, resaved) == []


def test_approx_sees_an_edge_vlan_without_override() -> None:
    edge = module_at("Edge", "ut1-spoke-1", "deviceSettings", "32-baseline-s3a")
    changed: Any = copy.deepcopy(edge)
    del changed["data"]["lan"]["networks"][0]["override"]
    assert differences(edge, changed) == ["data.lan.networks.0.override"]


def test_approx_names_bgp_filters_in_neighbor_references() -> None:
    edge = module_at("Edge", "ut1-hub-1", "deviceSettings", "32-baseline-s3a")
    minted: Any = copy.deepcopy(edge)
    segment = minted["data"]["segments"][0]
    bgp = segment["bgp"]
    bgp["filters"][0] |= {"id": "f-new", "version": "1"}
    bgp["neighbors"][0]["id"] = "n-new"
    bgp["neighbors"][0]["inboundFilter"]["ids"] = ["f-new"]
    segment["routeMapsVersion"] = "1"
    renamed = copy.deepcopy(minted)
    renamed["data"]["segments"][0]["bgp"]["filters"][0]["name"] = "other"
    assert differences(edge, minted) == []
    assert differences(edge, renamed) == [
        "data.segments.0.bgp.filters.0.name",
        "data.segments.0.bgp.neighbors.0.inboundFilter.ids.0",
    ]


@pytest.mark.parametrize("refs", [{}, None, "absent"])
def test_approx_holds_missing_null_and_empty_refs_equal(refs: Json) -> None:
    module = module_at("Profile", "ut1-spoke", "QOS", "16-rules")
    changed = copy.deepcopy(module)
    changed.pop("refs", None)
    if refs != "absent":
        changed["refs"] = refs
    assert differences(module | {"refs": None}, changed) == []


def allow_any(stage: str) -> Any:
    data: Any = module_at("Profile", "ut1-spoke", "firewall", stage)["data"]
    return next(r for r in data["segments"][0]["outbound"] if r["name"] == "AllowAny")


def test_approx_holds_a_firewall_rule_without_its_null_keys_equal() -> None:
    before, after = allow_any("15-css-profile"), allow_any("16-rules")
    assert {"comments", "securityServiceGroup"} - before.keys() == {
        "comments",
        "securityServiceGroup",
    }
    assert differences(after, before) == []


def test_approx_sees_a_firewall_rule_comment() -> None:
    commented = allow_any("16-rules") | {"comments": "kept"}
    assert differences(allow_any("15-css-profile"), commented) == ["comments"]


def test_approx_forgives_only_the_lenient_path_itself() -> None:
    expected: Json = {"ha": {"enabled": False}}
    found: Json = {"ha": {"enabled": False, "extra": 1}}
    assert differences(expected, {}, lenient=frozenset({("ha",)})) == []
    assert differences(expected, found, lenient=frozenset({("ha",)})) == ["ha.extra"]
