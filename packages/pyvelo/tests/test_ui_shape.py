import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from engine_save_support import EDGE_CONFIG, firewall_rule, world
from enterprise_helpers import add_edge_configuration, enterprise_client
from hub_helpers import ds_with_vpn
from pyvelo.engine.schema import MODULE_ROOTS
from refs_helpers import SEG0, segment_entry
from segment_helpers import GLOBAL, ds_entry, firewall_entry, profile_rows, qos_entry
from ui_shape import Layer, key_table, row_gaps, shape_gaps

from .engine.document_support import qos
from .engine.test_check import _wan as check_wan  # pyright: ignore[reportPrivateUsage]
from .engine.test_selector_order import (
    BRONZE,
    GOLD,
    _class,  # pyright: ignore[reportPrivateUsage]
    _two_links,  # pyright: ignore[reportPrivateUsage]
)
from .engine.test_selector_order import (
    _wan as selector_wan,  # pyright: ignore[reportPrivateUsage]
)
from .test_laws_save import _wan as save_wan  # pyright: ignore[reportPrivateUsage]

KEYS_FILE = Path(__file__).parent / "fixtures" / "ui" / "keys.json"


def _all(layer: Layer, module: str, path: str, **overrides: Any) -> dict[str, Any]:
    rule = key_table()[layer, module, path]
    return {key: overrides.get(key, {}) for key in rule.always}


def test_a_missing_always_key_is_a_gap() -> None:
    segment = _all("profile", "deviceSettings", "segments[]")
    del segment["nat"]
    root = _all("profile", "deviceSettings", "", segments=[segment])

    gaps = shape_gaps("profile", "deviceSettings", root)

    assert "profile deviceSettings segments[0]: missing nat" in gaps


def test_a_null_always_key_is_a_gap() -> None:
    null_rule = {"name": "r", "ruleLogicalId": "x", "action": {}, "match": None}
    empty_rule = {**null_rule, "match": {}}
    root = {"segments": [{"outbound": [null_rule, empty_rule]}]}

    gaps = shape_gaps("profile", "firewall", root)

    assert "profile firewall segments[0].outbound[0]: null match" in gaps
    match_keys = key_table()[
        "profile", "firewall", "segments[].outbound[].match"
    ].always
    empty_gaps = [
        g
        for g in gaps
        if g.startswith("profile firewall segments[0].outbound[1].match:")
    ]
    assert sorted(empty_gaps) == sorted(
        f"profile firewall segments[0].outbound[1].match: missing {key}"
        for key in match_keys
    )


def test_a_held_never_key_is_a_gap() -> None:
    root = {"segments": [{"segment": {}, "rules": [], "defaults": []}]}

    gaps = shape_gaps("edge", "QOS", root)

    assert gaps == ["edge QOS segments[0]: holds defaults"]


def test_at_starts_the_walk_inside_the_document() -> None:
    rule = {"name": "r", "action": {"allow_or_deny": "allow"}, "match": None}

    gaps = shape_gaps("profile", "firewall", rule, at="segments[].outbound[]")

    assert sorted(gaps) == [
        "profile firewall: missing ruleLogicalId",
        "profile firewall: null match",
    ]


def test_release_adds_since_keys() -> None:
    nat = {"rules": [], "dualRules": []}

    assert shape_gaps("profile", "deviceSettings", nat, at="segments[].nat") == []
    assert shape_gaps(
        "profile", "deviceSettings", nat, at="segments[].nat", release="7.0.1.1"
    ) == ["profile deviceSettings: missing lanSideNat"]
    assert key_table("6.4") == key_table()


def test_row_gaps_reads_layer_from_configuration() -> None:
    data = {"segments": [{"segment": {}, "rules": [], "defaults": []}]}
    rows = [
        {"name": "QOS", "configurationId": 200, "data": data},
        {"name": "QOS", "configurationId": 300, "data": data},
    ]

    gaps = row_gaps(rows, {300})

    held = [g for g in gaps if g.endswith("holds defaults")]
    assert held == ["configuration 300: edge QOS segments[0]: holds defaults"]


def test_keys_file_is_well_formed() -> None:
    keys = json.loads(KEYS_FILE.read_text())
    tables = [keys["common"], *keys["since"].values()]

    assert set(keys) == {"common", "since"}
    for table in tables:
        assert set(table) <= {"profile", "edge"}
        for modules in table.values():
            assert set(modules) <= set(MODULE_ROOTS)
            for rules in modules.values():
                for leaf in rules.values():
                    assert set(leaf) <= {"always", "never"}
                    assert "always" in leaf
                    always, never = leaf["always"], leaf.get("never", [])
                    assert all(isinstance(k, str) for k in [*always, *never])
                    assert len(set(always)) == len(always)
                    assert len(set(never)) == len(never)
                    assert not set(always) & set(never)


def _enterprise_gaps() -> list[str]:
    client = enterprise_client((200, "P"))
    add_edge_configuration(client, 50, 300, 200)
    return row_gaps(client.store.rows.values(), {300})


@pytest.mark.parametrize(
    "gaps",
    [
        pytest.param(
            lambda: shape_gaps(
                "profile", "deviceSettings", ds_entry(GLOBAL), at="segments[]"
            ),
            id="ds_entry",
        ),
        pytest.param(
            lambda: shape_gaps(
                "profile", "deviceSettings", ds_with_vpn(GLOBAL), at="segments[]"
            ),
            id="ds_with_vpn",
        ),
        pytest.param(
            lambda: shape_gaps(
                "profile",
                "deviceSettings",
                segment_entry(0, "Global Segment", SEG0),
                at="segments[]",
            ),
            id="segment_entry",
        ),
        pytest.param(
            lambda: shape_gaps("profile", "QOS", qos_entry(GLOBAL), at="segments[]"),
            id="qos_entry",
        ),
        pytest.param(
            lambda: shape_gaps(
                "profile", "firewall", firewall_entry(GLOBAL), at="segments[]"
            ),
            id="firewall_entry",
        ),
        pytest.param(
            lambda: shape_gaps(
                "profile",
                "firewall",
                firewall_rule("a", "a"),
                at="segments[].outbound[]",
            ),
            id="firewall_rule",
        ),
        pytest.param(
            lambda: shape_gaps("profile", "QOS", qos()),
            id="document_support_qos",
        ),
        pytest.param(
            lambda: row_gaps(
                profile_rows(
                    [ds_entry(GLOBAL)], [qos_entry(GLOBAL)], [firewall_entry(GLOBAL)]
                ),
                (),
            ),
            id="profile_rows",
        ),
        pytest.param(
            lambda: row_gaps(world().store.rows.values(), {EDGE_CONFIG}),
            id="world",
        ),
        pytest.param(_enterprise_gaps, id="enterprise_client"),
        pytest.param(
            lambda: shape_gaps(
                "edge", "WAN", selector_wan(_class("Gold", GOLD)), release="7.0.1.1"
            ),
            id="selector_order_wan",
        ),
        pytest.param(
            lambda: shape_gaps(
                "edge",
                "WAN",
                _two_links(_class("Gold", GOLD), _class("Bronze", BRONZE))["WAN"],
                release="7.0.1.1",
            ),
            id="selector_order_two_links",
        ),
        pytest.param(
            lambda: shape_gaps("edge", "WAN", check_wan(), release="7.0.1.1"),
            id="check_wan",
        ),
        pytest.param(
            lambda: shape_gaps(
                "edge", "WAN", save_wan([], wire=True), release="7.0.1.1"
            ),
            id="laws_save_wan",
        ),
    ],
)
def test_shared_builder_holds_ui_keys(gaps: Callable[[], list[str]]) -> None:
    assert gaps() == []
