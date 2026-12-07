import json
from pathlib import Path
from typing import Any

from pyvelo.engine.schema import MODULE_ROOTS
from ui_shape import Layer, key_table, row_gaps, shape_gaps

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
