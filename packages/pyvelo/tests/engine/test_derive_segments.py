import copy
import time
from typing import Any, Final

import pytest
from pyvelo.client.models.configuration.profile_segments import new_segment_entry
from pyvelo.client.module_write import missing_segments
from pyvelo.engine.diff import Add, Set, apply
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.segments import inherited_segments, shared_segments
from segment_helpers import (
    GLOBAL,
    GUEST,
    VOICE,
    Segment,
    descriptor,
    ds_entry,
    firewall_entry,
    identity,
    qos_entry,
)

DS: Final = "deviceSettings"
QOS: Final = "QOS"
FIREWALL: Final = "firewall"
PROFILE: Final = Scope("profile")
SEGMENTS: Final = Path((FieldStep("segments"),))
BUILDERS: Final = {DS: ds_entry, QOS: qos_entry, FIREWALL: firewall_entry}


def at(name: str) -> Path:
    return SEGMENTS.child(ItemStep(name))


def module(name: str, *segments: Segment) -> Json:
    return {"segments": [BUILDERS[name](s) for s in segments]}


def profile(*segments: Segment) -> dict[str, Json]:
    return {name: module(name, *segments) for name in BUILDERS}


def edge_scope(name: str) -> Scope:
    return Scope("edge", name)


def renamed(entry: Json, name: str) -> Json:
    found = copy.deepcopy(entry)
    assert isinstance(found, dict)
    descriptor = found["segment"]
    assert isinstance(descriptor, dict)
    descriptor["name"] = name
    return found


def test_a_segment_added_to_device_settings_is_added_to_qos_and_firewall() -> None:
    stored = profile(GLOBAL)
    edited = {**stored, DS: module(DS, GLOBAL, GUEST)}

    edits, findings = shared_segments(edited, stored, PROFILE)

    assert findings == ()
    assert dict(edits) == {
        QOS: (
            Add(
                SEGMENTS,
                new_segment_entry(QOS, identity(GUEST)),
                ItemStep(GLOBAL[1]),
            ),
        ),
        FIREWALL: (
            Add(
                SEGMENTS,
                new_segment_entry(FIREWALL, identity(GUEST)),
                ItemStep(GLOBAL[1]),
            ),
        ),
    }


def test_a_segment_in_all_three_adds_nothing() -> None:
    edited = profile(GLOBAL, GUEST)

    assert shared_segments(edited, profile(GLOBAL), PROFILE) == ({}, ())
    assert shared_segments(edited, edited, PROFILE) == ({}, ())


def test_an_edge_shares_nothing() -> None:
    stored = profile(GLOBAL)
    edited = {**stored, DS: module(DS, GLOBAL, GUEST)}

    assert shared_segments(edited, stored, Scope("edge")) == ({}, ())


def test_removing_a_segment_from_one_module_is_refused() -> None:
    stored = profile(GLOBAL, GUEST)
    edited = {**stored, QOS: module(QOS, GLOBAL)}

    _, findings = shared_segments(edited, stored, PROFILE)

    assert findings == (
        Finding(
            Path(()),
            at(GUEST[1]),
            "shared_item_removed",
            "refusal",
            {"segment": GUEST[1], "segment_id": GUEST[0], "modules": [QOS]},
        ),
    )
    assert shared_segments(profile(GLOBAL), stored, PROFILE) == ({}, ())


def test_a_segment_added_to_qos_alone_is_added_to_device_settings_and_firewall() -> (
    None
):
    stored = profile(GLOBAL)
    edited = {**stored, QOS: module(QOS, GLOBAL, GUEST)}

    edits, findings = shared_segments(edited, stored, PROFILE)

    assert findings == ()
    assert dict(edits) == {
        name: (
            Add(
                SEGMENTS,
                new_segment_entry(name, identity(GUEST)),
                ItemStep(GLOBAL[1]),
            ),
        )
        for name in (DS, FIREWALL)
    }


def test_a_segment_added_to_firewall_alone_is_added_to_device_settings_and_qos() -> (
    None
):
    stored = profile(GLOBAL)
    edited = {**stored, FIREWALL: module(FIREWALL, GLOBAL, GUEST)}

    edits, findings = shared_segments(edited, stored, PROFILE)

    assert findings == ()
    assert set(edits) == {DS, QOS}


def test_a_segment_added_with_its_rules_alone_takes_the_rest_of_its_template() -> None:
    stored = profile(GLOBAL)
    entry: Json = {"segment": descriptor(GUEST), "rules": []}
    qos: Json = {"segments": [qos_entry(GLOBAL), entry]}
    edited = {**stored, QOS: qos}

    edits, _ = shared_segments(edited, stored, PROFILE)

    template = new_segment_entry(QOS, identity(GUEST))
    guest = at(GUEST[1])
    assert edits[QOS] == tuple(
        Set(guest.child(FieldStep(key)), ABSENT, template[key])
        for key in ("defaults", "webProxy", "cosMapping")
    )


def test_a_segment_added_to_qos_and_removed_from_firewall_is_refused() -> None:
    stored = profile(GLOBAL, GUEST)
    edited = {
        **stored,
        QOS: module(QOS, GLOBAL, GUEST, VOICE),
        FIREWALL: module(FIREWALL, GLOBAL),
    }

    _, findings = shared_segments(edited, stored, PROFILE)

    assert [(f.rule, f.data) for f in findings] == [
        (
            "shared_item_removed",
            {"segment": GUEST[1], "segment_id": GUEST[0], "modules": [FIREWALL]},
        )
    ]


def test_segments_that_disagree_as_read_are_warned_and_not_repaired() -> None:
    stored = {**profile(GLOBAL, GUEST), QOS: module(QOS, GLOBAL)}

    edits, findings = shared_segments(stored, stored, PROFILE)

    assert edits == {}
    assert findings == (
        Finding(
            Path(()),
            at(GUEST[1]),
            "segments_disagree",
            "warning",
            {"segment": GUEST[1], "segment_id": GUEST[0], "modules": [DS, FIREWALL]},
        ),
    )


def test_a_renamed_segment_entry_is_refused() -> None:
    stored = profile(GLOBAL, GUEST)
    qos = module(QOS, GLOBAL, GUEST)
    assert isinstance(qos, dict)
    segments = qos["segments"]
    assert isinstance(segments, list)
    segments[1] = renamed(segments[1], "Guest-2")

    edits, findings = shared_segments({**stored, QOS: qos}, stored, PROFILE)

    assert edits == {}
    assert findings == (
        Finding(
            Path(()),
            at("Guest-2"),
            "segment_renamed",
            "refusal",
            {"module": QOS, "segment_id": GUEST[0], "name": "Guest-2", "was": GUEST[1]},
        ),
    )


def test_an_edge_gets_an_entry_for_each_profile_segment() -> None:
    edge: Json = {"segments": [qos_entry(GLOBAL, rules=[])]}
    held = module(QOS, GLOBAL, GUEST, VOICE)

    edits, findings = inherited_segments(QOS, edge, held, edge_scope(QOS))

    assert findings == ()
    assert [e.item for e in edits] == missing_segments(edge, held, QOS)
    assert [e.after for e in edits] == [ItemStep(GLOBAL[1]), ItemStep(GUEST[1])]
    assert all(e.path == SEGMENTS for e in edits)


def test_each_module_gets_its_empty_lists() -> None:
    held = profile(GLOBAL, GUEST)
    for name in BUILDERS:
        edge: Json = {"segments": []}

        edits, _ = inherited_segments(name, edge, held[name], edge_scope(name))

        assert [e.item for e in edits] == missing_segments(edge, held[name], name)
        assert edits[0].after is None


def test_a_profile_gets_no_inherited_entries() -> None:
    held = module(QOS, GLOBAL, GUEST)

    assert inherited_segments(QOS, {"segments": []}, held, Scope("profile", QOS)) == (
        (),
        (),
    )


def test_deleting_an_inherited_entry_leaves_an_empty_one() -> None:
    held = module(QOS, GLOBAL, GUEST)
    before = module(QOS, GLOBAL, GUEST)
    edited = module(QOS, GLOBAL)

    edits, findings = inherited_segments(
        QOS, edited, held, edge_scope(QOS), before=before
    )

    assert findings == ()
    assert [e.item for e in edits] == missing_segments(edited, held, QOS)
    assert [e.after for e in edits] == [ItemStep(GLOBAL[1])]


def test_moving_an_inherited_entry_is_refused() -> None:
    held = module(QOS, GLOBAL, GUEST, VOICE)
    before = module(QOS, GLOBAL)

    edits, findings = inherited_segments(
        QOS, module(QOS, GLOBAL, VOICE, GUEST), held, edge_scope(QOS), before=before
    )
    _, first = inherited_segments(
        QOS, module(QOS, GUEST, GLOBAL), held, edge_scope(QOS), before=before
    )

    assert edits == ()
    assert [(f.rule, f.data["segment"], f.data["change"]) for f in findings] == [
        ("inherited_item", GUEST[1], "move"),
        ("inherited_item", VOICE[1], "move"),
    ]
    assert [(f.data["segment"], f.data["change"]) for f in first] == [
        (GUEST[1], "move")
    ]


def test_the_edges_own_entries_may_move() -> None:
    held = module(QOS, GLOBAL, GUEST)
    edited = module(QOS, GUEST, GLOBAL)

    assert inherited_segments(QOS, edited, held, edge_scope(QOS), before=held) == (
        (),
        (),
    )


def test_deriving_twice_adds_nothing_more() -> None:
    stored = profile(GLOBAL)
    edited = {**stored, DS: module(DS, GLOBAL, GUEST, VOICE)}
    edits, _ = shared_segments(edited, stored, PROFILE)
    derived = {
        name: apply(
            schema_of(MODULE_ROOTS[name]),
            edits.get(name, ()),
            value,
            Scope("profile", name),
        )
        for name, value in edited.items()
    }
    assert shared_segments(derived, stored, PROFILE) == ({}, ())

    root = schema_of(MODULE_ROOTS[QOS])
    edge: Json = {"segments": [qos_entry(VOICE)]}
    added, _ = inherited_segments(QOS, edge, derived[QOS], edge_scope(QOS))
    filled = apply(root, added, edge, edge_scope(QOS))
    assert inherited_segments(QOS, filled, derived[QOS], edge_scope(QOS)) == ((), ())


@pytest.mark.slow
def test_shared_segments_of_fifty_segments_take_under_50_ms() -> None:
    segments = [
        (n, f"Segment-{n}", f"{n:08x}-1111-4111-8111-{n:012x}", 5000 + n)
        for n in range(10, 60)
    ]
    stored: dict[str, Any] = profile(GLOBAL)
    edited = {**stored, DS: module(DS, GLOBAL, *segments)}

    _ = shared_segments(edited, stored, PROFILE)
    start = time.perf_counter()
    edits, findings = shared_segments(edited, stored, PROFILE)
    took = time.perf_counter() - start

    assert findings == ()
    assert len(edits[QOS]) == 50
    assert took < 0.05


def test_a_module_left_out_is_its_stored_data() -> None:
    stored = profile(GLOBAL, GUEST)

    _, findings = shared_segments({DS: module(DS, GLOBAL)}, stored, PROFILE)
    added, refused = shared_segments(
        {DS: module(DS, GLOBAL, GUEST, VOICE)}, stored, PROFILE
    )

    assert [(f.rule, f.data["modules"]) for f in findings] == [
        ("shared_item_removed", [DS])
    ]
    assert refused == ()
    assert dict(added) == {
        QOS: (
            Add(SEGMENTS, new_segment_entry(QOS, identity(VOICE)), ItemStep(GUEST[1])),
        ),
        FIREWALL: (
            Add(
                SEGMENTS,
                new_segment_entry(FIREWALL, identity(VOICE)),
                ItemStep(GUEST[1]),
            ),
        ),
    }


def test_edge_data_that_is_not_an_object_gets_no_entries() -> None:
    held = module(QOS, GLOBAL, GUEST)

    assert missing_segments(None, held, QOS) == []
    assert inherited_segments(QOS, None, held, edge_scope(QOS)) == ((), ())
    assert inherited_segments(QOS, [], held, edge_scope(QOS)) == ((), ())
