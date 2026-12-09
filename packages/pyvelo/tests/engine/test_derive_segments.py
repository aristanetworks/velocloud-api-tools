import copy
from collections.abc import Mapping
from typing import Any, Final, cast

import pytest
from pyvelo.client.models.configuration.profile_segments import new_segment_entry
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.diff import Add, Set, apply
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.segments import (
    inherited_segments,
    segment_numbers,
    shared_segments,
)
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
from timing import fastest

DS: Final = "deviceSettings"
QOS: Final = "QOS"
FIREWALL: Final = "firewall"
PROFILE: Final = Scope("profile")
SEGMENTS: Final = Path((FieldStep("segments"),))
BUILDERS: Final = {DS: ds_entry, QOS: qos_entry, FIREWALL: firewall_entry}


def at(name: str) -> Path:
    return SEGMENTS.child(ItemStep(name))


def added_note(segment: Segment, *modules: str) -> Finding:
    return Finding(
        Path(()),
        at(segment[1]),
        "shared_segment_added",
        "note",
        {"segment": segment[1], "segment_id": segment[0], "modules": list(modules)},
    )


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

    assert findings == (added_note(GUEST, QOS, FIREWALL),)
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


def test_a_segment_removed_from_one_module_is_added_back() -> None:
    stored = profile(GLOBAL, GUEST)
    edited = {**stored, QOS: module(QOS, GLOBAL)}

    edits, findings = shared_segments(edited, stored, PROFILE)

    assert findings == (added_note(GUEST, QOS),)
    assert dict(edits) == {QOS: (Add(SEGMENTS, qos_entry(GUEST), ItemStep(GLOBAL[1])),)}
    assert shared_segments(profile(GLOBAL), stored, PROFILE) == ({}, ())


def test_a_segment_added_to_qos_alone_is_added_to_device_settings_and_firewall() -> (
    None
):
    stored = profile(GLOBAL)
    edited = {**stored, QOS: module(QOS, GLOBAL, GUEST)}

    edits, findings = shared_segments(edited, stored, PROFILE)

    assert findings == (added_note(GUEST, DS, FIREWALL),)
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

    assert findings == (added_note(GUEST, DS, QOS),)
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


def test_a_segment_added_to_qos_and_removed_from_firewall_is_added_back() -> None:
    stored = profile(GLOBAL, GUEST)
    edited = {
        **stored,
        QOS: module(QOS, GLOBAL, GUEST, VOICE),
        FIREWALL: module(FIREWALL, GLOBAL),
    }

    edits, findings = shared_segments(edited, stored, PROFILE)

    assert findings == (
        added_note(VOICE, DS, FIREWALL),
        added_note(GUEST, FIREWALL),
    )
    assert [e.item for e in edits[FIREWALL] if isinstance(e, Add)] == [
        cast("Any", stored[FIREWALL])["segments"][1],
        new_segment_entry(FIREWALL, identity(VOICE)),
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


def test_a_profile_gets_no_inherited_entries() -> None:
    held = module(QOS, GLOBAL, GUEST)

    assert inherited_segments(QOS, {"segments": []}, held, Scope("profile", QOS)) == (
        (),
        (),
    )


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

    (edits, findings), took = fastest(lambda: shared_segments(edited, stored, PROFILE))

    assert {f.rule for f in findings} == {"shared_segment_added"}
    assert len(findings) == 50
    assert len(edits[QOS]) == 50
    assert took < 0.05


def test_a_module_left_out_is_its_stored_data() -> None:
    stored = profile(GLOBAL, GUEST)

    back, findings = shared_segments({DS: module(DS, GLOBAL)}, stored, PROFILE)
    added, noted = shared_segments(
        {DS: module(DS, GLOBAL, GUEST, VOICE)}, stored, PROFILE
    )

    assert set(back) == {DS}
    assert findings == (added_note(GUEST, DS),)
    assert noted == (added_note(VOICE, QOS, FIREWALL),)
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


def test_a_first_profile_save_of_firewall_and_empty_qos_plans() -> None:
    entry: Json = {
        "segment": {"segment_id": 0, "name": "Global Segment", "type_": "REGULAR"},
        "outbound": [],
    }
    units = {m: Unit(m, None, None, {}, {}) for m in (FIREWALL, QOS)}
    documents: dict[str, Json] = {FIREWALL: {"segments": [entry]}, QOS: {}}

    plan = plan_configuration("profile", 100, units, documents, Facts(), Context())

    assert refusals(plan.findings) == ()
    assert segment_numbers(plan.ends[FIREWALL]) == {0}
    assert segment_numbers(plan.ends[QOS]) == {0}


def bare(name: str, *segments: Segment) -> Json:
    key = "outbound" if name == FIREWALL else "rules"
    return {"segments": [{"segment": descriptor(s), key: []} for s in segments]}


def plan_profile(units: dict[str, Unit], documents: dict[str, Json]) -> Plan:
    return plan_configuration("profile", 100, units, documents, Facts(), Context())


def stored_units(ends: Mapping[str, Json]) -> dict[str, Unit]:
    return {m: Unit(m, n, 1, ends[m], {}) for n, m in enumerate(ends, start=11)}


def union_notes(plan: Plan) -> list[tuple[Json, Json]]:
    return [
        (f.data["segment"], f.data["modules"])
        for f in plan.findings
        if f.rule == "shared_segment_added" and f.severity == "note"
    ]


def test_a_rerun_keeps_a_segment_another_module_holds() -> None:
    documents = {FIREWALL: bare(FIREWALL, GLOBAL), QOS: bare(QOS, GLOBAL, GUEST)}

    first = plan_profile(
        {m: Unit(m, None, None, {}, {}) for m in (FIREWALL, QOS)}, documents
    )
    rerun = plan_profile(stored_units(first.ends), documents)

    assert refusals(first.findings) == refusals(rerun.findings) == ()
    assert {m: segment_numbers(first.ends[m]) for m in (FIREWALL, QOS)} == {
        FIREWALL: {GLOBAL[0], GUEST[0]},
        QOS: {GLOBAL[0], GUEST[0]},
    }
    assert {m: segment_numbers(rerun.ends[m]) for m in (FIREWALL, QOS)} == {
        m: segment_numbers(first.ends[m]) for m in (FIREWALL, QOS)
    }
    assert rerun.rounds == ()
    assert union_notes(first) == union_notes(rerun) == [(GUEST[1], [FIREWALL])]


def test_a_segment_left_out_of_every_module_is_removed() -> None:
    first = plan_profile(
        {m: Unit(m, None, None, {}, {}) for m in (FIREWALL, QOS)},
        {FIREWALL: bare(FIREWALL, GLOBAL, GUEST), QOS: bare(QOS, GLOBAL, GUEST)},
    )
    documents = {FIREWALL: bare(FIREWALL, GLOBAL), QOS: bare(QOS, GLOBAL)}

    plan = plan_profile(stored_units(first.ends), documents)

    assert refusals(plan.findings) == ()
    assert union_notes(plan) == []
    assert {m: segment_numbers(plan.ends[m]) for m in (FIREWALL, QOS)} == {
        FIREWALL: {GLOBAL[0]},
        QOS: {GLOBAL[0]},
    }
    assert plan.rounds != ()
