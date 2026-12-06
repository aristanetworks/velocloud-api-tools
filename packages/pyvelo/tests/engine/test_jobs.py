import copy
from typing import Any, Final

from hub_helpers import backhaul_rule
from positional_module import NONE, SHIFTED, ShiftedData, shifted, with_shifted_module
from pyvelo.engine.diff import Add, Edit, Move, Remove, Replace, diff
from pyvelo.engine.jobs import (
    EditJob,
    Ends,
    Footprint,
    Pointer,
    Unplaced,
    ends_of,
    fold,
    module_jobs,
)
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.order import Job
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, GUEST, Segment, qos_entry

QOS: Final = "QOS"


def rule(name: str, number: int) -> dict[str, Any]:
    made = copy.deepcopy(backhaul_rule(name))
    made["ruleLogicalId"] = f"00000000-0000-4000-8000-{number:012d}"
    return made


def rule_path(segment: Segment, name: str) -> Path:
    return Path(
        (
            FieldStep("segments"),
            ItemStep(segment[1]),
            FieldStep("rules"),
            ItemStep(name),
        )
    )


def marks(module: str, data: Json) -> Footprint[str]:
    assert module == QOS
    creates: list[tuple[str, Path]] = []
    points_at: list[tuple[str, Path]] = []
    held = data.get("segments") if is_dict(data) else None
    for entry in held if is_list(held) else []:
        assert is_dict(entry)
        segment = entry["segment"]
        rules = entry.get("rules")
        assert is_dict(segment)
        for each in rules if is_list(rules) else []:
            assert is_dict(each)
            name = each["name"]
            assert isinstance(name, str)
            at = Path(
                (
                    FieldStep("segments"),
                    ItemStep(str(segment["name"])),
                    FieldStep("rules"),
                    ItemStep(name),
                )
            )
            made, *named = name.split(">")
            creates.append((made, at))
            points_at.extend((other, at) for other in named)
    return Footprint(tuple(creates), tuple(points_at), tuple(points_at))


def jobs_of(
    stored: Json,
    pending: tuple[Edit, ...],
    others: tuple[Job[str, Pointer], ...] = (),
) -> tuple[EditJob[Edit, str], ...]:
    units: dict[str, Json] = {QOS: {"id": 11, "version": 1, "data": stored}}
    made = module_jobs(
        {QOS: pending},
        ends_of({QOS: pending}, units, [QOS], "profile"),
        marks=marks,
        exists=lambda _: False,
        ordered=lambda fact: (fact,),
        others=others,
        layer="profile",
    )
    assert made.unplaced == ()
    return made.jobs


def edits(stored: Json, wanted: Json) -> tuple[Edit, ...]:
    return diff(schema_of(MODULE_ROOTS[QOS]), stored, wanted, Scope("profile", QOS))


def segments(*entries: Json) -> Json:
    return {"segments": list(entries)}


def pointer(path: Path) -> Pointer:
    return Pointer(QOS, fold(path), path)


def test_a_change_goes_to_the_edit_whose_path_covers_it() -> None:
    stored = segments(
        qos_entry(GLOBAL, rules=[rule("A", 1), rule("B", 2)]), qos_entry(GUEST)
    )
    wanted = segments(
        qos_entry(GLOBAL, rules=[rule("B", 2)]), qos_entry(GUEST, rules=[rule("C", 3)])
    )
    removed, added = jobs_of(stored, edits(stored, wanted))
    assert removed.path == rule_path(GLOBAL, "A")
    assert (removed.job.deletes, removed.job.creates) == (("A",), frozenset())
    assert added.path == rule_path(GUEST, "C")
    assert (added.job.deletes, added.job.creates) == ((), frozenset({"C"}))


def test_module_jobs_attributes_uncovered_facts_to_edits_in_the_nearest_item() -> None:
    first_rule = rule_path(GLOBAL, "First")
    other_rule = rule_path(GLOBAL, "Other")
    match = Replace(first_rule.child(FieldStep("match")), {}, {"protocol": 6})
    action = Replace(
        first_rule.child(FieldStep("action")), {}, {"routeType": "edge2Any"}
    )
    other = Replace(other_rule.child(FieldStep("match")), {}, {"protocol": 6})
    shared = rule_path(GLOBAL, "first").child(FieldStep("ruleLogicalId"))
    unmatched = rule_path(GLOBAL, "Untouched").child(FieldStep("ruleLogicalId"))

    def changed(module: str, data: Json) -> Footprint[str]:
        points = (("shared", shared), ("unmatched", unmatched))
        return Footprint((), points if module == QOS and data is not None else (), ())

    made = module_jobs(
        {QOS: (match, action, other), "firewall": (match,)},
        {QOS: Ends(None, {}), "firewall": Ends(None, {})},
        marks=changed,
        exists=lambda _: False,
        ordered=lambda fact: (fact,),
        others=(),
        layer="profile",
    )

    assert [(job.job.target, job.path) for job in made.jobs] == [
        (QOS, match.path),
        (QOS, action.path),
        (QOS, other.path),
        ("firewall", match.path),
    ]
    assert [job.job.starts_pointing for job in made.jobs] == [
        (("shared", pointer(shared)),),
        (("shared", pointer(shared)),),
        (),
        (),
    ]
    assert made.jobs[0].job.starts_pointing[0][1].path == shared
    assert made.unplaced == (Unplaced(QOS, "starts_pointing", "unmatched", unmatched),)


def test_an_edit_stops_pointing_at_a_reference_it_drops_and_starts_pointing_at_one_it_adds() -> (  # noqa: E501 (a long test name)
    None
):
    stored = segments(qos_entry(GLOBAL, rules=[rule("X>A", 1)]))
    wanted = segments(qos_entry(GLOBAL, rules=[rule("Y>B", 2)]))
    jobs = jobs_of(stored, edits(stored, wanted))
    old, new = rule_path(GLOBAL, "X>A"), rule_path(GLOBAL, "Y>B")
    (dropping,) = [j for j in jobs if j.path == old]
    (adding,) = [j for j in jobs if j.path == new]
    assert dropping.job.stops_pointing == frozenset({("A", pointer(old))})
    assert dropping.job.starts_pointing == ()
    assert adding.job.starts_pointing == (("B", pointer(new)),)
    assert adding.job.needs_before == ("B",)
    assert adding.job.stops_pointing == frozenset()


def test_a_pointer_under_a_removed_item_is_dropped_by_its_removal() -> None:
    held = qos_entry(GLOBAL, rules=[rule("P", 1), rule("Q>P", 2)])
    kept = qos_entry(GLOBAL, rules=[rule("Q>P", 2)])
    at = Path((FieldStep("segments"), ItemStep(GLOBAL[1])))
    (job,) = jobs_of(segments(held), (Replace(at, held, kept),))
    assert job.job.deletes == ("P",)
    assert job.job.stops_pointing == frozenset(
        {("P", pointer(rule_path(GLOBAL, "Q>P")))}
    )


def test_an_add_after_an_item_another_add_makes_is_anchored_to_it() -> None:
    stored = segments(qos_entry(GLOBAL))
    wanted = segments(qos_entry(GLOBAL, rules=[rule("A", 1), rule("B", 2)]))
    first, second = jobs_of(stored, edits(stored, wanted))
    assert isinstance(second.edit, Add)
    assert second.edit.after == ItemStep("A")
    assert first.path == rule_path(GLOBAL, "A")
    assert (first.job.after, second.job.after) == (frozenset(), frozenset({0}))


def test_an_add_whose_inner_item_needs_what_its_own_component_creates_is_split() -> (
    None
):
    stored = segments(qos_entry(GLOBAL))
    entry = qos_entry(GUEST, rules=[rule("A", 1), rule("B>Z", 2), rule("C", 3)])
    wanted = segments(qos_entry(GLOBAL), entry)
    call: Job[str, Pointer] = Job("calls", needs_before=("A",), creates=frozenset("Z"))
    whole, inner = jobs_of(stored, edits(stored, wanted), (call,))
    assert isinstance(whole.edit, Add)
    assert isinstance(inner.edit, Add)
    item: Any = whole.edit.item
    assert [r["name"] for r in item["rules"]] == ["A", "C"]
    assert inner.path == rule_path(GUEST, "B>Z")
    assert inner.edit.path == Path(rule_path(GUEST, "B>Z").steps[:-1])
    assert inner.edit.after == ItemStep("A")
    assert (whole.job.creates, whole.job.needs_before) == (frozenset({"A", "C"}), ())
    assert (inner.job.creates, inner.job.needs_before) == (frozenset({"B"}), ("Z",))


def test_an_item_fallback_does_not_create_a_component_that_carves_an_add() -> None:
    existing = rule("Existing", 1)
    changed = copy.deepcopy(existing)
    changed["match"]["protocol"] = 6
    guest_entry = qos_entry(GUEST, rules=[rule("Added", 2)])
    stored = segments(qos_entry(GLOBAL, rules=[existing]))
    added = segments(qos_entry(GLOBAL, rules=[existing]), guest_entry)
    wanted = segments(qos_entry(GLOBAL, rules=[changed]), guest_entry)
    inner = rule_path(GUEST, "Added")
    guest = Path(inner.steps[:-2])
    global_rule = rule_path(GLOBAL, "Existing")
    direct = global_rule.child(FieldStep("match"))
    sibling = global_rule.child(FieldStep("action"))
    replace = Replace(direct, existing["match"], changed["match"])

    def changed_facts(_module: str, data: Json) -> Footprint[str]:
        if data != wanted:
            return Footprint((), (), ())
        return Footprint(
            (("Y", guest), ("X", sibling)), (), (("X", inner), ("Y", direct))
        )

    made = module_jobs(
        {QOS: (*edits(stored, added), replace)},
        {QOS: Ends(stored, wanted)},
        marks=changed_facts,
        exists=lambda _: False,
        ordered=lambda fact: (fact,),
        others=(),
        layer="profile",
    )

    assert made.unplaced == ()
    assert [job.path for job in made.jobs] == [guest, direct]
    adding, replacing = made.jobs
    assert (adding.job.creates, adding.job.needs_before) == (frozenset({"Y"}), ("X",))
    assert (replacing.job.creates, replacing.job.needs_before) == (
        frozenset({"X"}),
        ("Y",),
    )


ITEMS: Final = Path((FieldStep("items"),))


def vlan_at(index: int) -> Path:
    return ITEMS.child(AtStep(index)).child(FieldStep("vlanId"))


def shifted_marks(module: str, data: Json) -> Footprint[str]:
    assert module == SHIFTED
    items = data.get("items") if is_dict(data) else None
    points_at = tuple(
        (f"vlan {item['vlanId']}", vlan_at(index))
        for index, item in enumerate(items if is_list(items) else [])
        if is_dict(item) and item["vlanId"] != NONE
    )
    return Footprint((), points_at, ())


def shifted_jobs(stored: Json, wanted: Json) -> tuple[EditJob[Edit, str], ...]:
    with with_shifted_module():
        scope = Scope("profile", SHIFTED)
        pending = diff(schema_of(ShiftedData), stored, wanted, scope)
        units: dict[str, Json] = {SHIFTED: {"id": 11, "version": 1, "data": stored}}
        made = module_jobs(
            {SHIFTED: pending},
            ends_of({SHIFTED: pending}, units, [SHIFTED], "profile"),
            marks=shifted_marks,
            exists=lambda _: False,
            ordered=lambda fact: (fact,),
            others=(),
            layer="profile",
        )
    assert made.unplaced == ()
    return made.jobs


def vlan_pointer(index: int) -> tuple[str, Pointer]:
    return "vlan 10", Pointer(SHIFTED, fold(vlan_at(index)), vlan_at(index))


def test_a_positional_removal_moves_the_pointer_after_it() -> None:
    (removal,) = shifted_jobs(shifted(("a", NONE), ("b", 10)), shifted(("b", 10)))
    assert isinstance(removal.edit, Remove)
    assert removal.job.stops_pointing == frozenset({vlan_pointer(1)})
    assert removal.job.starts_pointing == (vlan_pointer(0),)


def test_a_positional_move_to_the_front_moves_the_pointer_it_passes() -> None:
    stored = shifted(("a", NONE), ("b", 10), ("c", NONE))
    (move,) = shifted_jobs(stored, shifted(("c", NONE), ("a", NONE), ("b", 10)))
    assert isinstance(move.edit, Move)
    assert move.job.stops_pointing == frozenset({vlan_pointer(1)})
    assert move.job.starts_pointing == (vlan_pointer(2),)


def test_a_positional_move_behind_a_pointer_leaves_it_in_place() -> None:
    stored = shifted(("a", 10), ("b", NONE), ("c", NONE))
    (move,) = shifted_jobs(stored, shifted(("a", 10), ("c", NONE), ("b", NONE)))
    assert isinstance(move.edit, Move)
    assert (move.job.stops_pointing, move.job.starts_pointing) == (frozenset(), ())
