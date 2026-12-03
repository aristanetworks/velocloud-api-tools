import copy
from typing import Any, Final

from hub_helpers import backhaul_rule
from pyvelo.engine.diff import Add, Edit, Move, Remove, Replace, diff
from pyvelo.engine.jobs import (
    EditJob,
    Footprint,
    Pointer,
    ends_of,
    fold,
    module_jobs,
)
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.order import Job
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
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
        ends_of({QOS: pending}, units, [QOS]),
        marks=marks,
        exists=lambda _: False,
        ordered=lambda fact: (fact,),
        others=others,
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


DS: Final = "deviceSettings"
SUBINTERFACES: Final = Path(
    (
        FieldStep("models"),
        EntryStep("edge1000qat"),
        FieldStep("routedInterfaces"),
        ItemStep("GE3"),
        FieldStep("subinterfaces"),
    )
)


def subinterfaces(*held: tuple[int, int]) -> Json:
    items: list[Json] = [{"subinterfaceId": n, "segmentId": s} for n, s in held]
    routed: Json = {"name": "GE3", "subinterfaces": items}
    return {"models": {"edge1000qat": {"routedInterfaces": [routed]}}}


def segment_at(index: int) -> Path:
    return SUBINTERFACES.child(AtStep(index)).child(FieldStep("segmentId"))


def ds_marks(module: str, data: Json) -> Footprint[str]:
    assert module == DS
    models = data.get("models") if is_dict(data) else None
    model = models.get("edge1000qat") if is_dict(models) else None
    routed = model.get("routedInterfaces") if is_dict(model) else None
    first = routed[0] if is_list(routed) and routed else None
    items = first.get("subinterfaces") if is_dict(first) else None
    points_at = tuple(
        (f"segment {item['segmentId']}", segment_at(index))
        for index, item in enumerate(items if is_list(items) else [])
        if is_dict(item) and item["segmentId"] != -1
    )
    return Footprint((), points_at, ())


def ds_jobs(stored: Json, wanted: Json) -> tuple[EditJob[Edit, str], ...]:
    pending = diff(schema_of(MODULE_ROOTS[DS]), stored, wanted, Scope("profile", DS))
    units: dict[str, Json] = {DS: {"id": 11, "version": 1, "data": stored}}
    made = module_jobs(
        {DS: pending},
        ends_of({DS: pending}, units, [DS]),
        marks=ds_marks,
        exists=lambda _: False,
        ordered=lambda fact: (fact,),
        others=(),
    )
    assert made.unplaced == ()
    return made.jobs


def ds_pointer(index: int) -> tuple[str, Pointer]:
    return "segment 0", Pointer(DS, fold(segment_at(index)), segment_at(index))


def test_a_positional_removal_moves_the_pointer_after_it() -> None:
    (removal,) = ds_jobs(subinterfaces((1, -1), (2, 0)), subinterfaces((2, 0)))
    assert isinstance(removal.edit, Remove)
    assert removal.job.stops_pointing == frozenset({ds_pointer(1)})
    assert removal.job.starts_pointing == (ds_pointer(0),)


def test_a_positional_move_to_the_front_moves_the_pointer_it_passes() -> None:
    stored = subinterfaces((1, -1), (2, 0), (3, -1))
    (move,) = ds_jobs(stored, subinterfaces((3, -1), (1, -1), (2, 0)))
    assert isinstance(move.edit, Move)
    assert move.job.stops_pointing == frozenset({ds_pointer(1)})
    assert move.job.starts_pointing == (ds_pointer(2),)


def test_a_positional_move_behind_a_pointer_leaves_it_in_place() -> None:
    stored = subinterfaces((1, 0), (2, -1), (3, -1))
    (move,) = ds_jobs(stored, subinterfaces((1, 0), (3, -1), (2, -1)))
    assert isinstance(move.edit, Move)
    assert (move.job.stops_pointing, move.job.starts_pointing) == (frozenset(), ())
