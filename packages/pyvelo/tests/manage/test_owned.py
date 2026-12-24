from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Final, Literal, TypeAliasType, get_args

from pyvelo.core.json import ABSENT, Json, Value
from pyvelo.manage import overlay
from pyvelo.manage.compare import FieldOutcome, compare_field, compare_resource
from pyvelo.manage.flatten import FieldPath, Flat, flatten, starts_with, under
from pyvelo.manage.life import Life
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import DEFAULT_RULES, DefaultRuleAction, Priority
from pyvelo.manage.model.profile import FirewallMatch, FirewallRule, Segment
from pyvelo.manage.owned import Verdict, kept, owned
from pyvelo.manage.state import state_after
from pyvelo.manage.steps import Write

type Kind = Literal[
    "new", "recorded", "stand-in", "abandoned", "leaving", "missing", "not ours"
]
type Rest = Literal["absent", "nothing", "more"]
type DSegment = Literal["with rules", "other", "{}", "omitted"]
type DRule = Literal["A", "B", "C", "{}"]
type PRule = Literal["A"]
type ORule = Literal["A", "B", "held"]
type DRules = DRule | None
type PRules = PRule | None
type ORules = ORule | None
type Record = Literal["none", "P", "D, P where held"]


def members[T](alias: TypeAliasType) -> tuple[T, ...]:
    return get_args(alias.__value__)


def members_or_none[T](alias: TypeAliasType) -> tuple[T | None, ...]:
    return (*get_args(alias.__value__), None)


KEY: Final = ResourceKey("Profile", "p1")
OWNER: Final[FieldPath] = ("segments", GLOBAL_SEGMENT)
RULES_PATH: Final[FieldPath] = (*OWNER, "default_rules")
PRIORITIES: Final[Mapping[str, Priority]] = {"A": "high", "B": "normal", "C": "low"}
ONE_FIREWALL_RULE: Final = (
    FirewallRule(name="r1", match=FirewallMatch(), action="allow"),
)
KINDS: Final[tuple[Kind, ...]] = members(Kind)
REACHED: Final[frozenset[Kind]] = frozenset(
    {"new", "recorded", "stand-in", "abandoned", "leaving"}
)
STAND_IN: Final[frozenset[Kind]] = frozenset({"stand-in", "abandoned"})
D_SEGMENTS: Final[tuple[DSegment, ...]] = members(DSegment)
D_RULES: Final[tuple[DRules, ...]] = members_or_none(DRule)
P_RULES: Final[tuple[PRules, ...]] = members_or_none(PRule)
O_RULES: Final[tuple[ORules, ...]] = members_or_none(ORule)
RESTS: Final[tuple[Rest, ...]] = members(Rest)
DIVERGED: Final = frozenset({FieldOutcome.DRIFT, FieldOutcome.CONFLICT})
SPEC_KEYS: Final = ("p", "d", "o", "rest")


@dataclass(frozen=True)
class Case:
    kind: Kind
    d_segment: DSegment
    d_rules: DRules
    p_rules: PRules
    p_rest: Rest
    o_rules: ORules
    o_rest: Rest


@dataclass(frozen=True)
class Row:
    name: str
    kinds: frozenset[Kind] | None
    d_rules: frozenset[DRules] | None
    p_rules: frozenset[PRules] | None
    o_rules: frozenset[ORules] | None
    o_rests: frozenset[Rest] | None
    verdicts: frozenset[Verdict] | None
    outcomes: frozenset[FieldOutcome] | None
    keeps_vcos: bool = True
    record: Record = "none"

    def matches(self, c: Case) -> bool:
        return (
            allows(self.kinds, c.kind)
            and allows(self.d_rules, c.d_rules)
            and allows(self.p_rules, c.p_rules)
            and allows(self.o_rules, c.o_rules)
            and allows(self.o_rests, c.o_rest)
        )


def allows[T](allowed: frozenset[T] | None, value: T) -> bool:
    return allowed is None or value in allowed


def pick[T](text: str, domain: tuple[T, ...]) -> frozenset[T] | None:
    if text == "*":
        return None
    named = {"-" if v is None else str(v): v for v in domain}
    try:
        return frozenset(named[v] for v in text.split("|"))
    except KeyError as unknown:
        raise ValueError(text) from unknown


def row(
    spec: str,
    verdicts: frozenset[Verdict] | None,
    outcomes: frozenset[FieldOutcome] | None,
    *,
    keeps_vcos: bool = True,
    record: Record = "none",
) -> Row:
    name, conditions = spec.split(": ")
    kinds, *pairs = conditions.split(" ")
    given: dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or key not in SPEC_KEYS or key in given:
            raise ValueError(spec)
        given[key] = value
    return Row(
        name,
        pick(kinds.replace("_", " "), KINDS),
        pick(given.get("d", "-"), D_RULES),
        pick(given.get("p", "*"), P_RULES),
        pick(given.get("o", "*"), O_RULES),
        pick(given.get("rest", "*"), RESTS),
        verdicts,
        outcomes,
        keeps_vcos,
        record,
    )


NO_VERDICTS: Final[frozenset[Verdict]] = frozenset()
VERDICT_NOTHING: Final[frozenset[Verdict]] = frozenset({"nothing"})
VERDICT_RELEASED: Final[frozenset[Verdict]] = frozenset({"released"})
VERDICT_COMPARE: Final[frozenset[Verdict]] = frozenset({"compare"})
UNCHECKED_VERDICTS: Final[frozenset[Verdict] | None] = None
NO_OUTCOMES: Final[frozenset[FieldOutcome]] = frozenset()
OUTCOME_RELEASED: Final = frozenset({FieldOutcome.RELEASED})
OUTCOME_HELD: Final = frozenset({FieldOutcome.HELD})
OUTCOMES_FROM_VALUES: Final[frozenset[FieldOutcome] | None] = None
ROWS: Final = (
    row(
        "absent everywhere: recorded|stand-in|abandoned|leaving p=- o=-",
        NO_VERDICTS,
        NO_OUTCOMES,
    ),
    row(
        "new, its segment absent in the VCO: new p=- o=- rest=absent",
        NO_VERDICTS,
        NO_OUTCOMES,
    ),
    row("new, unstated, the VCO holds it: new p=- o=A|B", NO_VERDICTS, NO_OUTCOMES),
    row(
        "recorded, never stated, the VCO holds it: recorded p=- o=A|B",
        VERDICT_NOTHING,
        NO_OUTCOMES,
    ),
    row(
        "new, unstated, the VCO's segment lacks it: new p=- o=- rest=nothing|more",
        NO_VERDICTS,
        NO_OUTCOMES,
    ),
    row(
        "released, the VCO unchanged: recorded p=A o=A",
        VERDICT_RELEASED,
        OUTCOME_RELEASED,
    ),
    row(
        "released, the VCO changed or dropped it: recorded p=A o=B|-",
        VERDICT_RELEASED,
        OUTCOME_RELEASED,
    ),
    row(
        "unrecorded engine-made resource, the VCO holds it: stand-in o=A|B",
        VERDICT_NOTHING,
        NO_OUTCOMES,
    ),
    row(
        "abandoned engine-made resource, the VCO holds it: abandoned o=A|B",
        VERDICT_NOTHING,
        NO_OUTCOMES,
    ),
    row(
        "stated: new|recorded|stand-in d=A|B|C o=A|B|-",
        VERDICT_COMPARE,
        OUTCOMES_FROM_VALUES,
        keeps_vcos=False,
        record="D, P where held",
    ),
    row(
        "stated, the VCO's value held: recorded|stand-in d=A|B|C o=held",
        VERDICT_COMPARE,
        OUTCOME_HELD,
        keeps_vcos=False,
        record="P",
    ),
    row(
        "released over a held value: recorded p=A o=held",
        VERDICT_RELEASED,
        OUTCOME_RELEASED,
    ),
    row(
        "never stated, held in the VCO: "
        "new|recorded|stand-in|abandoned|leaving p=- o=held",
        NO_VERDICTS,
        NO_OUTCOMES,
    ),
    row(
        "released as the resource leaves the files: leaving p=A",
        VERDICT_RELEASED,
        OUTCOME_RELEASED,
    ),
    row(
        "leaving the files, never stated, the VCO holds it: leaving p=- o=A|B",
        VERDICT_NOTHING,
        NO_OUTCOMES,
    ),
    row(
        "missing in the VCO or not ours: missing|not_ours d=*",
        UNCHECKED_VERDICTS,
        NO_OUTCOMES,
    ),
)


def impossible(c: Case) -> bool:
    no_previous = c.kind in ("new", "stand-in", "abandoned", "not ours")
    no_desired = c.kind in ("leaving", "abandoned")
    return (
        (c.p_rules is not None and c.p_rest == "absent")
        or (c.o_rules is not None and c.o_rest == "absent")
        or (no_previous and (c.p_rules, c.p_rest) != (None, "absent"))
        or (c.kind == "missing" and (c.o_rules, c.o_rest) != (None, "absent"))
        or (no_desired and (c.d_segment, c.d_rules) != ("omitted", None))
        or ((c.d_segment == "with rules") != (c.d_rules is not None))
        or (c.kind == "new" and c.o_rules == "held")
    )


def cases() -> Iterator[Case]:
    every = (
        Case(kind, d_segment, d_rules, p_rules, p_rest, o_rules, o_rest)
        for kind in KINDS
        for d_segment in D_SEGMENTS
        for d_rules in D_RULES
        for p_rules in P_RULES
        for p_rest in RESTS
        for o_rules in O_RULES
        for o_rest in RESTS
    )
    return (c for c in every if not impossible(c))


@dataclass(frozen=True)
class Inputs:
    previous: Flat | None
    desired: Flat | None
    observed: Flat | None
    held: Mapping[FieldPath, str]
    stand_in: bool

    def compared(self) -> tuple[Flat | None, Flat | None, Flat | None]:
        before = self.observed if self.stand_in else self.previous
        return before, self.desired, self.observed


def rows_for(c: Case, i: Inputs) -> list[tuple[str, Row]]:
    if c.d_rules == "{}":
        twin = replace(c, d_segment="{}", d_rules=None)
        found = [
            (f"stated empty, as {r.name}", replace(r, keeps_vcos=False))
            for r in plain(twin)
        ]
    else:
        found = [(r.name, r) for r in plain(c)]
    if segment_held(c, i):
        return [(f"{n}, its segment held", replace(r, record="P")) for n, r in found]
    return found


def plain(c: Case) -> list[Row]:
    return [r for r in ROWS if r.matches(c)]


def segment(rules: DRules | ORules, rest: Rest) -> Segment | None:
    if rest == "absent":
        return None
    firewall = ONE_FIREWALL_RULE if rest == "more" else ()
    if rules == "{}":
        return Segment.model_construct(firewall=firewall, default_rules={})
    if rules is None or rules == "held":
        return Segment(firewall=firewall)
    action = DefaultRuleAction(priority=PRIORITIES[rules])
    return Segment(
        firewall=firewall, default_rules=dict.fromkeys(DEFAULT_RULES, action)
    )


def profile_model(holding: Segment | None) -> Profile:
    segments = {} if holding is None else {GLOBAL_SEGMENT: holding}
    return Profile.model_construct(kind="Profile", name="p1", segments=segments)


def profile(holding: Segment | None) -> Flat:
    return flatten(profile_model(holding))


def desired_segment(c: Case) -> Segment | None:
    rules: DRules = c.d_rules if c.d_segment == "with rules" else None
    rests: Mapping[DSegment, Rest] = {"other": "more", "omitted": "absent"}
    return segment(rules, rests.get(c.d_segment, "nothing"))


def inputs(c: Case) -> Inputs:
    recorded = c.kind in ("recorded", "leaving", "missing")
    previous = profile(segment(c.p_rules, c.p_rest)) if recorded else None
    leaving = c.kind in ("leaving", "abandoned")
    desired = None if leaving else profile(desired_segment(c))
    unread = c.kind in ("new", "missing")
    observed = None if unread else profile(segment(c.o_rules, c.o_rest))
    held: dict[FieldPath, str] = {RULES_PATH: "held"} if c.o_rules == "held" else {}
    return Inputs(
        previous,
        desired,
        observed,
        held if observed is not None else {},
        c.kind in STAND_IN,
    )


def at_rules(flat: Flat | None) -> dict[FieldPath, Json]:
    return {} if flat is None else under(flat.leaves, (RULES_PATH,))


def holds_only_rules(flat: Flat | None) -> bool:
    inside = [] if flat is None else [p for p in flat.leaves if starts_with(p, OWNER)]
    return bool(inside) and all(starts_with(p, RULES_PATH) for p in inside)


def owner_values(c: Case, i: Inputs) -> tuple[Value, Value, Value]:
    before, desired, observed = i.compared()
    stated_empty = desired is not None and desired.leaves.get(OWNER) == {}

    def at_owner(flat: Flat | None, *, read: bool) -> Value:
        value = ABSENT if flat is None else flat.leaves.get(OWNER, ABSENT)
        return ABSENT if read and value == {} and not stated_empty else value

    seen = at_owner(observed, read=True)
    if stated_empty and holds_only_rules(observed):
        seen = {}
    was = at_owner(before, read=c.kind in STAND_IN)
    if stated_empty and holds_only_rules(before) and seen == {}:
        was = {}
    return was, at_owner(desired, read=False), seen


def segment_held(c: Case, i: Inputs) -> bool:
    if c.kind not in REACHED or i.desired is None:
        return False
    return compare_field(*owner_values(c, i)) in DIVERGED


def outcome(maps: list[dict[FieldPath, Json]], path: FieldPath) -> FieldOutcome:
    values: list[Value] = [m.get(path, ABSENT) for m in maps]
    return compare_field(*values)


def expected_record(row: Row, i: Inputs) -> Mapping[FieldPath, Json]:
    p, d, o = maps = [at_rules(f) for f in i.compared()]
    match row.record:
        case "none":
            return {}
        case "P":
            return p
        case "D, P where held":
            held = {
                x
                for x in p.keys() | d.keys() | o.keys()
                if outcome(maps, x) in DIVERGED
            }
            return {x: v for x, v in d.items() if x not in held} | {
                x: v for x, v in p.items() if x in held
            }


def sends_wrongly(c: Case, row: Row) -> bool:
    vco = profile_model(segment(c.o_rules, c.o_rest))
    wanted = profile_model(desired_segment(c))
    put = Write(KEY, "QOS", (), "build", creation=True)
    sent = flatten(overlay.written(vco, wanted, put, new=True, held=()))
    return at_rules(sent) != at_rules(flatten(vco if row.keeps_vcos else wanted))


def differences(c: Case, i: Inputs, row: Row) -> list[str]:
    comparison = compare_resource(
        KEY,
        i.previous,
        i.desired,
        i.observed,
        unfinished=i.previous is None and c.kind != "not ours",
        life=Life.RECORDED,
        held=i.held,
        retired=True,
    )
    changes = [ch for ch in comparison.changes if starts_with(ch.path, RULES_PATH)]
    outcomes = frozenset(ch.outcome for ch in changes)
    before, desired, observed = i.compared()
    maps = [at_rules(f) for f in (before, desired, observed)]
    wanted = row.outcomes
    if wanted is None:
        wanted = frozenset(outcome(maps, x) for x in set().union(*maps))
        wanted -= {FieldOutcome.NOTHING}
    found = [] if outcomes == wanted else [f"outcomes {sorted(outcomes)}"]
    if c.kind not in REACHED:
        return found + ([] if row.verdicts is None else ["verdicts"])
    rule = owned(Profile, before, desired, observed, stand_in=i.stand_in)
    verdicts = frozenset(
        rule.verdict(p) for p in rule.paths if starts_with(p, RULES_PATH)
    )
    if verdicts != row.verdicts:
        found.append(f"verdicts {sorted(verdicts)}")
    owners = tuple(
        leaves.get(OWNER, ABSENT)
        for leaves in (rule.previous, rule.desired, rule.observed)
    )
    if owners != owner_values(c, i):
        found.append(f"owner {owners}")
    if i.desired is None:
        return found
    written = desired_segment(c)
    stated = None if written is None else written.default_rules
    if kept(Segment, "default_rules", stated) != row.keeps_vcos:
        found.append("kept")
    if c.kind == "new" and c.d_rules != "{}" and sends_wrongly(c, row):
        found.append("written")
    settled = {FieldOutcome.APPLY, FieldOutcome.CONVERGED, FieldOutcome.RELEASED}
    unsettled = {ch.path for ch in comparison.changes if ch.outcome not in settled}
    state = state_after(i.previous, i.desired, unsettled)
    if at_rules(state) != expected_record(row, i):
        found.append("record")
    return found


def test_every_case_matches_exactly_one_row() -> None:
    assert len({r.name for r in ROWS}) == len(ROWS)
    unmatched = [
        f"{c}: {[n for n, _ in found]}"
        for c in cases()
        if len(found := rows_for(c, inputs(c))) != 1
    ]
    assert not unmatched, "\n".join(unmatched)


def failures(c: Case) -> Iterator[str]:
    i = inputs(c)
    for name, row in rows_for(c, i):
        if found := differences(c, i, row):
            yield f"{name} {c}: {found}"


def test_every_case_gives_its_rows_columns() -> None:
    wrong = [message for c in cases() for message in failures(c)]
    assert not wrong, "\n".join(wrong)


def test_an_unmarked_optional_field_left_unstated_is_not_kept() -> None:
    assert kept(Segment, "default_rules", None)
    assert not kept(Segment, "vpn", None)
    assert not kept(Segment, "cloud_security", None)
