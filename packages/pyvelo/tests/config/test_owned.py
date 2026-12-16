from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Final, Literal

from pyvelo.config import overlay
from pyvelo.config.compare import FieldOutcome, compare_field, compare_resource
from pyvelo.config.flatten import FieldPath, Flat, flatten, starts_with, under
from pyvelo.config.model import Profile, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.policy import DEFAULT_RULES, DefaultRuleAction, Priority
from pyvelo.config.model.profile import FirewallMatch, FirewallRule, Segment
from pyvelo.config.owned import Verdict, kept, owned
from pyvelo.config.state import state_after
from pyvelo.config.steps import Write
from pyvelo.core.json import ABSENT, Json, Value

type Kind = Literal[
    "new", "recorded", "stand-in", "abandoned", "leaving", "missing", "not ours"
]
type Rest = Literal["absent", "nothing", "more"]
type DSegment = Literal["with F", "other", "{}", "omitted"]
type DRules = Literal["A", "B", "C", "{}"] | None
type PRules = Literal["A"] | None
type ORules = Literal["A", "B", "held"] | None
type Record = Literal["none", "P", "D, P where held"]

KEY: Final = ResourceKey("Profile", "p1")
OWNER: Final[FieldPath] = ("segments", GLOBAL_SEGMENT)
F: Final[FieldPath] = (*OWNER, "default_rules")
PRIORITIES: Final[Mapping[str, Priority]] = {"A": "high", "B": "normal", "C": "low"}
OTHER: Final = (FirewallRule(name="r1", match=FirewallMatch(), action="allow"),)
KINDS: Final[tuple[Kind, ...]] = (
    "new",
    "recorded",
    "stand-in",
    "abandoned",
    "leaving",
    "missing",
    "not ours",
)
REACHED: Final[frozenset[Kind]] = frozenset(
    {"new", "recorded", "stand-in", "abandoned", "leaving"}
)
STAND_IN: Final[frozenset[Kind]] = frozenset({"stand-in", "abandoned"})
D_SEGMENTS: Final[tuple[DSegment, ...]] = ("with F", "other", "{}", "omitted")
D_RULES: Final[tuple[DRules, ...]] = ("A", "B", "C", "{}", None)
P_RULES: Final[tuple[PRules, ...]] = ("A", None)
O_RULES: Final[tuple[ORules, ...]] = ("A", "B", "held", None)
RESTS: Final[tuple[Rest, ...]] = ("absent", "nothing", "more")
DIVERGED: Final = frozenset({FieldOutcome.DRIFT, FieldOutcome.CONFLICT})
DOMAINS: Final[Mapping[str, tuple[str, tuple[str | None, ...]]]] = {
    "p": ("p_rules", P_RULES),
    "d": ("d_rules", D_RULES),
    "o": ("o_rules", O_RULES),
    "rest": ("o_rest", RESTS),
}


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
    when: Mapping[str, frozenset[str | None] | None]
    verdicts: frozenset[Verdict] | None
    outcomes: frozenset[FieldOutcome] | None
    keeps_vcos: bool = True
    record: Record = "none"

    def matches(self, c: Case) -> bool:
        return all(
            allowed is None or getattr(c, name) in allowed
            for name, allowed in self.when.items()
        )


def pick(text: str, domain: tuple[str | None, ...]) -> frozenset[str | None] | None:
    if text == "*":
        return None
    values = frozenset(None if v == "-" else v for v in text.split("|"))
    if not values <= set(domain):
        raise ValueError(text)
    return values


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
    given = {"d": "-"}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or key not in DOMAINS:
            raise ValueError(spec)
        given[key] = value
    when = {"kind": pick(kinds.replace("_", " "), KINDS)}
    for key, (attribute, domain) in DOMAINS.items():
        when[attribute] = pick(given.get(key, "*"), domain)
    return Row(name, when, verdicts, outcomes, keeps_vcos, record)


NONE: Final[frozenset[Verdict]] = frozenset()
NOTHING: Final[frozenset[Verdict]] = frozenset({"nothing"})
RELEASED: Final[frozenset[Verdict]] = frozenset({"released"})
COMPARED: Final[frozenset[Verdict]] = frozenset({"compare"})
QUIET: Final[frozenset[FieldOutcome]] = frozenset()
RELEASE: Final = frozenset({FieldOutcome.RELEASED})
HELD_ONLY: Final = frozenset({FieldOutcome.HELD})
ROWS: Final = (
    row("absent everywhere: recorded|stand-in|abandoned|leaving p=- o=-", NONE, QUIET),
    row("new, its segment absent in the VCO: new p=- o=- rest=absent", NONE, QUIET),
    row("new, unstated, the VCO holds it: new p=- o=A|B", NONE, QUIET),
    row("recorded, never stated, the VCO holds it: recorded p=- o=A|B", NOTHING, QUIET),
    row(
        "new, unstated, the VCO's segment lacks it: new p=- o=- rest=nothing|more",
        NONE,
        QUIET,
    ),
    row("released, the VCO unchanged: recorded p=A o=A", RELEASED, RELEASE),
    row(
        "released, the VCO changed or dropped it: recorded p=A o=B|-", RELEASED, RELEASE
    ),
    row(
        "unrecorded engine-made resource, the VCO holds it: stand-in o=A|B",
        NOTHING,
        QUIET,
    ),
    row(
        "abandoned engine-made resource, the VCO holds it: abandoned o=A|B",
        NOTHING,
        QUIET,
    ),
    row(
        "stated: new|recorded|stand-in d=A|B|C o=A|B|-",
        COMPARED,
        None,
        keeps_vcos=False,
        record="D, P where held",
    ),
    row(
        "stated, the VCO's value held: recorded|stand-in d=A|B|C o=held",
        COMPARED,
        HELD_ONLY,
        keeps_vcos=False,
        record="P",
    ),
    row("released over a held value: recorded p=A o=held", RELEASED, RELEASE),
    row(
        "never stated, held in the VCO: "
        "new|recorded|stand-in|abandoned|leaving p=- o=held",
        NONE,
        QUIET,
    ),
    row("released as the resource leaves the files: leaving p=A", RELEASED, RELEASE),
    row(
        "leaving the files, never stated, the VCO holds it: leaving p=- o=A|B",
        NOTHING,
        QUIET,
    ),
    row("missing in the VCO or not ours: missing|not_ours d=*", None, QUIET),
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
        or ((c.d_segment == "with F") != (c.d_rules is not None))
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


def rows_for(c: Case) -> list[tuple[str, Row]]:
    if c.d_rules == "{}":
        twin = replace(c, d_segment="{}", d_rules=None)
        found = [
            (f"stated empty, as {r.name}", replace(r, keeps_vcos=False))
            for r in plain(twin)
        ]
    else:
        found = [(r.name, r) for r in plain(c)]
    if segment_held(c):
        return [(f"{n}, its segment held", replace(r, record="P")) for n, r in found]
    return found


def plain(c: Case) -> list[Row]:
    return [r for r in ROWS if r.matches(c)]


def segment(rules: DRules | ORules, rest: Rest) -> Segment | None:
    if rest == "absent":
        return None
    firewall = OTHER if rest == "more" else ()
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
    rules: DRules = c.d_rules if c.d_segment == "with F" else None
    rests: Mapping[DSegment, Rest] = {"other": "more", "omitted": "absent"}
    return segment(rules, rests.get(c.d_segment, "nothing"))


@dataclass(frozen=True)
class Inputs:
    previous: Flat | None
    desired: Flat | None
    observed: Flat | None
    held: Mapping[FieldPath, str]

    def compared(self, c: Case) -> tuple[Flat | None, Flat | None, Flat | None]:
        before = self.observed if c.kind in STAND_IN else self.previous
        return before, self.desired, self.observed


def inputs(c: Case) -> Inputs:
    recorded = c.kind in ("recorded", "leaving", "missing")
    previous = profile(segment(c.p_rules, c.p_rest)) if recorded else None
    leaving = c.kind in ("leaving", "abandoned")
    desired = None if leaving else profile(desired_segment(c))
    unread = c.kind in ("new", "missing")
    observed = None if unread else profile(segment(c.o_rules, c.o_rest))
    held: dict[FieldPath, str] = {F: "held"} if c.o_rules == "held" else {}
    return Inputs(previous, desired, observed, held if observed is not None else {})


def at_f(flat: Flat | None) -> dict[FieldPath, Json]:
    return {} if flat is None else under(flat.leaves, (F,))


def injected_expected(c: Case) -> frozenset[str]:
    i = inputs(c)
    if c.kind not in REACHED or i.desired is None or i.desired.leaves.get(OWNER) != {}:
        return frozenset()
    before, _, observed = i.compared(c)
    return frozenset(
        name
        for name, flat in (("P", before), ("O", observed))
        if flat is not None
        and (inside := [p for p in flat.leaves if starts_with(p, OWNER)])
        and all(starts_with(p, F) for p in inside)
    )


def segment_held(c: Case) -> bool:
    i = inputs(c)
    if c.kind not in REACHED or i.desired is None:
        return False
    injected = injected_expected(c)
    values = [
        {}
        if name in injected
        else (ABSENT if f is None else f.leaves.get(OWNER, ABSENT))
        for name, f in zip("PDO", i.compared(c), strict=True)
    ]
    return compare_field(*values) in DIVERGED


def outcome(maps: list[dict[FieldPath, Json]], path: FieldPath) -> FieldOutcome:
    values: list[Value] = [m.get(path, ABSENT) for m in maps]
    return compare_field(*values)


def expected_record(row: Row, c: Case) -> Mapping[FieldPath, Json]:
    p, d, o = maps = [at_f(f) for f in inputs(c).compared(c)]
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
    sent = flatten(overlay.written(vco, wanted, put, new=True))
    return at_f(sent) != at_f(flatten(vco if row.keeps_vcos else wanted))


def differences(c: Case, row: Row) -> list[str]:
    i = inputs(c)
    comparison = compare_resource(
        KEY,
        i.previous,
        i.desired,
        i.observed,
        engine_created=c.kind != "not ours",
        held=i.held,
    )
    changes = [ch for ch in comparison.changes if starts_with(ch.path, F)]
    outcomes = frozenset(ch.outcome for ch in changes)
    maps = [at_f(f) for f in i.compared(c)]
    wanted = row.outcomes
    if wanted is None:
        wanted = frozenset(outcome(maps, x) for x in set().union(*maps))
        wanted -= {FieldOutcome.NOTHING}
    found = [] if outcomes == wanted else [f"outcomes {sorted(outcomes)}"]
    if c.kind not in REACHED:
        return found + ([] if row.verdicts is None else ["verdicts"])
    before, desired, observed = i.compared(c)
    rule = owned(Profile, before, desired, observed, stand_in=c.kind in STAND_IN)
    paths = rule.previous.keys() | rule.desired.keys() | rule.observed.keys()
    verdicts = frozenset(
        rule.verdict(p, rule.previous.get(p, ABSENT), rule.desired.get(p, ABSENT))
        for p in paths
        if starts_with(p, F)
    )
    if verdicts != row.verdicts:
        found.append(f"verdicts {sorted(verdicts)}")
    injected = frozenset(
        name
        for name, flat, leaves in (
            ("P", before, rule.previous),
            ("O", observed, rule.observed),
        )
        if OWNER in leaves and (flat is None or OWNER not in flat.leaves)
    )
    if injected != injected_expected(c):
        found.append(f"injected {sorted(injected)}")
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
    if at_f(state) != expected_record(row, c):
        found.append("record")
    return found


def test_every_case_matches_exactly_one_row() -> None:
    assert len({r.name for r in ROWS}) == len(ROWS)
    unmatched = [
        f"{c}: {[n for n, _ in rows_for(c)]}" for c in cases() if len(rows_for(c)) != 1
    ]
    assert not unmatched, "\n".join(unmatched)


def test_every_case_gives_its_rows_columns() -> None:
    wrong = [
        f"{name} {c}: {found}"
        for c in cases()
        for name, row in rows_for(c)
        if (found := differences(c, row))
    ]
    assert not wrong, "\n".join(wrong)


def test_an_unmarked_optional_field_left_unstated_is_not_kept() -> None:
    assert kept(Segment, "default_rules", None)
    assert not kept(Segment, "vpn", None)
    assert not kept(Segment, "cloud_security", None)
