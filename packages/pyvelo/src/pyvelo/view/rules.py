"""The firewall and business policy sections: switches, and the rules in order."""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, get_args

from pyvelo.client.models.configuration.firewall.common import FirewallRuleAction
from pyvelo.core import Origin
from pyvelo.core.json import ABSENT, Absent, Json
from pyvelo.manage.bindings.base import Names, Unrepresentable
from pyvelo.manage.bindings.business_policy_get import (
    DEFAULT_MATCH,
    DEFAULT_PROTOCOLS,
    DEFAULT_ROUTE_TYPES,
    conditional_backhaul,
)
from pyvelo.manage.bindings.firewall_get import COMMENTS_KEY, comment_messages
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    segment_refs,
)
from pyvelo.manage.bindings.policy_action_get import Place
from pyvelo.manage.bindings.rules_get import GROUP_KINDS, SIDE_KEYS
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.model.policy import DEFAULT_SCOPES
from pyvelo.manage.model.rule_match import Side
from pyvelo.manage.state_text import json_text
from pyvelo.view.answer import (
    Item,
    Unseen,
    bracketed,
    clipped,
    counted,
    shown_name,
)
from pyvelo.view.layers import LayeredSegment, Subject, label
from pyvelo.view.lines import NO_PROFILE
from pyvelo.view.match_text import (
    FROM_AND_TO,
    MATCH,
    MATCH_CELLS,
    VLAN_TYPE_KEY,
    Cell,
    Matched,
    match_words,
)
from pyvelo.view.policy_text import (
    ACTION,
    Given,
    action_cell,
    policy_words,
    scope_text,
)
from pyvelo.view.rule_table import DEFAULT_MARK, IP_NOT_STATED, RuleItem
from pyvelo.view.section import Shown
from pyvelo.view.stored_rule import Problem, Say, StoredRule, flag, one_of, text

_LONGEST_COMMENT: Final = 160
_ROOM_FOR_PROBLEMS: Final = 200
_NO_RULES: Final = "  no rules"
_FIREWALL: Final = "firewall_enabled"
_STATEFUL: Final = "stateful_firewall_enabled"


def _stored_name(row: Mapping[str, Json]) -> str:
    name = row.get("name")
    return name if isinstance(name, str) else ""


def _listed(problems: list[Problem]) -> str:
    """*problems* for one line; past its room, the fields without their values."""
    room, said = _ROOM_FOR_PROBLEMS, list[str]()
    for problem in problems:
        text = problem.short if len(problem.short) <= room else problem.field
        room -= len(text)
        said.append(text)
    return ", ".join(said)


def _with_problems(words: str, problems: list[Problem], *, otherwise: str) -> str:
    """*words* and what is not understood; *otherwise* where there is neither."""
    unknown = [f"not understood: {_listed(problems)}"] if problems else []
    return ", ".join([*filter(None, [words]), *unknown]) or otherwise


def _cell(problem: Problem) -> Cell | None:
    """The cell of a rule table that *problem* belongs in, if there is one."""
    part, *inner = problem.path
    key = str(inner[0]) if inner else ""
    if part == MATCH:
        return MATCH_CELLS.get(key)
    if part == ACTION:
        return action_cell(key)
    if part == COMMENTS_KEY:
        return "comment"
    return "action" if part in _FIREWALL_EXTRAS else None


def _sides(problem: Problem) -> tuple[Side, ...]:
    """The sides of a rule that *problem* may limit."""
    if problem.path == (ACTION, "routeType"):
        return ("destination",)
    if problem.path[0] != MATCH:
        return ()
    cell = _cell(problem)
    if cell is None or problem.path[1:] in (("ipVersion",), (VLAN_TYPE_KEY,)):
        return tuple(FROM_AND_TO)
    return tuple(side for side, word in FROM_AND_TO.items() if word == cell)


@dataclass(frozen=True)
class _At:
    """Where a rule stands: its table heading, its number there, and its layer."""

    segment: str
    segment_id: Json
    heading: str
    number: str
    origin: Origin
    named: str
    """The number and name as a sentence begins with them."""


def _rule_item(  # noqa: PLR0913 (a rule's parts, each by keyword)
    subject: Subject,
    row: Mapping[str, Json],
    rule: StoredRule,
    at: _At,
    *,
    matched: Matched,
    given: Given,
    scope: str = "",
    comment: str = "",
    made: str | None = None,
) -> RuleItem:
    """The rule in *row*; its match is left out of the sentence where it is *made*."""
    unknown = rule.problems(MATCH)
    others = rule.problems(*(part for part in _parts(rule) if part != MATCH))
    said = ", ".join(filter(None, (matched.text, scope)))
    match = _with_problems(said, unknown, otherwise="any")
    action = _with_problems(given.text, others, otherwise="unknown action")
    sentence = action if match == made else f"{match} -> {action}"
    noted = f"  comment {comment}" if comment else ""
    problems = (*unknown, *others)
    source, destination = matched.sides["source"], matched.sides["destination"]
    kind = "default rule" if at.number.startswith(DEFAULT_MARK) else "rule"
    where = f"{bracketed(at.segment)} {kind} {at.named}"
    return RuleItem(
        at.heading,
        f"  {at.named}: {sentence} {label(at.origin)}"
        f"{clipped(noted, _LONGEST_COMMENT)}",
        _groups(subject.names, row),
        " ".join((matched.networks, *(problem.full for problem in problems), comment)),
        tuple(Unseen(where, problem.full, "not_understood") for problem in problems),
        segment=at.segment,
        segment_id=at.segment_id,
        number=at.number,
        name=shown_name(_stored_name(row)),
        origin=at.origin,
        verdict=given.action,
        version=IP_NOT_STATED
        if rule.value(MATCH, "ipVersion") is ABSENT
        else matched.version,
        versions=matched.versions,
        sides=matched.sides,
        unclear=frozenset(side for one in (*unknown, *others) for side in _sides(one)),
        limited=frozenset(
            side
            for side, held in matched.sides.items()
            if held.is_limited or (scope and side == "destination")
        ),
        cells={
            "from": ", ".join(filter(None, (source.addresses, matched.client))),
            "to": ", ".join(filter(None, (destination.addresses, scope))),
            "service": matched.service,
            "app": " ".join(filter(None, (matched.application, matched.category))),
            "action": given.cell,
            "route": given.routes,
            "comment": clipped(comment, _LONGEST_COMMENT),
        },
        problems=tuple((_cell(problem), problem.short) for problem in problems),
    )


def _parts(rule: StoredRule) -> tuple[str, ...]:
    return tuple(dict.fromkeys(("name", *rule.parts, ACTION)))


def _started(row: Mapping[str, Json]) -> StoredRule:
    """*row* with its name and ID done, which every answer gives or leaves out."""
    rule = StoredRule(row)
    rule.need("name")
    rule.take("name", say=lambda name: "" if isinstance(name, str) else None)
    rule.done("ruleLogicalId")
    return rule


def _comment(rule: StoredRule) -> str:
    """The rule's comments, quoted on one line; nothing where it has none."""
    stored = rule.value(COMMENTS_KEY)
    if isinstance(stored, Absent):
        return ""
    messages = () if stored is None else comment_messages(stored)
    if messages is None:
        return ""
    rule.done(COMMENTS_KEY)
    return ", ".join(map(json_text, messages))


_VERDICTS: Final = {verdict: verdict for verdict in get_args(FirewallRuleAction)}
_FIREWALL_EXTRAS: Final[Mapping[str, Say]] = {
    "loggingEnabled": flag(on="logged"),
    "hostedLoggingEnabled": flag(on="hosted logging"),
    "syslogForwardingEnabled": flag(on="syslog forwarding"),
    "securityServiceGroup": text("security service group ID {}", None),
}


def _firewall_rule(subject: Subject, row: dict[str, Json], at: _At) -> RuleItem:
    rule = _started(row)
    rule.need(MATCH, "ipVersion")
    rule.need(ACTION, "allow_or_deny")
    matched = match_words(rule, subject)
    verdict = rule.take(ACTION, "allow_or_deny", say=one_of(_VERDICTS))
    extras = (rule.take(key, say=say) for key, say in _FIREWALL_EXTRAS.items())
    given = Given(verdict, extras=", ".join(filter(None, extras)))
    comment = _comment(rule)
    return _rule_item(
        subject, row, rule, at, matched=matched, given=given, comment=comment
    )


def _place(subject: Subject, segment: str, origin: Origin) -> Place:
    """Where a rule from layer *origin* finds its backhaul hubs and backhaul switch.

    An edge that has no hubs or no VPN of its own in the segment uses its profile's.
    """
    layers = subject.layers
    if origin is Origin.PROFILE:
        layers = {o: wire for o, wire in layers.items() if o is origin}
    vpn = next(
        (
            entry
            for one in subject.segments("deviceSettings")
            if one.name == segment
            for layer in layers
            if "vpn" in (entry := one.entries.get(layer, {}))
        ),
        dict[str, Json](),
    )
    wires = [w for w in layers.values() if segment_refs(w, HUB_REF, segment)]
    return Place(
        next(iter(wires or layers.values())),
        segment,
        conditional_backhaul(vpn),
    )


def _policy_rule(
    subject: Subject, place: Place, row: dict[str, Json], at: _At
) -> RuleItem:
    rule = _started(row)
    made = None
    if at.number.startswith(DEFAULT_MARK):
        made = _made_match(_stored_name(row), subject)
    else:
        rule.need(MATCH, "ipVersion")
        rule.need(ACTION, "edgeToEdgeEncryption")
    return _rule_item(
        subject,
        row,
        rule,
        at,
        matched=match_words(rule, subject),
        scope=scope_text(rule),
        given=policy_words(rule, subject, place),
        made=made,
    )


def _groups(names: Names, row: Mapping[str, Json]) -> frozenset[str]:
    """The groups a rule matches by, which its row holds even when it cannot be read."""
    match = as_object(row.get("match"))
    return frozenset(
        known[logical_id]
        for group in GROUP_KINDS
        for known in (group.names(names),)
        for side in SIDE_KEYS.values()
        if isinstance(logical_id := match.get(group.key(side)), str)
        and logical_id in known
    )


def _placed(
    segment: LayeredSegment, key: str, heading: str, mark: str = ""
) -> Iterator[tuple[_At, dict[str, Json]]]:
    """The rows of *key* in the order they apply, and where each stands."""
    for count, (origin, row) in enumerate(segment.rows(key), start=1):
        name = shown_name(_stored_name(row))
        named = name if mark else f"{count} {name}"
        yield (
            _At(
                segment.name,
                segment.segment_id,
                heading,
                f"{mark}{count}",
                origin,
                named,
            ),
            row,
        )


def _made_match(name: str, subject: Subject) -> str | None:
    """What the default rule *name* matches as the VCO makes it."""
    scope = {str(known): scope for known, scope in DEFAULT_SCOPES.items()}.get(name)
    if scope is None:
        return None
    protocol = {str(k): proto for k, proto in DEFAULT_PROTOCOLS.items()}[name]
    rule = StoredRule(
        {
            MATCH: {**DEFAULT_MATCH, "proto": protocol},
            ACTION: {"routeType": DEFAULT_ROUTE_TYPES[scope]},
        }
    )
    words = (match_words(rule, subject).text, scope_text(rule))
    return ", ".join(filter(None, words)) or "any"


def _policy_rules(
    subject: Subject, segment: LayeredSegment, key: str, heading: str, mark: str = ""
) -> list[RuleItem]:
    places = {
        origin: _place(subject, segment.name, origin) for origin in segment.entries
    }
    return [
        _policy_rule(subject, places[at.origin], row, at)
        for at, row in _placed(segment, key, heading, mark)
    ]


def _size(rules: Sequence[RuleItem], defaults: Sequence[RuleItem] = ()) -> str:
    partly = sum(bool(rule.unseen) for rule in rules)
    partly_defaults = sum(bool(rule.unseen) for rule in defaults)
    found = [
        *([str(partly)] if partly else []),
        *([counted(partly_defaults, "default rule")] if partly_defaults else []),
    ]
    count = counted(len(rules), "rule")
    return f"{count} ({' and '.join(found)} partly understood)" if found else count


def _switch(
    subject: Subject, name: str, key: str, *, default: bool
) -> str | Unrepresentable:
    """The switch *key* as it is in effect: the edge's, else the profile's."""
    stored: dict[Origin, bool] = {}
    for origin in subject.layers:
        value = subject.data(origin, "firewall").get(key, ABSENT)
        if isinstance(value, bool):
            stored[origin] = value
        elif not (value is ABSENT or (value is None and origin is Origin.EDGE)):
            return Unrepresentable(f"{key} is not true or false")
    origin, on = next(iter(stored.items()), (Origin.FACTORY, default))
    # A profile with the firewall off turns it off for every edge.
    if key == _FIREWALL and stored.get(Origin.PROFILE) is False:
        origin, on = Origin.PROFILE, False
    return f"{name} {'ON' if on else 'OFF'} {label(origin)}"


def _switches(subject: Subject) -> tuple[str, str] | Unrepresentable:
    """The firewall's switch and its stateful switch, as they are in effect."""
    if subject.profile is None:
        return Unrepresentable(NO_PROFILE)
    firewall = _switch(subject, "firewall", _FIREWALL, default=True)
    stateful = _switch(subject, "stateful", _STATEFUL, default=False)
    if isinstance(firewall, Unrepresentable):
        return firewall
    if isinstance(stateful, Unrepresentable):
        return stateful
    return firewall, stateful


def _inbound(subject: Subject) -> str:
    counts = {
        origin: sum(
            len(as_list(subject.data(origin, "firewall").get(key)))
            for key in ("inbound", "inboundV6")
        )
        for origin in subject.layers
    }
    shown = [f"{count} {label(origin)}" for origin, count in counts.items() if count]
    return f"inbound rules {' and '.join(shown) or 0}"


def firewall(subject: Subject) -> Shown:
    """The firewall section."""
    items: list[Item] = []
    rules: list[RuleItem] = []
    for segment in subject.segments("firewall"):
        heading = f"{bracketed(segment.name)} outbound, first match wins"
        found = [
            _firewall_rule(subject, row, at)
            for at, row in _placed(segment, "outbound", heading)
        ]
        rules += found
        items += found or [Item(heading, _NO_RULES)]
    switches = _switches(subject)
    unseen: list[Unseen] = []
    if isinstance(switches, Unrepresentable):
        unseen.append(Unseen("firewall switches", switches.reason, "held"))
        on, stateful = "firewall UNKNOWN", "stateful UNKNOWN"
    else:
        on, stateful = switches
    return Shown(
        head=(f"{on}   {stateful}   {_inbound(subject)}",),
        items=tuple(items),
        unseen=tuple(unseen),
        summary=f"{on}, {_size(rules)}",
        noun="rules",
    )


def business_policy(subject: Subject) -> Shown:
    """The business policy section."""
    items: list[Item] = []
    rules: list[RuleItem] = []
    defaults: list[RuleItem] = []
    for segment in subject.segments("QOS"):
        heading = f"{bracketed(segment.name)} business policy, first match wins"
        found = _policy_rules(subject, segment, "rules", heading)
        after = f"{bracketed(segment.name)} default rules, after the rules above"
        of_segment = _policy_rules(subject, segment, "defaults", after, DEFAULT_MARK)
        rules += found
        defaults += of_segment
        items += [*(found or [Item(heading, _NO_RULES)]), *of_segment]
    return Shown(
        items=tuple(items),
        summary=f"business_policy {_size(rules, defaults)}",
        noun="rules and default rules",
    )
