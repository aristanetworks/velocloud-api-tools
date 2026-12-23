"""The firewall and business policy sections: switches, and the rules in order."""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final, get_args

from pydantic import ValidationError

from pyvelo.client.models.configuration.firewall import FirewallData
from pyvelo.client.models.configuration.firewall.common import FirewallRuleAction
from pyvelo.core import Edge, Effective, Origin, Profile, Resolved, effective_view
from pyvelo.core.json import Absent, Json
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
    refusal,
    segment_refs,
)
from pyvelo.manage.bindings.policy_action_get import Place
from pyvelo.manage.bindings.rules_get import GROUP_KINDS, SIDE_KEYS
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.model.policy import DEFAULT_SCOPES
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
from pyvelo.view.match_text import MATCH, Matched, match_text
from pyvelo.view.policy_text import ACTION, USUAL_ACTION, policy_text, scope_text
from pyvelo.view.section import Shown
from pyvelo.view.stored_rule import Say, StoredRule, flag, one_of, text

_LONGEST_COMMENT: Final = 160
_NO_RULES: Final = "  no rules"


@dataclass(frozen=True)
class _RuleWords:
    """A rule in words, and each of its fields that is not understood."""

    matched: str
    action: str
    problems: tuple[str, ...] = ()
    also: str = ""
    comment: str = ""

    @property
    def text(self) -> str:
        """What the rule matches and what that gets."""
        return f"{self.matched} -> {self.action}"


@dataclass(frozen=True)
class _PlacedRule:
    """A rule at its place in the order an edge applies."""

    segment: str
    number: int
    name: str
    origin: Origin
    words: _RuleWords
    groups: frozenset[str]

    @property
    def place(self) -> str:
        """Where the rule is, for a reader."""
        return f"{bracketed(self.segment)} rule {self.number} {self.name}"

    @property
    def text(self) -> str:
        """The rule on one line."""
        return (
            f"{self.number} {self.name}: {self.words.text} {label(self.origin)}"
            f"{clipped(self.words.comment, _LONGEST_COMMENT)}"
        )


def _stored_name(row: Mapping[str, Json]) -> str:
    name = row.get("name")
    return name if isinstance(name, str) else ""


def _with_problems(words: str, problems: list[str], *, otherwise: str) -> str:
    """*words* and what is not understood; *otherwise* where there is neither."""
    unknown = [f"not understood: {', '.join(problems)}"] if problems else []
    return ", ".join([*filter(None, [words]), *unknown]) or otherwise


def _words(
    rule: StoredRule, matched: Matched, scope: str, action: str, comment: str = ""
) -> _RuleWords:
    """The parts of *rule* together, each with its fields nobody understood."""
    unknown = rule.problems(MATCH)
    others = rule.problems(*(part for part in _parts(rule) if part != MATCH))
    text = ", ".join(filter(None, (matched.text, scope)))
    return _RuleWords(
        _with_problems(text, unknown, otherwise="any"),
        _with_problems(action, others, otherwise="unknown action"),
        (*unknown, *others),
        " ".join((*matched.networks, comment)),
        comment,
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
    return f"  comment {', '.join(map(json_text, messages))}" if messages else ""


_VERDICTS: Final = {verdict: verdict for verdict in get_args(FirewallRuleAction)}
_FIREWALL_EXTRAS: Final[Mapping[str, Say]] = {
    "loggingEnabled": flag(on="logged"),
    "hostedLoggingEnabled": flag(on="hosted logging"),
    "syslogForwardingEnabled": flag(on="syslog forwarding"),
    "securityServiceGroup": text("security service group ID {}", None),
}


def _firewall_words(subject: Subject, row: dict[str, Json]) -> _RuleWords:
    rule = _started(row)
    rule.need(MATCH, "ipVersion")
    matched = match_text(rule, subject.names)
    rule.need(ACTION, "allow_or_deny")
    verdict = rule.take(ACTION, "allow_or_deny", say=one_of(_VERDICTS))
    extras = (rule.take(key, say=say) for key, say in _FIREWALL_EXTRAS.items())
    action = ", ".join(filter(None, (verdict, *extras)))
    return _words(rule, matched, "", action, _comment(rule))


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


def _policy_words(subject: Subject, place: Place, row: dict[str, Json]) -> _RuleWords:
    rule = _started(row)
    rule.need(MATCH, "ipVersion")
    matched = match_text(rule, subject.names)
    scope = scope_text(rule)
    return _words(rule, matched, scope, policy_text(rule, subject.names, place))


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
    subject: Subject,
    segment: LayeredSegment,
    key: str,
    words: Callable[[Origin, dict[str, Json]], _RuleWords],
) -> Iterator[_PlacedRule]:
    for number, (origin, row) in enumerate(segment.rows(key), start=1):
        name = shown_name(_stored_name(row))
        yield _PlacedRule(
            segment.name,
            number,
            name,
            origin,
            words(origin, row),
            _groups(subject.names, row),
        )


def _firewall_rules(subject: Subject, segment: LayeredSegment) -> list[_PlacedRule]:
    """The outbound firewall rules of *segment*, in the order they apply."""
    return list(
        _placed(
            subject, segment, "outbound", lambda _, row: _firewall_words(subject, row)
        )
    )


def _policy_rules(subject: Subject, segment: LayeredSegment) -> list[_PlacedRule]:
    """The business policy rules of *segment*, in the order they apply."""
    places = {
        origin: _place(subject, segment.name, origin) for origin in segment.entries
    }
    return list(
        _placed(
            subject,
            segment,
            "rules",
            lambda origin, row: _policy_words(subject, places[origin], row),
        )
    )


def _default_words(
    subject: Subject, place: Place, row: dict[str, Json]
) -> tuple[str, tuple[str, ...]]:
    """A default rule's action, with what it matches only where that is not as made."""
    rule = _started(row)
    words = _words(
        rule,
        match_text(rule, subject.names),
        scope_text(rule),
        policy_text(rule, subject.names, place),
    )
    made = {
        name: StoredRule(
            {
                MATCH: {**DEFAULT_MATCH, "proto": DEFAULT_PROTOCOLS[name]},
                ACTION: {"routeType": DEFAULT_ROUTE_TYPES[scope]},
            }
        )
        for name, scope in DEFAULT_SCOPES.items()
        if name == _stored_name(row)
    }
    for usual_rule in made.values():
        usual = (match_text(usual_rule, subject.names).text, scope_text(usual_rule))
        if words.matched == (", ".join(filter(None, usual)) or "any"):
            return words.action, words.problems
    return words.text, words.problems


def _default_items(subject: Subject, segment: LayeredSegment) -> Iterator[Item]:
    """The segment's default rules, which only a profile stores."""
    heading = f"{bracketed(segment.name)} default rules, after the rules above"
    for origin, row in segment.rows("defaults"):
        name = shown_name(_stored_name(row))
        text, problems = _default_words(
            subject, _place(subject, segment.name, origin), row
        )
        where = f"{bracketed(segment.name)} default rule {name}"
        yield Item(
            heading,
            f"  {name}: {text} {label(origin)}",
            unseen=_unseen(where, problems),
        )


def _unseen(where: str, problems: tuple[str, ...]) -> tuple[Unseen, ...]:
    return tuple(Unseen(where, problem, "not_understood") for problem in problems)


def _rule_items(heading: str, rules: list[_PlacedRule]) -> list[Item]:
    return [
        Item(
            heading,
            f"  {rule.text}",
            rule.groups,
            rule.words.also,
            _unseen(rule.place, rule.words.problems),
        )
        for rule in rules
    ] or [Item(heading, _NO_RULES)]


def _size(rules: list[_PlacedRule]) -> str:
    partly = sum(bool(rule.words.problems) for rule in rules)
    count = counted(len(rules), "rule")
    return f"{count} ({partly} partly understood)" if partly else count


def _switch(name: str, value: Resolved[bool]) -> str:
    return f"{name} {'ON' if value.value else 'OFF'} {label(value.origin)}"


_RULE_KEYS: Final = frozenset({"segments", "inbound", "inboundV6"})


def _switch_data(subject: Subject, origin: Origin) -> dict[str, Json]:
    """The firewall module's data less its rules, so that no rule hides a switch."""
    data = subject.data(origin, "firewall")
    return {key: value for key, value in data.items() if key not in _RULE_KEYS}


def _switches(subject: Subject) -> tuple[str, str] | Unrepresentable:
    """The firewall's switch and its stateful switch, as they are in effect."""
    if subject.profile is None:
        return Unrepresentable(NO_PROFILE)
    try:
        view = effective_view(
            None
            if subject.edge is None
            else FirewallData[Edge].model_validate(_switch_data(subject, Origin.EDGE)),
            FirewallData[Profile].model_validate(_switch_data(subject, Origin.PROFILE)),
            FirewallData[Effective],
        )
    except ValidationError as error:
        return Unrepresentable(refusal(error))
    return (
        _switch("firewall", view.firewall_enabled),
        _switch("stateful", view.stateful_firewall_enabled),
    )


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
    rules: list[_PlacedRule] = []
    for segment in subject.segments("firewall"):
        found = _firewall_rules(subject, segment)
        rules += found
        heading = f"{bracketed(segment.name)} outbound, first match wins"
        items += _rule_items(heading, found)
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
    rules: list[_PlacedRule] = []
    for segment in subject.segments("QOS"):
        found = _policy_rules(subject, segment)
        rules += found
        heading = f"{bracketed(segment.name)} business policy, first match wins"
        items += _rule_items(heading, found)
        items += _default_items(subject, segment)
    return Shown(
        head=(USUAL_ACTION,),
        items=tuple(items),
        summary=f"business_policy {_size(rules)}",
        noun="rules and default rules",
    )
