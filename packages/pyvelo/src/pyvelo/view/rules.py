"""The firewall and business policy sections: switches, and the rules in order."""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import ValidationError

from pyvelo.client.models.configuration.firewall import FirewallData
from pyvelo.core import Edge, Effective, Origin, Profile, Resolved, effective_view
from pyvelo.core.json import Json
from pyvelo.manage.bindings import business_policy_get, firewall_get
from pyvelo.manage.bindings.base import Names, Unrepresentable
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    refusal,
    segment_refs,
)
from pyvelo.manage.bindings.policy_action_get import Place
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.model.policy import DEFAULT_RULES, DefaultRuleName
from pyvelo.view.answer import Item, Unseen, clipped, shown_name
from pyvelo.view.layers import LayeredSegment, Subject, label
from pyvelo.view.lines import NO_PROFILE
from pyvelo.view.rule_text import (
    USUAL_ACTION,
    action_text,
    comment_text,
    match_text,
    policy_match_text,
)
from pyvelo.view.section import Shown

_LONGEST_COMMENT: Final = 160
_NO_RULES: Final = "  no rules"


@dataclass(frozen=True)
class RuleWords:
    """A rule in words, or why it cannot be shown."""

    matched: str
    action: str
    comment: str = ""
    reason: str | None = None


@dataclass(frozen=True)
class PlacedRule:
    """A rule at its place in the order an edge applies."""

    segment: str
    number: int
    name: str
    origin: Origin
    words: RuleWords
    groups: frozenset[str]

    @property
    def place(self) -> str:
        """Where the rule is, for a reader."""
        return f"[{shown_name(self.segment)}] rule {self.number} {self.name}"

    @property
    def text(self) -> str:
        """The rule on one line."""
        words = self.words
        return (
            f"{self.number} {self.name}: {words.matched} -> {words.action}"
            f" {label(self.origin)}{clipped(words.comment, _LONGEST_COMMENT)}"
        )


def _cannot(name: str, what: str, problem: Unrepresentable, action: str) -> RuleWords:
    """The words of a rule nothing could read, less the rule's own name."""
    reason = problem.reason.removeprefix(f"{what} {name!r}").lstrip(": ")
    return RuleWords(f"cannot be shown: {reason}", action, reason=reason)


def _stored_name(row: Mapping[str, Json]) -> str:
    name = row.get("name")
    return name if isinstance(name, str) else ""


def _firewall_words(subject: Subject, row: dict[str, Json]) -> RuleWords:
    rule = firewall_get.read_rule(row, subject.names)
    if isinstance(rule, Unrepresentable):
        stored = as_object(row.get("action")).get("allow_or_deny")
        action = stored if isinstance(stored, str) else "unknown action"
        return _cannot(_stored_name(row), "firewall rule", rule, action)
    return RuleWords(match_text(rule.match), rule.action, comment_text(rule))


def _place(subject: Subject, segment: str, origin: Origin) -> Place | None:
    """Where a rule from layer *origin* finds its backhaul hubs and backhaul switch.

    An edge that has no hubs or no VPN of its own in the segment uses its profile's.
    """
    layers = subject.layers
    if origin is Origin.PROFILE:
        layers = {o: wire for o, wire in layers.items() if o is origin}
    if not layers:
        return None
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
        business_policy_get.conditional_backhaul(vpn),
    )


def _stored_policy_action(row: Mapping[str, Json]) -> str:
    qos = as_object(as_object(row.get("action")).get("QoS"))
    priority = as_object(qos.get("rxScheduler")).get("priority")
    found = [part for part in (priority, qos.get("type")) if isinstance(part, str)]
    return " ".join(found) or "unknown action"


def _policy_words(
    subject: Subject, place: Place | None, row: dict[str, Json]
) -> RuleWords:
    rule = (
        Unrepresentable(NO_PROFILE)
        if place is None
        else business_policy_get.read_rule(row, subject.names, place)
    )
    if isinstance(rule, Unrepresentable):
        action = _stored_policy_action(row)
        return _cannot(_stored_name(row), "business policy rule", rule, action)
    return RuleWords(policy_match_text(rule), action_text(rule.action))


_ADDRESS_GROUP_KEYS: Final = ("sAddressGroup", "dAddressGroup")
_SERVICE_GROUP_KEYS: Final = ("sPortGroup", "dPortGroup")


def _groups(names: Names, row: Mapping[str, Json]) -> frozenset[str]:
    """The groups a rule matches by, which its row holds even when it cannot be read."""
    match = as_object(row.get("match"))
    return frozenset(
        known[logical_id]
        for keys, known in (
            (_ADDRESS_GROUP_KEYS, names.address_groups),
            (_SERVICE_GROUP_KEYS, names.service_groups),
        )
        for key in keys
        if isinstance(logical_id := match.get(key), str) and logical_id in known
    )


def _placed(
    subject: Subject,
    segment: LayeredSegment,
    key: str,
    words: Callable[[Origin, dict[str, Json]], RuleWords],
) -> Iterator[PlacedRule]:
    for number, (origin, row) in enumerate(segment.rows(key), start=1):
        name = shown_name(_stored_name(row))
        yield PlacedRule(
            segment.name,
            number,
            name,
            origin,
            words(origin, row),
            _groups(subject.names, row),
        )


def firewall_rules(subject: Subject, segment: LayeredSegment) -> list[PlacedRule]:
    """The outbound firewall rules of *segment*, in the order they apply."""
    return list(
        _placed(
            subject, segment, "outbound", lambda _, row: _firewall_words(subject, row)
        )
    )


def policy_rules(subject: Subject, segment: LayeredSegment) -> list[PlacedRule]:
    """The business policy rules of *segment*, in the order they apply."""
    places = {
        origin: _place(subject, segment.name, origin)
        for origin in (Origin.EDGE, Origin.PROFILE)
    }
    return list(
        _placed(
            subject,
            segment,
            "rules",
            lambda origin, row: _policy_words(subject, places[origin], row),
        )
    )


def _default_name(stored: str) -> DefaultRuleName | None:
    for name in DEFAULT_RULES:
        if name == stored:
            return name
    return None


def _default_items(
    subject: Subject, segment: LayeredSegment
) -> Iterator[tuple[Item, Unseen | None]]:
    """The segment's default rules, which only a profile stores."""
    heading = f"[{shown_name(segment.name)}] default rules, after the rules above"
    place = _place(subject, segment.name, Origin.PROFILE)
    for origin, row in segment.rows("defaults"):
        stored = _stored_name(row)
        name = _default_name(stored)
        action = (
            Unrepresentable("not one of the four default rules")
            if name is None or place is None
            else business_policy_get.read_default(name, row, subject.names, place)
        )
        if isinstance(action, Unrepresentable):
            words = _cannot(stored, "default rule", action, _stored_policy_action(row))
            text = f"{words.matched} -> {words.action}"
            unseen = Unseen(
                f"[{shown_name(segment.name)}] default rule {shown_name(stored)}",
                words.reason or "",
                "held",
            )
        else:
            text, unseen = action_text(action), None
        yield Item(heading, f"  {shown_name(stored)}: {text} {label(origin)}"), unseen


def _rule_items(heading: str, rules: list[PlacedRule]) -> list[Item]:
    return [
        Item(heading, f"  {rule.text}", rule.groups, rule.words.comment)
        for rule in rules
    ] or [Item(heading, _NO_RULES)]


def _held(rules: list[PlacedRule]) -> list[Unseen]:
    return [
        Unseen(rule.place, rule.words.reason, "held")
        for rule in rules
        if rule.words.reason is not None
    ]


def _size(rules: list[PlacedRule]) -> str:
    held = len(_held(rules))
    count = f"{len(rules)} rule{'' if len(rules) == 1 else 's'}"
    return f"{count} ({held} cannot be shown)" if held else count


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
    rules: list[PlacedRule] = []
    for segment in subject.segments("firewall"):
        found = firewall_rules(subject, segment)
        rules += found
        heading = f"[{shown_name(segment.name)}] outbound, first match wins"
        items += _rule_items(heading, found)
    switches = _switches(subject)
    unseen = _held(rules)
    if isinstance(switches, Unrepresentable):
        unseen.insert(0, Unseen("firewall switches", switches.reason, "held"))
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
    rules: list[PlacedRule] = []
    unseen: list[Unseen] = []
    for segment in subject.segments("QOS"):
        found = policy_rules(subject, segment)
        rules += found
        heading = f"[{shown_name(segment.name)}] business policy, first match wins"
        items += _rule_items(heading, found)
        unseen += _held(found)
        for item, held in _default_items(subject, segment):
            items.append(item)
            unseen += [] if held is None else [held]
    return Shown(
        head=(USUAL_ACTION,),
        items=tuple(items),
        unseen=tuple(unseen),
        summary=f"business_policy {_size(rules)}",
        noun="rules and default rules",
    )
