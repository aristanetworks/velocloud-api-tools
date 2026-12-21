"""Observe policy lists and module associations as independent witnesses."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Final, Literal

from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.bindings.rules_get import (
    ADDRESS_GROUP_REF,
    GROUP_KINDS,
    GROUP_REFS,
    SERVICE_GROUP_REF,
    SIDE_KEYS,
)
from pyvelo.config.compiler.coverage import Unit
from pyvelo.config.compiler.envelopes import Module
from pyvelo.config.compiler.features.groups import group, logical_id
from pyvelo.config.compiler.graph import (
    Composition,
    Domain,
    Graph,
    Locator,
    Observations,
    Relation,
    Unresolved,
)
from pyvelo.config.compiler.issues import EvidenceId, Issue
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Layer,
    Member,
    Path,
    Slot,
    Subject,
    Variant,
)
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.config.compiler.values import Absent, Fact, Known, Unknown
from pyvelo.config.snapshot import OBJECT_GROUP_TYPES
from pyvelo.core.identity import ResolutionError, SegmentId, SegmentIdentity
from pyvelo.core.json import Json, dig, is_dict, is_list, whole

type Section = Literal["rules", "defaults", "outbound"]
type Policy = Literal["qos", "firewall"]


def rule_member(rule: dict[str, Json]) -> Member | None:
    """Prefer a native rule identity, falling back to a scoped label."""
    logical = logical_id(rule.get("ruleLogicalId"))
    name = rule.get("name")
    if logical is None and not isinstance(name, str):
        return None
    return Member(str(logical or name))


def _domain(ref: str) -> Domain:
    return "address_groups" if ref == ADDRESS_GROUP_REF else "service_groups"


_FLAGS: Final = (
    ("firewall_enabled", Field("enabled")),
    ("stateful_firewall_enabled", Field("stateful")),
    ("firewall_logging_enabled", Field("logging")),
)


_TOKENS: Final[dict[str, Domain]] = {
    kind.key(keys): _domain(kind.ref)
    for kind in GROUP_KINDS
    for keys in SIDE_KEYS.values()
}


@dataclass(slots=True)
class PolicyReader:
    """A stored policy module at one owner and layer."""

    observations: Observations
    view: ResolverView
    owner: External
    layer: Layer
    module: Module
    policy: Policy | None
    _seen: set[Locator] = field(default_factory=set, init=False)

    def _witness(self, path: Locator) -> EvidenceId:
        unit = self.module.unit
        return self.observations.witness(
            self.module.coverage, unit.module_id, path, unit
        )

    def _slot(self, path: Path, facet: Facet = Facet.VALUE) -> Slot:
        return Slot(self.owner, self.layer, path, facet)

    def _uses(self, rule: dict[str, Json], path: Path, at: Locator) -> None:
        obs = self.observations
        match = rule.get("match")
        if not is_dict(match):
            obs.hold("unsupported_relation", self._witness(at))
            return
        action = dig(rule, "action", "allow_or_deny")
        if self.policy == "firewall" and isinstance(action, str):
            obs.record(
                self._slot((*path, Field("action"))),
                Known("drop" if action == "deny" else action),
                self._witness((*at, "action", "allow_or_deny")),
            )
        if match.get("ipVersion") == "IPv4":
            obs.record(
                self._slot((*path, Field("match"), Field("family"))),
                Known("ipv4"),
                self._witness((*at, "match", "ipVersion")),
            )
        for side, keys in SIDE_KEYS.items():
            for kind in GROUP_KINDS:
                key = kind.key(keys)
                if match.get(key) is None:
                    continue
                domain = _domain(kind.ref)
                target = group(self.view, domain, match[key], association=False)
                self._seen.add((*at, "match", key))
                location = self._witness((*at, "match", key))
                symbol = Field(
                    "address_group" if domain == "address_groups" else "service_group"
                )
                source = self._slot(
                    (*path, Field("match"), Field(side), symbol), Facet.REFERENCE
                )
                dormant = rule.get("disabled") is True or rule.get("enabled") is False
                obs.relations.append(
                    Relation(
                        source,
                        "rule",
                        target,
                        (location,),
                        "dormant" if dormant else "unknown",
                    )
                )
                obs.record(
                    source,
                    Known(target)
                    if isinstance(target, External)
                    else Unknown("unresolved group"),
                    location,
                )

    def _rules(
        self, segment: dict[str, Json], section: Section, path: Path, at: Locator
    ) -> None:
        obs = self.observations
        items = segment.get(section)
        slot = self._slot(path, Facet.ORDER)
        location = self._witness(at)
        if self.layer == Layer.LOCAL and items is None:
            items = []
        if not is_list(items):
            obs.hold("unsupported_relation", location)
            obs.record(slot, Unknown("missing rule list"), location)
            return
        members: list[Member] = []
        occurrences: list[Slot] = []
        for index, rule in enumerate(items):
            here = self._witness((*at, index))
            if not is_dict(rule):
                obs.hold("unsupported_relation", here)
                continue
            member = rule_member(rule)
            name = rule.get("name")
            if member is None:
                obs.hold("unsupported_relation", here)
                continue
            occurrence = self._slot((*path, member), Facet.MEMBER)
            if occurrence in obs.facts:
                obs.hold("unsupported_relation", here)
            occurrences.append(occurrence)
            members.append(member)
            obs.record(occurrence, Known(value=True), here)
            if isinstance(name, str):
                obs.record(
                    self._slot((*occurrence.path, Field("name"))), Known(name), here
                )
            self._uses(rule, occurrence.path, (*at, index))
        obs.collections[slot] = tuple(occurrences)
        obs.record(slot, Known(tuple(members)), location)

    def _segment(self, segment: Json, index: int) -> None:
        if self.policy is None:
            return
        at: Locator = ("data", "segments", index)
        number = whole(dig(segment, "segment", "segmentId"))
        if not is_dict(segment) or number is None:
            self.observations.hold("unsupported_relation", self._witness(at))
            return
        try:
            resolved = self.view.segments.lookup_key(SegmentId(number))
        except ResolutionError:
            self.observations.hold("unresolved_reference", self._witness(at))
            return
        logical = dig(segment, "segment", "segmentLogicalId")
        if logical is not None and logical_id(logical) != resolved.logical_id:
            self.observations.hold("unresolved_reference", self._witness(at))
        member = Member(str(resolved.logical_id))
        sections: tuple[Section, ...] = (
            ("outbound",) if self.policy == "firewall" else ("rules", "defaults")
        )
        for section in sections:
            order = (
                outbound_path(member)
                if section == "outbound"
                else (Field("segments"), member, Field(self.policy), Field(section))
            )
            if self._slot(order, Facet.ORDER) in self.observations.facts:
                self.observations.hold("unsupported_relation", self._witness(at))
            self._rules(segment, section, order, (*at, section))

    def _associations(self, ref: str, value: Json) -> None:
        rows = value if is_list(value) else [value]
        for index, row in enumerate(rows):
            at: Locator = ("refs", ref, index) if is_list(value) else ("refs", ref)
            typed = dig(row, "type")
            declared = dig(row, "ref")
            if typed == OBJECT_GROUP_TYPES["AddressGroup"]:
                family = ADDRESS_GROUP_REF
            elif typed == OBJECT_GROUP_TYPES["ServiceGroup"]:
                family = SERVICE_GROUP_REF
            elif ref in GROUP_REFS:
                family = ref
            elif isinstance(declared, str) and declared in GROUP_REFS:
                family = declared
            else:
                if (
                    ref.startswith("objectGroup:")
                    or not is_dict(row)
                    or declared != ref
                    or not typed
                ):
                    self.observations.hold("unsupported_relation", self._witness(at))
                continue
            if family != ref or self.policy is None:
                self.observations.hold("unsupported_relation", self._witness(at))
            self._association(family, row, at)

    def _association(self, ref: str, row: Json, at: Locator) -> None:
        obs = self.observations
        domain = _domain(ref)
        expected = OBJECT_GROUP_TYPES[
            "AddressGroup" if domain == "address_groups" else "ServiceGroup"
        ]
        unit = self.module.unit
        evidence = self._witness(at)
        target = group(
            self.view, domain, dig(row, "enterpriseObjectId"), association=True
        )
        if (
            dig(row, "ref") != ref
            or whole(dig(row, "configurationId")) != unit.configuration_id
            or whole(dig(row, "moduleId")) != unit.module_id
            or dig(row, "type") != expected
            or dig(row, "segmentObjectId") is not None
        ):
            obs.hold("association_mismatch", evidence)
        if (
            isinstance(target, External)
            and dig(row, "logicalId") is not None
            and group(self.view, domain, dig(row, "logicalId"), association=False)
            != target
        ):
            obs.hold("association_mismatch", evidence)
        token = whole(dig(row, "enterpriseObjectId"))
        source = self._slot(
            (
                Field(self.policy)
                if self.policy is not None
                else Variant(str(self.module.unit.module_id)),
                Field("associations"),
                Variant(domain),
                Member(str(token)),
            ),
            Facet.REFERENCE,
        )
        if source in obs.facts:
            obs.hold("association_mismatch", evidence)
        obs.record(
            source,
            Known(target)
            if isinstance(target, External)
            else Unknown("unresolved association"),
            evidence,
        )
        obs.relations.append(Relation(source, "association", target, (evidence,)))

    def _unmodeled(self, value: Json, at: Locator) -> None:
        if is_list(value):
            for index, child in enumerate(value):
                self._unmodeled(child, (*at, index))
        elif is_dict(value):
            for key, child in value.items():
                path = (*at, key)
                if key in _TOKENS and child is not None and path not in self._seen:
                    location = self._witness(path)
                    target = group(self.view, _TOKENS[key], child, association=False)
                    source = self._slot(
                        (
                            Variant(str(self.module.unit.module_id)),
                            Variant(key),
                            Member(str(logical_id(child))),
                        ),
                        Facet.REFERENCE,
                    )
                    self.observations.relations.append(
                        Relation(source, "rule", target, (location,))
                    )
                    self.observations.hold("unsupported_relation", location)
                else:
                    self._unmodeled(child, path)

    def _lists(self) -> None:
        obs = self.observations
        data = as_object(self.module.row.get("data"))
        if self.policy == "firewall":
            for key, symbol in _FLAGS:
                if key in data:
                    flag = data[key]
                    obs.record(
                        self._slot((Field("firewall"), symbol)),
                        Known(flag)
                        if isinstance(flag, bool)
                        else Unknown("invalid flag"),
                        self._witness(("data", key)),
                    )
        if self.policy is None:
            return
        segments = data.get("segments", [] if self.layer == Layer.LOCAL else None)
        location = self._witness(("data", "segments"))
        before = len(obs.issues)
        if not is_list(segments):
            obs.hold("unsupported_relation", location)
        else:
            for index, segment in enumerate(segments):
                self._segment(segment, index)
        obs.record(
            self._slot((Field(self.policy), Field("segments")), Facet.MEMBER),
            Known(value=True)
            if len(obs.issues) == before
            else Unknown("invalid policy section"),
            location,
        )

    def read_data(self) -> None:
        """Collect all rule uses before reconciling association rows."""
        if self.policy is not None:
            self._lists()
        self._unmodeled(self.module.row.get("data"), ("data",))

    def read(self) -> None:
        """Compare the sets per module, preserving every individual occurrence."""
        obs = self.observations
        first = len(obs.relations)
        self.read_data()
        for ref, value in as_object(self.module.row.get("refs")).items():
            self._associations(ref, value)
        uses = obs.relations[first:]
        if {r.target for r in uses if r.role == "rule"} != {
            r.target for r in uses if r.role == "association"
        }:
            obs.hold("association_mismatch", *(e for r in uses for e in r.evidence))
        for relation in uses:
            if isinstance(relation.target, Unresolved):
                obs.hold("unresolved_reference", *relation.evidence)


def _orders(ctx: Composition) -> None:
    paths = {s.path for s in ctx.local | ctx.inherited if s.facet == Facet.ORDER}
    for path in paths:
        effective = Slot(ctx.edge, Layer.EFFECTIVE, path, Facet.ORDER)
        local = replace(effective, layer=Layer.LOCAL)
        parent = replace(effective, layer=Layer.PROFILE, owner=ctx.profile)
        orders = tuple(s for s in (local, parent) if s in ctx.graph.facts)
        sections = tuple(
            replace(s, path=(path[2], Field("segments")), facet=Facet.MEMBER)
            for s in (local, parent)
        )
        inputs = (*orders, *(s for s in sections if s in ctx.graph.facts))
        if (
            parent not in orders
            or any(s not in ctx.graph.collections for s in orders)
            or any(not isinstance(ctx.graph.facts[s], Known) for s in inputs)
        ):
            ctx.derive(effective, Unknown("incomplete rule lists"), "unknown", inputs)
            continue
        rows = tuple(row for s in orders for row in ctx.graph.collections[s])
        ctx.outputs.collections[effective] = rows
        ctx.derive(
            effective,
            Known(tuple(r.path[-1] for r in rows if isinstance(r.path[-1], Member))),
            "edge_first",
            inputs,
        )


def project_policy(ctx: Composition) -> None:
    """Concatenate stored lists and apply the profile firewall cap."""
    facts = ctx.graph.facts
    enabled = Slot(
        ctx.edge, Layer.EFFECTIVE, (Field("firewall"), Field("enabled")), Facet.VALUE
    )
    local = replace(enabled, layer=Layer.LOCAL)
    parent = replace(enabled, owner=ctx.profile, layer=Layer.PROFILE)
    cap = facts.get(parent, Unknown("missing firewall setting"))
    flag = cap if cap != Known(value=True) else facts.get(local, cap)
    ctx.derive(
        enabled, flag, "profile_cap", tuple(s for s in (parent, local) if s in facts)
    )
    for _, symbol in _FLAGS[1:]:
        setting = replace(enabled, path=(Field("firewall"), symbol))
        edge_setting = replace(setting, layer=Layer.LOCAL)
        profile_setting = replace(setting, owner=ctx.profile, layer=Layer.PROFILE)
        selected = edge_setting if edge_setting in facts else profile_setting
        if selected in facts:
            ctx.derive(setting, facts[selected], "presence", (selected,))
    _orders(ctx)
    for owner in (ctx.edge, ctx.profile):
        for relation in ctx.graph.outgoing(owner):
            if relation.role != "rule":
                continue
            source = relation.source
            activity = relation.activity
            inputs = (source,)
            if firewall_setting(source):
                inputs = (source, enabled)
                if flag == Known(value=False):
                    activity = "dormant"
                elif flag == Known(value=True) and activity != "dormant":
                    activity = "active"
            result = Slot(
                ctx.edge,
                Layer.EFFECTIVE,
                (Variant(source.layer), *source.path),
                Facet.REFERENCE,
            )
            ctx.derive(
                result,
                facts.get(source, Unknown("unsupported reference")),
                "edge_first",
                inputs,
            )
            ctx.outputs.relations.append(
                Relation(
                    result, "effective", relation.target, relation.evidence, activity
                )
            )


def outbound(slot: Slot) -> bool:
    """Recognize a stored outbound collection or one of its descendants."""
    match slot.path:
        case (_, Member() as segment, *_):
            prefix = outbound_path(segment)
            return slot.layer == Layer.PROFILE and slot.path[: len(prefix)] == prefix
        case _:
            return False


def firewall_setting(slot: Slot) -> bool:
    """Select both stored and derived firewall settings."""
    return Field("firewall") in slot.path


def rule_collection(slot: Slot) -> bool:
    """Identify stored outbound edits independently of each rule's fields."""
    return (
        slot.layer == Layer.PROFILE
        and outbound(slot)
        and slot.path[-1:] == (Field("outbound"),)
        and slot.facet in (Facet.MEMBER, Facet.ORDER)
    )


def new_rule_valid(facts: Mapping[Slot, Fact], row: Slot) -> bool:
    """A new rule has no predecessor from which to preserve required fields."""

    def value(*fields: Field) -> Fact | None:
        return facts.get(replace(row, path=(*row.path, *fields), facet=Facet.VALUE))

    label = value(Field("name"))
    return (
        isinstance(label, Known)
        and isinstance(label.value, str)
        and value(Field("action")) in (Known("allow"), Known("drop"))
        and value(Field("match"), Field("family")) == Known("ipv4")
    )


def rule_relations(
    before: Graph, facts: dict[Slot, Fact], changed: frozenset[Slot], absence: Absent
) -> tuple[Relation, ...]:
    """Rebuild affected group associations from every surviving rule use."""
    endpoints = {s for s in changed if s.facet == Facet.REFERENCE and outbound(s)}
    if not endpoints:
        return before.relations
    owners = {s.owner for s in endpoints}
    prior = {r.source: r for r in before.relations if r.role == "rule"}
    retained = [r for r in before.relations if r.source not in endpoints]
    for slot, value in facts.items():
        if (
            slot not in endpoints
            or not isinstance(value, Known)
            or not isinstance(value.value, (Entity, External))
        ):
            continue
        old = prior.get(slot)
        retained.append(
            Relation(slot, "rule", value.value, (), old.activity if old else "unknown")
        )
    for owner in owners:
        uses = dict.fromkeys(
            r.target
            for r in retained
            if r.role == "rule"
            and r.source.owner == owner
            and firewall_setting(r.source)
            and (
                Field("address_group") in r.source.path
                or Field("service_group") in r.source.path
            )
        )
        for relation in before.outgoing(owner):
            if relation.role != "association" or relation.source.path[:2] != (
                Field("firewall"),
                Field("associations"),
            ):
                continue
            if relation.target in uses:
                del uses[relation.target]
            else:
                retained.remove(relation)
                facts[relation.source] = absence
        for target in uses:
            if isinstance(target, Entity):
                source = Slot(
                    owner,
                    Layer.PROFILE,
                    (
                        Field("firewall"),
                        Field("associations"),
                        Variant("address_groups"),
                        Member(target.key.alias),
                    ),
                    Facet.REFERENCE,
                )
                facts[source] = Known(target)
                retained.append(Relation(source, "association", target, ()))
    return tuple(retained)


def rule_names_valid(facts: Mapping[Slot, Fact], rows: tuple[Slot, ...]) -> bool:
    """Require unique scoped labels before adding or renaming rules."""
    labels: set[str] = set()
    for row in rows:
        label = facts.get(
            replace(row, path=(*row.path, Field("name")), facet=Facet.VALUE)
        )
        if (
            not isinstance(label, Known)
            or not isinstance(label.value, str)
            or label.value in labels
        ):
            return False
        labels.add(label.value)
    return True


def firewall_unit(graph: Graph, owner: Entity) -> Unit | None:
    """Require one witnessed publication unit for the owner's outbound lists."""
    units = {
        graph.evidence[e].unit
        for slot in graph.slots(owner)
        if rule_collection(slot) and slot in graph.derivations
        for e in graph.derivations[slot].evidence
    }
    if len(units) != 1:
        return None
    unit = units.pop()
    return unit if any(w.unit == unit for w in graph.witnesses) else None


def policy_evidence(
    graph: Graph,
    facts: dict[Slot, Fact],
    claims: tuple[Slot, ...],
    aliases: Mapping[External, Entity],
    absence: Absent,
) -> None:
    """Resolve stored segment keys and prove absence in complete rule lists."""
    for slot in graph.collections:
        if rule_collection(slot) and isinstance(graph.facts.get(slot), Known):
            facts[replace(slot, facet=Facet.MEMBER)] = graph.facts[slot]
    for slot in claims:
        if _new_field(graph, slot):
            facts.setdefault(slot, absence)
        if slot.path == (Field("segments"),) and slot.facet == Facet.MEMBER:
            segments = frozenset(
                entity.key
                for ext, entity in aliases.items()
                if isinstance(ext.resolver_identity, SegmentIdentity)
                and Slot(
                    slot.owner,
                    slot.layer,
                    outbound_path(Member(str(ext.resolver_identity.logical_id))),
                    Facet.ORDER,
                )
                in graph.collections
            )
            if segments:
                facts[slot] = Known(segments)


def outbound_path(segment: Member) -> Path:
    """The collection address shared by stored and authored rules."""
    return (Field("segments"), segment, Field("firewall"), Field("outbound"))


def _new_field(graph: Graph, slot: Slot) -> bool:
    match slot.path:
        case (_, Member() as segment, _, _, Member() as key, *_):
            parent = replace(slot, path=outbound_path(segment), facet=Facet.ORDER)
            value = graph.facts.get(parent)
            return (
                slot.path[: len(parent.path)] == parent.path
                and parent in graph.collections
                and isinstance(value, Known)
                and isinstance(value.value, tuple)
                and key not in value.value
            )
        case _:
            return False


def validate_policy(graph: Graph, consumers: frozenset[Subject]) -> tuple[Issue, ...]:
    """Reject unresolved targets and incomplete effective policy inputs."""
    issues: list[Issue] = []
    for relation in graph.relations:
        target = relation.target
        if isinstance(target, Unresolved) or (
            relation.role in ("rule", "association", "effective")
            and graph.facts.get(Slot(target, Layer.ENTERPRISE, (), Facet.EXISTS))
            != Known(value=True)
        ):
            issues.append(Issue("unresolved_reference", (), (), ()))
    for slot, value in graph.facts.items():
        if (
            slot.owner in consumers
            and slot.layer == Layer.EFFECTIVE
            and (not slot.path or firewall_setting(slot))
            and not isinstance(value, (Known, Absent))
        ):
            issues.append(Issue("missing_projection", (), (), ()))
    return tuple(issues)
