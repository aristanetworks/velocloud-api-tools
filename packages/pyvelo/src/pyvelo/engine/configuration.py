"""One configuration's plan: each module's document read, judged and scheduled."""

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Final, Literal

from pyvelo.engine.checks import edge_direct_removed
from pyvelo.engine.contracts import (
    APPEND_ONLY_REF_NAMES,
    RowIds,
    RowPlan,
    RowRead,
    plan_row,
)
from pyvelo.engine.derive import RowKey, key_of_facts, with_row_values
from pyvelo.engine.diff import Edit, Set, apply, diff
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.effective import edge_sets, effective
from pyvelo.engine.emit import Target
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding, of_error, refusals
from pyvelo.engine.inventory import (
    LAN,
    ROUTED,
    block_view,
    lag_slaves,
    network_interfaces,
    port_members,
)
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.engine.owned import Owns
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, root_place
from pyvelo.engine.records import Context, DocumentError, ItemNames
from pyvelo.engine.repairs import Repair, repair_document, stored_repairs
from pyvelo.engine.requires import StoredRows
from pyvelo.engine.roles import (
    HUB_ROW_REFS,
    ROLE_UNIT,
    RoleEdit,
    RoleKey,
    hub_roles,
    hub_rows,
    role_disagreements,
    role_edits,
)
from pyvelo.engine.schedule import Plan, SimState, schedule
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of
from pyvelo.engine.segment_ids import entry_segment
from pyvelo.engine.segments import (
    SEGMENTS,
    inherited_segments,
    shared_segments,
)
from pyvelo.engine.stated import StatedPlaces, stated
from pyvelo.engine.validate import (
    Sets,
    composed_violations,
    item_names,
    provided,
    provider_modules,
    segment_reference_violations,
    violations,
)
from pyvelo.engine.validate import judge as judged

DEVICE_SETTINGS: Final = "deviceSettings"
_NETWORKS: Final = "networks"
_INTERFACES: Final = "interfaces"
_SLAVE: Final = "slave"
ALWAYS_SEND_REFS: Final = frozenset({"deviceSettings", "QOS"})
_NO_ROLES: Mapping[RoleKey, Json] = MappingProxyType({})
_NO_SETS: Sets = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class Unit:
    module: str
    id: int | None
    version: Json
    raw: Json = field(repr=False)
    refs: Mapping[str, Json] = field(repr=False)

    def ordinary_refs(self) -> dict[str, Json]:
        return {
            name: rows
            for name, rows in self.refs.items()
            if name not in APPEND_ONLY_REF_NAMES
        }


def _root(module: str) -> Object:
    return schema_of(MODULE_ROOTS[module])


def _unit_path(module: str) -> Path:
    return Path((FieldStep(module),))


def _with_unit(module: str, found: Finding) -> Finding:
    return replace(found, unit=_unit_path(module))


def _sets(kind: Literal["edge", "profile"], data: Mapping[str, Json]) -> Sets:
    joined: dict[tuple[str, int | None], frozenset[str | int]] = {}
    for module, value in data.items():
        for key, members in provided(_root(module), value, Scope(kind, module)).items():
            joined[key] = joined.get(key, frozenset()) | members
    return joined


def profile_sets(profile: Mapping[str, Json], model: str | None = None) -> Sets:
    """The set members a profile's modules provide, for its edges of *model*."""
    held = profile.get(DEVICE_SETTINGS, ABSENT)
    if isinstance(held, Absent):
        return _sets("profile", profile)
    return _sets("profile", {**profile, DEVICE_SETTINGS: block_view(held, model)})


def running_sets(
    edge: Mapping[str, Json], profile: Mapping[str, Json] | None, model: str | None
) -> Sets:
    """The set members an edge of *model* runs with, its ports included."""
    held = edge.get(DEVICE_SETTINGS, {})
    theirs = None if profile is None else profile.get(DEVICE_SETTINGS)
    found = edge_sets(_root(DEVICE_SETTINGS), held, theirs, model)
    others = _sets("edge", {m: v for m, v in edge.items() if m != DEVICE_SETTINGS})
    return {**others, **found, **port_members(model)}


def edge_profile(module: str, held: Value, model: str | None) -> Value:
    """The profile's *module* as an edge of *model* reads it."""
    if module != DEVICE_SETTINGS or isinstance(held, Absent):
        return held
    return block_view(held, model)


def judge_save(  # noqa: PLR0913 (the edge's profile and model decide what it runs)
    kind: Literal["edge", "profile"],
    stored: Mapping[str, Json],
    ends: Mapping[str, Json],
    profile: Mapping[str, Json] | None = None,
    *,
    model: str | None = None,
    whole: bool | None = None,
    running: Sets | None = None,
) -> tuple[Finding, ...]:
    """Each rule the save breaks; one the stored data breaks too is a warning.

    An edge's *running* sets are those of its stored data, when already known.
    """
    if whole is None:
        whole = profile is not None
    edge = kind == "edge"
    whole = whole or not edge
    if edge:
        was = running_sets(stored, profile, model) if running is None else running
        now = running_sets(ends, profile, model)
    else:
        was, now = _sets(kind, stored), _sets(kind, ends)
    found: list[Finding] = []
    for module, raw in stored.items():
        root, scope = _root(module), Scope(kind, module)
        held = raw if is_dict(raw) else ABSENT
        before = violations(
            root, raw, scope, was, stored=held, whole=whole, complete=edge
        )
        after = violations(
            root, ends[module], scope, now, stored=held, whole=whole, complete=edge
        )
        found.extend(judged(_unit_path(module), before, after))
        if not edge and module == DEVICE_SETTINGS:
            found.extend(
                Finding(
                    _unit_path(module),
                    Path((FieldStep("segments"),)),
                    "edge_direct_provider_removed",
                    "warning",
                    {"provider": logical, "segment": name},
                )
                for _, name, logical in edge_direct_removed(raw, ends[module])
            )
    return tuple(found)


def _judge_segment_selectors(
    stored: Mapping[str, Json],
    ends: Mapping[str, Json],
    layer: Literal["edge", "profile"],
    before: Sets,
    after: Sets,
) -> tuple[Finding, ...]:
    found: list[Finding] = []
    for module, value in stored.items():
        root, scope = _root(module), Scope(layer, module)
        old = segment_reference_violations(root, value, scope, before)
        new = segment_reference_violations(root, ends.get(module, value), scope, after)
        found.extend(judged(_unit_path(module), old, new))
    return tuple(found)


def judge_composed(
    stored: Mapping[str, Json],
    ends: Mapping[str, Json],
    profile: Mapping[str, Json] | None,
    profile_end: Mapping[str, Json] | None,
    model: str | None,
) -> tuple[Finding, ...]:
    """Judge the effective settings and both layers' segment selectors."""
    root = _root(DEVICE_SETTINGS)
    held = stored[DEVICE_SETTINGS]
    inherited = (profile or {}).get(DEVICE_SETTINGS)
    inherited_end = (profile_end or {}).get(DEVICE_SETTINGS)
    before = effective(root, held, inherited, model).value
    end = ends.get(DEVICE_SETTINGS, held)
    unchanged = (held, inherited) == (end, inherited_end)
    after = before if unchanged else effective(root, end, inherited_end, model).value
    was = running_sets(stored, profile, model)
    now = was if unchanged else running_sets({**stored, **ends}, profile_end, model)
    return (
        *_judge_segment_selectors(stored, ends, "edge", was, now),
        *_judge_segment_selectors(
            profile or {}, profile_end or {}, "profile", was, now
        ),
        *_judge_composed_rules(stored, ends, before, after, (inherited, inherited_end)),
    )


def _judge_composed_rules(
    stored: Mapping[str, Json],
    ends: Mapping[str, Json],
    before: Json,
    after: Json,
    profiles: tuple[Json, Json],
) -> tuple[Finding, ...]:
    inherited, inherited_end = profiles
    broken = composed_violations(before, profile=inherited)
    found = judged(
        _unit_path(DEVICE_SETTINGS),
        broken,
        broken
        if (before, inherited) == (after, inherited_end)
        else composed_violations(after, profile=inherited_end),
    )
    firewall = stored.get("firewall")
    firewall_end = ends.get("firewall", firewall)
    if not is_dict(firewall_end):
        return found
    broken = composed_violations(before, firewall=firewall) if is_dict(firewall) else ()
    return (
        *found,
        *judged(
            _unit_path("firewall"),
            broken,
            broken
            if (before, firewall) == (after, firewall_end)
            else composed_violations(after, firewall=firewall_end),
        ),
    )


@dataclass(slots=True)
class _Planning:
    kind: Literal["edge", "profile"]
    configuration_id: int
    units: Mapping[str, Unit]
    documents: Mapping[str, Json]
    facts: Facts
    ctx: Context
    profile: Mapping[str, Json]
    loaded: bool
    before: Mapping[str, Json]
    findings: list[Finding]
    bases: Mapping[str, Json]
    reads: dict[str, RowRead]
    resets: Mapping[str, Owns]
    enforce: bool
    stored_sets: Sets | None
    planned: dict[str, Json] = field(default_factory=dict[str, Json])
    named: dict[str, tuple[Json, ItemNames]] = field(
        default_factory=dict[str, tuple[Json, ItemNames]]
    )

    def ctx_of(self, module: str) -> Context:
        held = self.profile.get(module, ABSENT) if self.kind == "edge" else ABSENT
        model = self.facts.models.get(self.configuration_id)
        held = edge_profile(module, held, model)
        items = self.ctx.items
        for other in sorted(provider_modules() & self.units.keys() - {module}):
            items = items | self.items_of(other)
        return replace(
            self.ctx, scope=Scope(self.kind, module), profile=held, items=items
        )

    def items_of(self, module: str) -> ItemNames:
        value = self.planned.get(module, self.units[module].raw)
        held = self.named.get(module)
        if held is None or held[0] is not value:
            root = root_place(schema_of(MODULE_ROOTS[module]))
            held = (value, item_names(root, value, Scope(self.kind, module)))
            self.named[module] = held
        return held[1]

    def row(self, module: str, extra: Sequence[Edit] = ()) -> RowPlan | None:
        unit = self.units[module]
        document = self.documents.get(module, {})
        try:
            found = plan_row(
                module,
                self.bases.get(module, unit.raw),
                document,
                self.ctx_of(module),
                refs=dict(unit.refs),
                before=self.before.get(module),
                facts=self.facts,
                send_refs=unit.id is not None and module in ALWAYS_SEND_REFS,
                ids=RowIds(self.configuration_id, unit.id),
                extra=extra,
                read=self.reads.get(module),
                sets=self.stored_sets,
                resets=self.resets.get(module, ()),
                enforce=self.enforce,
            )
        except DocumentError as error:
            self.findings.append(of_error(_unit_path(module), error))
            return None
        if found.read is not None:
            self.reads[module] = found.read
        self.planned[module] = found.payload
        return found

    def derived(self, payloads: Mapping[str, Json]) -> dict[str, list[Edit]]:
        stored = {m: u.raw for m, u in self.units.items() if is_dict(u.raw)}
        shared, found = shared_segments(payloads, stored, Scope(self.kind))
        self.findings.extend(found)
        extra: dict[str, list[Edit]] = {m: list(e) for m, e in shared.items()}
        settings = payloads.get(DEVICE_SETTINGS, ABSENT)
        lists = self.derive(settings)
        if is_dict(settings):
            lists.extend(
                _netflow_disabled(stored.get(DEVICE_SETTINGS), settings, self.kind)
            )
        if lists:
            extra.setdefault(DEVICE_SETTINGS, []).extend(lists)
        if self.kind != "edge":
            return extra
        for module, payload in payloads.items():
            held = self.profile.get(module)
            base = self.bases.get(module, self.units[module].raw)
            if held is None or payload == base:
                continue
            listed = is_dict(payload) and is_list(payload.get(SEGMENTS))
            added, refused = inherited_segments(
                module,
                payload
                if listed or not is_dict(payload)
                else {**payload, SEGMENTS: []},
                held,
                Scope("edge", module),
                before=base,
            )
            self.findings.extend(_with_unit(module, f) for f in refused)
            if added:
                start = (
                    [] if listed else [Set(Path((FieldStep(SEGMENTS),)), ABSENT, [])]
                )
                extra.setdefault(module, []).extend((*start, *added))
        return extra

    def runs(self, payload: dict[str, Json]) -> Json:
        """The device settings this configuration runs, an edge's as it composes."""
        if self.kind != "edge":
            return payload
        held = self.profile.get(DEVICE_SETTINGS) if self.loaded else None
        model = self.facts.models.get(self.configuration_id)
        return effective(_root(DEVICE_SETTINGS), payload, held, model).value

    def derive(self, payload: Value) -> list[Edit]:
        """The written device settings' fields the VCO derives from the rest."""
        unit = self.units.get(DEVICE_SETTINGS)
        if unit is None or not is_dict(payload):
            return []
        if payload == self.bases.get(DEVICE_SETTINGS, unit.raw):
            return []
        ran = self.runs(payload)
        places: StatedPlaces | None = None
        edits: list[Edit] = []
        for item, path, have, want, refusal in (
            *_network_lists(payload, ran),
            *_slave_flags(payload, ran),
        ):
            if places is None:
                places = stated(
                    _root(DEVICE_SETTINGS),
                    self.documents.get(DEVICE_SETTINGS, {}),
                    unit.raw,
                    Scope(self.kind, DEVICE_SETTINGS),
                )
            if path in places.places or (
                item in places.new_items and not isinstance(have, Absent)
            ):
                self.findings.append(refusal)
            else:
                edits.append(Set(path, have, want))
        return edits

    def judge(self, payloads: Mapping[str, Json]) -> None:
        stored = {m: u.raw for m, u in self.units.items()}
        ends = {m: payloads.get(m, u.raw) for m, u in self.units.items()}
        found = judge_save(
            self.kind,
            stored,
            ends,
            self.profile if self.loaded else None,
            model=self.facts.models.get(self.configuration_id),
            whole=self.loaded,
            running=self.stored_sets,
        )
        named: dict[str, frozenset[Path]] = {}
        self.findings.extend(self.entry_stated(f, named) for f in found)

    def entry_stated(
        self, found: Finding, named: dict[str, frozenset[Path]]
    ) -> Finding:
        """Refuse a declared stored violation its document explicitly states."""
        if found.severity != "warning" or not found.refused_if_stated:
            return found
        (step,) = found.unit.steps
        module = step.wire if isinstance(step, FieldStep) else ""
        document = self.documents.get(module)
        if document is None:
            return found
        if module not in named:
            places = stated(
                _root(module),
                document,
                self.units[module].raw,
                Scope(self.kind, module),
            )
            named[module] = places.places | places.created | places.selecting
        depth = len(found.path.steps)
        if any(p.steps[:depth] == found.path.steps for p in named[module]):
            return replace(found, severity="refusal")
        return found

    def repairs(self, module: str, payload: Json, settings: Json) -> list[Edit]:
        unit = self.units[module]
        if unit.raw == payload:
            return []
        root, ctx = _root(module), self.ctx_of(module)
        backhaul = (
            _conditional_backhaul(settings)
            if self.kind == "profile" and module == "QOS"
            else None
        )
        found = [
            r
            for r in stored_repairs(
                root, payload, ctx.scope, ctx.names, conditional_backhaul=backhaul
            )
            if r.kind == "defaults_missing" and r.fix is not None
        ]
        if not found:
            return []
        fix = repair_document(root, found, ctx=ctx, stored=payload)
        reading = read_document(root, fix, payload, ctx=ctx)
        return list(plan_edits(root, payload, reading, ctx.scope))


type _Derived = tuple[Path, Path, Value, Value, Finding]


def _network_lists(payload: dict[str, Json], ran: Json) -> Iterator[_Derived]:
    """Each written network's interface list as the VCO rebuilds it."""
    lan = payload.get(LAN)
    networks = lan.get(_NETWORKS) if is_dict(lan) else None
    ports = ran.get(LAN) if is_dict(ran) else None
    held = ports.get(_INTERFACES) if is_dict(ports) else None
    if not is_list(networks) or not is_list(held) or not held:
        return
    wanted = network_interfaces(ports)
    for network in networks:
        if not is_dict(network) or network.get("disabled") is True:
            continue
        vlan = network.get("vlanId")
        if type(vlan) is not int:
            continue
        want: list[Json] = list(wanted.get(vlan, []))
        have = network.get(_INTERFACES, ABSENT)
        if have != want:
            item = Path((FieldStep(LAN), FieldStep(_NETWORKS), ItemStep(vlan)))
            path = item.child(FieldStep(_INTERFACES))
            yield item, path, have, want, _list_stated(path, vlan, want, have)


def _slave_flags(payload: dict[str, Json], ran: Json) -> Iterator[_Derived]:
    """Each written port's ``slave`` flag as the LAGs it runs set it."""
    rows = payload.get(ROUTED)
    if not is_list(rows):
        return
    members = lag_slaves(ran)
    for row in rows:
        name = row.get("name") if is_dict(row) else None
        if not is_dict(row) or not isinstance(name, str):
            continue
        have = row.get(_SLAVE, ABSENT)
        want: Value = True if name in members else have
        if have is True and name not in members:
            want = False
        if have != want:
            item = Path((FieldStep(ROUTED), ItemStep(name)))
            path = item.child(FieldStep(_SLAVE))
            yield item, path, have, want, _slave_stated(path, name, members.get(name))


def _list_stated(path: Path, vlan: int, ports: list[Json], stated: Value) -> Finding:
    given = list(stated) if is_list(stated) else []
    extra = ", ".join(str(p) for p in given if p not in ports) or "none"
    missing = ", ".join(str(p) for p in ports if p not in given) or "none"
    why = (
        "the VCO rebuilds a network's interface list from its ports' VLANs on every "
        f"write, so a stated list that differs is overwritten without notice; on "
        f"VLAN {vlan} the stated ports not on it are {extra} and the ports missing "
        f"from the list are {missing}; leave the list out, or change the VLANs "
        "of the ports instead"
    )
    data: dict[str, Json] = {"ports": ports, "why": why}
    return Finding(
        _unit_path(DEVICE_SETTINGS),
        path,
        "network_interfaces_follow_ports",
        "refusal",
        data,
    )


def _slave_stated(path: Path, port: str, lag: str | None) -> Finding:
    held = f"a member of {lag}" if lag else "not in any LAG"
    why = (
        "the VCO sets a port's slave flag from the LAGs' slaveInterfaces on every "
        f"write, so a stated flag that differs is overwritten without notice; "
        f"{port} is {held}; leave the flag out, or add or remove {port} in a LAG's "
        "slaveInterfaces instead"
    )
    data: dict[str, Json] = {"port": port, "why": why}
    return Finding(
        _unit_path(DEVICE_SETTINGS),
        path,
        "slave_follows_lag_members",
        "refusal",
        data,
    )


def _bases(
    kind: str, units: Mapping[str, Unit], profile: Mapping[str, Json]
) -> dict[str, Json]:
    found: dict[str, Json] = {}
    for module, unit in units.items():
        held = profile.get(module)
        if kind != "edge" or unit.id is not None or held is None:
            continue
        empty: Json = (
            {**unit.raw, SEGMENTS: []} if is_dict(unit.raw) else {SEGMENTS: []}
        )
        added, _ = inherited_segments(module, empty, held, Scope("edge", module))
        if added:
            found[module] = apply(_root(module), added, empty, Scope("edge", module))
    return found


def _netflow_disabled(
    stored: Json, settings: dict[str, Json], kind: Literal["edge", "profile"]
) -> tuple[Edit, ...]:
    before = _segment_netflow(stored)
    segments = settings.get(SEGMENTS)
    if not before or not is_list(segments):
        return ()
    after: list[Json] = []
    for entry in segments:
        netflow = entry.get("netflow") if is_dict(entry) else None
        if (
            is_dict(entry)
            and is_dict(netflow)
            and netflow.get("enabled") is True
            and not netflow.get("collectors")
            and entry_segment(entry) in before
        ):
            after.append({**entry, "netflow": {**netflow, "enabled": False}})
        else:
            after.append(entry)
    return diff(
        _root(DEVICE_SETTINGS),
        settings,
        {**settings, SEGMENTS: after},
        Scope(kind, DEVICE_SETTINGS),
    )


def _segment_netflow(settings: Json) -> frozenset[int | None]:
    segments = settings.get(SEGMENTS) if is_dict(settings) else None
    if not is_list(segments):
        return frozenset()
    return frozenset(
        number
        for entry in segments
        if is_dict(entry)
        and (number := entry_segment(entry)) is not None
        and is_dict(netflow := entry.get("netflow"))
        and netflow.get("collectors")
    )


def _conditional_backhaul(settings: Json) -> dict[int, bool]:
    entries = settings.get(SEGMENTS) if is_dict(settings) else None
    found: dict[int, bool] = {}
    for entry in entries if is_list(entries) else []:
        number = entry_segment(entry)
        vpn = entry.get("vpn") if is_dict(entry) else None
        held = vpn.get("conditionalBackhaul") if is_dict(vpn) else None
        if number is not None and isinstance(held, bool):
            found[number] = held
    return found


def _held_hub(
    row: Json, facts: Facts, served: Mapping[tuple[int, str], str]
) -> RowKey | None:
    if not is_dict(row):
        return None
    segment_object = row.get("segmentObjectId")
    segment = facts.segment_of_object(segment_object)
    name = row.get("ref")
    data = row.get("data")
    hub = data.get("logicalId") if is_dict(data) else None
    if not isinstance(hub, str) and isinstance(segment_object, int):
        own = row.get("logicalId")
        hub = (
            served.get((segment_object, own.lower())) if isinstance(own, str) else None
        )
    if segment is None or not isinstance(hub, str) or not isinstance(name, str):
        return None
    return RowKey(name, hub.lower(), segment)


def _hub_refs(
    refs: dict[str, Json],
    edits: Sequence[RoleEdit],
    unit: Unit,
    facts: Facts,
    stored: Mapping[RoleKey, Json],
) -> dict[str, Json]:
    enabled = {edit.key: edit.after for edit in edits if edit.after is not None}
    held = {
        key: role
        for key, role in stored.items()
        if not any(edit.key == key and edit.after is None for edit in edits)
    } | enabled
    disabled = {
        (edit.key.hub, edit.key.segment_id)
        for edit in edits
        if edit.after is None and edit.key.role == "hub"
    }
    added = hub_rows(enabled, unit.id, facts, held)
    served = {
        (segment, fact.logical_id.lower()): hub
        for (segment, hub), fact in facts.hub_services.items()
    }
    sent = dict(refs)
    for name in HUB_ROW_REFS.values():
        held = refs.get(name)
        read = [] if held is None else list(held) if is_list(held) else [held]
        keys = [
            _held_hub({"ref": name, **row}, facts, served) if is_dict(row) else None
            for row in read
        ]
        kept = [
            row
            for row, key in zip(read, keys, strict=True)
            if key is None or (key.logical_id, key.segment_id) not in disabled
        ]
        present = {key for key in keys if key is not None}
        new = [
            row for key, row in added.items() if key.ref == name and key not in present
        ]
        if new or len(kept) < len(read):
            sent[name] = [*kept, *new]
    return sent


def _in_use(
    edits: Sequence[RoleEdit], facts: Facts, in_use: Literal["refuse", "warn"]
) -> list[Finding]:
    found: list[Finding] = []
    for edit in edits:
        entry = edit.before
        if edit.after is not None or edit.key.role != "hub" or not is_dict(entry):
            continue
        segment = entry.get("segmentObjectId")
        users = (
            facts.hub_users.get((segment, edit.key.hub))
            if isinstance(segment, int)
            else None
        )
        if not users:
            continue
        key = edit.key
        data: dict[str, Json] = {
            "hub": key.hub,
            "segment_id": key.segment_id,
            "edges": list(users),
        }
        path = Path((ItemStep((key.hub, key.configuration_id, key.segment_id, "hub")),))
        severity = "refusal" if in_use == "refuse" else "warning"
        found.append(
            Finding(Path((FieldStep(ROLE_UNIT),)), path, "hub_in_use", severity, data)
        )
    return found


def _record(planning: _Planning, unit: Unit, refs: Json, data: Json) -> Json:
    record: dict[str, Json] = {
        "id": unit.id,
        "version": unit.version,
        "configurationId": planning.configuration_id,
        "data": data,
    }
    segments = data.get(SEGMENTS) if is_dict(data) else None
    if (
        planning.kind == "edge"
        and unit.module == DEVICE_SETTINGS
        and unit.id is not None
        and is_list(segments)
        and segments
    ):
        # The HA disable write precedes every device settings edit in this save.
        record["initialRefs"] = unit.ordinary_refs()
    if refs is not None:
        record["refs"] = refs
    return record


def _rows(
    planning: _Planning, payloads: dict[str, Json], first: Mapping[str, RowPlan | None]
) -> dict[str, RowPlan]:
    extra = planning.derived(payloads)
    rows: dict[str, RowPlan] = {m: r for m, r in first.items() if r is not None}

    def again(module: str, edits: Sequence[Edit]) -> None:
        found = planning.row(module, edits)
        if found is not None:
            rows[module] = found
            payloads[module] = found.payload

    for module, edits in extra.items():
        again(module, edits)
    planning.judge(payloads)
    settings = payloads.get(DEVICE_SETTINGS, _raw(planning.units, DEVICE_SETTINGS))
    for module in list(rows):
        repaired = planning.repairs(module, payloads[module], settings)
        if repaired:
            again(module, [*extra.get(module, ()), *repaired])
    for module, row in rows.items():
        planning.findings.extend(_with_unit(module, f) for f in row.findings)
    return rows


def _roles(
    planning: _Planning,
    payloads: Mapping[str, Json],
    stored: Mapping[RoleKey, Json],
    in_use: Literal["refuse", "warn"],
) -> tuple[RoleEdit, ...]:
    unit = planning.units.get(DEVICE_SETTINGS)
    if unit is None or planning.kind != "profile":
        return ()
    root, config = _root(DEVICE_SETTINGS), planning.configuration_id
    before, _ = hub_roles(
        root, unit.raw, config, planning.facts, layer="profile", before=unit.raw
    )
    end = payloads.get(DEVICE_SETTINGS, unit.raw)
    after, found = hub_roles(
        root, end, config, planning.facts, layer="profile", before=unit.raw
    )
    planning.findings.extend(_with_unit(DEVICE_SETTINGS, f) for f in found)
    planning.findings.extend(role_disagreements(before, stored, config))
    edits = role_edits(before, after, stored)
    planning.findings.extend(_in_use(edits, planning.facts, in_use))
    return edits


def _filled(planning: _Planning, unit: Unit, row: RowPlan | None) -> tuple[Json, Json]:
    """The unit's data and its end with each row-only value in place."""
    root, layer = _root(unit.module), planning.kind
    start = with_row_values(
        root, unit.raw, unit.ordinary_refs(), key_of_facts(planning.facts), layer
    )
    return start, start if row is None else row.filled


def _records(
    planning: _Planning,
    rows: Mapping[str, RowPlan],
    roles: Sequence[RoleEdit],
    stored_roles: Mapping[RoleKey, Json],
) -> tuple[dict[str, tuple[Edit, ...]], dict[str, Json]]:
    pending: dict[str, tuple[Edit, ...]] = {}
    records: dict[str, Json] = {}
    for module, unit in planning.units.items():
        row = rows.get(module)
        refs: Json = None if row is None or row.refs is None else row.refs
        start, end = _filled(planning, unit, row)
        found = diff(_root(module), start, end, Scope(planning.kind, module))
        if found:
            pending[module] = found
        if module == DEVICE_SETTINGS and is_dict(refs) and planning.kind == "profile":
            refs = _hub_refs(dict(refs), roles, unit, planning.facts, stored_roles)
        records[module] = _record(planning, unit, refs, start)
    return pending, records


@dataclass(frozen=True, slots=True)
class Prepared:
    pending: Mapping[str, tuple[Edit, ...]]
    roles: tuple[RoleEdit, ...]
    state: SimState
    touched: tuple[str, ...]
    findings: tuple[Finding, ...]
    ends: Mapping[str, Json]
    repairs: Mapping[str, tuple[Repair, ...]]
    drift: Mapping[str, tuple[Edit, ...]]


def _providers_first(units: Mapping[str, Unit]) -> list[str]:
    return sorted(units, key=lambda module: module not in provider_modules())


def prepare_configuration(  # noqa: PLR0913, PLR0917 (the units, their documents and what they are read against)
    kind: Literal["edge", "profile"],
    configuration_id: int,
    units: Mapping[str, Unit],
    documents: Mapping[str, Json],
    facts: Facts,
    ctx: Context,
    *,
    profile: Mapping[str, Json] | None = None,
    before: Mapping[str, Json] | None = None,
    stored_roles: Mapping[RoleKey, Json] = _NO_ROLES,
    in_use: Literal["refuse", "warn"] = "refuse",
    reads: Mapping[str, RowRead] | None = None,
    resets: Mapping[str, Owns] | None = None,
    enforce: bool = True,
    defer_composed: bool = False,
) -> Prepared | Plan:
    """What *units* need to reach their *documents*, or the plan that refuses them."""
    stored_sets: Sets | None = None
    if kind == "edge":
        model = facts.models.get(configuration_id)
        own = facts.inherited if profile is None else profile_sets(profile, model)
        facts = replace(facts, inherited={**own, **port_members(model)})
        if profile is not None:
            held = profile.get(DEVICE_SETTINGS)
            settings = {**facts.profile_settings, configuration_id: held}
            facts = replace(facts, profile_settings=settings)
        stored_sets = running_sets({m: u.raw for m, u in units.items()}, profile, model)
    planning = _Planning(
        kind,
        configuration_id,
        units,
        documents,
        facts,
        ctx,
        profile or {},
        profile is not None,
        before or {},
        [],
        _bases(kind, units, profile or {}),
        dict(reads or {}),
        resets or {},
        enforce,
        stored_sets,
    )
    planning.findings.extend(
        Finding(_unit_path(m), Path(()), "unknown_module", "refusal", {"module": m})
        for m in documents
        if m not in MODULE_ROOTS
    )
    read = {m: planning.row(m) for m in _providers_first(units) if m in documents}
    first = {m: read[m] for m in units if m in read}
    payloads = {m: row.payload for m, row in first.items() if row is not None}
    if refusals(planning.findings):
        return Plan((), tuple(planning.findings), ends=payloads)
    rows = _rows(planning, payloads, first)
    roles = _roles(planning, payloads, stored_roles, in_use)
    if refusals(planning.findings):
        return Plan((), tuple(planning.findings), ends=payloads)
    if kind == "edge" and not defer_composed and DEVICE_SETTINGS in units:
        stored = {module: unit.raw for module, unit in units.items()}
        findings = judge_composed(
            stored, payloads, profile, profile, facts.models.get(configuration_id)
        )
        planning.findings.extend(findings)
        if refusals(findings):
            return Plan((), tuple(planning.findings), ends=payloads)
    pending, records = _records(planning, rows, roles, stored_roles)
    return Prepared(
        pending,
        roles,
        SimState(records, stored_roles, facts, kind),
        _refs_changed(units, rows, records),
        tuple(planning.findings),
        payloads,
        {m: row.repairs for m, row in rows.items()},
        {m: () if row.change is None else row.change.drift for m, row in rows.items()},
    )


def plan_configuration(  # noqa: PLR0913, PLR0917 (the units, their documents and what they are read against)
    kind: Literal["edge", "profile"],
    configuration_id: int,
    units: Mapping[str, Unit],
    documents: Mapping[str, Json],
    facts: Facts,
    ctx: Context,
    *,
    profile: Mapping[str, Json] | None = None,
    before: Mapping[str, Json] | None = None,
    stored_roles: Mapping[RoleKey, Json] = _NO_ROLES,
    in_use: Literal["refuse", "warn"] = "refuse",
    enterprise_id: int | None = None,
    reads: Mapping[str, RowRead] | None = None,
    resets: Mapping[str, Owns] | None = None,
    enforce: bool = True,
) -> Plan:
    """The rounds that take *units* to their *documents*, or what refuses them."""
    prepared = prepare_configuration(
        kind,
        configuration_id,
        units,
        documents,
        facts,
        ctx,
        profile=profile,
        before=before,
        stored_roles=stored_roles,
        in_use=in_use,
        reads=reads,
        resets=resets,
        enforce=enforce,
    )
    if isinstance(prepared, Plan):
        return prepared
    return scheduled(prepared, kind, enterprise_id)


def scheduled(
    prepared: Prepared,
    kind: Literal["edge", "profile"],
    enterprise_id: int | None,
    objects: StoredRows | None = None,
) -> Plan:
    """The rounds that send what *prepared* found pending."""
    planned = schedule(
        prepared.pending,
        prepared.roles,
        prepared.state,
        enterprise_id=enterprise_id,
        touched=prepared.touched,
        targets={m: Target(m, kind, None) for m in prepared.state.units},
        objects=objects,
    )
    return Plan(
        planned.rounds,
        (*prepared.findings, *planned.findings),
        planned.must_precede,
        planned.exclusive,
        prepared.ends,
    )


def _refs_changed(
    units: Mapping[str, Unit],
    rows: Mapping[str, RowPlan],
    records: Mapping[str, Json],
) -> tuple[str, ...]:
    found: list[str] = []
    for module, unit in units.items():
        row, record = rows.get(module), records.get(module)
        refs = record.get("refs") if is_dict(record) else None
        if (
            unit.id is not None
            and row is not None
            and row.changed
            and is_dict(refs)
            and refs != unit.refs
        ):
            found.append(module)
    return tuple(found)


def _raw(units: Mapping[str, Unit], module: str) -> Json:
    unit = units.get(module)
    return None if unit is None else unit.raw
