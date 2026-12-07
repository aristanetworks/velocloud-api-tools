import functools
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Final, Literal, cast

from pyvelo.engine.annotations import HubRole
from pyvelo.engine.annotations import Role as Role  # noqa: PLC0414 (its home for the engine)
from pyvelo.engine.derive import RowKey
from pyvelo.engine.facts import NO_FACTS, Facts
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Absent, Json, is_dict, is_list
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.schema import MODULE_ROOTS, Field, List, Object, Union, schema_of
from pyvelo.engine.segment_ids import entry_segment

type HubKind = Literal["edge", "cluster"]

ROLE_UNIT: Final = "hub_roles"
ROLES: Final[tuple[Role, ...]] = ("hub", "bridge", "backhaul")
HUB_KINDS: Final[Mapping[str, HubKind]] = MappingProxyType(
    {"edgeHub": "edge", "edgeHubCluster": "cluster"}
)
HUB_ROW_REFS: Final[Mapping[HubKind, str]] = MappingProxyType(
    {
        "edge": "deviceSettings:vpn:edgeHub",
        "cluster": "deviceSettings:vpn:edgeHubCluster",
    }
)
_SEGMENTS: Final = "segments"


@dataclass(frozen=True, slots=True, order=True)
class RoleKey:
    hub: str
    configuration_id: int
    segment_id: int
    role: Role


_NO_ROLES: Mapping[RoleKey, Json] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class RoleEdit:
    key: RoleKey
    before: Json | None
    after: Json | None


@dataclass(frozen=True, slots=True)
class _Listed:
    key: RoleKey
    kind: HubKind | None
    name: str
    path: Path
    segment_object: int | None
    segment_logical: str | None


def _objects(field: Field) -> tuple[Object, ...]:
    node = field.node
    if isinstance(node, Union):
        return tuple(v for v in node.variants if isinstance(v, Object))
    return (node,) if isinstance(node, Object) else ()


def _role_fields(
    obj: Object, seen: frozenset[type]
) -> Iterator[tuple[HubRole, tuple[Field, ...]]]:
    for field in obj.fields:
        marked = field.annotation(HubRole)
        if marked is not None:
            yield marked, (field,)
            continue
        for inner in _objects(field):
            if inner.cls not in seen:
                for role, trail in _role_fields(inner, seen | {inner.cls}):
                    yield role, (field, *trail)


@functools.cache
def _lists(root: Object) -> tuple[tuple[HubRole, tuple[Field, ...]], ...]:
    segments = root.by_wire_or_key.get(_SEGMENTS)
    if segments is None or not isinstance(segments.node, List):
        return ()
    item = segments.node.item
    if not isinstance(item, Object):
        return ()
    return tuple(_role_fields(item, frozenset({item.cls})))


def _held(value: Json, trail: tuple[Field, ...]) -> Json:
    for field in trail:
        if not is_dict(value):
            return None
        found = field.held_value(value)
        value = None if isinstance(found, Absent) else found
    return value


def _segment(entry: dict[str, Json]) -> tuple[int, str] | None:
    number = entry_segment(entry)
    if type(number) is not int:
        return None
    held = entry.get("segment")
    name = held.get("name") if is_dict(held) else None
    return number, name if isinstance(name, str) else str(number)


def _listed(
    root: Object, data: Json, configuration_id: int, facts: Facts
) -> Iterator[_Listed]:
    segments = data.get(_SEGMENTS) if is_dict(data) else None
    if not is_list(segments):
        return
    lists = _lists(root)
    for entry in segments:
        found = _segment(entry) if is_dict(entry) else None
        if found is None:
            continue
        number, name = found
        fact = facts.segments.get(number)
        for marked, trail in lists:
            hubs = _held(entry, trail)
            if not is_list(hubs):
                continue
            where = Path(
                (
                    FieldStep(_SEGMENTS),
                    ItemStep(name),
                    *(FieldStep(field.wire) for field in trail),
                )
            )
            for hub in hubs:
                if not is_dict(hub):
                    continue
                logical_id, listed = hub.get("logicalId"), hub.get("name")
                if not isinstance(logical_id, str) or not logical_id:
                    continue
                yield _Listed(
                    RoleKey(logical_id.lower(), configuration_id, number, marked.role),
                    HUB_KINDS.get(cast("str", hub.get("type"))),
                    listed if isinstance(listed, str) else "",
                    where.child(ItemStep(logical_id)),
                    None if fact is None else fact.object_id,
                    None if fact is None else fact.logical_id,
                )


def _entry(
    listed: _Listed, kind: HubKind | None, name: str, target: int | None
) -> Json:
    key = listed.key
    return {
        "hub": key.hub,
        "kind": kind,
        "name": name,
        "configurationId": key.configuration_id,
        "segmentId": key.segment_id,
        "segmentObjectId": listed.segment_object,
        "segmentLogicalId": listed.segment_logical,
        "role": key.role,
        "targetId": target,
    }


def _found(
    listed: _Listed, facts: Facts
) -> tuple[HubKind, str, int, str | None] | None:
    edge = facts.edges.get(listed.key.hub)
    if edge is not None:
        return "edge", edge.name, edge.id, edge.cluster
    cluster = facts.clusters.get(listed.key.hub)
    if cluster is not None:
        return "cluster", cluster.name, cluster.id, None
    return None


def _refused(listed: _Listed, rule: str, more: Mapping[str, Json]) -> Finding:
    data: dict[str, Json] = {
        "hub": listed.key.hub,
        "name": listed.name,
        **({} if rule == "hub_in_cluster" else {"kind": listed.kind}),
        **more,
    }
    return Finding(Path(()), listed.path, rule, "refusal", data)


def _looked_up(listed: _Listed, facts: Facts) -> Json | Finding:
    if listed.segment_object is None:
        data: dict[str, Json] = {
            "hub": listed.key.hub,
            "segment_id": listed.key.segment_id,
        }
        return Finding(Path(()), listed.path, "unknown_segment", "refusal", data)
    if listed.segment_logical is None:
        data = {"hub": listed.key.hub, "segment_id": listed.key.segment_id}
        return Finding(
            Path(()), listed.path, "segment_logical_id_unknown", "refusal", data
        )
    found = _found(listed, facts)
    if found is None:
        return _refused(listed, "unknown_hub", {})
    kind, name, target, cluster = found
    if kind != listed.kind or name.lower() != listed.name.lower():
        return _refused(
            listed, "hub_mismatch", {"found_name": name, "found_kind": kind}
        )
    if cluster is not None:
        return _refused(listed, "hub_in_cluster", {"cluster": cluster})
    return _entry(listed, kind, name, target)


def _kept(listed: _Listed, facts: Facts) -> Json:
    found = _found(listed, facts)
    if found is None or found[0] != listed.kind:
        return _entry(listed, listed.kind, listed.name, None)
    kind, name, target, _ = found
    return _entry(listed, kind, name, target)


def _kept_in_cluster(listed: _Listed, facts: Facts) -> tuple[Finding, ...]:
    found = _found(listed, facts)
    if found is None or found[0] != listed.kind or found[3] is None:
        return ()
    refused = _refused(listed, "hub_in_cluster", {"cluster": found[3]})
    return (replace(refused, severity="warning"),)


def hub_roles(  # noqa: PLR0913 (the data, its configuration, the facts, its layer and what it was)
    root: Object,
    data: Json,
    configuration_id: int,
    facts: Facts,
    *,
    layer: str | None = None,
    before: Json | None = None,
) -> tuple[Mapping[RoleKey, Json], tuple[Finding, ...]]:
    """Each hub list item's role entry; only a hub *before* lacks is looked up."""
    if layer == "edge" or not _lists(root):
        return _NO_ROLES, ()
    kept = (
        frozenset()
        if before is None
        else frozenset(
            item.key for item in _listed(root, before, configuration_id, facts)
        )
    )
    roles: dict[RoleKey, Json] = {}
    findings: list[Finding] = []
    for listed in _listed(root, data, configuration_id, facts):
        if listed.key in roles:
            continue
        if listed.key in kept:
            roles[listed.key] = _kept(listed, facts)
            findings.extend(_kept_in_cluster(listed, facts))
            continue
        made = _looked_up(listed, facts)
        if isinstance(made, Finding):
            findings.append(made)
        else:
            roles[listed.key] = made
    return roles, tuple(findings)


def role_places(
    root: Object, data: Json, configuration_id: int
) -> Mapping[RoleKey, Path]:
    """Where each hub list item is, in list order."""
    places: dict[RoleKey, Path] = {}
    for listed in _listed(root, data, configuration_id, NO_FACTS):
        _ = places.setdefault(listed.key, listed.path)
    return places


def declares_roles(root: Object) -> bool:
    return bool(_lists(root))


@functools.cache
def _declared() -> Mapping[Role, HubRole]:
    return {
        marked.role: marked
        for cls in MODULE_ROOTS.values()
        for marked, _ in _lists(schema_of(cls))
    }


def removed_with(key: RoleKey) -> tuple[RoleKey, ...]:
    marked = _declared().get(key.role)
    gone = () if marked is None else marked.disable_removes
    return tuple(replace(key, role=role) for role in gone)


def enable_needs(key: RoleKey) -> RoleKey | None:
    marked = _declared().get(key.role)
    if marked is None or marked.enable_needs is None:
        return None
    return replace(key, role=marked.enable_needs)


def role_edits(
    before: Mapping[RoleKey, Json],
    after: Mapping[RoleKey, Json],
    stored: Mapping[RoleKey, Json],
) -> tuple[RoleEdit, ...]:
    added = [key for key in after if key not in before and key not in stored]
    removed = frozenset(key for key in before if key not in after and key in stored)
    covered = {gone for key in removed for gone in removed_with(key)}
    edits = [RoleEdit(key, None, after[key]) for key in added]
    edits.extend(
        RoleEdit(key, stored[key], None) for key in removed if key not in covered
    )
    return tuple(sorted(edits, key=lambda edit: edit.key))


def role_disagreements(
    before: Mapping[RoleKey, Json],
    stored: Mapping[RoleKey, Json],
    configuration_id: int,
) -> tuple[Finding, ...]:
    listed: dict[tuple[str, int], set[Role]] = {}
    names: dict[tuple[str, int], Json] = {}
    for key, entry in before.items():
        if key.configuration_id == configuration_id:
            listed.setdefault((key.hub, key.segment_id), set()).add(key.role)
            _ = names.setdefault(
                (key.hub, key.segment_id),
                entry.get("name") if is_dict(entry) else None,
            )
    held: dict[tuple[str, int], set[Role]] = {}
    for key in stored:
        if key.configuration_id == configuration_id:
            held.setdefault((key.hub, key.segment_id), set()).add(key.role)
    findings: list[Finding] = []
    for place in sorted(listed):
        has = held.get(place)
        if has is None:
            continue
        missing = [role for role in ROLES if role in listed[place] and role not in has]
        extra = [
            role
            for role in ROLES
            if role != "hub" and role in has and role not in listed[place]
        ]
        if missing or extra:
            hub, segment_id = place
            data: dict[str, Json] = {
                "hub": hub,
                "name": names[place],
                "segmentId": segment_id,
                "missing": list(missing),
                "extra": list(extra),
            }
            findings.append(
                Finding(Path(()), Path(()), "hub_roles_disagree", "warning", data)
            )
    return tuple(findings)


def _answer(key: RoleKey) -> Json:
    return {
        "_placeholder": [
            "answer",
            "hub_roles",
            key.hub,
            key.configuration_id,
            key.segment_id,
            key.role,
        ]
    }


def _service(key: RoleKey, entry: dict[str, Json], facts: Facts) -> Json:
    if entry.get("kind") == "cluster":
        return entry.get("targetId")
    segment = entry.get("segmentObjectId")
    found = (
        facts.hub_services.get((segment, key.hub)) if isinstance(segment, int) else None
    )
    return _answer(key) if found is None else found.object_id


def _row_roles(key: RoleKey, roles: Mapping[RoleKey, Json]) -> Json:
    return {
        wire: replace(key, role=role) in roles
        for role, wire in (
            ("hub", "edgeHub"),
            ("bridge", "edgeToEdgeBridge"),
            ("backhaul", "backHaulEdge"),
        )
    }


def hub_rows(
    roles: Mapping[RoleKey, Json],
    module_id: int | None,
    facts: Facts,
    held: Mapping[RoleKey, Json] | None = None,
) -> Mapping[RowKey, Json]:
    """The ref row each hub list item implies, with every role *held* gives its hub."""
    rows: dict[RowKey, Json] = {}
    for key in sorted(roles):
        entry = roles[key]
        kind = entry.get("kind") if is_dict(entry) else None
        if key.role != "hub" or not is_dict(entry) or kind not in HUB_ROW_REFS:
            continue
        ref = HUB_ROW_REFS[cast("HubKind", kind)]
        row: dict[str, Json] = {"configurationId": key.configuration_id}
        if module_id is not None:
            row["moduleId"] = module_id
        row["enterpriseObjectId"] = _service(key, entry, facts)
        row["ref"] = ref
        row["segmentObjectId"] = entry.get("segmentObjectId")
        row["segmentLogicalId"] = entry.get("segmentLogicalId")
        if kind == "edge":
            row["data"] = {
                "logicalId": key.hub,
                "roles": _row_roles(key, roles if held is None else held),
            }
        rows[RowKey(ref, key.hub, key.segment_id)] = row
    return rows
