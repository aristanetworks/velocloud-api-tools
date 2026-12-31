import functools
import uuid
from collections.abc import Callable, Mapping
from ipaddress import IPv4Network, ip_address
from itertools import combinations, permutations
from typing import Any, Final, NamedTuple, Protocol, Self, cast

from fake_vco_ha import on_ha_write
from fake_vco_seed import PROFILE_KEPT
from fill_helpers import completed_settings, rows_by_name
from lab_stages import FIXTURES, entries, stage_json
from manage_testing import ModuleStore
from manage_testing.answers import ERRORS, RpcError
from manage_testing.object_store import ConfigurationStack
from pyvelo.core.json import Json, copy_json, is_dict, json_leaves
from pyvelo.manage.bindings.helpers import as_object, module_refs, rows_at
from pyvelo.manage.bindings.rules_get import GROUP_KINDS, SIDE_KEYS
from pyvelo.manage.snapshot import OBJECT_GROUP_TYPES
from pyvelo.wire.families import block_key
from pyvelo.wire.fills import newest_fill

type Row = dict[str, Any]

PROVISIONED: Final = "04-hub-edge-provisioned"
SETTINGS: Final = "deviceSettings"
QOS: Final = "QOS"
UNSET_DEPLOYMENT: Final[Json] = {"location": {}, "mtgreSite": {}, "subLocations": []}
VNF: Final = "securityVnf"
VNF_REF: Final = "deviceSettings:vnfs:edge"
INSERT: Final = "configuration/insertConfigurationModule"
MISSING_ADDRESS: Final = "Missing cidr IP address VLAN id [<id>]"
STATIC_UNADDRESSED: Final = "edge routed port inherited as STATIC without an address"
FIXED_OUTSIDE: Final = "Invalid fixed IP [<ip>] for LAN [<network>]"
ADDRESS_CONFLICT: Final = "address conflict between two VLANs"
VLAN_IN_USE: Final = (
    "VLAN ID [<id>] cannot be removed, in use by edge [<edge> (<port>)]"
)
EDGE_KEPT: Final = (
    "cidrIp",
    "cidrPrefix",
    "netmask",
    "baseDhcpAddr",
    "numDhcpAddr",
    "staticReserved",
    "fixedIp",
)
SHARED_KEPT: Final = ("fixedIp",)
BOUND: Final = "bindEdgeAddress"
MOVE_KEPT_FLAGS: Final = ("dhcp", "ospf")
TEMPLATE_KEPT: Final = ("metadata", "schemaVersion")
NSD_ROUTES: Final = ("nsd", "nsdV6")
RULE_MODULES: Final = frozenset({"firewall", QOS})
RULE_GROUP_KEYS: Final = frozenset(
    key
    for keys in SIDE_KEYS.values()
    for key in (keys.address_group, keys.service_group)
)
PROVISIONED_WAN: Final[Row] = {"data": {}, "metadata": {}, "schemaVersion": "3.0.0"}
REPORTED: Final = ("isp", "publicIpAddress", "lastActive", "networks")
MBPS_KEYS: Final = ("upstreamMbps", "downstreamMbps")
CLASS_ROWS: Final = ("classesOfService", "classesOfService")
VLAN_FILL: Final = frozenset(newest_fill().edge_modules[SETTINGS].levels["vlan"]) - set(
    EDGE_KEPT
)


class Fake(Protocol):
    store: ModuleStore
    after: dict[str, Callable[[dict[str, Json], Json], None]]


class NotModelled(AssertionError):  # noqa: N818 (the public name tests import)
    pass


@functools.cache
def _provisioned() -> dict[str, Row]:
    (entry,) = entries(stage_json(PROVISIONED, FIXTURES), "edges").values()
    return {n: m for n, m in as_object(entry["modules"]).items() if is_dict(m)}


def _networks(data: Row) -> list[Row]:
    return rows_at(data, "lan", "networks")


def _model(profile_data: Row, edge: Row) -> Row:
    models = as_object(profile_data.get("models"))
    number = edge.get("modelNumber")
    if not isinstance(number, str):
        return {}
    return as_object(models.get(block_key(number, models)))


def _ports(model: Row, vlan: object) -> list[str]:
    return [
        port["name"]
        for port in (model.get("lan") or {}).get("interfaces") or []
        if not port.get("disabled") and vlan in (port.get("vlanIds") or [])
    ]


def _switched(profile_data: Row, edge: Row) -> list[Row]:
    return (_model(profile_data, edge).get("lan") or {}).get("interfaces") or []


def _list_vlan_ports(data: Row, model: Row) -> None:
    own = (data.get("lan") or {}).get("interfaces") or []
    taken = {port["name"] for port in own}
    rest = (model.get("lan") or {}).get("interfaces") or []
    ports = [*own, *(p for p in rest if p["name"] not in taken)]
    for row in _networks(data):
        row["interfaces"] = _ports({"lan": {"interfaces": ports}}, row["vlanId"])


def _rewrite_lan(
    data: Row, networks: tuple[list[Row], list[Row]], model: Row, *, ports_moved: bool
) -> None:
    before, after = networks
    if before != after or ports_moved:
        lan = data.setdefault("lan", {})
        _rewrite_networks(lan, before, after, model, _keep_edge_fill)
        _list_vlan_ports(data, model)


def _edge_row(profile_row: Row, model: Row, held: Row | None = None) -> Row:
    keys = SHARED_KEPT if profile_row.get(BOUND) is True else EDGE_KEPT
    kept = {k: held[k] for k in (*keys, BOUND) if k in held} if held else {}
    vlan = profile_row["vlanId"]
    return {**copy_json(profile_row), **kept, "interfaces": _ports(model, vlan)}


def _rewritten(
    edge: list[Row], before: list[Row], after: list[Row], model: Row
) -> list[Row]:
    old = {row["vlanId"] for row in before}
    new = {row["vlanId"]: row for row in after}
    out: list[Row] = []
    for row in edge:
        vlan = row["vlanId"]
        if row.get("override"):
            if vlan in new:
                row["name"] = new[vlan]["name"]
            out.append(row)
        elif vlan in new:
            out.append(_edge_row(new[vlan], model, row))
    if old != set(new):
        held = {row["vlanId"] for row in out}
        missing = [v for v in new if v not in held]
        added = [v for v in missing if v not in old]
        rest = [v for v in missing if v in old]
        out.extend(_edge_row(new[vlan], model) for vlan in added + rest)
    return out


def _keep_edge_fill(rows: list[Row], held: Mapping[int, Row]) -> None:
    for row in rows:
        if not row.get("override"):
            old = held.get(row["vlanId"], {})
            row.update(
                {k: copy_json(old[k]) for k in VLAN_FILL - row.keys() if k in old}
            )


def _filled(row: Row | None) -> Row | None:
    if row is None:
        return None
    (filled,) = rows_at(
        completed_settings({"routedInterfaces": [row]}), "routedInterfaces"
    )
    return filled


def _routed(model: Row) -> dict[str, Row]:
    return rows_by_name(model.get("routedInterfaces") or [])


class _ModelChange(NamedTuple):
    model: Row
    """The profile's model block after the write."""
    was: dict[str, Row]
    now: dict[str, Row]
    filled_was: dict[str, Row | None]
    filled_now: dict[str, Row | None]

    @classmethod
    def of(cls, old_data: Row, new_data: Row, edge: Row) -> Self:
        model = _model(new_data, edge)
        was, now = _routed(_model(old_data, edge)), _routed(model)
        return cls(
            model,
            was,
            now,
            {name: _filled(row) for name, row in was.items()},
            {name: _filled(row) for name, row in now.items()},
        )


def _refreshed_routed(held: list[Row], change: _ModelChange) -> list[Row]:
    was, now = change.was, change.now
    rows = rows_by_name(held)
    out: list[Row] = []
    for name, row in now.items():
        kept = rows.get(name)
        if kept is not None and kept.get("override") is True:
            out.append(kept)
            continue
        if kept is None and name in was:
            raise NotModelled(
                f"a profile write keeping interface {name!r} an edge lacks"
            )
        before = change.filled_was.get(name)
        if kept is not None and before == change.filled_now[name]:
            out.append(kept)
        elif kept is None or _filled(kept) == before:
            out.append(copy_json(row))
        else:
            raise NotModelled(
                f"a profile write changing interface {name!r} that an edge changed:"
                " needs a capture of the edge's routed interface rows after"
            )
    for name, kept in rows.items():
        if name not in now:
            if name in was:
                raise NotModelled(f"a profile write dropping interface {name!r}")
            out.append(kept)
    return out


def _rewrite_networks(
    lan: Row,
    before: list[Row],
    after: list[Row],
    model: Row,
    keep: Callable[[list[Row], Mapping[int, Row]], None],
) -> None:
    rows = _networks({"lan": lan})
    held = {row["vlanId"]: row for row in rows}
    lan["networks"] = _rewritten(rows, before, after, model)
    keep(lan["networks"], held)


def _vpn(data: Row) -> list[object]:
    return [entry.get("vpn") for entry in data.get("segments") or []]


def _with_nsd_routes(data: Row) -> None:
    for entry in data.get("segments") or []:
        routes = entry.get("routes")
        if isinstance(routes, dict):
            for key in NSD_ROUTES:
                routes.setdefault(key, [])


def _edge_configurations(store: ModuleStore) -> dict[int, int]:
    return {c: e for e, (c, _) in store.stacks.items() if e in store.edges}


def _recorded(condition: str) -> Row:
    (answer,) = (e.answer for e in ERRORS if e.condition == condition)
    return cast("Row", copy_json(answer))


def _refusal(vlans: list[object]) -> RpcError:
    if len(vlans) > 1:
        raise NotModelled(
            f"an edge write missing the address of VLANs {vlans}:"
            " needs a capture of the refusal's message"
        )
    found = _recorded(MISSING_ADDRESS)
    for entry in found["data"]["error"]:
        entry["message"] = MISSING_ADDRESS.replace("<id>", str(vlans[0]))
    return RpcError(found["code"], found["message"], found["data"])


def _network(row: Row) -> IPv4Network | None:
    if row.get("cidrIp") is None:
        return None
    return IPv4Network(f"{row['cidrIp']}/{row['cidrPrefix']}", strict=False)


def _address_refusal(rows: list[Row]) -> RpcError | None:
    addressed = [(row, net) for row in rows if (net := _network(row)) is not None]
    for row, network in addressed:
        for fixed in row.get("fixedIp") or []:
            if ip_address(fixed["lanIp"]) not in network:
                found = _recorded(FIXED_OUTSIDE)
                message = FIXED_OUTSIDE.replace("<ip>", fixed["lanIp"])
                found["data"]["error"][0]["message"] = message.replace(
                    "<network>", str(network)
                )
                return RpcError(found["code"], found["message"], found["data"])
    for (one, a), (two, b) in combinations(addressed, 2):
        if one.get("segmentId") == two.get("segmentId") and a.overlaps(b):
            found = _recorded(ADDRESS_CONFLICT)
            return RpcError(found["code"], found["message"], found["data"])
    return None


def _static_unaddressed(data: Row) -> list[object]:
    return [
        row.get("name")
        for row in rows_at(data, "routedInterfaces")
        if row.get("override") is not True
        and (addressing := as_object(row.get("addressing"))).get("type") == "STATIC"
        and addressing.get("cidrIp") is None
    ]


def _in_use(
    store: ModuleStore, edge_id: int, data: Row, removed: set[int]
) -> RpcError | None:
    if not removed:
        return None
    taken = {row["vlanId"] for row in _networks(data) if row.get("override")}
    used = [
        (vlan, port["name"])
        for port in (data.get("lan") or {}).get("interfaces") or []
        for vlan in port.get("vlanIds") or []
        if vlan in removed and vlan not in taken
    ]
    if not used:
        return None
    if len(used) > 1:
        raise NotModelled(f"a profile VLAN delete that edge ports {used} use")
    (vlan, port), name = used[0], store.edges[edge_id]["name"]
    found = _recorded(VLAN_IN_USE)
    for entry in found["data"]["error"]:
        entry["path"] = f"ospf.{vlan}"
        entry["message"] = (
            VLAN_IN_USE.replace("<id>", str(vlan))
            .replace("<edge>", name)
            .replace("<port>", port)
        )
    return RpcError(found["code"], found["message"], found["data"])


def _refuse_equal_names(data: Row) -> None:
    clashes = [
        (one.get("segmentId"), other["vlanId"])
        for one, other in permutations(_networks(data), 2)
        if one.get("segmentId") == other.get("segmentId")
        and str(one.get("name")).casefold() == str(other.get("name")).casefold()
    ]
    if not clashes:
        return
    entries: list[Row] = rows_at(data, "segments")
    segments = {
        _segment_id(entry): (n, entry["segment"]["name"])
        for n, entry in enumerate(entries)
    }
    if unknown := {segment for segment, _ in clashes} - segments.keys():
        raise NotModelled(f"equal VLAN names in segments {unknown}, which are not sent")
    errors = [
        {
            "path": f"segment.{segments[segment][0]}.network.name",
            "message": f"VLAN name must be unique vlanId={vlan}."
            f' Segment: "{segments[segment][1]}"',
            "code": "SEN00000005",
        }
        for segment, vlan in clashes
    ]
    raise RpcError(-32003, "validationError", {"valid": False, "error": errors})


def _on_profile_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    config_id = new.get("configurationId")
    edge_configs = _edge_configurations(store)
    if old is None or new.get("name") != SETTINGS or config_id in edge_configs:
        return
    _refuse_equal_names(new["data"])
    new["data"].setdefault("fips", {"enabled": False})
    before, after = _networks(old["data"]), _networks(new["data"])
    removed = {r["vlanId"] for r in before} - {r["vlanId"] for r in after}
    for edge_config, edge_id in edge_configs.items():
        if store.stacks[edge_id].profile == config_id:
            data = store.module_row(edge_config, SETTINGS)["data"]
            if (refusal := _in_use(store, edge_id, data, removed)) is not None:
                raise refusal
    vpn_changed = _vpn(old["data"]) != _vpn(new["data"])
    changes: dict[str | None, _ModelChange] = {}
    for edge_config, edge_id in edge_configs.items():
        if store.stacks[edge_id].profile != config_id:
            continue
        edge = store.edges[edge_id]
        data = store.module_row(edge_config, SETTINGS)["data"]
        number = edge.get("modelNumber")
        if number not in changes:
            changes[number] = _ModelChange.of(old["data"], new["data"], edge)
        change = changes[number]
        data["routedInterfaces"] = _refreshed_routed(
            data.get("routedInterfaces") or [], change
        )
        moved = _switched(old["data"], edge) != _switched(new["data"], edge)
        _rewrite_lan(data, (before, after), change.model, ports_moved=moved)
        if vpn_changed:
            _with_nsd_routes(data)


def group_ids_used(value: Json) -> set[str]:
    return {
        leaf
        for path, leaf in json_leaves(value)
        if path and path[-1] in RULE_GROUP_KEYS and isinstance(leaf, str)
    }


def _on_rule_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    unchanged = old is not None and old["data"] == new["data"]
    if new.get("name") not in RULE_MODULES or unchanged:
        return
    used = group_ids_used(new.get("data"))
    for group in GROUP_KINDS:
        held = module_refs(new, group.ref)
        kept = [row for row in held if row.get("logicalId") in used]
        refs = {k: v for k, v in (new.get("refs") or {}).items() if k != group.ref}
        if kept:
            refs[group.ref] = kept[0] if len(kept) == 1 else kept
        new["refs"] = refs
        missing = used.difference(row["logicalId"] for row in kept)
        for number, found in store.objects.items():
            of_kind = found["type"] == OBJECT_GROUP_TYPES[group.kind]
            if of_kind and found["logicalId"] in missing:
                store.add_ref_row(new, group.ref, number)
    if not new["refs"]:
        del new["refs"]


def _area(rows: list[Row], value: object | None = None) -> None:
    for row in rows:
        ospf = (row.get("v6Detail") or {}).get("ospf")
        if isinstance(ospf, dict) and ospf.get("area") == "":
            if value is None:
                del ospf["area"]
            else:
                ospf["area"] = value


def _keep_override_flags(rows: list[Row], held: Mapping[int, Row]) -> None:
    for row in rows:
        old = held.get(row["vlanId"], {})
        for key in MOVE_KEPT_FLAGS:
            block, was = row.get(key), old.get(key)
            if is_dict(block) and is_dict(was) and "override" in was:
                block["override"] = was["override"]


def _drop_switched(data: Row, rows: list[Row]) -> None:
    switched = {row["name"] for row in rows}
    data["routedInterfaces"] = [
        row
        for row in data.get("routedInterfaces") or []
        if row.get("override") is True or row["name"] not in switched
    ]


def assign(store: ModuleStore, params: dict[str, Any]) -> Row:
    edge_id = cast("int", params["edgeId"])
    profile = cast("int", params["configurationId"])
    edge_config, old_profile = store.stacks[edge_id]
    was = store.module_row(old_profile, SETTINGS)["data"]
    now = store.module_row(profile, SETTINGS)["data"]
    data = store.module_row(edge_config, SETTINGS)["data"]
    lan = data.setdefault("lan", {})
    model = _model(now, store.edges[edge_id])
    _rewrite_networks(lan, _networks(was), _networks(now), model, _keep_override_flags)
    _area(lan["networks"])
    _drop_switched(data, _switched(now, store.edges[edge_id]))
    _area(data.get("routedInterfaces") or [], 0)
    store.stacks[edge_id] = ConfigurationStack(edge_config, profile)
    return {"affectedRows": 1, "rows": 1}


def _on_edge_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    edge_write = new.get("configurationId") in _edge_configurations(store)
    if old is None or new.get("name") != SETTINGS or not edge_write:
        return
    _refuse_equal_names(new["data"])
    unaddressed = [
        row["vlanId"]
        for row in _networks(new["data"])
        if row.get("cidrIp") is None and row.get("interfaces")
    ]
    ports = _static_unaddressed(new["data"])
    if unaddressed and ports:
        raise NotModelled(
            f"an edge write missing the addresses of VLANs {unaddressed} and ports"
            f" {ports}: needs a capture of the refusal"
        )
    if unaddressed:
        raise _refusal(unaddressed)
    if (refusal := _address_refusal(_networks(new["data"]))) is not None:
        raise refusal
    if ports:
        found = _recorded(STATIC_UNADDRESSED)
        raise RpcError(found["code"], found["message"], found["data"])


def _reported(row: Row) -> list[object]:
    return [row.get(key) or None for key in REPORTED]


def _manual(row: Row) -> list[object]:
    if row.get("bwMeasurement") != "USER_DEFINED":
        return []
    return [row.get(k) for k in MBPS_KEYS]


WAN_LINK_PROBLEMS: Final[tuple[tuple[str, Callable[[Row, Row], bool]], ...]] = (
    (
        "a WAN link without an internalId and a logicalId",
        lambda row, _: not row.get("internalId") or not row.get("logicalId"),
    ),
    (
        "a write changing a discovered WAN link",
        lambda row, before: row.get("discovery") != "USER_DEFINED" and row != before,
    ),
    (
        "a write setting a WAN link value the Edge reports",
        lambda row, before: _reported(row) != _reported(before),
    ),
    (
        "manual bandwidth as a number: the VCO refuses it, answer not captured",
        lambda row, _: not all(isinstance(n, str) for n in _manual(row)),
    ),
    (
        "a class of service without a static SLA",
        lambda row, _: any("staticSLA" not in c for c in rows_at(row, *CLASS_ROWS)),
    ),
)


def _on_wan_write(new: Row, old: Row | None) -> None:
    if old is None or new.get("name") != "WAN":
        return
    held = {row.get("internalId"): row for row in rows_at(old["data"], "links")}
    for row in rows_at(new["data"], "links"):
        before = held.get(row.get("internalId"), {})
        for problem, found in WAN_LINK_PROBLEMS:
            if found(row, before):
                raise NotModelled(problem)


def _segment_id(entry: Row) -> object:
    return (entry.get("segment") or {}).get("segmentId")


def _backhaul(row: Row | None, *, on: bool) -> set[object]:
    return {
        _segment_id(entry)
        for entry in (row or {}).get("data", {}).get("segments") or []
        if (entry.get("vpn") or {}).get("conditionalBackhaul") is on
    }


def _own_rules_follow(
    store: ModuleStore, profile: int, on: set[object], off: set[object]
) -> None:
    edges = {
        config
        for config, edge in _edge_configurations(store).items()
        if store.stacks[edge].profile == profile
    }
    for module in store.rows.values():
        if module["name"] != QOS or module["configurationId"] not in edges:
            continue
        for entry in module["data"].get("segments") or []:
            if (segment := _segment_id(entry)) in on | off:
                for action in (rule["action"] for rule in entry.get("rules") or []):
                    allowed = not action.get("userDisableConditionalBh")
                    action["allowConditionalBh"] = segment in on and allowed


def _on_backhaul_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    config_id: int = new["configurationId"]
    if new.get("name") != SETTINGS or config_id in _edge_configurations(store):
        return
    backhauled, before = _backhaul(new, on=True), _backhaul(old, on=True)
    dropped = before - backhauled
    turned_on = (backhauled - before) & _backhaul(old, on=False)
    _own_rules_follow(store, config_id, turned_on, dropped)
    qos = store.module_row(config_id, QOS)
    for entry in qos["data"].get("segments") or []:
        rules = [*(entry.get("rules") or []), *(entry.get("defaults") or [])]
        if _segment_id(entry) in turned_on:
            for rule in rules:
                rule["action"]["allowConditionalBh"] = True
        elif _segment_id(entry) in backhauled:
            for rule in rules:
                rule["action"].setdefault("allowConditionalBh", True)
        elif _segment_id(entry) in dropped:
            for rule in (r for r in rules if "allowConditionalBh" in r["action"]):
                rule["action"]["allowConditionalBh"] = False


def _new_id(store: ModuleStore) -> int:
    held = (*store.objects, *store.configurations, *store.rows, *store.edges)
    return max(held, default=0) + 1


def _vnf(store: ModuleStore, edge_id: int) -> Row:
    object_id = _new_id(store)
    store.add_object(
        object_id,
        logical_id=str(uuid.UUID(int=(0x0F4E << 112) | object_id)),
        name=f"Edge VNF-{edge_id}-{object_id}",
        type_=VNF,
    )
    service = store.objects[object_id]
    service["edgeId"] = edge_id
    return service


def _settings(store: ModuleStore, template: Row, edge: Row, profile: int) -> Row:
    profile_data = store.module_row(profile, SETTINGS)["data"]
    model = _model(profile_data, edge)
    data = copy_json(template["data"])
    data["routedInterfaces"] = copy_json(model["routedInterfaces"])
    data["lan"]["networks"] = [_edge_row(r, model) for r in _networks(profile_data)]
    return data


def _ref_rows(template: Row, config_id: int, service: Row) -> dict[str, list[Row]]:
    rows: dict[str, list[Row]] = {}
    for name, held in (template.get("refs") or {}).items():
        for row in held if isinstance(held, list) else [held]:
            target = service["id"] if name == VNF_REF else row["enterpriseObjectId"]
            rows.setdefault(name, []).append(
                {
                    "configurationId": config_id,
                    "enterpriseObjectId": target,
                    "ref": name,
                    "segmentObjectId": row.get("segmentObjectId"),
                }
            )
    return rows


def _on_provision(fake: Fake, params: dict[str, Any], result: Any) -> None:
    del params
    store = fake.store
    edge_id = cast("int", result["id"])
    config_id, profile = store.stacks[edge_id]
    held = store.configurations[profile]
    store.configurations[config_id].update({k: held[k] for k in PROFILE_KEPT})
    service = _vnf(store, edge_id)
    for name, template in (_provisioned() | {"WAN": PROVISIONED_WAN}).items():
        data = copy_json(template["data"])
        if name == SETTINGS:
            data = _settings(store, template, store.edges[edge_id], profile)
            data["zscaler"]["deployment"] = copy_json(UNSET_DEPLOYMENT)
            data["vnfs"]["edge"]["logicalId"] = service["logicalId"]
        stored = cast(
            "Row",
            store.handle(
                INSERT,
                {
                    "configurationId": config_id,
                    "name": name,
                    "data": data,
                    "refs": _ref_rows(template, config_id, service),
                    "returnData": True,
                },
            ),
        )
        row = store.rows[stored["id"]]
        row.update({k: copy_json(template[k]) for k in TEMPLATE_KEPT})


def install(fake: Fake) -> None:
    store = fake.store
    store.vpn_check = True
    store.on_store.append(functools.partial(_on_profile_write, store))
    store.on_store.append(functools.partial(_on_edge_write, store))
    store.on_store.append(functools.partial(on_ha_write, store))
    store.on_store.append(functools.partial(_on_backhaul_write, store))
    store.on_store.append(functools.partial(_on_rule_write, store))
    store.on_store.append(_on_wan_write)
    fake.after["edge/edgeProvision"] = functools.partial(_on_provision, fake)
