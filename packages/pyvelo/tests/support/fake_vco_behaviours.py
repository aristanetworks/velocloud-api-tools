import copy
import functools
import uuid
from collections.abc import Callable
from typing import Any, Final, Protocol, cast

from lab_stages import FIXTURES, entries, stage_json
from pyvelo.testing import ModuleStore
from pyvelo.testing.answers import ERRORS, RpcError
from pyvelo.wire.families import block_key

type Row = dict[str, Any]

PROVISIONED: Final = "04-hub-edge-provisioned"
SETTINGS: Final = "deviceSettings"
QOS: Final = "QOS"
UNSET_DEPLOYMENT: Final = {"location": {}, "mtgreSite": {}, "subLocations": []}
VNF: Final = "securityVnf"
VNF_REF: Final = "deviceSettings:vnfs:edge"
INSERT: Final = "configuration/insertConfigurationModule"
MISSING_ADDRESS: Final = "Missing cidr IP address VLAN id [<id>]"
EDGE_KEPT: Final = ("cidrIp", "cidrPrefix", "netmask", "baseDhcpAddr", "numDhcpAddr")
TEMPLATE_KEPT: Final = ("metadata", "schemaVersion")
PROFILE_KEPT: Final = ("configurationType", "schemaVersion")


class Fake(Protocol):
    store: ModuleStore
    after: dict[str, Callable[[dict[str, Any], Any], None]]


class NotModelled(AssertionError):  # noqa: N818 (the public name tests import)
    pass


@functools.cache
def _provisioned() -> dict[str, Row]:
    (entry,) = entries(stage_json(PROVISIONED, FIXTURES), "edges").values()
    return cast("dict[str, Row]", entry["modules"])


def _networks(data: Row) -> list[Row]:
    return cast("list[Row]", (data.get("lan") or {}).get("networks") or [])


def _model(profile_data: Row, edge: Row) -> Row:
    models = cast("Row", profile_data.get("models") or {})
    number = edge.get("modelNumber")
    if not isinstance(number, str):
        return {}
    return cast("Row", models.get(block_key(number, models)) or {})


def _ports(model: Row, vlan: object) -> list[str]:
    return [
        port["name"]
        for port in (model.get("lan") or {}).get("interfaces") or []
        if not port.get("disabled") and vlan in (port.get("vlanIds") or [])
    ]


def _edge_row(profile_row: Row, model: Row, held: Row | None = None) -> Row:
    kept = {k: held[k] for k in EDGE_KEPT if k in held} if held else {}
    vlan = profile_row["vlanId"]
    return {**copy.deepcopy(profile_row), **kept, "interfaces": _ports(model, vlan)}


def _rewritten(
    edge: list[Row], before: list[Row], after: list[Row], model: Row
) -> list[Row]:
    old = {row["vlanId"] for row in before}
    new = {row["vlanId"]: row for row in after}
    out: list[Row] = []
    for row in edge:
        if row["vlanId"] in new:
            keep = row.get("override")
            out.append(row if keep else _edge_row(new[row["vlanId"]], model, row))
    if old != set(new):
        held = {row["vlanId"] for row in out}
        missing = [v for v in new if v not in held]
        added = [v for v in missing if v not in old]
        rest = [v for v in missing if v in old]
        out.extend(_edge_row(new[vlan], model) for vlan in added + rest)
    return out


def _refuse_vlan_id_change(before: list[Row], after: list[Row]) -> None:
    old = {row["name"]: row["vlanId"] for row in before}
    for row in after:
        if old.get(row["name"], row["vlanId"]) != row["vlanId"]:
            raise NotModelled(
                f"a profile write changing VLAN {row['name']!r} to ID {row['vlanId']}:"
                " needs an API check that captures the edge rows after"
            )


def _refuse_copied_interface_change(store: ModuleStore, new: Row, old: Row) -> None:
    for edge_config, edge_id in _edge_configurations(store).items():
        if store.stacks[edge_id][1] != new.get("configurationId"):
            continue
        edge = store.edges[edge_id]
        held = _module(store, edge_config, SETTINGS)["data"].get("routedInterfaces")
        copied = {row["name"]: row for row in held or []}
        was = _model(old["data"], edge).get("routedInterfaces") or []
        now = {
            row["name"]: row
            for row in _model(new["data"], edge).get("routedInterfaces") or []
        }
        for row in was:
            if copied.get(row["name"]) == row and now.get(row["name"]) != row:
                raise NotModelled(
                    f"a profile write changing interface {row['name']!r} that edge"
                    f" {edge.get('name')!r} copied: needs a capture of the edge's"
                    " routed interface rows after"
                )


def _edge_configurations(store: ModuleStore) -> dict[int, int]:
    return {c: e for e, (c, _) in store.stacks.items() if e in store.edges}


def _module(store: ModuleStore, config_id: int, name: str) -> Row:
    (row,) = (
        r
        for r in store.rows.values()
        if (r.get("configurationId"), r.get("name")) == (config_id, name)
    )
    return row


def _refusal(vlans: list[object]) -> RpcError:
    if len(vlans) > 1:
        raise NotModelled(
            f"an edge write missing the address of VLANs {vlans}:"
            " needs a capture of the refusal's message"
        )
    (answer,) = (e.answer for e in ERRORS if e.condition == MISSING_ADDRESS)
    found = cast("Row", copy.deepcopy(answer))
    for entry in found["data"]["error"]:
        entry["message"] = MISSING_ADDRESS.replace("<id>", str(vlans[0]))
    return RpcError(found["code"], found["message"], found["data"])


def _on_profile_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    config_id = new.get("configurationId")
    edge_configs = _edge_configurations(store)
    if old is None or new.get("name") != SETTINGS or config_id in edge_configs:
        return
    _refuse_copied_interface_change(store, new, old)
    before, after = _networks(old["data"]), _networks(new["data"])
    if before == after:
        return
    _refuse_vlan_id_change(before, after)
    for edge_config, edge_id in edge_configs.items():
        if store.stacks[edge_id][1] != config_id:
            continue
        lan = _module(store, edge_config, SETTINGS)["data"].setdefault("lan", {})
        model = _model(new["data"], store.edges[edge_id])
        lan["networks"] = _rewritten(_networks({"lan": lan}), before, after, model)


def _on_edge_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    edge_write = new.get("configurationId") in _edge_configurations(store)
    if old is None or new.get("name") != SETTINGS or not edge_write:
        return
    unaddressed = [
        row["vlanId"]
        for row in _networks(new["data"])
        if row.get("cidrIp") is None and row.get("interfaces")
    ]
    if unaddressed:
        raise _refusal(unaddressed)


def _segment_id(entry: Row) -> object:
    return (entry.get("segment") or {}).get("segmentId")


def _backhauled(row: Row | None) -> set[object]:
    return {
        _segment_id(entry)
        for entry in (row or {}).get("data", {}).get("segments") or []
        if (entry.get("vpn") or {}).get("conditionalBackhaul")
    }


def _on_backhaul_write(store: ModuleStore, new: Row, old: Row | None) -> None:
    config_id = new.get("configurationId")
    if new.get("name") != SETTINGS or config_id in _edge_configurations(store):
        return
    backhauled, before = _backhauled(new), _backhauled(old)
    turned_on, dropped = backhauled - before, before - backhauled
    qos = [
        r
        for r in store.rows.values()
        if (r.get("configurationId"), r.get("name")) == (config_id, QOS)
    ]
    for entry in (e for r in qos for e in r["data"].get("segments") or []):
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
    profile_data = _module(store, profile, SETTINGS)["data"]
    model = _model(profile_data, edge)
    data = copy.deepcopy(template["data"])
    data["routedInterfaces"] = copy.deepcopy(model["routedInterfaces"])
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
    for name, template in _provisioned().items():
        data = copy.deepcopy(template["data"])
        if name == SETTINGS:
            data = _settings(store, template, store.edges[edge_id], profile)
            data["zscaler"]["deployment"] = copy.deepcopy(UNSET_DEPLOYMENT)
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
        row.update({k: copy.deepcopy(template[k]) for k in TEMPLATE_KEPT})


def install(fake: Fake) -> None:
    store = fake.store
    store.vpn_check = True
    store.on_store.append(functools.partial(_on_profile_write, store))
    store.on_store.append(functools.partial(_on_edge_write, store))
    store.on_store.append(functools.partial(_on_backhaul_write, store))
    fake.after["edge/edgeProvision"] = functools.partial(_on_provision, fake)
