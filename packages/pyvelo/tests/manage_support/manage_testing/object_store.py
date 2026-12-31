"""``ObjectStore``: the enterprise object and create calls of a fake VCO."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping
from typing import Any, Final, NamedTuple, Protocol, cast

from pyvelo.core.json import Json, copy_json, is_dict, is_list

from manage_testing.answers import RpcError, validation_error

type Handler = Callable[[dict[str, Any]], object]


class ConfigurationStack(NamedTuple):
    """The IDs of an Edge's own configuration and its profile's."""

    edge: int
    profile: int


class Tables(Protocol):
    """The tables of a fake VCO that the object calls read and change."""

    objects: dict[int, dict[str, Any]]
    configurations: dict[int, dict[str, Any]]
    rows: dict[int, dict[str, Any]]
    edges: dict[int, dict[str, Any]]
    stacks: dict[int | None, ConfigurationStack]
    enterprise_id: int | None

    delete_edge_hubs: Callable[[str], None]


_SERVICE: Final = "NETWORK_SERVICE"
_GROUP: Final = "PROPERTY"
_SEGMENT: Final = "NETWORK_SEGMENT"
_GROUP_TYPES: Final = frozenset({"address_group", "port_group"})
_PORT_GROUP: Final = "port_group"
_PORT_PROTOCOLS: Final = frozenset({6, 17})
_ICMP_PROTOCOLS: Final = frozenset({1, 58})
_ICMP_KEYS: Final = ("type", "code_low", "code_high")
_MOST_PORT_ROWS: Final = 256
_NAME_IN_DATA: Final = frozenset({"netflowCollector", "netflowFilter"})
_FIRST_ID: Final = 90_000
_TIME: Final = "2024-01-01T00:00:00.000Z"
_EDGE_CONFIGURATION: Final = "Edge Specific Profile"
_EDGE_DATA_LISTED: Final = frozenset({"QOS", "firewall"})
_ACTIVATION: Final = ("activationState", "activationKey", "activationKeyExpires")
_KEY_EXPIRES: Final = "2099-01-28T00:00:00.000Z"
_NEW_KEY_EXPIRES: Final = "2099-02-27T00:00:00.000Z"
_DELEGATED: Final = {"delegateToEnterprise": True, "delegateToEnterpriseProxy": True}


def generated_logical_id(number: int) -> str:
    return str(uuid.UUID(int=(0x0B1E << 112) | number))


def _derived_dns(data: dict[str, Any]) -> dict[str, Any]:
    out = copy_json(data)
    servers = out.get("ipv4Servers")
    held = (
        [s for s in servers if isinstance(s, str)] if isinstance(servers, list) else []
    )
    if not held and "ipv4Servers" not in out and out.get("primary"):
        out["ipv4Servers"] = [
            s for s in (out.get("primary"), out.get("secondary")) if s
        ]
    if "primary" not in out:
        out["primary"] = held[0] if held else ""
    if "secondary" not in out:
        out["secondary"] = held[1] if len(held) > 1 else ""
    out.setdefault("ipv6Servers", [])
    return out


def _port_row_problem(row: object) -> str | None:
    """Why the VCO refuses a service group row, as it says it."""
    fields = row if is_dict(row) else {}
    proto = fields.get("proto")
    if proto in _ICMP_PROTOCOLS:
        if any(key not in fields for key in _ICMP_KEYS):
            return "Service group rule dont have type/ code_low/ code_high"
        return None
    if proto not in _PORT_PROTOCOLS:
        return (
            "Invalid port group rule: Protocol must be either set to 6(TCP) or"
            " 17(UDP) or 1(ICMP) or 58(ICMPV6)"
        )
    if "port_high" not in fields:
        return "Port group rule does not specify port_high"
    low, high = fields.get("port_low"), fields["port_high"]
    if isinstance(low, int) and isinstance(high, int) and low > high:
        return "Invalid port group rule: port_low is greater than port_high"
    return None


def _flat_refs(refs: object) -> list[dict[str, Any]]:
    if not isinstance(refs, dict):
        return []
    found: list[dict[str, Any]] = []
    for value in cast("dict[str, Any]", refs).values():
        items = value if isinstance(value, list) else [value]
        found.extend(
            cast("dict[str, Any]", item) for item in items if isinstance(item, dict)
        )
    return found


def _state_kept(condition: Mapping[str, Any] | None, state: str) -> bool:
    """Whether an edge of *state* passes *condition*, which names edge states only."""
    if condition is None:
        return True
    if "or" in condition:
        return any(_state_kept(part, state) for part in condition["or"])
    if condition["field"] != "edgeState":
        raise AssertionError(f"filter on {condition['field']} is not answered")
    return (state == condition["value"]) is (condition["operator"] == "is")


class ObjectStore:
    """Services, object groups, segments, profiles and edges, as the VCO answers.

    A write is numbered once its required keys are given, even when then refused.
    """

    store: Tables
    template: int | None
    """The ID of the enterprise template configuration a new profile clones."""
    licenses: list[dict[str, Any]]
    """What ``license/getEnterpriseEdgeLicenses`` answers."""
    ciphertexts: dict[str, str]
    """The plain text ``enterprise/decodeEnterpriseKey`` answers for a ciphertext."""
    _count_write: Callable[[], bool]
    _services: Handler
    _first_keys: dict[int, str]
    """The key that a cancel gives back, by the ID of the edge."""
    _keys_made: int

    def __init__(
        self,
        store: Tables,
        count_write: Callable[[], bool],
        services: Handler,
    ) -> None:
        """The calls over *store*: *count_write* numbers a write, *services* lists."""
        self.store = store
        self.template = None
        self.licenses = []
        self.ciphertexts = {}
        self._count_write = count_write
        self._services = services
        self._first_keys = {}
        self._keys_made = 0

    @staticmethod
    def _refused(message: str) -> RpcError:
        return RpcError(-32603, message, None)

    @staticmethod
    def _validation(path: str, message: str, code: str | None = None) -> RpcError:
        return validation_error(path, message, code=code)

    def _required(self, params: Mapping[str, Any], key: str, path: str) -> Any:
        if key not in params:
            raise self._validation(path, f"{key} is required")
        return params[key]

    def handlers(self) -> dict[str, Handler]:
        """Each method this store answers, by its VCO name."""
        return {
            "enterprise/getEnterpriseServices": self._list_services,
            "enterprise/getEnterpriseNetworkService": self._get_service,
            "enterprise/insertEnterpriseService": self._insert_service,
            "enterprise/updateEnterpriseService": self._update_service,
            "enterprise/deleteEnterpriseService": self._delete_service,
            "enterprise/getObjectGroups": self._list_groups,
            "enterprise/insertObjectGroup": self._insert_group,
            "enterprise/updateObjectGroup": self._update_group,
            "enterprise/deleteObjectGroup": self._delete_group,
            "enterprise/getEnterpriseNetworkSegments": self._list_segments,
            "enterprise/insertEnterpriseNetworkSegment": self._insert_segment,
            "enterprise/updateEnterpriseNetworkSegment": self._update_segment,
            "enterprise/deleteEnterpriseNetworkSegment": self._delete_segment,
            "enterprise/getEnterpriseConfigurations": self._list_profiles,
            "configuration/cloneEnterpriseTemplate": self._clone_template,
            "configuration/deleteConfiguration": self._delete_configuration,
            "edge/edgeProvision": self._provision_edge,
            "edge/deleteEdge": self._delete_edge,
            "edge/edgeRequestReactivation": self._request_reactivation,
            "edge/edgeCancelReactivation": self._cancel_reactivation,
            "edge/updateEdgeActivationKeyExpires": self._renew_key,
            "enterprise/getEnterpriseEdgeList": self._list_edges,
            "enterprise/getEnterpriseEdges": self._page_edges,
            "license/getEnterpriseEdgeLicenses": self._list_licenses,
            "enterprise/decodeEnterpriseKey": self._decode_key,
        }

    def _write(self) -> None:
        if self._count_write():
            raise self._refused("simulated failure")

    def _new_id(self) -> int:
        held = (
            *self.store.objects,
            *self.store.configurations,
            *self.store.rows,
            *self.store.edges,
        )
        return max(max(held, default=0) + 1, _FIRST_ID)

    def _enterprise(self) -> dict[str, int]:
        named = self.store.enterprise_id
        return {} if named is None else {"enterpriseId": named}

    def _object(self, kind: str, object_id: object) -> dict[str, Any] | None:
        found = (
            self.store.objects.get(object_id) if isinstance(object_id, int) else None
        )
        return found if found is not None and found["object"] == kind else None

    def _named(self, kind: str, type_: str, name: str, *, folded: bool = False) -> bool:
        """Whether an object of *kind* and *type_* has *name*; *folded* ignores case."""
        wanted = name.casefold() if folded else name
        return any(
            o["object"] == kind
            and o["type"] == type_
            and (o["name"].casefold() if folded else o["name"]) == wanted
            for o in self.store.objects.values()
        )

    def _new_object(
        self, kind: str, type_: str, name: str, data: Json, description: object
    ) -> dict[str, Any]:
        object_id = self._new_id()
        row: dict[str, Any] = {
            "id": object_id,
            "logicalId": generated_logical_id(object_id),
            "name": name,
            "type": type_,
            "object": kind,
            "data": copy_json(data),
            "version": "0",
            "description": description if isinstance(description, str) else None,
        }
        self.store.objects[object_id] = row
        return row

    @staticmethod
    def _set_data(row: dict[str, Any], data: Json) -> None:
        if data != row["data"]:
            row["data"] = copy_json(data)
            row["version"] = str(int(row.get("version", "0")) + 1)

    @staticmethod
    def _set_fields(row: dict[str, Any], update: Mapping[str, Any]) -> None:
        if isinstance(name := update.get("name"), str):
            row["name"] = name
        if "description" in update:
            row["description"] = update["description"]

    def _service_data(self, type_: str, name: str, data: object) -> dict[str, Any]:
        out = copy_json(cast("dict[str, Any]", data)) if isinstance(data, dict) else {}
        if type_ == "dns":
            out = _derived_dns(out)
        if type_ in _NAME_IN_DATA:
            out["name"] = name
        return out

    def _users(self, object_id: int) -> list[dict[str, Any]]:
        return [
            row
            for module in self.store.rows.values()
            for row in _flat_refs(module.get("refs"))
            if row.get("enterpriseObjectId") == object_id
        ]

    def _edge_usage(self, object_id: int) -> list[dict[str, Any]]:
        used = {u.get("configurationId") for u in self._users(object_id)}
        found: list[dict[str, Any]] = []
        for edge_id, (own, profile) in self.store.stacks.items():
            edge = self.store.edges.get(edge_id) if edge_id is not None else None
            if edge is None or own not in used:
                continue
            found.append(
                {
                    "configurationId": own,
                    "edgeSpecificId": own,
                    "profileId": profile,
                    "name": edge["name"],
                    "logicalId": edge["logicalId"],
                }
            )
        return found

    def _list_services(self, params: dict[str, Any]) -> object:
        with_ = params.get("with") or ()
        answer = cast("list[dict[str, Any]]", self._services(params))
        for row in answer:
            held = self.store.objects.get(row["id"], {})
            for key in ("description", "modified"):
                if key in held:
                    row[key] = held[key]
            if "edgeUsage" in with_:
                row["edgeUsage"] = self._edge_usage(row["id"])
                row["edgeCount"] = len(row["edgeUsage"])
            if "profileCount" in with_:
                users = {u.get("configurationId") for u in self._users(row["id"])}
                row["profileCount"] = len(users)
        return answer

    def _service_row(self, object_id: int) -> dict[str, Any]:
        held = self.store.objects[object_id]
        listed = cast(
            "list[dict[str, Any]]", self._list_services({"type": held["type"]})
        )
        return next(row for row in listed if row["id"] == object_id)

    def _get_service(self, params: dict[str, Any]) -> object:
        path = "enterprise/getEnterpriseNetworkService"
        object_id = self._required(params, "id", path)
        if self._object(_SERVICE, object_id) is None:
            raise self._validation("id", f"service not found with ID: {object_id}")
        return self._service_row(object_id)

    def _insert_service(self, params: dict[str, Any]) -> object:
        path = "enterprise/insertEnterpriseService"
        type_: str = self._required(params, "type", path)
        name: str = self._required(params, "name", path)
        data = self._required(params, "data", path)
        self._write()
        if type_ == "authentication" and data.get("type") != "Radius":
            raise self._refused("")
        if self._named(_SERVICE, type_, name, folded=True):
            raise self._validation(
                "name", "Name must be unique", "INSERT_ENTERPRISE_SERVICE_0005"
            )
        row = self._new_object(
            _SERVICE,
            type_,
            name,
            self._service_data(type_, name, data),
            params.get("description"),
        )
        row["created"] = _TIME
        return {"id": row["id"], "rows": 1}

    def _update_service(self, params: dict[str, Any]) -> object:
        path = "enterprise/updateEnterpriseService"
        object_id = self._required(params, "id", path)
        update: dict[str, Any] = self._required(params, "_update", path)
        self._write()
        row = self._object(_SERVICE, object_id)
        if row is None:
            raise self._validation(
                "id",
                f"service not found with ID: {object_id}",
                "UPDATE_ENTERPRISE_SERVICE_0005",
            )
        if "data" not in update:
            if row["type"] == "dns":
                raise self._refused("DNS service requires at least one server")
            self._set_fields(row, update)
            return {"rows": 1}
        self._set_fields(row, update)
        self._set_data(
            row, self._service_data(row["type"], row["name"], update["data"])
        )
        return {"rows": 1}

    def _delete_service(self, params: dict[str, Any]) -> object:
        self._write()
        object_id = params.get("id")
        if object_id is None and "logicalId" in params:
            object_id = next(
                (
                    o["id"]
                    for o in self.store.objects.values()
                    if o["object"] == _SERVICE and o["logicalId"] == params["logicalId"]
                ),
                None,
            )
        if self._object(_SERVICE, object_id) is None:
            raise self._validation(
                "id",
                f"service not found with ID: {object_id}",
                "DELETE_ENTERPRISE_SERVICE_0003",
            )
        if self._users(cast("int", object_id)):
            raise self._refused(
                "unable to delete, enterprise service is used by other configurations",
            )
        del self.store.objects[cast("int", object_id)]
        return {"rows": 1}

    def _group_row(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "created": _TIME,
            "name": row["name"],
            "logicalId": row["logicalId"],
            "alertsEnabled": 0,
            "operatorAlertsEnabled": 0,
            "object": _GROUP,
            "type": row["type"],
            "version": row["version"],
            "modified": _TIME,
            "description": row["description"],
            "data": copy_json(row["data"]),
            "edgeId": None,
            "parentGroupId": None,
            **self._enterprise(),
        }

    def _list_groups(self, params: dict[str, Any]) -> object:
        type_ = params.get("type")
        return [
            self._group_row(o)
            for o in self.store.objects.values()
            if o["object"] == _GROUP
            and type_ in (None, o["type"])
            and params.get("id") in (None, o["id"])
        ]

    def _check_rows(self, type_: str, data: object) -> None:
        if type_ != _PORT_GROUP or not is_list(data):
            return
        rows = data
        if len(rows) > _MOST_PORT_ROWS:
            raise self._refused("Number of rules greater than 256")
        for row in rows:
            if (problem := _port_row_problem(row)) is not None:
                raise self._refused(problem)

    def _insert_group(self, params: dict[str, Any]) -> object:
        path = "enterprise/insertObjectGroup"
        name: str = self._required(params, "name", path)
        type_: str = params.get("type") or "address_group"
        data = self._required(params, "data", path)
        self._write()
        if type_ not in _GROUP_TYPES:
            raise self._validation("type", f"unknown object group type {type_}")
        if any(self._named(_GROUP, held, name) for held in _GROUP_TYPES):
            raise self._refused("Name must be Unique")
        if self._named(_GROUP, type_, name, folded=True):
            raise self._refused("Internal error")
        self._check_rows(type_, data)
        row = self._new_object(_GROUP, type_, name, data, params.get("description"))
        return {"id": row["id"], "rows": 1}

    def _update_group(self, params: dict[str, Any]) -> object:
        object_id = self._required(params, "id", "enterprise/updateObjectGroup")
        row = self._object(_GROUP, object_id)
        self._write()
        if row is None:
            raise self._refused(f"object group not found with ID: {object_id}")
        if not isinstance(params.get("data"), list):
            raise self._refused("data object is not an array")
        self._check_rows(row["type"], params["data"])
        self._set_fields(row, params)
        self._set_data(row, params["data"])
        return {"rows": 1}

    def _delete_group(self, params: dict[str, Any]) -> object:
        object_id = self._required(params, "id", "enterprise/deleteObjectGroup")
        self._write()
        if self._object(_GROUP, object_id) is None:
            return {"rows": 0}
        if self._users(object_id):
            raise self._refused(f"Object with id:{object_id} is in use")
        del self.store.objects[object_id]
        return {"rows": 1}

    def _segment_number(self, row: Mapping[str, Any]) -> object:
        data = row.get("data")
        return (
            cast("dict[str, Any]", data).get("segmentId")
            if isinstance(data, dict)
            else None
        )

    def _profiles_holding(self, number: object) -> set[int]:
        edges = {own for own, _ in self.store.stacks.values()}
        found: set[int] = set()
        for module in self.store.rows.values():
            if module["configurationId"] in edges:
                continue
            data = module.get("data")
            entries = data.get("segments") if isinstance(data, dict) else None
            for entry in entries if isinstance(entries, list) else []:
                held = entry.get("segment") if isinstance(entry, dict) else None
                if isinstance(held, dict) and held.get("segmentId") == number:
                    found.add(module["configurationId"])
        return found

    def _segment_row(self, row: dict[str, Any], with_: object) -> dict[str, Any]:
        answer: dict[str, Any] = {
            "id": row["id"],
            "created": _TIME,
            "name": row["name"],
            "logicalId": row["logicalId"],
            "alertsEnabled": 0,
            "operatorAlertsEnabled": 0,
            "object": _SEGMENT,
            "type": row["type"],
            "version": row.get("version", "0"),
            "modified": _TIME,
            "description": row.get("description"),
            "data": copy_json(row["data"]),
            **self._enterprise(),
        }
        if "profileCount" in cast("list[str]", with_):
            held = self._profiles_holding(self._segment_number(row))
            answer["profileCount"] = len(held)
        return answer

    def _list_segments(self, params: dict[str, Any]) -> object:
        with_ = params.get("with") or []
        return [
            self._segment_row(o, with_)
            for o in self.store.objects.values()
            if o["object"] == _SEGMENT
        ]

    def _insert_segment(self, params: dict[str, Any]) -> object:
        path = "enterprise/insertEnterpriseNetworkSegment"
        name: str = self._required(params, "name", path)
        type_: str = self._required(params, "type", path)
        data: dict[str, Any] = self._required(params, "data", path)
        self._write()
        if any(
            o["object"] == _SEGMENT and o["name"] == name
            for o in self.store.objects.values()
        ):
            raise self._validation("name", "Name must be unique")
        used = {
            self._segment_number(o)
            for o in self.store.objects.values()
            if o["object"] == _SEGMENT
        }
        number = next(n for n in range(len(used) + 1) if n not in used)
        held = {**copy_json(data), **_DELEGATED, "segmentId": number}
        row = self._new_object(_SEGMENT, type_, name, held, params.get("description"))
        return self._segment_row(row, [])

    def _update_segment(self, params: dict[str, Any]) -> object:
        path = "enterprise/updateEnterpriseNetworkSegment"
        object_id = self._required(params, "id", path)
        update: dict[str, Any] = self._required(params, "_update", path)
        self._write()
        row = self._object(_SEGMENT, object_id)
        if row is None:
            raise self._validation("id", f"segment not found with ID: {object_id}")
        data = update.get("data")
        if data is not None:
            sent = cast("dict[str, Any]", data).get("segmentId")
            if sent != self._segment_number(row):
                raise self._validation("data", "the segment number cannot change")
        self._set_fields(row, update)
        if isinstance(update.get("type"), str):
            row["type"] = update["type"]
        if data is not None:
            self._set_data(row, {**data, **_DELEGATED})
        return {"rows": 1}

    def _delete_segment(self, params: dict[str, Any]) -> object:
        object_id = self._required(
            params, "id", "enterprise/deleteEnterpriseNetworkSegment"
        )
        row = self._object(_SEGMENT, object_id)
        self._write()
        if row is None:
            return {"rows": 0}
        number = self._segment_number(row)
        if number == 0 or self._profiles_holding(number):
            raise self._refused("the segment is in use and cannot be deleted")
        del self.store.objects[object_id]
        return {"rows": 1}

    def _list_profiles(self, params: dict[str, Any]) -> object:
        with_ = params.get("with") or ()
        rows = [
            copy_json(config)
            for config in self.store.configurations.values()
            if config.get("name") != _EDGE_CONFIGURATION
        ]
        if "modules" in with_:
            for row in rows:
                row["modules"] = [
                    self._listed_module(module, refs="refs" in with_)
                    for module in self._modules_of(row["id"])
                ]
        return rows

    def _modules_of(self, config_id: int) -> list[dict[str, Any]]:
        return [
            row
            for row in self.store.rows.values()
            if row.get("configurationId") == config_id
        ]

    @staticmethod
    def _listed_module(module: Mapping[str, Any], *, refs: bool) -> dict[str, Any]:
        row = copy_json(dict(module))
        found = row.pop("refs", None)
        return {**row, "refs": found or {}} if refs else row

    def _clone_template(self, params: dict[str, Any]) -> object:
        path = "configuration/cloneEnterpriseTemplate"
        template = self.store.configurations.get(cast("int", self.template))
        if template is None:
            raise RpcError(-32601, f"Method not found: {path}", None)
        name: str = self._required(params, "name", path)
        self._write()
        if any(c.get("name") == name for c in self.store.configurations.values()):
            raise self._validation("name", "Name must be unique")
        config_id = self._new_id()
        clone = {
            **copy_json(template),
            "id": config_id,
            "name": name,
            "logicalId": generated_logical_id(config_id),
            "description": params.get("description"),
            **self._enterprise(),
        }
        self.store.configurations[config_id] = clone
        for module in [
            r
            for r in self.store.rows.values()
            if r.get("configurationId") == template["id"]
        ]:
            module_id = self._new_id()
            copied = copy_json(module)
            copied.update(id=module_id, configurationId=config_id)
            for row in _flat_refs(copied.get("refs")):
                row.update(configurationId=config_id, moduleId=module_id)
            self.store.rows[module_id] = copied
        return {"id": config_id}

    def _edges_on(self, config_id: object) -> list[int]:
        return [
            edge_id
            for edge_id, (_, profile) in self.store.stacks.items()
            if profile == config_id and edge_id in self.store.edges
        ]

    def _drop_configuration(self, config_id: int) -> None:
        _ = self.store.configurations.pop(config_id, None)
        for module_id in [
            i
            for i, r in self.store.rows.items()
            if r.get("configurationId") == config_id
        ]:
            del self.store.rows[module_id]

    def _delete_configuration(self, params: dict[str, Any]) -> object:
        config_id = self._required(params, "id", "configuration/deleteConfiguration")
        self._write()
        if config_id not in self.store.configurations:
            return {"rows": 0}
        if self._edges_on(config_id):
            raise self._refused("the configuration is in use by edges")
        self._drop_configuration(config_id)
        return {"rows": 1}

    def _provision_edge(self, params: dict[str, Any]) -> object:
        path = "edge/edgeProvision"
        profile = self._required(params, "configurationId", path)
        model = self._required(params, "modelNumber", path)
        name = params.get("name")
        self._write()
        if profile not in self.store.configurations:
            raise self._validation("configurationId", f"no configuration {profile}")
        if name is not None and any(
            e["name"] == name for e in self.store.edges.values()
        ):
            raise self._validation("name", "Name must be unique")
        edge_id = self._new_id()
        site = params.get("site")
        key = f"KEY-{edge_id}"
        self.store.edges[edge_id] = {
            "id": edge_id,
            "logicalId": generated_logical_id(edge_id),
            "name": name,
            "cluster": None,
            "modelNumber": model,
            "description": params.get("description"),
            "edgeLicenseId": params.get("edgeLicenseId"),
            "activationState": "PENDING",
            "activationKey": key,
            "activationKeyExpires": _KEY_EXPIRES,
            "site": {
                "id": edge_id,
                "logicalId": generated_logical_id(edge_id),
                **(copy_json(site) if isinstance(site, dict) else {}),
            },
        }
        config_id = self._new_id()
        self.store.configurations[config_id] = {
            "id": config_id,
            "name": _EDGE_CONFIGURATION,
            "logicalId": generated_logical_id(config_id),
            **self._enterprise(),
        }
        self.store.stacks[edge_id] = ConfigurationStack(config_id, profile)
        return {
            "id": edge_id,
            "logicalId": generated_logical_id(edge_id),
            "activationKey": key,
        }

    def _edge(self, edge_id: int) -> dict[str, Any]:
        edge = self.store.edges.get(edge_id)
        if edge is None:
            raise self._validation("id", f"edge not found with ID: {edge_id}")
        return edge

    def _edge_in(self, edge_id: int, state: str) -> dict[str, Any]:
        edge = self._edge(edge_id)
        held = edge.get("activationState", "PENDING")
        if held != state:
            raise self._refused(
                f"edge in invalid current state for this operation: {held}"
            )
        return edge

    def _request_reactivation(self, params: dict[str, Any]) -> object:
        edge_id = self._required(params, "edgeId", "edge/edgeRequestReactivation")
        self._write()
        edge = self._edge_in(edge_id, "ACTIVATED")
        self._first_keys[edge_id] = edge["activationKey"]
        edge["activationState"] = "REACTIVATION_PENDING"
        return self._with_new_key(edge)

    def _with_new_key(self, edge: dict[str, Any]) -> dict[str, str]:
        self._keys_made += 1
        made = {
            "activationKey": f"KEY-{self._keys_made}-{edge['id']}",
            "activationKeyExpires": _NEW_KEY_EXPIRES,
        }
        edge.update(made)
        return made

    def _renew_key(self, params: dict[str, Any]) -> object:
        edge_id = self._required(params, "id", "edge/updateEdgeActivationKeyExpires")
        self._write()
        return self._with_new_key(self._edge(edge_id))

    def _cancel_reactivation(self, params: dict[str, Any]) -> object:
        edge_id = self._required(params, "id", "edge/edgeCancelReactivation")
        self._write()
        edge = self._edge_in(edge_id, "REACTIVATION_PENDING")
        edge["activationKey"] = self._first_keys.pop(edge_id, f"KEY-{edge_id}")
        edge["activationState"] = "ACTIVATED"
        return {"rows": 1}

    def _edge_row(self, edge: Mapping[str, Any], with_: object) -> dict[str, Any]:
        keys = ("id", "logicalId", "name", "modelNumber", "description")
        row = {k: edge[k] for k in keys if edge.get(k) is not None}
        named = cast("list[str]", with_)
        stack = self.store.stacks.get(edge["id"])
        profile = (
            None if stack is None else self.store.configurations.get(stack.profile)
        )
        if "configuration" in named and profile is not None:
            row["configuration"] = {
                "enterprise": {"id": profile["id"], "name": profile.get("name")}
            }
        if "licenses" in named:
            row["licenses"] = [
                copy_json(held)
                for held in self.licenses
                if held.get("id") == edge.get("edgeLicenseId")
            ]
        if "site" in named:
            row["site"] = copy_json(edge.get("site"))
        return row | self._enterprise()

    def _own_modules(self, stack: ConfigurationStack) -> list[dict[str, Any]]:
        """Each module of the edge or its profile, with the edge's own rules."""
        own = {row["name"]: row for row in self._modules_of(stack.edge)}
        listed = {row["name"] for row in self._modules_of(stack.profile)} | own.keys()
        return [
            {
                "name": name,
                "type": "ENTERPRISE",
                "version": own.get(name, {}).get("version"),
                "isEdgeSpecific": int(name in own),
            }
            | (
                {"edgeSpecificData": copy_json(own[name].get("data"))}
                if name in own and name in _EDGE_DATA_LISTED
                else {}
            )
            for name in sorted(listed)
        ]

    def _page_edges(self, params: dict[str, Any]) -> object:
        with_ = params.get("with") or []
        edge_ids, fields = params.get("edgeIds"), params.get("fieldsNeeded")
        rows: list[dict[str, Any]] = []
        for edge_id, edge in sorted(self.store.edges.items()):
            if edge_ids is not None and edge_id not in edge_ids:
                continue
            state = edge.get("edgeState", "NEVER_ACTIVATED")
            if not _state_kept(params.get("filters"), state):
                continue
            row = self._edge_row(edge, with_) | {"edgeState": state}
            row.update({key: edge[key] for key in _ACTIVATION if key in edge})
            if "configuration" in row:
                stack = self.store.stacks[edge_id]
                row["configuration"]["enterprise"]["modules"] = self._own_modules(stack)
            if fields is not None:
                row = {key: value for key, value in row.items() if key in fields}
            rows.append(row)
        start, limit = int(params.get("nextPageLink") or 0), params["limit"]
        end = start + limit
        more = end < len(rows)
        link = {"nextPageLink": str(end)} if more else {}
        return {
            "metaData": {"more": more, "limit": limit, **link},
            "data": rows[start:end],
        }

    def _list_edges(self, params: dict[str, Any]) -> object:
        with_ = params.get("with") or []
        rows = [self._edge_row(e, with_) for e in self.store.edges.values()]
        if params.get("limit") is None:
            return rows
        return {"metaData": {"more": False, "limit": params["limit"]}, "data": rows}

    def _delete_edge(self, params: dict[str, Any]) -> object:
        edge_id = self._required(params, "id", "edge/deleteEdge")
        self._write()
        edge = self.store.edges.pop(edge_id, None)
        if edge is None:
            return {"rows": 0}
        self.store.delete_edge_hubs(edge["logicalId"])
        stack = self.store.stacks.pop(edge_id, None)
        if stack is not None:
            self._drop_configuration(stack.edge)
        return {"rows": 1}

    def _decode_key(self, params: dict[str, Any]) -> object:
        key = self._required(params, "key", "enterprise/decodeEnterpriseKey")
        if not isinstance(key, str) or key not in self.ciphertexts:
            raise self._refused("the key cannot be decoded")
        return {"key": self.ciphertexts[key]}

    def _list_licenses(self, params: dict[str, Any]) -> object:
        del params
        return [copy_json(row) for row in self.licenses]
