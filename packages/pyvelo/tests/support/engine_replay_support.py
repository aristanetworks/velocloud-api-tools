import asyncio
import copy
import hashlib
import json
import re
import threading
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, cast

from pyvelo.client.engine_save import ModuleTarget, save_module_document
from pyvelo.client.schemas.enterprise import NetworkSegment
from pyvelo.core.merge import address_path, nested_under
from pyvelo.engine.annotations import Json
from pyvelo.engine.json import is_dict, same_json
from pyvelo.engine.pairing import pair_items
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    field_place,
    item_place,
    root_place,
    variant,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    List,
    Map,
    Node,
    Object,
    Union,
    schema_of,
)
from pyvelo.engine.templates import TABLE, loaded
from pyvelo.testing import MockVcoClient, ModuleStore, network_segment_wire
from write_methods import is_write

_UUID: Final = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
PARITY_GOLDEN: Final = (
    Path(__file__).resolve().parent.parent / "golden" / "engine_save_parity.txt"
)
MODULES: Final = {"firewall": "firewall", "business_policy": "QOS", "QOS": "QOS"}
STORE_DICTS: Final = (
    "rows",
    "configurations",
    "stacks",
    "composed",
    "security_objects",
    "objects",
    "processor_refs",
    "edges",
)
STORE_FLAGS: Final = (
    "conditional_check",
    "return_data",
    "enterprise_id",
    "issue_rule_ids",
    "vpn_check",
)
ORDER: Final = "<order>"
EMPTY: Final = "<empty>"
UPDATE: Final = "configuration/updateConfigurationModule"


@dataclass
class Applied:
    state: int
    module: str
    segment: str | None
    path: str | None
    patch: Json
    unserializable: bool
    raised: bool = False
    after_write: bool = False
    held: bool = True


@dataclass
class Capture:
    nodeid: str
    applies: list[Applied] = field(default_factory=list[Applied])
    target: dict[str, Any] = field(default_factory=dict[str, Any])
    snapshot: dict[str, Any] | None = None
    rows_before: str = ""
    saving: int | None = None
    first: dict[str, Json] | None = None
    first_module: str | None = None
    stored_changed: bool = False


def dump_pairs(table: dict[Any, Any]) -> list[list[Any]]:
    return [[key, copy.deepcopy(value)] for key, value in table.items()]


def snapshot_of(store: ModuleStore) -> dict[str, Any]:
    return {
        **{name: dump_pairs(getattr(store, name)) for name in STORE_DICTS},
        **{name: getattr(store, name) for name in STORE_FLAGS},
    }


def rows_text(store: ModuleStore) -> str:
    return json.dumps(dump_pairs(store.rows), sort_keys=True, default=str)


def client_of(state: dict[str, Any]) -> MockVcoClient:
    client = MockVcoClient()
    store = client.store
    for name in STORE_DICTS:
        table = {
            key: tuple(value) if name == "stacks" else value
            for key, value in state[name]
        }
        setattr(store, name, table)
    for name in STORE_FLAGS:
        setattr(store, name, state[name])
    return client


def target_of(capture: Capture, client: MockVcoClient) -> ModuleTarget:
    target = capture.target
    enterprise_id = target["enterprise_id"]
    if target["layer"] == "profile":
        return ModuleTarget(
            profile_id=target["profile_config_id"], enterprise_id=enterprise_id
        )
    edge_id = target["edge_id"]
    if edge_id is None:
        edge_id = next((key for key in client.store.stacks if key is not None), 1)
    return ModuleTarget(edge_id=edge_id, enterprise_id=enterprise_id)


def document_of(apply: Applied) -> Json:
    address = address_path(apply.segment, apply.path)
    return cast("Json", nested_under(address, apply.patch))


def writes_of(client: MockVcoClient) -> list[dict[str, Json]]:
    return [
        {"method": method, "params": json.loads(json.dumps(params))}
        for method, params in client.store.requests
        if is_write(method)
    ]


def _walk(value: Json) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)
    elif isinstance(value, dict):
        for key in sorted(value):
            yield key
            yield from _walk(value[key])


def uuids_of(value: Json) -> set[str]:
    return {text for text in _walk(value) if _UUID.fullmatch(text)}


def renumbered(value: Json, kept: set[str]) -> Json:
    names: dict[str, str] = {}

    def name(text: str) -> str:
        if _UUID.fullmatch(text) and text not in kept:
            return names.setdefault(text, f"<id-{len(names) + 1}>")
        return text

    def rename(item: Json) -> Json:
        if isinstance(item, str):
            return name(item)
        if isinstance(item, list):
            return [rename(entry) for entry in item]
        if isinstance(item, dict):
            return {name(key): rename(item[key]) for key in sorted(item)}
        return item

    return rename(value)


def segments_served(state: dict[str, Any]) -> list[NetworkSegment]:
    found: dict[int, dict[str, Any]] = {}
    for _, row in state["rows"]:
        for entry in row["data"].get("segments") or []:
            descriptor = entry.get("segment") if isinstance(entry, dict) else None
            if isinstance(descriptor, dict) and isinstance(
                descriptor.get("segmentId"), int
            ):
                found.setdefault(descriptor["segmentId"], descriptor)
    found.setdefault(0, {"name": "Global Segment", "segmentId": 0})
    return [
        NetworkSegment.model_validate(
            network_segment_wire(
                str(descriptor["name"]),
                segment_id,
                object_id=1000 + segment_id,
                logical_id=uuid.UUID(descriptor["segmentLogicalId"])
                if descriptor.get("segmentLogicalId")
                else None,
                type_=str(descriptor.get("type", "REGULAR")),
            )
        )
        for segment_id, descriptor in sorted(found.items())
    ]


def digest(*values: Json) -> str:
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:8]


type Steps = tuple[str, ...]


def _item(name: str) -> str:
    return f"[{name}]"


def _is_item(step: str) -> bool:
    return step.startswith("[") and step.endswith("]")


def render(steps: Steps) -> str:
    text = ""
    for step in steps:
        if step == ORDER:
            continue
        text += step if _is_item(step) or not text else f".{step}"
    return text


@dataclass(frozen=True)
class Difference:
    steps: Steps
    kind: str
    old: Json
    new: Json
    under_added: str | None
    stored_has: bool

    @property
    def path(self) -> str:
        return render(self.steps)


def _key_of(item: Json) -> str | None:
    if not isinstance(item, dict):
        return None
    name = item.get("name")
    if isinstance(name, str):
        return name
    segment = item.get("segment")
    if isinstance(segment, dict) and isinstance(segment.get("name"), str):
        return cast("str", segment["name"])
    return None


def _keyed(items: Sequence[Json]) -> dict[str, Json] | None:
    keys = [_key_of(item) for item in items]
    if not items or None in keys or len(set(keys)) != len(keys):
        return None
    return {cast("str", key): item for key, item in zip(keys, items, strict=True)}


def _below(place: Place | None, parent: Json, key: str) -> Place | None:
    chosen = None if place is None else variant(place, parent)
    if chosen is None or not isinstance(chosen.node, Object):
        return None
    found = chosen.node.by_key(key)
    return None if found is None else field_place(chosen, found)


def differences(  # noqa: PLR0913 (a walk keeps its place and scope)
    old: Json,
    new: Json,
    stored: Json,
    steps: Steps = (),
    *,
    added: str | None = None,
    where: Place | None = None,
    scope: Scope | None = None,
) -> Iterator[Difference]:
    if isinstance(old, dict) and isinstance(new, dict):
        held = stored if isinstance(stored, dict) else {}
        for key in sorted(set(old) | set(new)):
            at = (*steps, key)
            if key not in new:
                yield Difference(at, "missing", old[key], None, added, key in held)
            elif key not in old:
                yield Difference(at, "added", None, new[key], added, key in held)
            else:
                below = (
                    root_place(schema_of(MODULE_ROOTS[scope.module]))
                    if at[-2:] == ("_update", "data") and scope and scope.module
                    else _below(where, new, key)
                )
                yield from differences(
                    old[key],
                    new[key],
                    held.get(key),
                    at,
                    added=added,
                    where=below,
                    scope=scope,
                )
    elif isinstance(old, list) and isinstance(new, list):
        yield from _list_differences(
            old, new, stored, steps, added=added, where=where, scope=scope
        )
    elif old != new:
        yield Difference(steps, "changed", old, new, added, stored is not None)


def _added_keys(
    new: list[Json], stored: Json, where: Place | None, scope: Scope | None
) -> set[str]:
    chosen = None if where is None else variant(where, new)
    if chosen is None or scope is None or not isinstance(chosen.node, List):
        return set()
    held = stored if isinstance(stored, list) else []
    paired = pair_items(chosen, held, new, scope)
    return {key for index in paired.only_b if (key := _key_of(new[index])) is not None}


def _list_differences(  # noqa: PLR0913 (a walk keeps its place and scope)
    old: list[Json],
    new: list[Json],
    stored: Json,
    steps: Steps,
    *,
    added: str | None,
    where: Place | None,
    scope: Scope | None,
) -> Iterator[Difference]:
    by_old, by_new = _keyed(old), _keyed(new)
    if by_old is None or by_new is None:
        if old != new:
            yield Difference(steps, "changed", old, new, added, stored is not None)
        return
    held = _keyed(stored) if isinstance(stored, list) else None
    if stored is None or stored == []:
        held = {}
    stored_keys = set() if held is None else set(held)
    fresh_keys = _added_keys(new, stored, where, scope)
    for key in by_old.keys() - by_new.keys():
        yield Difference(
            (*steps, _item(key)),
            "missing",
            by_old[key],
            None,
            added,
            key in stored_keys,
        )
    for key in by_new.keys() - by_old.keys():
        yield Difference(
            (*steps, _item(key)), "added", None, by_new[key], added, key in stored_keys
        )
    common = [key for key in by_old if key in by_new]
    if common != [key for key in by_new if key in by_old]:
        yield Difference(
            (*steps, ORDER), "order", list(by_old), list(by_new), added, stored_has=True
        )
    below = None if where is None else _items_of(where, new)
    for key in common:
        item = None if held is None else held.get(key)
        at = (*steps, _item(key))
        fresh = render(at) if key in fresh_keys else None
        yield from differences(
            by_old[key],
            by_new[key],
            item,
            at,
            added=added or fresh,
            where=below,
            scope=scope,
        )


def _items_of(where: Place, new: list[Json]) -> Place | None:
    chosen = variant(where, new)
    if chosen is None or not isinstance(chosen.node, List):
        return None
    return item_place(chosen, AtStep(0))


def _selected(items: Json, selector: str, body: Json) -> tuple[str, Json]:
    keyed = _keyed(items) if isinstance(items, list) else None
    if keyed is not None:
        names = list(keyed)
        if selector.startswith("#") and selector[1:].isdigit():
            index = int(selector[1:])
            if index < len(names):
                return names[index], keyed[names[index]]
        for name, item in keyed.items():
            if name.casefold() == selector.casefold():
                return name, item
    if isinstance(body, dict) and isinstance(body.get("name"), str):
        return cast("str", body["name"]), None
    return selector, None


def _field_of(node: Node | None, key: str) -> Field | None:
    if isinstance(node, Object):
        return node.by_key(key)
    if isinstance(node, Union):
        for variant in node.variants:
            found = _field_of(variant, key)
            if found is not None:
                return found
    return None


def _walk_patch(
    node: Node | None, patch: Json, old: Json, stored: Json, steps: Steps
) -> Iterator[Steps]:
    if not isinstance(patch, dict):
        yield steps
        return
    if isinstance(node, List):
        yield from _walk_items(node, patch, old, stored, steps)
        return
    old_dict = old if isinstance(old, dict) else {}
    stored_dict = stored if isinstance(stored, dict) else {}
    if isinstance(node, Map):
        for key, value in patch.items():
            yield from _walk_patch(
                node.value,
                value,
                old_dict.get(key),
                stored_dict.get(key),
                (*steps, key),
            )
        return
    for key, value in patch.items():
        if key.startswith("_"):
            continue
        found = _field_of(node, key)
        if found is None:
            yield (*steps, key)
            continue
        wire = found.held_key(old_dict) or found.wire
        if value == {}:
            yield (*steps, wire, EMPTY)
            continue
        yield from _walk_patch(
            found.node,
            value,
            old_dict.get(wire),
            stored_dict.get(found.held_key(stored_dict) or found.wire),
            (*steps, wire),
        )


def _walk_items(
    node: List, patch: dict[str, Json], old: Json, stored: Json, steps: Steps
) -> Iterator[Steps]:
    for selector, body in patch.items():
        op = body.get("_op") if isinstance(body, dict) else None
        name, existing = _selected(old, selector, body)
        stored_name, stored_item = _selected(stored, selector, body)
        if existing is None:
            name = stored_name if stored_item is not None else name
            existing = stored_item
        if isinstance(body, dict) and isinstance(body.get("name"), str):
            name = cast("str", body["name"])
        at = (*steps, _item(name))
        if op == "delete":
            yield at
            continue
        if isinstance(body, dict) and ("_position" in body or op == "move"):
            yield (*steps, ORDER)
        if op == "add":
            yield (*at, "name")
        yield from _walk_patch(
            node.item,
            {k: v for k, v in body.items() if not k.startswith("_")}
            if isinstance(body, dict)
            else body,
            existing,
            stored_item,
            at,
        )


def _stated(module: str, document: Json, old: Json, stored: Json) -> list[Steps]:
    root = schema_of(MODULE_ROOTS[module])
    return list(_walk_patch(root, document, old, stored, ("_update", "data")))


def patch_sets(module: str, document: Json, old: Json, stored: Json) -> list[Steps]:
    return [at for at in _stated(module, document, old, stored) if at[-1] != EMPTY]


def patch_empties(module: str, document: Json, old: Json, stored: Json) -> list[Steps]:
    return [at[:-1] for at in _stated(module, document, old, stored) if at[-1] == EMPTY]


def touches(sets: Sequence[Steps], difference: Difference) -> bool:
    at = difference.steps
    for each in sets:
        if difference.kind == "order" or each[-1:] == (ORDER,):
            if at == each:
                return True
            continue
        shorter = min(len(at), len(each))
        if at[:shorter] == each[:shorter]:
            return True
    return False


REASONS: Final[tuple[str, ...]] = (
    "not_replayable",
    "old_accident",
    "ref_row_unowned",
    "slice_defect",
    "template",
)
LISTED: Final = tuple(reason for reason in REASONS if reason != "not_replayable")
HEADER: Final = "# engine_save_parity"


@dataclass(frozen=True)
class Line:
    nodeid: str
    module: str
    layer: str
    path: str
    reason: str
    note: str

    def text(self) -> str:
        parts = (self.nodeid, self.module, self.layer, self.path)
        return "\t".join((*parts, self.reason, self.note))


def _relative(module: str, difference: Difference) -> Steps | None:
    held = difference.under_added or ""
    tails = {row.place.rpartition(".")[2] for row in TABLE if row.module == module}
    steps = difference.steps
    for at in range(1, len(steps)):
        if (
            _is_item(steps[at])
            and steps[at - 1] in tails
            and render(steps[: at + 1]).startswith(held)
        ):
            return steps[at + 1 :]
    return None


def _template_value(module: str, relative: Steps) -> list[Json]:
    found: list[Json] = []
    for row in TABLE:
        if row.module != module:
            continue
        held: Json = loaded(row.file).rule
        for step in relative:
            if not is_dict(held) or step not in held:
                break
            held = held[step]
        else:
            found.append(held)
    return found


def in_template(module: str, difference: Difference) -> bool:
    if difference.under_added is None or difference.kind not in {"added", "changed"}:
        return False
    relative = _relative(module, difference)
    if not relative:
        return False
    return any(
        same_json(held, difference.new) for held in _template_value(module, relative)
    )


def _states_empty(empties: Sequence[Steps], difference: Difference) -> bool:
    at = difference.steps
    return any(len(each) >= len(at) and each[: len(at)] == at for each in empties)


def reason_of(
    module: str,
    difference: Difference,
    sets: Sequence[Steps],
    empties: Sequence[Steps] = (),
) -> str:
    if touches(sets, difference):
        return "slice_defect"
    if not _states_empty(empties, difference) and in_template(module, difference):
        return "template"
    old_filled = difference.kind == "missing" and not difference.stored_has
    old_dropped = difference.kind == "added" and difference.stored_has
    return "old_accident" if old_filled or old_dropped else "slice_defect"


def _stored_row(capture: Capture, params: dict[str, Json]) -> dict[str, Any]:
    assert capture.snapshot is not None
    wanted = params["id"]
    return next(row for _, row in capture.snapshot["rows"] if row["id"] == wanted)


def _within(path: str) -> str:
    return path.removeprefix("_update.")


def lines_of(
    capture: Capture,
    module: str,
    sent: list[dict[str, Json]],
    documents: Sequence[Json],
) -> list[Line]:
    assert capture.first is not None
    assert capture.snapshot is not None
    layer = capture.target["layer"]

    def line(path: str, reason: str, note: str) -> Line:
        return Line(capture.nodeid, module, layer, path, reason, note)

    if not sent:
        return [line("requests", "slice_defect", "no save was sent")]
    kept = uuids_of(cast("Json", capture.snapshot["rows"]))
    old = cast("dict[str, Json]", renumbered(cast("Json", capture.first), kept))
    new = cast("dict[str, Json]", renumbered(cast("Json", sent[0]), kept))
    old_params = cast("dict[str, Json]", old["params"])
    new_params = cast("dict[str, Json]", new["params"])
    row = _stored_row(capture, old_params)
    held: Json = {"_update": {"data": row["data"], "refs": row.get("refs")}}
    old_data = cast("dict[str, Json]", old_params["_update"])["data"]
    sets = [
        steps
        for document in documents
        for steps in patch_sets(module, document, old_data, row["data"])
    ]
    empties = [
        steps
        for document in documents
        for steps in patch_empties(module, document, old_data, row["data"])
    ]
    found = list(
        differences(
            cast("Json", old_params),
            cast("Json", new_params),
            held,
            scope=Scope(cast("Layer", layer), module),
        )
    )
    grouped: dict[tuple[str, str], list[Difference]] = {}
    plain: list[Difference] = []
    for difference in found:
        reason = reason_of(module, difference, sets, empties)
        item = _enclosing_item(difference)
        if reason == "template":
            grouped.setdefault((difference.under_added or "", reason), []).append(
                difference
            )
        elif reason == "old_accident" and item is not None:
            grouped.setdefault((item, reason), []).append(difference)
        else:
            plain.append(difference)
    return [
        *(
            line(
                _within(item),
                reason,
                digest(
                    *[d.path for d in group],
                    *[d.old for d in group],
                    *[d.new for d in group],
                ),
            )
            for (item, reason), group in grouped.items()
        ),
        *(
            line(
                _within(difference.path),
                reason_of(module, difference, sets, empties),
                digest(difference.old, difference.new),
            )
            for difference in plain
        ),
    ]


def _enclosing_item(difference: Difference) -> str | None:
    last = max(
        (at for at, step in enumerate(difference.steps[:-1]) if _is_item(step)),
        default=None,
    )
    return None if last is None else render(difference.steps[: last + 1])


def unreplayable(capture: Capture) -> tuple[str | None, list[Applied]]:
    saved = [
        each
        for each in capture.applies
        if each.state == capture.saving
        and not each.after_write
        and MODULES.get(each.module) == capture.first_module
    ]
    if any(each.unserializable for each in saved):
        return "a patch has no JSON form", saved
    kept = [each for each in saved if not each.raised]
    if not kept:
        return "no patch of this module was applied before the save", kept
    if len(kept) > 1:
        return "several patches were applied before the save", kept
    if not kept[0].held:
        return "the saved state is not what the store holds", kept
    return _moved(capture), kept


def _moved(capture: Capture) -> str | None:
    if capture.stored_changed:
        return "the stored module changed after the state was read"
    assert capture.first is not None
    params = cast("dict[str, Json]", capture.first["params"])
    row = _stored_row(capture, params)
    if row.get("version") != params.get("version"):
        return "the state was read before the stored module changed"
    return None


def _refused_at(error: DocumentError) -> str:
    return render(
        tuple(
            _item(str(step.key)) if isinstance(step, ItemStep) else str(step.wire)
            for step in error.path.steps
            if isinstance(step, FieldStep | ItemStep)
        )
    )


async def replay_lines(capture: Capture) -> list[Line]:
    reason, kept = unreplayable(capture)
    module = cast("str", capture.first_module)
    layer = capture.target["layer"]

    def line(path: str, reason: str, note: str) -> Line:
        return Line(capture.nodeid, module, layer, path, reason, note)

    if reason is not None:
        return [line("-", "not_replayable", reason)]
    assert capture.snapshot is not None
    client = client_of(capture.snapshot)
    served = segments_served(capture.snapshot)

    async def segments(_request: object) -> Sequence[NetworkSegment]:
        return served

    client.get_enterprise_network_segments = segments  # pyright: ignore[reportAttributeAccessIssue]
    documents = [document_of(each) for each in kept]
    try:
        _ = await save_module_document(
            client, target_of(capture, client), module, documents[0]
        )
    except DocumentError as error:
        if error.rule == "ref_row_unowned":
            return [line(_refused_at(error), "ref_row_unowned", "-")]
        return [line("-", "slice_defect", f"refused: {error.rule}")]
    except Exception as error:  # noqa: BLE001 (any failure of the slice is a row)
        return [line("-", "slice_defect", f"raised {type(error).__name__}")]
    return lines_of(capture, module, writes_of(client), documents)


def replay(capture: Capture) -> list[Line]:
    result: list[list[Line]] = []

    def work() -> None:
        result.append(asyncio.run(replay_lines(capture)))

    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    return result[0]


def golden_lines() -> list[str]:
    if not PARITY_GOLDEN.exists():
        return []
    return [
        line
        for line in PARITY_GOLDEN.read_text().splitlines()
        if line and not line.startswith("#")
    ]


def header_of(lines: Sequence[str]) -> str:
    counts: dict[str, int] = dict.fromkeys(LISTED, 0)
    for line in lines:
        counts[line.split("\t")[4]] += 1
    summary = ", ".join(f"{reason} {count}" for reason, count in counts.items())
    return f"{HEADER}: {len(lines)} lines: {summary}"
