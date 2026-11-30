import hashlib
import json
import re
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, cast

import pytest
from pyvelo.client.engine_save import ModuleTarget, save_module_document
from pyvelo.client.schemas.enterprise import NetworkSegment
from pyvelo.core.merge import address_path, nested_under
from pyvelo.engine.annotations import Json
from pyvelo.engine.records import DocumentError
from pyvelo.testing import MockVcoClient, network_segment_wire
from write_methods import is_write

_UUID: Final = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_FRESH: Final = re.compile(r"<new-\d+>")
REPLAY_ROOT: Final = GOLDEN_ROOT.parent / "engine_save_replay"
PARITY_GOLDEN: Final = GOLDEN_ROOT.parent / "engine_save_parity.txt"
MODULES: Final = {"firewall": "firewall", "business_policy": "QOS"}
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


@dataclass(frozen=True)
class Replay:
    nodeid: str
    module: str
    layer: str
    applies: list[dict[str, Any]]
    writes: list[dict[str, Any]]
    stored_changed: bool
    state: dict[str, Any]
    golden: list[dict[str, Json]]


def corpus() -> list[Path]:
    return sorted(REPLAY_ROOT.rglob("*.json"))


def load(path: Path) -> Replay:
    data = json.loads(path.read_text())
    applies = data["applies"]
    golden = json.loads((GOLDEN_ROOT / path.relative_to(REPLAY_ROOT)).read_text())
    return Replay(
        nodeid=data["nodeid"],
        module=data["writes"][0]["module"],
        layer=applies[0]["target"]["layer"],
        applies=applies,
        writes=data["writes"],
        stored_changed=data["stored_changed"],
        state=data["state"],
        golden=golden,
    )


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


def target_of(replay: Replay, client: MockVcoClient) -> ModuleTarget:
    target = replay.applies[0]["target"]
    enterprise_id = target["enterprise_id"]
    if replay.layer == "profile":
        return ModuleTarget(
            profile_id=target["profile_config_id"], enterprise_id=enterprise_id
        )
    edge_id = target["edge_id"]
    if edge_id is None:
        edge_id = next((key for key in client.store.stacks if key is not None), 1)
    return ModuleTarget(edge_id=edge_id, enterprise_id=enterprise_id)


def document_of(apply: dict[str, Any]) -> Json:
    address = address_path(apply["segment"], apply["path"])
    return cast("Json", nested_under(address, apply["patch"]))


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
        if _UUID.fullmatch(text) and text in kept:
            return text
        if _UUID.fullmatch(text) or _FRESH.fullmatch(text):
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


@dataclass(frozen=True)
class Difference:
    path: str
    kind: str
    old: Json
    new: Json
    under_added: str | None
    stored_has: bool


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


def differences(
    old: Json, new: Json, stored: Json, path: str = "", *, added: str | None = None
) -> Iterator[Difference]:
    if isinstance(old, dict) and isinstance(new, dict):
        held = stored if isinstance(stored, dict) else {}
        for key in sorted(set(old) | set(new)):
            where = f"{path}.{key}" if path else key
            if key not in new:
                yield Difference(
                    where,
                    "missing",
                    old[key],
                    None,
                    under_added=added,
                    stored_has=key in held,
                )
            elif key not in old:
                yield Difference(
                    where,
                    "added",
                    None,
                    new[key],
                    under_added=added,
                    stored_has=key in held,
                )
            else:
                yield from differences(
                    old[key], new[key], held.get(key), where, added=added
                )
    elif isinstance(old, list) and isinstance(new, list):
        yield from _list_differences(old, new, stored, path, added=added)
    elif old != new:
        yield Difference(
            path, "changed", old, new, under_added=added, stored_has=stored is not None
        )


def _list_differences(
    old: list[Json], new: list[Json], stored: Json, path: str, *, added: str | None
) -> Iterator[Difference]:
    by_old, by_new = _keyed(old), _keyed(new)
    if by_old is None or by_new is None:
        if old != new:
            yield Difference(
                path,
                "changed",
                old,
                new,
                under_added=added,
                stored_has=stored is not None,
            )
        return
    held = _keyed(stored) if isinstance(stored, list) else None
    if stored is None or stored == []:
        held = {}
    stored_keys = set() if held is None else set(held)
    for key in by_old.keys() - by_new.keys():
        yield Difference(
            f"{path}[{key}]",
            "missing",
            by_old[key],
            None,
            under_added=added,
            stored_has=key in stored_keys,
        )
    for key in by_new.keys() - by_old.keys():
        yield Difference(
            f"{path}[{key}]",
            "added",
            None,
            by_new[key],
            under_added=added,
            stored_has=key in stored_keys,
        )
    common = [key for key in by_old if key in by_new]
    if common != [key for key in by_new if key in by_old]:
        yield Difference(
            path,
            "order",
            list(by_old),
            list(by_new),
            under_added=added,
            stored_has=True,
        )
    for key in common:
        item = None if held is None else held.get(key)
        where = f"{path}[{key}]"
        yield from differences(
            by_old[key],
            by_new[key],
            item,
            where,
            added=added or (where if held is not None and item is None else None),
        )


REASONS: Final[tuple[str, ...]] = (
    "not_replayable",
    "old_accident",
    "ref_row_unowned",
    "slice_defect",
    "template",
)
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


def unreplayable(replay: Replay) -> str | None:
    reason = None
    if len(replay.applies) != 1:
        reason = "several patches in one save"
    elif len(replay.writes) != 1:
        reason = "several saves in one test"
    elif replay.applies[0]["raised"]:
        reason = "the patch was refused by the old pipeline"
    elif replay.applies[0]["after_write"]:
        reason = "the patch came after the save"
    elif replay.stored_changed:
        reason = "the stored module changed after the state was read"
    elif _stored_version(replay) != _stored_params(replay).get("version"):
        reason = "the state was read before the stored module changed"
    return reason


def _stored_params(replay: Replay) -> dict[str, Any]:
    return cast("dict[str, Any]", replay.golden[0]["params"])


def _stored_row(replay: Replay) -> dict[str, Any]:
    wanted = _stored_params(replay)["id"]
    return next(row for _, row in replay.state["rows"] if row["id"] == wanted)


def _stored_version(replay: Replay) -> Any:
    return _stored_row(replay).get("version")


def not_replayable(replay: Replay, note: str) -> list[Line]:
    return [
        Line(replay.nodeid, replay.module, replay.layer, "-", "not_replayable", note)
    ]


def lines_of(replay: Replay, sent: list[dict[str, Json]]) -> list[Line]:
    kept = uuids_of(cast("Json", replay.golden))
    old = cast("list[dict[str, Json]]", renumbered(cast("Json", replay.golden), kept))
    new = cast("list[dict[str, Json]]", renumbered(cast("Json", sent), kept))
    if len(old) != len(new):
        return [
            _line(
                replay,
                Difference(
                    "requests",
                    "changed",
                    len(old),
                    len(new),
                    under_added=None,
                    stored_has=True,
                ),
            )
        ]
    row = _stored_row(replay)
    held: Json = {"_update": {"data": row["data"], "refs": row.get("refs")}}
    found = list(differences(old[0]["params"], new[0]["params"], held))
    plain = [d for d in found if d.under_added is None]
    grouped: dict[str, list[Difference]] = {}
    for difference in found:
        if difference.under_added is not None:
            grouped.setdefault(difference.under_added, []).append(difference)
    return [
        *(
            Line(
                replay.nodeid,
                replay.module,
                replay.layer,
                _within(item),
                "template",
                digest(
                    *[d.path for d in group],
                    *[d.old for d in group],
                    *[d.new for d in group],
                ),
            )
            for item, group in grouped.items()
        ),
        *(_line(replay, difference) for difference in plain),
    ]


def _within(path: str) -> str:
    return path.removeprefix("_update.")


def _line(replay: Replay, difference: Difference) -> Line:
    old_filled = difference.kind == "missing" and not difference.stored_has
    old_dropped = difference.kind == "added" and difference.stored_has
    reason = "old_accident" if old_filled or old_dropped else "slice_defect"
    return Line(
        replay.nodeid,
        replay.module,
        replay.layer,
        _within(difference.path),
        reason,
        digest(difference.old, difference.new),
    )


async def replay_lines(replay: Replay, monkeypatch: pytest.MonkeyPatch) -> list[Line]:
    reason = unreplayable(replay)
    if reason is not None:
        return not_replayable(replay, reason)
    client = client_of(replay.state)
    served = segments_served(replay.state)

    async def segments(_request: object) -> Sequence[NetworkSegment]:
        return served

    monkeypatch.setattr(client, "get_enterprise_network_segments", segments)
    try:
        await save_module_document(
            client,
            target_of(replay, client),
            MODULES[replay.applies[0]["module"]],
            document_of(replay.applies[0]),
        )
    except DocumentError as error:
        if error.rule != "ref_row_unowned":
            raise
        return [
            Line(
                replay.nodeid,
                replay.module,
                replay.layer,
                str(error.path.steps),
                "ref_row_unowned",
                "-",
            )
        ]
    return lines_of(replay, writes_of(client))


def golden_lines() -> list[str]:
    if not PARITY_GOLDEN.exists():
        return []
    return [
        line
        for line in PARITY_GOLDEN.read_text().splitlines()
        if line and not line.startswith("#")
    ]


def header_of(lines: list[str]) -> str:
    counts: dict[str, int] = dict.fromkeys(REASONS, 0)
    for line in lines:
        counts[line.split("\t")[4]] += 1
    summary = ", ".join(f"{reason} {count}" for reason, count in counts.items())
    return f"{HEADER}: {len(lines)} lines: {summary}"


def record(replay: Replay, lines: list[Line], nodeids: set[str]) -> None:
    kept = [
        line
        for line in golden_lines()
        if line.split("\t")[0] in nodeids and line.split("\t")[0] != replay.nodeid
    ]
    merged = sorted({*kept, *(line.text() for line in lines)})
    PARITY_GOLDEN.write_text("\n".join([header_of(merged), *merged]) + "\n")
