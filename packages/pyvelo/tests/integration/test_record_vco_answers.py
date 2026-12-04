from __future__ import annotations

import copy
import datetime as dt
import json
import os
import pathlib
from typing import TYPE_CHECKING, Any

import pytest
from live_support import (
    Lab,
    Site,
    check,
    delete_module,
    insert_module,
    record,
    restoring,
    write_data,
)
from pyvelo.client.enums.configuration import ConfigurationModuleName as Name
from pyvelo.engine.json import ABSENT, Absent, Value, same_json
from pyvelo.testing.answers import ANSWERS, ERRORS, GENERATED, Rewrite

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]

RECORD_TO = "PYVELO_RECORD_ANSWERS"
ITEMS = "[]"

type Place = tuple[str | int, ...]


class Unprobed:
    pass


def steps_of(path: str) -> tuple[str, ...]:
    out: list[str] = []
    for part in path.split("."):
        out.append(part.removesuffix(ITEMS))
        if part.endswith(ITEMS):
            out.append(ITEMS)
    return tuple(out)


def first_place(value: Any, steps: tuple[str, ...], at: Place = ()) -> Place | None:
    head, rest = steps[0], steps[1:]
    if head == ITEMS:
        if not isinstance(value, list):
            return None
        for index, item in enumerate(value):
            found = first_place(item, rest, (*at, index))
            if found is not None:
                return found
        return None
    if not isinstance(value, dict):
        return None
    if not rest:
        return (*at, head)
    return first_place(value.get(head), rest, (*at, head)) if head in value else None


def parent_of(data: Any, place: Place) -> Any:
    for step in place[:-1]:
        data = data[step]
    return data


def value_at(data: Any, place: Place) -> Value:
    parent = parent_of(data, place)
    key = place[-1]
    return copy.deepcopy(parent[key]) if key in parent else ABSENT


async def site_for(lab: Lab, rewrite: Rewrite) -> Site:
    name = Name(rewrite.module)
    if rewrite.layer == "edge":
        layout = await lab.pick_writable_edge(
            name, replace_modules=rewrite.on == "insert"
        )
        return lab.edge_site(layout, name)
    check(rewrite.on != "insert", f"no probe inserts a {rewrite.module} profile module")
    return lab.profile_site(await lab.pick_writable_profile(name), name)


async def probe(lab: Lab, rewrite: Rewrite) -> Value | Unprobed:
    try:
        site = await site_for(lab, rewrite)
    except pytest.skip.Exception:
        return Unprobed()
    async with restoring(site):
        module = await site.read_present()
        data = copy.deepcopy(module.raw_data)
        place = first_place(data, steps_of(rewrite.path))
        check(place is not None, f"no place at {rewrite.path} to probe")
        assert place is not None
        parent = parent_of(data, place)
        if isinstance(rewrite.sent, Absent):
            _ = parent.pop(place[-1], None)
        else:
            parent[place[-1]] = copy.deepcopy(rewrite.sent)
        if rewrite.on == "insert":
            await delete_module(site, module.id_)
            await insert_module(site, data, module.raw_refs)
        else:
            await write_data(site, module, data)
        stored = await site.read_present()
        return value_at(stored.raw_data, place)


def entry_of(rewrite: Rewrite, stored: Value, source: str) -> dict[str, Json]:
    entry: dict[str, Json] = {"module": rewrite.module}
    if rewrite.layer is not None:
        entry["layer"] = rewrite.layer
    if rewrite.on is not None:
        entry["on"] = rewrite.on
    entry["path"] = rewrite.path
    if not isinstance(rewrite.sent, Absent):
        entry["sent"] = rewrite.sent
    if not isinstance(stored, Absent):
        entry["stored"] = marked(rewrite.stored, stored)
    entry["source"] = source
    return entry


def marked(old: Value, stored: Json) -> Json:
    if old == GENERATED:
        return GENERATED
    if isinstance(old, dict) and isinstance(stored, dict):
        return {k: marked(old.get(k, ABSENT), v) for k, v in stored.items()}
    return stored


def kept(rewrite: Rewrite) -> dict[str, Json]:
    return entry_of(rewrite, rewrite.stored, rewrite.source)


def rewritten(sent: Value, stored: Value) -> bool:
    if isinstance(sent, Absent) or isinstance(stored, Absent):
        return isinstance(sent, Absent) != isinstance(stored, Absent)
    return not same_json(sent, stored)


def errors() -> list[dict[str, Json]]:
    return [
        {
            "method": e.method,
            "condition": e.condition,
            "answer": e.answer,
            "source": e.source,
        }
        for e in ERRORS
    ]


@pytest.mark.live_write
async def test_each_rewrite_is_recorded_from_one_probe(
    lab: Lab, capsys: pytest.CaptureFixture[str]
) -> None:
    source = f"recorded {dt.datetime.now(dt.UTC).date().isoformat()}"
    recorded: list[dict[str, Json]] = []
    for rewrite in ANSWERS:
        stored = await probe(lab, rewrite)
        if isinstance(stored, Unprobed):
            record(capsys, f"answer, {rewrite.module} {rewrite.path}: kept, no site")
            recorded.append(kept(rewrite))
            continue
        record(
            capsys,
            f"answer, {rewrite.module} {rewrite.layer} {rewrite.path}: "
            f"sent {rewrite.sent!r}, stored {stored!r}",
        )
        if rewritten(rewrite.sent, stored):
            recorded.append(entry_of(rewrite, stored, source))
    target = os.environ.get(RECORD_TO)
    if target:
        text = json.dumps({"rewrites": recorded, "errors": errors()}, indent=2)
        _ = pathlib.Path(target).write_text(f"{text}\n", encoding="utf-8")
