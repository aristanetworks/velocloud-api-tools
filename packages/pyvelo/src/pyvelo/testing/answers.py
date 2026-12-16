"""The VCO's answers the mock gives: rewrites on a write, errors and reads."""

import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from typing import Final, Literal, cast

from pyvelo.core.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)

type Layer = Literal["edge", "profile"]
type Write = Literal["insert", "update"]

ANSWERS_FILE: Final = "vco_answers.json"
GENERATED: Final = "<generated>"
ANY: Final = "<any>"
_ITEMS: Final = "[]"


@dataclass(frozen=True)
class Rewrite:
    """A value the VCO stores in place of the one sent; ABSENT is a key left out.

    *on* limits it to one kind of write; GENERATED in *stored* is a new ID each time;
    ANY as *sent* matches any value or none.
    """

    module: str
    layer: Layer | None
    path: str
    sent: Value
    stored: Value
    source: str
    on: Write | None = None


@dataclass(frozen=True)
class ErrorAnswer:
    """A JSON-RPC error the VCO answers, without each error entry's message."""

    method: str
    condition: str
    answer: Json
    source: str


@dataclass(frozen=True)
class ReadAnswer:
    """The VCO's answer to a read that takes no parameters."""

    method: str
    answer: Json
    source: str


def _value(entry: dict[str, Json], key: str) -> Value:
    return entry.get(key, ABSENT)


def _loaded() -> tuple[
    tuple[Rewrite, ...], tuple[ErrorAnswer, ...], Mapping[str, ReadAnswer]
]:
    text = files("pyvelo.testing").joinpath(ANSWERS_FILE).read_text(encoding="utf-8")
    data = cast("dict[str, list[dict[str, Json]]]", json.loads(text))
    rewrites = tuple(
        Rewrite(
            module=cast("str", entry["module"]),
            layer=cast("Layer | None", entry.get("layer")),
            path=cast("str", entry["path"]),
            sent=_value(entry, "sent"),
            stored=_value(entry, "stored"),
            source=cast("str", entry["source"]),
            on=cast("Write | None", entry.get("on")),
        )
        for entry in data["rewrites"]
    )
    errors = tuple(
        ErrorAnswer(
            method=cast("str", entry["method"]),
            condition=cast("str", entry["condition"]),
            answer=entry["answer"],
            source=cast("str", entry["source"]),
        )
        for entry in data["errors"]
    )
    reads = (
        ReadAnswer(
            method=cast("str", entry["method"]),
            answer=entry["answer"],
            source=cast("str", entry["source"]),
        )
        for entry in data["reads"]
    )
    return rewrites, errors, {read.method: read for read in reads}


ANSWERS, ERRORS, READS = _loaded()


def _steps(path: str) -> tuple[str, ...]:
    out: list[str] = []
    for part in path.split("."):
        out.append(part.removesuffix(_ITEMS))
        if part.endswith(_ITEMS):
            out.append(_ITEMS)
    return tuple(out)


def _rewrite(value: Json, steps: tuple[str, ...], rewrite: Rewrite) -> None:
    head, rest = steps[0], steps[1:]
    if head == _ITEMS:
        if is_list(value):
            for item in value:
                _rewrite(item, rest, rewrite)
        return
    if not is_dict(value):
        return
    if rest:
        if head in value:
            _rewrite(value[head], rest, rewrite)
        return
    held = value.get(head, ABSENT)
    matched = rewrite.sent == ANY or (
        isinstance(held, Absent)
        if isinstance(rewrite.sent, Absent)
        else not isinstance(held, Absent) and same_json(held, rewrite.sent)
    )
    if not matched:
        return
    if isinstance(rewrite.stored, Absent):
        del value[head]
    else:
        value[head] = _generated(rewrite.stored)


def _generated(value: Json) -> Json:
    if value == GENERATED:
        return str(uuid.uuid4())
    if is_dict(value):
        return {k: _generated(v) for k, v in value.items()}
    if is_list(value):
        return [_generated(v) for v in value]
    return value


def stored_as(
    module: str, layer: str | None, data: Json, write: Write = "update"
) -> Json:
    """*data* as the VCO stores it in *module* of *layer* on a *write*."""
    out = copy_json(data)
    for rewrite in ANSWERS:
        if (
            rewrite.module == module
            and rewrite.layer in {None, layer}
            and rewrite.on in {None, write}
        ):
            _rewrite(out, _steps(rewrite.path), rewrite)
    return out


class RpcError(Exception):
    """A JSON-RPC error the store answers with."""

    def __init__(self, code: int, message: str, data: object = None) -> None:
        """The error *code*, *message* and *data* of the JSON-RPC answer."""
        self.code: int = code
        self.message: str = message
        self.data: object = data
        super().__init__(f"{code}: {message}")


def validation_error(path: str, message: str, *, code: str | None = None) -> RpcError:
    """The VCO's ``validationError``, with one entry.

    It has a ``code`` when given one.
    """
    entry: dict[str, str] = {"message": message, "path": path}
    if code is not None:
        entry = {"code": code, **entry}
    return RpcError(
        -32003,
        "validationError",
        {"valid": False, "error": [entry], "warning": []},
    )
