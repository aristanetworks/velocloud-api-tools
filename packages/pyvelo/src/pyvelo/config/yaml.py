"""Strict YAML 1.2 core reading: true/false only, plain numbers, no duplicate keys."""

import math
import re
from collections.abc import Hashable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Any, override

import yaml
from yaml.events import AliasEvent, CollectionStartEvent, Event, ScalarEvent

from pyvelo.config.problems import DocumentError, Problem
from pyvelo.core.json import Json

_BOOL = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
_INT = re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$")
_FLOAT = re.compile(
    r"^(?:[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
    r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
)
_NULL = re.compile(r"^(?:~|null|Null|NULL|)$")


class _Loader(yaml.SafeLoader):
    @override
    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Hashable, Any]:
        seen: set[object] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)  # pyright: ignore[reportUnknownMemberType]  # PyYAML is untyped
            if not isinstance(key, Hashable):
                raise yaml.constructor.ConstructorError(
                    None, None, "found an unhashable key", key_node.start_mark
                )
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _bool(_: yaml.SafeLoader, node: yaml.ScalarNode) -> bool:
    return str(node.value).lower() == "true"


def _int(_: yaml.SafeLoader, node: yaml.ScalarNode) -> int:
    text = str(node.value)
    if text.startswith(("0o", "0x")):
        return int(text[2:], 8 if text[1] == "o" else 16)
    return int(text)


def _float(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> float:
    text = str(node.value)
    number = float(
        text.replace(".", "", 1)
        if text.lstrip("+-").startswith(".") and text[-1] in "fFnN"
        else text
    )
    if isinstance(loader, _SourceLoader) and not math.isfinite(number):
        raise yaml.constructor.ConstructorError(
            None, None, "nonfinite number", node.start_mark
        )
    return number


def _null(_loader: yaml.SafeLoader, _node: yaml.ScalarNode) -> None:
    return None


_Loader.yaml_implicit_resolvers = {}
for _tag, _pattern, _first in (
    ("bool", _BOOL, "tTfF"),
    ("int", _INT, "-+0123456789"),
    ("float", _FLOAT, "-+0123456789."),
):
    _Loader.add_implicit_resolver(f"tag:yaml.org,2002:{_tag}", _pattern, list(_first))
_Loader.add_implicit_resolver("tag:yaml.org,2002:null", _NULL, ["~", "n", "N", ""])
_Loader.add_constructor("tag:yaml.org,2002:bool", _bool)
_Loader.add_constructor("tag:yaml.org,2002:int", _int)
_Loader.add_constructor("tag:yaml.org,2002:float", _float)
_Loader.add_constructor("tag:yaml.org,2002:null", _null)


_DATE = re.compile(r"[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[ Tt].*)?")


class _SourceLoader(_Loader):
    @override
    def get_event(self) -> Event:
        event = super().get_event()
        if isinstance(event, AliasEvent) or (
            isinstance(event, (ScalarEvent, CollectionStartEvent)) and event.tag
        ):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                "aliases and explicit tags are unsupported",
                event.start_mark,
            )
        if (
            isinstance(event, ScalarEvent)
            and not event.style
            and _DATE.fullmatch(event.value)
        ):
            raise yaml.constructor.ConstructorError(
                None, None, "quote date-like strings", event.start_mark
            )
        return event


type YamlPath = tuple[str | int, ...]


@dataclass(frozen=True, slots=True)
class Position:
    """One-based start of a key or sequence item."""

    line: int
    column: int


@dataclass(frozen=True, slots=True)
class YamlDocument:
    """One constructed value and the positions in its parse tree."""

    data: Json
    positions: Mapping[YamlPath, Position]


def _locate(
    node: yaml.Node, path: YamlPath, positions: dict[YamlPath, Position]
) -> None:
    if isinstance(node, yaml.MappingNode):
        for key, child in node.value:
            if key.tag != "tag:yaml.org,2002:str" or key.value == "<<":
                raise yaml.constructor.ConstructorError(
                    None, None, "expected an ordinary string key", key.start_mark
                )
            here = (*path, str(key.value))
            positions[here] = Position(
                key.start_mark.line + 1, key.start_mark.column + 1
            )
            _locate(child, here, positions)
    elif isinstance(node, yaml.SequenceNode):
        for index, child in enumerate(node.value):
            item = (*path, index)
            positions[item] = Position(
                child.start_mark.line + 1, child.start_mark.column + 1
            )
            _locate(child, item, positions)


def load_stream(
    text: str, file: PurePosixPath, *, located: bool = True
) -> tuple[YamlDocument, ...]:
    """Construct each document from the same nodes used for its source coordinates."""
    documents: list[YamlDocument] = []
    try:
        loader = _SourceLoader(text) if located else _Loader(text)
        try:
            while loader.check_node():
                node = loader.get_node()
                if node is None:
                    break
                positions: dict[YamlPath, Position] = {}
                if located:
                    mark = node.start_mark
                    positions[()] = Position(mark.line + 1, mark.column + 1)
                    _locate(node, (), positions)
                data: Json = loader.construct_document(node)
                documents.append(YamlDocument(data, MappingProxyType(positions)))
        finally:
            loader.dispose()
    except yaml.MarkedYAMLError as error:
        mark = error.problem_mark
        where = f"line {mark.line + 1}" if mark is not None else ""
        message = str(error.problem or "invalid YAML")
        if located:
            if message.startswith("duplicate key"):
                message = "duplicate key"
            elif not isinstance(error, yaml.constructor.ConstructorError):
                message = "invalid YAML"
        problem = Problem(file, where, message)
    except (yaml.YAMLError, RecursionError, ValueError):
        problem = Problem(file, "", "invalid YAML")
    else:
        return tuple(documents)
    raise DocumentError((problem,))


def load_yaml(text: str, file: PurePosixPath) -> Json:
    """The one non-empty document in *text*."""
    documents = load_stream(text, file, located=False)
    if len(documents) > 1:
        raise DocumentError((Problem(file, "", "file holds more than one document"),))
    if not documents or documents[0].data is None:
        raise DocumentError((Problem(file, "", "file is empty"),))
    return documents[0].data
