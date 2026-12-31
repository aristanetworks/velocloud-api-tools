"""Strict YAML 1.2 core: true/false only, plain numbers, no duplicate keys."""

import re
import sys
from collections.abc import Hashable
from pathlib import PurePosixPath
from typing import Any, Final, cast, override

import yaml

from pyvelo.core.json import Json
from pyvelo.manage.problems import DocumentError, Problem

_STR_TAG: Final = "tag:yaml.org,2002:str"
_INT_TAG: Final = "tag:yaml.org,2002:int"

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
                raise _refused("found an unhashable key", key_node)
            if key in seen:
                named = f"key {key}" if key_node.value else "empty key"
                raise _refused(f"duplicate {named}", key_node)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


class _TextKeyLoader(_Loader):
    """The loader of configuration files, where every key is text."""

    @override
    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Hashable, Any]:
        node.value = [(self._text_key(key), value) for key, value in node.value]
        return super().construct_mapping(node, deep=deep)

    def _text_key(self, node: yaml.Node) -> yaml.Node:
        """*node* as a text key; a new node, since an alias may share *node*."""
        if not isinstance(node, yaml.ScalarNode) or node.tag == _STR_TAG:
            return node
        text = str(node.value)
        number = _int(self, node) if node.tag == _INT_TAG else None
        if number is None or number < 0:
            named = f"the key {text}" if text else "an empty key"
            raise _refused(
                f"{named} is not text; put it in quotes if it is a name", node
            )
        if text != str(number):
            raise _refused(
                f"the key {text} is a number in another form; write {number},"
                " or put it in quotes if it is a name",
                node,
            )
        return yaml.ScalarNode(_STR_TAG, text, node.start_mark, node.end_mark)


def _refused(problem: str, node: yaml.Node) -> yaml.constructor.ConstructorError:
    return yaml.constructor.ConstructorError(None, None, problem, node.start_mark)


def _bool(_: yaml.SafeLoader, node: yaml.ScalarNode) -> bool:
    return str(node.value).lower() == "true"


def _int(_: yaml.SafeLoader, node: yaml.ScalarNode) -> int:
    text = str(node.value)
    try:
        if text.startswith(("0o", "0x")):
            return int(text[2:], 8 if text[1] == "o" else 16)
        return int(text)
    except ValueError as error:
        raise _refused("cannot be read as an integer", node) from error


def _float(_: yaml.SafeLoader, node: yaml.ScalarNode) -> float:
    text = str(node.value)
    try:
        return float(
            text.replace(".", "", 1)
            if text.lstrip("+-").startswith(".") and text[-1] in "fFnN"
            else text
        )
    except ValueError as error:
        raise _refused("cannot be read as a number", node) from error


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
# The tags of YAML 1.1 alone, such as timestamp and set, are unknown ones here.
_Loader.yaml_constructors = {
    tag: yaml.SafeLoader.yaml_constructors[tag]
    for tag in (*(f"tag:yaml.org,2002:{name}" for name in ("str", "seq", "map")), None)
}
_Loader.add_constructor("tag:yaml.org,2002:bool", _bool)
_Loader.add_constructor(_INT_TAG, _int)
_Loader.add_constructor("tag:yaml.org,2002:float", _float)
_Loader.add_constructor("tag:yaml.org,2002:null", _null)


def load_yaml(text: str, file: PurePosixPath, *, text_keys: bool = False) -> Json:
    """The one non-empty document in *text*; raises DocumentError naming *file*.

    With *text_keys*, a number key is read as its text, and a key that is neither
    text nor a plain number is refused.
    """
    try:
        loader = (_TextKeyLoader if text_keys else _Loader)(text)
    except yaml.reader.ReaderError as error:
        line = text.count("\n", 0, error.position) + 1
        raise DocumentError((Problem(file, f"line {line}", error.reason),)) from error
    try:
        documents: list[object] = []
        while loader.check_data():  # pyright: ignore[reportUnknownMemberType]  # PyYAML is untyped
            documents.append(loader.get_data())  # pyright: ignore[reportUnknownMemberType]  # PyYAML is untyped
    except yaml.YAMLError as error:
        mark = cast("Any", getattr(error, "problem_mark", None))
        where = f"line {mark.line + 1}" if mark is not None else ""
        message = str(getattr(error, "problem", None) or error)
        raise DocumentError((Problem(file, where, message),)) from error
    except (RecursionError, ValueError, OverflowError) as error:
        # PyYAML lets these out: deep nesting, or an escape that names no character.
        deep = isinstance(error, RecursionError)
        message = "nested too deeply" if deep else str(error)
        where = f"line {loader.line + 1}"
        raise DocumentError((Problem(file, where, message),)) from error
    finally:
        loader.dispose()  # pyright: ignore[reportUnknownMemberType]  # PyYAML is untyped
    if len(documents) != 1:
        message = (
            "file is empty" if not documents else "file holds more than one document"
        )
        raise DocumentError((Problem(file, "", message),))
    if documents[0] is None:
        raise DocumentError((Problem(file, "", "file is empty"),))
    return cast("Json", documents[0])


class _Dumper(yaml.SafeDumper):
    pass


def _text(dumper: yaml.SafeDumper, text: str) -> yaml.ScalarNode:
    lines = text.split("\n")
    style = None
    if not all(line.isprintable() for line in lines):
        style = '"'
    elif len(lines) > 1:
        style = "|"
    return dumper.represent_scalar(_STR_TAG, text, style)


# The dumper quotes a text that the loader would take for another type.
_Dumper.yaml_implicit_resolvers = _Loader.yaml_implicit_resolvers
_Dumper.add_representer(str, _text)


type Dumped = Json | list[Dumped] | dict[str, Dumped] | dict[int, Dumped]
"""What can be dumped: JSON values, and mappings with integer keys."""


def dump_yaml(document: dict[str, Dumped], *, one_line: bool = False) -> str:
    """*document* as text that `load_yaml` reads back as the same values."""
    return yaml.dump(
        document,
        Dumper=_Dumper,
        default_flow_style=one_line,
        sort_keys=False,
        allow_unicode=True,
        width=sys.maxsize,
    )
