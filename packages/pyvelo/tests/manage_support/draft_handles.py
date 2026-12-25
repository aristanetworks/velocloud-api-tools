"""Writes `pyvelo/manage/draft/handles.py` from the engine's models.

Run this file after a change to a model that a draft edits; a test fails until then.
"""

import subprocess
import sys
import textwrap
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from decimal import Decimal
from inspect import cleandoc
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Final, Literal, get_args, get_origin

import pyvelo.manage.draft
from pydantic import BaseModel
from pydantic.fields import FieldInfo
from pyvelo.core.fields import is_union
from pyvelo.manage.draft.fields import only_choices
from pyvelo.manage.draft.loading import opener_of
from pyvelo.manage.flatten import is_model, item_type, shape_of, unwrap
from pyvelo.manage.model import RESOURCES, kind_noun
from pyvelo.manage.model.edge import EdgeSegment
from pyvelo.manage.model.profile import LIFTED, Segment
from pyvelo.manage.ownership import Granular, KeyedMap, ObjectGroupKind, Ordered

TARGET: Final = Path(pyvelo.manage.draft.__path__[0], "handles.py")

_SEGMENTS: Final[Mapping[str, tuple[type[BaseModel], tuple[str, ...]]]] = {
    "Profile": (
        Segment,
        ("vpn", "cloud_security", "firewall", "business_policy", "default_rules"),
    ),
    "Edge": (EdgeSegment, ("bgp",)),
}
"""Each object a draft edits: its segment's model, and the settings offered so far."""
_GROUPS: Final[tuple[ObjectGroupKind, ...]] = get_args(ObjectGroupKind.__value__)
_NOT_EDITED: Final = frozenset({"version", "renamed_from"})
"""What a file states of a group and a draft does not offer."""
_ALSO_FROM: Final[tuple[tuple[object, str], ...]] = (
    (IPv4Address, "str"),
    (IPv4Network, "str"),
    (Decimal, "float | str"),
)
"""What a setting takes besides the type it reads as."""
_PLACES: Final[Mapping[str, tuple[str, str]]] = {
    "first": ("", "above all others"),
    "last": ("", "below all others"),
    "before": ("other: str, ", "just above *other*"),
    "after": ("other: str, ", "just below *other*"),
}
_ENTRY_METHODS: Final[Mapping[str, str]] = {
    "add": "Add entries; one that is already there is left as it is.",
    "remove": "Remove entries; one that is not there is refused.",
}
_HEAD: Final = '''\
"""The handles of a draft: one class per model, with one property per setting.

Written from the engine's models by `tests/manage_support/draft_handles.py`; a change
made here is lost. An editor offers the choices of a setting only when it is a
property that states them, so each is spelled out.
"""

# ruff: noqa: PLR0913 (an item's settings are the arguments that add it)
# ruff: noqa: D205 (a setting's description can take two lines)
# A setting takes more than it reads as, such as text for a prefix.
# pyright: reportPropertyTypeMismatch=false

'''


@dataclass(frozen=True)
class _Setting:
    name: str
    path: tuple[str, ...]
    info: FieldInfo

    @property
    def text(self) -> str:
        """The description: a file leaves out what a caller sets to None."""
        assert self.info.description is not None, self.name
        core, shape = shape_of(self.info.annotation, self.info.metadata)
        optional_map = isinstance(shape, KeyedMap) and self.info.default is None
        if is_model(core) or optional_map:
            return f"{self.info.description.partition(';')[0].rstrip('.')}."
        text = self.info.description.removesuffix("; absent: none.")
        text = text.removesuffix(".").replace("absent", "None") + "."
        return text[0].upper() + text[1:]

    @property
    def arguments(self) -> str:
        """The path, as the arguments of a call."""
        return ", ".join(f'"{part}"' for part in self.path)


def _settings(model: type[BaseModel]) -> Iterator[_Setting]:
    lifted = LIFTED.get(model, ())
    for name, info in model.model_fields.items():
        if name in only_choices(model):
            continue
        if name not in lifted:
            yield _Setting(name, (name,), info)
        elif is_model(core := unwrap(info.annotation)[0]):
            for inner in _settings(core):
                yield _Setting(inner.name, (name, *inner.path), inner.info)


def _docstring(text: str, indent: str) -> str:
    lines = [
        wrapped
        for line in text.split("\n")
        for wrapped in (
            textwrap.wrap(line, 88 - len(indent) - 6, subsequent_indent="    ") or [""]
        )
    ]
    first, *rest = lines
    if not rest:
        return f'{indent}"""{first}"""'
    body = "\n".join(f"{indent}{line}".rstrip() for line in rest)
    return f'{indent}"""{first}\n{body}\n{indent}"""'


class _Writer:
    def __init__(self) -> None:
        self.classes: dict[str, str] = {}
        self.models: set[type[BaseModel]] = set()

    def read_type(self, annotation: object) -> str:
        """What reading a value annotated *annotation* gives."""
        core, _ = unwrap(annotation)
        if core is type(None):
            return "None"
        if get_origin(core) is Literal:
            return f"Literal[{', '.join(f'"{c}"' for c in get_args(core))}]"
        if get_origin(core) is tuple:
            return f"tuple[{self.read_type(item_type(core))}, ...]"
        if is_union(core):
            return " | ".join(self.read_type(member) for member in get_args(core))
        assert isinstance(core, type), f"no text for {core}"
        if is_model(core):
            self.models.add(core)
        return core.__name__

    def write_type(self, annotation: object) -> str:
        """What a value annotated *annotation* may be set to."""
        core, _ = unwrap(annotation)
        for known, also in _ALSO_FROM:
            if core is known:
                return f"{self.read_type(core)} | {also}"
        if get_origin(core) is tuple:
            held = item_type(core)
            item, inner = self.write_type(held), unwrap(held)[0]
            members = get_args(inner) if is_union(inner) else (inner,)
            also = [text for known, text in _ALSO_FROM if known in members]
            alone = [self.read_type(held), *map(self.read_type, members), *also]
            lists = " | ".join(f"list[{one}]" for one in dict.fromkeys([item, *alone]))
            return f"tuple[{item}, ...] | {lists}"
        if is_union(core):
            return " | ".join(self.write_type(member) for member in get_args(core))
        if is_model(core):
            return f"{self.read_type(core)} | {self._mapping(core)}"
        return self.read_type(core)

    def _optional(self, setting: _Setting, text: str) -> str:
        return f"{text} | None" if setting.info.default is None else text

    def _mapping(self, model: type[BaseModel]) -> str:
        name = f"{model.__name__}Settings"
        if name not in self.classes:
            lines = [f"class {name}(TypedDict):", f'    """{_first(model)}"""', ""]
            for setting in _settings(model):
                written = self._optional(
                    setting, self.write_type(setting.info.annotation)
                )
                required = setting.info.is_required()
                kind = written if required else f"NotRequired[{written}]"
                lines += [
                    f"    {setting.name}: {kind}",
                    _docstring(setting.text, "    "),
                ]
            self.classes[name] = "\n".join(lines)
        return name

    def section(self, model: type[BaseModel], base: str = "Handle") -> str:
        """The handle class of *model*."""
        name = f"{model.__name__}Handle"
        if name not in self.classes:
            self._class(name, base, _first(model), self._properties(model))
        return name

    def _class(self, name: str, base: str, text: str, body: str) -> None:
        self.classes[name] = (
            f'class {name}({base}):\n    """{text}"""\n\n'
            f"    __slots__: tuple[str, ...] = ()\n\n{body}"
        )

    def _properties(self, model: type[BaseModel]) -> str:
        return "\n\n".join(self._property(setting) for setting in _settings(model))

    def group(self, model: type[BaseModel]) -> None:
        """The handle class of *model*, an object group."""
        name, *entries = _group_settings(model)
        assert name.name == "name"
        shown = [self._property(name, edited=False), *map(self._property, entries)]
        arguments = ", ".join(map(self._argument, entries))
        explained = "\n".join(f"{s.name}: {s.text}" for s in entries)
        for method, text in _ENTRY_METHODS.items():
            shown.append(
                f"    def {method}(self, *, {arguments}) -> None:\n"
                f"{_docstring(f'{text}\n\n{explained}', '        ')}\n"
                f"        {method}_entries(self, {{{_values(entries)}}})"
            )
        self._class(
            f"{model.__name__}Handle", "GroupHandle", _first(model), "\n\n".join(shown)
        )

    def new_groups(self) -> None:
        """The methods of a draft that add each kind of object group."""
        shown: list[str] = []
        for kind in _GROUPS:
            entries = _group_settings(RESOURCES[kind])[1:]
            noun = kind_noun(kind)
            article = "an" if noun[0] in "aeiou" else "a"
            text = f"Add {article} {noun} named *name*; `apply` creates it."
            explained = "\n".join(f"{s.name}: {s.text}" for s in entries)
            shown.append(
                f"    def new_{opener_of(kind)}(self, name: str, *,"
                f" {', '.join(map(self._argument, entries))})"
                f" -> {kind}Handle:\n"
                f"{_docstring(f'{text}\n\n{explained}', '        ')}\n"
                f'        key = ResourceKey("{kind}", name)\n'
                f"        return {kind}Handle("
                f"self._add_group(key, {{{_values(entries)}}}),"
                " self._group_actions(key))"
            )
        text = "What adds object groups to a draft."
        body = "\n\n".join(shown)
        self.classes["NewGroups"] = (
            f'class NewGroups(AddsGroups, ABC):\n    """{text}"""\n\n{body}'
        )

    def _property(self, setting: _Setting, *, edited: bool = True) -> str:
        view = self._view(setting)
        kind = view or self._optional(setting, self.read_type(setting.info.annotation))
        head = (
            f"    @property\n    def {setting.name}(self) -> {kind}:\n"
            f"{_docstring(setting.text, '        ')}\n"
        )
        if view:
            return f"{head}        return {view}(node_under(self, {setting.arguments}))"
        reads = f"{head}        return read(self, {setting.arguments})"
        if not edited:
            return reads
        written = self._optional(setting, self.write_type(setting.info.annotation))
        return (
            f"{reads}\n\n"
            f"    @{setting.name}.setter\n"
            f"    def {setting.name}(self, value: {written}) -> None:\n"
            f"        write(self, value, {setting.arguments})"
        )

    def _view(self, setting: _Setting) -> str | None:
        """The handle class of a setting that holds settings of its own, if it does."""
        info = setting.info
        core, shape = shape_of(info.annotation, info.metadata)
        if is_model(core):
            base = "SwitchedHandle" if info.default is None else "Handle"
            return self.section(core, base)
        if isinstance(shape, Ordered) and is_model(item := item_type(core)):
            return self._rules(item)
        if isinstance(shape, KeyedMap):
            return self._map(setting.name, core)
        return None

    def _rules(self, item: type[BaseModel]) -> str:
        view, name = self.section(item, "RuleHandle"), f"{item.__name__}sHandle"
        noun = _noun(item)
        adds = [
            self._add(
                f"add_{place}",
                view,
                item,
                before=f"{other}name: str",
                text=f"Add the {noun} *name* {where}.",
                call=f'name, {{}}, "{place}"{", other" if other else ""}',
            )
            for place, (other, where) in _PLACES.items()
        ]
        self._items(name, f"RulesHandle[{view}]", view, adds, f"Each {noun}, in order.")
        return name

    def _map(self, field: str, core: object) -> str:
        key = self.write_type(get_args(core)[0])
        item, _ = unwrap(item_type(core))
        name = f"{field.title().replace('_', '')}Handle"
        if get_origin(unwrap(get_args(core)[0])[0]) is Literal:
            assert is_model(item)
            view = self.section(item)
            text = f"The {field.replace('_', ' ')}, by name; none is added or removed."
            self._items(name, f"FixedHandle[{view}, {key}]", view, [], text)
            return name
        named = "address" if get_args(core)[0] is IPv4Address else "name"
        if is_model(item):
            view = self.section(item)
            add = self._add(
                "add",
                view,
                item,
                before=f"{named}: {key}",
                text=f"Add the {_noun(item)} *{named}*.",
                call=f"{named}, {{}}",
            )
        else:
            view = self._list(item)
            add = (
                f"    def add(self, name: {key}) -> {view}:\n"
                '        """Add an empty one named *name*."""\n'
                f"        return {view}(add(self, name, {{}}))"
            )
        base = f"MapHandle[{view}, {key}]"
        self._items(name, base, view, [add], f"The {field}, by {named}.")
        return name

    def _list(self, core: object) -> str:
        item = item_type(core)
        assert is_model(item)
        view, name = self.section(item), f"{item.__name__}sHandle"
        noun = _noun(item)
        adds = [
            self._add(
                f"add_{place}",
                view,
                item,
                before="",
                text=f"Add a {noun} {_PLACES[place][1]}.",
                call=f'None, {{}}, "{place}"',
            )
            for place in ("first", "last")
        ]
        self._items(name, f"ListHandle[{view}]", view, adds, f"Each {noun}, in order.")
        return name

    def _items(
        self, name: str, base: str, view: str, adds: list[str], text: str
    ) -> None:
        start = (
            "    def __init__(self, node: Node, /) -> None:\n"
            '        """View *node*."""\n'
            f"        super().__init__(node, {view})"
        )
        self._class(name, base, text, "\n\n".join([start, *adds]))

    def _add(  # noqa: PLR0913 (what tells one way of adding from another)
        self,
        method: str,
        view: str,
        item: type[BaseModel],
        *,
        before: str,
        text: str,
        call: str,
    ) -> str:
        given = [s for s in _settings(item) if s.name != "name"]
        arguments = ", ".join(self._argument(setting) for setting in given)
        explained = "\n".join(f"{s.name}: {s.text}" for s in given)
        values = _values(given)
        named = f"{before}, " if before else ""
        return (
            f"    def {method}(self, {named}*, {arguments}) -> {view}:\n"
            f"{_docstring(f'{text}\n\n{explained}', '        ')}\n"
            f"        return {view}(add(self, {call.replace('{}', f'{{{values}}}')}))"
        )

    def _argument(self, setting: _Setting) -> str:
        core, shape = shape_of(setting.info.annotation, setting.info.metadata)
        if is_model(core) and isinstance(shape, Granular):
            return f"{setting.name}: {self._mapping(core)} | None = None"
        written = self._optional(setting, self.write_type(setting.info.annotation))
        if setting.info.is_required():
            return f"{setting.name}: {written}"
        default = setting.info.default
        return f"{setting.name}: {written} = {default!r}"

    def top(self, kind: str, segment: type[BaseModel], fields: tuple[str, ...]) -> None:
        """The handles of a segment and of the object that has it."""
        shown = [s for s in _settings(segment) if s.name in fields]
        segment_name = f"{segment.__name__}Handle"
        properties = "\n\n".join(map(self._property, shown))
        self._class(segment_name, "Handle", _first(segment), properties)
        shortcuts = [
            f"    @property\n    def {s.name}(self) -> {self._view(s)}:\n"
            f"{_docstring(s.text, '        ')}\n"
            f"        return {segment_name}(segment_of(self)).{s.name}"
            for s in shown
        ]
        named = (
            f"    def segment(self, name: str) -> {segment_name}:\n"
            '        """The settings of the segment *name*; those above are the'
            ' Global Segment\'s."""\n'
            f"        return {segment_name}(segment_of(self, name))"
        )
        text = f"The settings of one {kind.lower()} that a draft can edit."
        self._class(f"{kind}Handle", "Handle", text, "\n\n".join([*shortcuts, named]))


def _group_settings(model: type[BaseModel]) -> list[_Setting]:
    return [s for s in _settings(model) if s.name not in _NOT_EDITED]


def _values(settings: list[_Setting]) -> str:
    """The settings an item is added with, as a mapping nested as its model is."""
    nested: dict[str, list[str]] = {}
    plain: list[str] = []
    for setting in settings:
        pair = f'"{setting.path[-1]}": {setting.name}'
        match setting.path:
            case (_,):
                plain.append(pair)
            case (section, _):
                nested.setdefault(section, []).append(pair)
            case _:
                raise ValueError(f"{setting.name} lies too deep: {setting.path}")
    sections = [f'"{name}": {{{", ".join(p)}}}' for name, p in nested.items()]
    return ", ".join([*sections, *plain])


def _first(model: type[BaseModel]) -> str:
    return cleandoc(model.__doc__ or "").split("\n")[0]


def _noun(model: type[BaseModel]) -> str:
    text = _first(model).split(";")[0].rstrip(".")
    return (
        text.removeprefix("A ")
        .removeprefix("One ")
        .removesuffix(" of a BGP route filter")
    )


def source() -> str:
    """The text of the handles module."""
    writer = _Writer()
    for kind, (segment, fields) in _SEGMENTS.items():
        writer.top(kind, segment, fields)
    for kind in _GROUPS:
        writer.group(RESOURCES[kind])
    writer.new_groups()
    imports = [
        "from abc import ABC",
        "from decimal import Decimal",
        "from ipaddress import IPv4Address, IPv4Network",
        "from typing import Literal, NotRequired, TypedDict",
        "from pyvelo.manage.draft.handle import AddsGroups, FixedHandle",
        "from pyvelo.manage.draft.handle import GroupHandle",
        "from pyvelo.manage.draft.handle import Handle, ListHandle",
        "from pyvelo.manage.draft.handle import MapHandle",
        "from pyvelo.manage.draft.handle import RuleHandle, RulesHandle",
        "from pyvelo.manage.draft.handle import SwitchedHandle, add",
        "from pyvelo.manage.draft.handle import add_entries, remove_entries",
        "from pyvelo.manage.draft.handle import node_under, read, segment_of, write",
        "from pyvelo.manage.draft.nodes import Node",
        "from pyvelo.manage.model.common import ResourceKey",
        *(f"from {m.__module__} import {m.__name__}" for m in writer.models),
    ]
    text = _HEAD + "\n".join(imports) + "\n\n" + "\n\n\n".join(writer.classes.values())
    return _ruff("format", _ruff("check", text, "--select", "I", "--fix-only"))


def _ruff(command: str, text: str, *options: str) -> str:
    ruff = Path(sys.executable).with_name("ruff")
    name = ("--stdin-filename", str(TARGET))
    return subprocess.run(  # noqa: S603 (ruff, from this environment)
        [ruff, command, *options, *name, "-"],
        input=text,
        capture_output=True,
        check=True,
        text=True,
    ).stdout


if __name__ == "__main__":
    _ = TARGET.write_text(source(), encoding="utf-8")
