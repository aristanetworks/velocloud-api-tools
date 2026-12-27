"""No text written in the source names a field by the key the VCO writes it under.

This reads every string literal that reads as prose, in every module of the
source (the models and the schemas too), and finds a wire key, or the VCO's
name of a module.

What it reads: each string literal and each f-string that holds a space, with
every formatted value of an f-string taken out; a literal inside a formatted
value is a text of its own. Literals the parser joins (``"a " "b"``) are one
text.

What it does not read: a docstring; a literal with no space, which is data (a
ref name, a key used to read raw JSON, a method name); a type given to
``cast`` as text.

What it cannot see: a name a message takes from a variable or a call at run
time (the alias of a field, a key of a dump), and a message built from words
with no space in them.
"""

import ast
import pathlib
import re
from collections.abc import Iterator
from typing import Final

import pyvelo
from pyvelo.client.enums.configuration import (
    ConfigurationModuleName,
    python_module_name,
)
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.core import Profile, wire_name
from pyvelo.core.base import VcoModelBase, field_models

SOURCE: Final = pathlib.Path(pyvelo.__file__).parent
ALLOWED: Final[dict[tuple[str, str], str]] = {
    (
        "client/schemas/monitoring.py",
        "WAN link internal identifier",
    ): "WAN is the word here, not the module",
    (
        "frames/display_names.py",
        "WAN link ",
    ): "a column header; WAN is the word here, not the module",
    (
        "client/exceptions.py",
        "configuration/updateConfigurationModule with",
    ): "the parameters of a request to the VCO, which is sent its own keys",
    (
        "client/websocket.py",
        "logicalId=%s",
    ): "a log line of the remote diagnostics protocol, in the protocol's words",
    (
        "core/effective.py",
        "Annotated[list[Seg[L]]",
    ): "a line of Python for the author of a model: `list[` is a type there",
}
"""A file and a piece of one text of it that may hold a name of the VCO's, and why."""


def reachable(*roots: type[VcoModelBase]) -> Iterator[type[VcoModelBase]]:
    """Each model class the data classes *roots* reach, once."""
    seen: set[type[VcoModelBase]] = set()
    todo = list(roots)
    while todo:
        cls = todo.pop()
        if cls in seen:
            continue
        seen.add(cls)
        yield cls
        for field_info in cls.model_fields.values():
            todo.extend(field_models(field_info))


PROSE = frozenset({"QoS", "list", "type", "id"})
"""Keys that are also words a sentence of a message holds.

``QoS`` is the Orchestrator's word for the business policy ("the Edges'
QoS"), and a rule's action writes its ``qos`` field under it; ``list``,
``type`` and ``id`` are English. Each is still found where a path or a patch
writes it: only as a word of a sentence is it let be.
"""


def wire_keys() -> frozenset[str]:
    """The keys the VCO writes the fields of the three modules under.

    Every key of a field of a class the data of the device settings, QoS and
    firewall reaches that is not the field's attribute name. Left out is a
    key that is the attribute name of another field (``name``), which a path
    is right to hold.
    """
    keys: set[str] = set()
    attributes: set[str] = set()
    for cls in reachable(DeviceSettingsData, QosData[Profile], FirewallData[Profile]):
        for name in cls.model_fields:
            attributes.add(name)
            if wire_name(cls, name) != name:
                keys.add(wire_name(cls, name))
    return frozenset(keys - attributes)


VCO_MODULE_NAMES = frozenset(
    name.value
    for name in ConfigurationModuleName
    if python_module_name(name.value) != name.value
)
"""The VCO's name of each module that has another python name (``QOS``)."""
REF_NAMES = (
    "deviceSettings:backHaulEdge",
    "deviceSettings:css:provider",
    "deviceSettings:dns:primaryProvider",
    "deviceSettings:vnfs:edge",
)
"""The ref names the fixtures' texts hold: data, which is never renamed."""
REF_KEY = re.compile(
    r"\b(?:"
    + "|".join(map(re.escape, sorted(REF_NAMES, key=len, reverse=True)))
    + r")(?![\w.\[:])"
)
"""One of ``REF_NAMES``, whole.

Not a heading (``deviceSettings: update``) and not a module before a path:
nothing of a name, a path or a longer ref name follows it.
"""

REQUEST_PARAMETERS = re.compile(
    r'\{"id": (?:\d+|<configuration ID>), "(?:with|_update)": '
    r'|\{"edgeId": <edge ID>\}'
)
"""The parameters of a request a message tells a caller to send to the VCO.

The start of the two forms the texts show (a configuration or a module by its
``id``, an edge by its ``edgeId``): the VCO is sent its own keys.
"""


def any_of(words: frozenset[str]) -> str:
    """A pattern for one of *words*, the longest that fits."""
    return "(?:" + "|".join(map(re.escape, sorted(words, key=len, reverse=True))) + ")"


def forbidden_names() -> tuple[re.Pattern[str], re.Pattern[str]]:
    """The patterns for a name of the VCO's where a text may not hold one.

    The first: a module name, and a key that is no word of a sentence
    (``PROSE``), as a whole word anywhere; and every key, those of ``PROSE``
    too, where it is written as a part of a path (after a dot, or first,
    before a dot or a bracket) or as the key of a JSON object. The second:
    every key as a path of one part, which is the first thing of a line of a
    plan or of an error, before a colon.
    """
    keys = wire_keys()
    word = any_of((keys - PROSE) | VCO_MODULE_NAMES)
    key = any_of(keys)
    written = re.compile(
        rf"(?<![A-Za-z0-9_]){word}(?![A-Za-z0-9_])"
        rf"|(?<=\.){key}(?![A-Za-z0-9_])"
        rf'|(?<![A-Za-z0-9_."]){key}(?=\.[A-Za-z_"]|\[)'
        rf'|(?<="){key}(?="\s*:)'
    )
    alone = re.compile(rf"^[ \t]*(?:[~+-] )?({key})(?=:)", re.MULTILINE)
    return written, alone


def vco_names(
    text: str, forbidden: tuple[re.Pattern[str], re.Pattern[str]]
) -> list[str]:
    """Each name of the VCO's that *text* holds outside what may hold one."""
    for allowed in (REF_KEY, REQUEST_PARAMETERS):
        text = allowed.sub("", text)
    written, alone = forbidden
    return [*written.findall(text), *alone.findall(text)]


def _is_cast(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return (isinstance(func, ast.Name) and func.id == "cast") or (
        isinstance(func, ast.Attribute) and func.attr == "cast"
    )


def literals(source: str) -> Iterator[tuple[int, str]]:
    """Each text of *source* that reads as prose, with the line it starts on.

    An f-string is its literal parts, with a NUL where a value is formatted
    in, so that a key is not joined to what stands beside the value.
    """
    tree = ast.parse(source)
    skipped: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            skipped.add(id(node.value))
        elif _is_cast(node) and isinstance(node, ast.Call) and node.args:
            skipped.add(id(node.args[0]))
        elif isinstance(node, ast.JoinedStr):
            skipped.update(id(part) for part in node.values)
    for node in ast.walk(tree):
        if id(node) in skipped:
            continue
        if isinstance(node, ast.JoinedStr):
            text = "".join(
                part.value
                if isinstance(part, ast.Constant) and isinstance(part.value, str)
                else "\x00"
                for part in node.values
            )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        else:
            continue
        if " " in text:
            yield node.lineno, text


def modules() -> list[pathlib.Path]:
    """The source modules whose literals are read.

    ``pyvelo.manage`` and ``pyvelo.wire`` are left out: they write their messages
    for the engine's files, under rules of their own.
    """
    engine = (SOURCE / "manage", SOURCE / "wire")
    return sorted(
        path
        for path in SOURCE.rglob("*.py")
        if not any(path.is_relative_to(folder) for folder in engine)
    )


def test_the_literals_read_are_the_prose_of_a_module() -> None:
    source = '''
"""A docstring names `segmentId` as it likes."""
KEY = "backHaulEdges"
ROWS = cast("list[dict[str, Any]]", KEY)
def refuse(name: str, key: str) -> None:
    """So does this one: {"logicalId": 1}."""
    raise ValueError(
        f"{name}: give the `segmentId` of the segment, "
        "as in {\\"logicalId\\": 1}, and leave "
        f"{key}Id alone"
    )
'''
    ((line, text),) = literals(source)

    assert line == 8
    assert text == (
        "\x00: give the `segmentId` of the segment, "
        'as in {"logicalId": 1}, and leave \x00Id alone'
    )
    assert vco_names(text, forbidden_names()) == ["segmentId", "logicalId"]


def test_a_literal_inside_a_formatted_value_is_read_on_its_own() -> None:
    source = """
def refuse(names: list[str]) -> None:
    raise ValueError(f"{'/'.join(names) or 'no segmentId at all'}: give one of them")
"""
    assert [text for _, text in literals(source)] == [
        "\x00: give one of them",
        "no segmentId at all",
    ]


def test_the_models_and_the_schemas_are_read() -> None:
    read = modules()
    assert SOURCE / "client" / "schemas" / "edge.py" in read
    assert (
        SOURCE / "client" / "models" / "configuration" / "profile_segments.py" in read
    )


def test_no_message_literal_holds_a_vco_module_name_or_a_wire_key() -> None:
    forbidden = forbidden_names()
    read = modules()
    assert len(read) > 100
    assert SOURCE / "core" / "merge.py" in read

    found: dict[str, list[str]] = {}
    used: set[tuple[str, str]] = set()
    for path in read:
        name = path.relative_to(SOURCE).as_posix()
        for line, text in literals(path.read_text()):
            names = vco_names(text, forbidden)
            if not names:
                continue
            allowed = {key for key in ALLOWED if key[0] == name and key[1] in text}
            used |= allowed
            if not allowed:
                found[f"{name}:{line}"] = names

    assert found == {}
    # Every exception is still needed: one that matches nothing is taken out.
    assert used == set(ALLOWED)
