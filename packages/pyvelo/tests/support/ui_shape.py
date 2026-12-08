"""A check of test data against the keys UI-made configurations hold."""

import functools
import json
from collections.abc import Collection, Iterable, Iterator, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, NamedTuple

type Layer = Literal["profile", "edge"]
type Release = Literal["6.4", "7.0.1.1"]

_KEYS_FILE = Path(__file__).parents[1] / "fixtures" / "ui" / "keys.json"


class Rule(NamedTuple):
    """The keys a place always holds and never holds."""

    always: frozenset[str]
    never: frozenset[str]


def _version(release: str) -> tuple[int, ...]:
    return tuple(int(part) for part in release.split("."))


@functools.cache
def captured_keys() -> dict[str, Any]:
    return json.loads(_KEYS_FILE.read_text())


def _merge(
    table: dict[tuple[Layer, str, str], Rule], layers: Mapping[Layer, Any]
) -> None:
    for layer, modules in layers.items():
        for module, paths in modules.items():
            for path, leaf in paths.items():
                key = (layer, module, path)
                old = table.get(key, Rule(frozenset(), frozenset()))
                table[key] = Rule(
                    old.always | frozenset(leaf["always"]),
                    old.never | frozenset(leaf.get("never", ())),
                )


@functools.cache
def key_table(
    release: Release | None = None,
) -> Mapping[tuple[Layer, str, str], Rule]:
    """The common rules, plus the ``since`` rules of every release up to *release*."""
    keys = captured_keys()
    table: dict[tuple[Layer, str, str], Rule] = {}
    _merge(table, keys["common"])
    if release is not None:
        for since in sorted(keys["since"], key=_version):
            if _version(since) <= _version(release):
                _merge(table, keys["since"][since])
    return MappingProxyType(table)


def path_steps(path: str) -> list[str]:
    return path.split(".") if path else []


def path_places(data: Any, steps: list[str], place: str) -> Iterator[tuple[str, Any]]:
    if not steps:
        yield place, data
        return
    if not isinstance(data, Mapping):
        return
    step, rest = steps[0], steps[1:]
    prefix = f"{place}." if place else ""
    if step.endswith("[]"):
        name = step.removesuffix("[]")
        items = data.get(name)
        if isinstance(items, list):
            for index, item in enumerate(items):
                yield from path_places(item, rest, f"{prefix}{name}[{index}]")
    elif step in data:
        yield from path_places(data[step], rest, f"{prefix}{step}")


def _node_gaps(node: Mapping[str, Any], rule: Rule) -> Iterator[str]:
    for key in sorted(rule.always):
        if key not in node:
            yield f"missing {key}"
        elif node[key] is None:
            yield f"null {key}"
    for key in sorted(rule.never & node.keys()):
        yield f"holds {key}"


def shape_gaps(
    layer: Layer,
    module: str,
    data: Any,
    *,
    at: str = "",
    release: Release | None = None,
) -> list[str]:
    """The places in *data*, found at *at*, that break the key rules of *module*."""
    at_steps = path_steps(at)
    gaps: list[str] = []
    for (rule_layer, rule_module, path), rule in sorted(key_table(release).items()):
        steps = path_steps(path)
        if (rule_layer, rule_module) != (layer, module) or steps[
            : len(at_steps)
        ] != at_steps:
            continue
        for place, node in path_places(data, steps[len(at_steps) :], ""):
            if isinstance(node, Mapping):
                where = f"{layer} {module} {place}" if place else f"{layer} {module}"
                gaps.extend(f"{where}: {gap}" for gap in _node_gaps(node, rule))
    return gaps


def row_gaps(
    rows: Iterable[Mapping[str, Any]],
    edge_configurations: Collection[int],
    *,
    release: Release | None = None,
) -> list[str]:
    """The shape gaps of module *rows*; edge rows are those of *edge_configurations*."""
    gaps: list[str] = []
    for row in rows:
        configuration = row["configurationId"]
        layer: Layer = "edge" if configuration in edge_configurations else "profile"
        gaps.extend(
            f"configuration {configuration}: {gap}"
            for gap in shape_gaps(layer, row["name"], row["data"], release=release)
        )
    return gaps
