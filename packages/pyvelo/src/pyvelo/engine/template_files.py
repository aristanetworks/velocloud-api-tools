import functools
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Final, Literal, cast

from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Scope

PACKAGE: Final = "pyvelo.client.models.configuration"


@dataclass(frozen=True, slots=True)
class Declared:
    module: str
    layer: Literal["edge", "profile", "both"]
    place: str
    file: str


TABLE: Final[tuple[Declared, ...]] = (
    Declared(
        "QOS", "both", "segments[*].rules", "qos/templates/business_policy_rule.json"
    ),
    Declared(
        "firewall",
        "both",
        "segments[*].outbound",
        "firewall/templates/outbound_rule.json",
    ),
    Declared(
        "deviceSettings",
        "both",
        "segments[*].bgp.neighbors",
        "device_settings/templates/bgp_neighbor.json",
    ),
    Declared(
        "deviceSettings",
        "both",
        "segments[*].bgp.v6Detail.neighbors",
        "device_settings/templates/bgp_v6_neighbor.json",
    ),
    Declared("WAN", "edge", "links", "wan/templates/link.json"),
)


type Steps = tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FamilyChange:
    drop: Mapping[str, tuple[Steps, ...]]
    reset: Mapping[str, tuple[tuple[Steps, Json], ...]]


@dataclass(frozen=True, slots=True)
class Fixed:
    """Keys a family holds only at its family-change reset value."""

    at: Mapping[str, tuple[Steps, ...]]
    why: str
    instead: str


@dataclass(frozen=True, slots=True)
class Template:
    rule: dict[str, Json]
    switch: tuple[str, ...]
    drops: Mapping[str, tuple[tuple[str, ...], ...]]
    family_change: FamilyChange | None = None
    sets: Mapping[str, tuple[tuple[Steps, Json], ...]] = field(
        default_factory=dict[str, tuple[tuple[Steps, Json], ...]]
    )
    fixed: tuple[Fixed, ...] = ()


def _steps(text: str) -> tuple[str, ...]:
    return tuple(text.split("."))


@functools.cache
def loaded(file: str) -> Template:
    text = files(PACKAGE).joinpath(file).read_text(encoding="utf-8")
    data = cast("dict[str, Json]", json.loads(text))
    variants = cast("dict[str, Json] | None", data.get("variants"))
    drop = {} if variants is None else cast("dict[str, list[str]]", variants["drop"])
    puts = (
        {}
        if variants is None
        else cast("dict[str, dict[str, Json]]", variants.get("set", {}))
    )
    change = cast("dict[str, dict[str, Json]] | None", data.get("family_change"))
    family_change = None if change is None else _family_change(change)
    fixed = tuple(map(_fixed, cast("list[dict[str, Json]]", data.get("fixed", []))))
    refuse_unreset(file, family_change, fixed)
    return Template(
        cast("dict[str, Json]", data["template"]),
        () if variants is None else _steps(cast("str", variants["at"])),
        {value: tuple(_steps(path) for path in paths) for value, paths in drop.items()},
        family_change,
        {
            value: tuple((_steps(path), put) for path, put in values.items())
            for value, values in puts.items()
        },
        fixed,
    )


def refuse_unreset(
    file: str, change: FamilyChange | None, fixed: tuple[Fixed, ...]
) -> None:
    """Refuse a fixed key its family change gives no reset value."""
    for entry in fixed:
        for family, keys in entry.at.items():
            reset = {} if change is None else dict(change.reset.get(family, ()))
            unreset = [".".join(steps) for steps in keys if steps not in reset]
            if unreset:
                msg = f"{file}: fixed {family} keys without a reset value: {unreset}"
                raise ValueError(msg)


def _fixed(data: dict[str, Json]) -> Fixed:
    at = cast("dict[str, list[str]]", data["at"])
    return Fixed(
        {family: tuple(_steps(path) for path in paths) for family, paths in at.items()},
        cast("str", data["why"]),
        cast("str", data["instead"]),
    )


def _family_change(data: dict[str, dict[str, Json]]) -> FamilyChange:
    drop = cast("dict[str, list[str]]", data.get("drop", {}))
    reset = cast("dict[str, dict[str, Json]]", data.get("reset", {}))
    return FamilyChange(
        {
            family: tuple(_steps(path) for path in paths)
            for family, paths in drop.items()
        },
        {
            family: tuple((_steps(path), value) for path, value in puts.items())
            for family, puts in reset.items()
        },
    )


def written(change: FamilyChange) -> tuple[Steps, ...]:
    """The keys a family change drops or resets."""
    drops = (k for keys in change.drop.values() for k in keys)
    resets = (k for puts in change.reset.values() for k, _ in puts)
    return tuple(dict.fromkeys((*drops, *resets)))


type _Shape = tuple[str | None, ...]


def _shape(place: str) -> _Shape:
    return tuple(
        part
        for name in place.split(".")
        for part in (
            (name.removesuffix("[*]"), None) if name.endswith("[*]") else (name,)
        )
    )


@functools.cache
def _family_keyed_rows(
    module: str,
) -> tuple[tuple[str, _Shape, tuple[tuple[FieldStep, ...], ...], Declared], ...]:
    return tuple(
        (
            row.layer,
            (*_shape(row.place), None),
            tuple(tuple(map(FieldStep, keys)) for keys in written(change)),
            row,
        )
        for row in TABLE
        if row.module == module
        and (change := loaded(row.file).family_change) is not None
    )


def _within(shape: _Shape, steps: tuple[Step, ...]) -> bool:
    return len(shape) == len(steps) and all(
        isinstance(step, ItemStep | AtStep) if part is None else step == FieldStep(part)
        for part, step in zip(shape, steps, strict=True)
    )


def family_keyed_rule(path: Path, scope: Scope) -> tuple[Path, Steps, Declared] | None:
    """The rule a family-keyed key is in, the key's steps there and its declaration."""
    steps = path.steps
    if scope.module is None or not steps or not isinstance(steps[-1], FieldStep):
        return None
    return next(
        (
            (Path(steps[: -len(keys)]), tuple(k.wire for k in keys), row)
            for layer, shape, keyed, row in _family_keyed_rows(scope.module)
            for keys in keyed
            if layer in {"both", scope.layer}
            and len(steps) > len(keys)
            and steps[-len(keys) :] == keys
            and _within(shape, steps[: -len(keys)])
        ),
        None,
    )


def family_rule(path: Path, scope: Scope) -> tuple[Path, Declared] | None:
    """The family-keyed rule *path* is at or below, and its declaration."""
    steps = path.steps
    if scope.module is None:
        return None
    return next(
        (
            (Path(steps[: len(shape)]), row)
            for layer, shape, _, row in _family_keyed_rows(scope.module)
            if layer in {"both", scope.layer}
            and len(steps) >= len(shape)
            and _within(shape, steps[: len(shape)])
        ),
        None,
    )


def family_keyed(path: Path, scope: Scope) -> bool:
    """Whether a family change drops or resets the key, so presence is not a default."""
    return family_keyed_rule(path, scope) is not None
