"""Profile and edge configurations made through the VCO UI, as test bases."""

import copy
import functools
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal

from ui_shape import Layer, Release

type EdgeFamily = Literal["edge6X0", "virtual", "edge7105g"]

DEFAULT_RELEASE: Final[Release] = "7.0.1.1"
BASE_RELEASES: Final[frozenset[Release]] = frozenset({"7.0.1.1"})

_ROOT: Final = Path(__file__).parents[1] / "fixtures" / "ui"


@functools.cache
def _read(release: Release, name: str) -> dict[str, Any]:
    if release not in BASE_RELEASES:
        raise ValueError(f"no UI base for release {release}")
    return json.loads((_ROOT / release / f"{name}.json").read_text())


def _is_global(entry: Mapping[str, Any]) -> bool:
    return entry["segment"]["segmentId"] == 0


def _entry_for(
    entries: Sequence[Mapping[str, Any]], descriptor: Mapping[str, Any]
) -> dict[str, Any]:
    wanted_global = descriptor["segmentId"] == 0
    for entry in entries:
        if _is_global(entry) == wanted_global:
            found = copy.deepcopy(dict(entry))
            break
    else:
        found = copy.deepcopy(dict(entries[0]))
    found["segment"] = copy.deepcopy(dict(descriptor))
    return found


def _with_segments(
    base: dict[str, Any], segments: Sequence[Mapping[str, Any]] | None
) -> dict[str, Any]:
    result = copy.deepcopy(base)
    if segments is None:
        return result
    for data in result.values():
        if isinstance(data, dict) and "segments" in data:
            data["segments"] = [_entry_for(data["segments"], d) for d in segments]
    return result


def ui_profile(
    segments: Sequence[Mapping[str, Any]] | None = None,
    *,
    release: Release = DEFAULT_RELEASE,
) -> dict[str, Any]:
    """The profile base, with a segment entry per given descriptor if any."""
    return _with_segments(_read(release, "profile"), segments)


def ui_edge(
    family: EdgeFamily = "edge6X0",
    *,
    segments: Sequence[Mapping[str, Any]] | None = None,
    release: Release = DEFAULT_RELEASE,
) -> dict[str, Any]:
    """The edge base of *family*, with a segment entry per given descriptor if any."""
    return _with_segments(_read(release, f"edge-{family}"), segments)


def ui_segment_entry(
    module: str,
    descriptor: Mapping[str, Any],
    *,
    layer: Layer = "profile",
    family: EdgeFamily = "edge6X0",
    release: Release = DEFAULT_RELEASE,
) -> dict[str, Any]:
    """The segment entry of *module* for *descriptor*, from the base of *layer*."""
    base = _read(release, "profile" if layer == "profile" else f"edge-{family}")
    return _entry_for(base[module]["segments"], descriptor)


def ui_module(  # noqa: PLR0913 - keyword-only selectors
    module: str,
    segments: Sequence[Mapping[str, Any]] | None = None,
    *,
    layer: Layer = "profile",
    family: EdgeFamily = "edge6X0",
    release: Release = DEFAULT_RELEASE,
    models: Sequence[str] | None = None,
) -> dict[str, Any]:
    """The *layer* base module with *segments* and only *models* (default *family*)."""
    base = _read(release, "profile" if layer == "profile" else f"edge-{family}")
    held = base[module]
    if "models" in held:
        keep = (family,) if models is None else tuple(models)
        kept = {k: v for k, v in held["models"].items() if k in keep}
        held = {**held, "models": kept}
    data = copy.deepcopy(held)
    if segments is not None:
        data["segments"] = copy.deepcopy(list(segments))
    return data


def ui_rule(
    module: str,
    key: str,
    name: str,
    *,
    layer: Layer = "profile",
    family: EdgeFamily = "edge6X0",
) -> dict[str, Any]:
    """A copy of the first rule in the global segment's *key* list, named *name*."""
    base = _read(DEFAULT_RELEASE, "profile" if layer == "profile" else f"edge-{family}")
    (entry,) = [e for e in base[module]["segments"] if _is_global(e)]
    rule = copy.deepcopy(entry[key][0])
    rule["name"] = name
    return rule


def ui_new_rule(
    module: str,
    key: str,
    name: str,
    *,
    layer: Layer = "profile",
    family: EdgeFamily = "edge6X0",
) -> dict[str, Any]:
    """``ui_rule`` without its ``ruleLogicalId``, as a document adds it."""
    rule = ui_rule(module, key, name, layer=layer, family=family)
    del rule["ruleLogicalId"]
    return rule


def ui_wan_link(family: EdgeFamily = "edge6X0") -> dict[str, Any]:
    """A copy of the WAN link in the edge base of *family*."""
    (link,) = _read(DEFAULT_RELEASE, f"edge-{family}")["WAN"]["links"]
    return copy.deepcopy(link)


def ui_routed(name: str, *, family: EdgeFamily = "edge6X0") -> dict[str, Any]:
    """A copy of the routed interface row named *name* in the edge base of *family*."""
    base = _read(DEFAULT_RELEASE, f"edge-{family}")
    for row in base["deviceSettings"]["routedInterfaces"]:
        if row["name"] == name:
            return copy.deepcopy(row)
    raise KeyError(f"no routed interface {name} in the {family} base")
