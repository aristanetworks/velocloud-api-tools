import copy
import functools
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal

type EdgeFamily = Literal["edge6X0", "virtual", "edge7105g"]

PROFILE_FILE: Final = (
    Path(__file__).parents[1] / "fixtures" / "ui" / "7.0.1.1" / "profile.json"
)


@functools.cache
def _profile() -> dict[str, Any]:
    return json.loads(PROFILE_FILE.read_text())


def ui_profile_modules() -> dict[str, Any]:
    return copy.deepcopy(_profile())


def _entry_for(
    entries: Sequence[Mapping[str, Any]], descriptor: Mapping[str, Any]
) -> dict[str, Any]:
    wanted_global = descriptor["segmentId"] == 0
    for entry in entries:
        if (entry["segment"]["segmentId"] == 0) == wanted_global:
            found = copy.deepcopy(dict(entry))
            break
    else:
        found = copy.deepcopy(dict(entries[0]))
    found["segment"] = copy.deepcopy(dict(descriptor))
    return found


def ui_segment_entry(module: str, descriptor: Mapping[str, Any]) -> dict[str, Any]:
    return _entry_for(_profile()[module]["segments"], descriptor)


def ui_module(
    module: str,
    segments: Sequence[Mapping[str, Any]] | None = None,
    *,
    family: EdgeFamily = "edge6X0",
    models: Sequence[str] | None = None,
) -> dict[str, Any]:
    held = _profile()[module]
    if "models" in held:
        keep = (family,) if models is None else tuple(models)
        held = {
            **held,
            "models": {k: v for k, v in held["models"].items() if k in keep},
        }
    data = copy.deepcopy(held)
    if segments is not None:
        data["segments"] = copy.deepcopy(list(segments))
    return data
