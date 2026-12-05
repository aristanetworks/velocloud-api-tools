from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from pyvelo.engine import layers
from pyvelo.engine.inventory import block_view
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Field, Node, Object

type Origin = Literal["edge", "profile", "default"]

_SCOPE = Scope("edge", "deviceSettings")


@dataclass(frozen=True)
class Effective:
    value: Json
    origins: Mapping[Path, Origin]

    def origin(self, path: Path) -> Origin:
        """The layer the value at *path* comes from; the longest prefix wins."""
        for end in range(len(path.steps), -1, -1):
            found = self.origins.get(Path(path.steps[:end]))
            if found is not None:
                return found
        return "edge"


def _descends(field: Field) -> bool:
    node = field.node
    return isinstance(node, Object) and any(
        layers.inherits_here(f, _SCOPE) for f in node.fields
    )


def _inherited(field: Field, edge: Value, profile: Value) -> tuple[Value, Origin]:
    runs = layers.runs_source(field, edge, profile, _SCOPE)
    if layers.runs_local(field, edge):
        return runs, "edge"
    return runs, "profile" if not isinstance(profile, Absent) else "default"


def _walk(
    node: Node,
    edge: dict[str, Json],
    profile: dict[str, Json],
    at: Path,
    origins: dict[Path, Origin],
) -> dict[str, Json]:
    out: dict[str, Json] = {}
    fields = node.fields if isinstance(node, Object) else ()
    seen: set[str] = set()
    for field in fields:
        mine, theirs = field.held_value(edge), field.held_value(profile)
        seen.update(k for k in (field.wire, *field.keys) if k in edge or k in profile)
        if isinstance(mine, Absent) and isinstance(theirs, Absent):
            continue
        key = field.held_key(edge) or field.held_key(profile) or field.wire
        here = at.child(FieldStep(key))
        if layers.inherits_here(field, _SCOPE):
            runs, origin = _inherited(field, mine, theirs)
            if not isinstance(runs, Absent):
                out[key] = runs
                origins[here] = origin
        elif _descends(field) and is_dict(mine):
            held = theirs if is_dict(theirs) else {}
            out[key] = _walk(field.node, mine, held, here, origins)
        else:
            out[key], origins[here] = _either(mine, theirs)
    for key in dict.fromkeys((*edge, *profile)):
        if key not in seen:
            mine, theirs = edge.get(key, ABSENT), profile.get(key, ABSENT)
            out[key], origins[at.child(FieldStep(key))] = _either(mine, theirs)
    return out


def _either(mine: Value, theirs: Value) -> tuple[Json, Origin]:
    if not isinstance(mine, Absent):
        return copy_json(mine), "edge"
    return copy_json(theirs if not isinstance(theirs, Absent) else None), "profile"


def effective(
    root: Node, edge: Json, profile: Json | None, model: str | None
) -> Effective:
    """An edge's device settings as the VCO runs them; follows 7.0.1.1."""
    origins: dict[Path, Origin] = {Path(): "edge"}
    if profile is None or not is_dict(edge):
        return Effective(copy_json(edge), origins)
    seen = block_view(profile, model)
    if not is_dict(seen):
        return Effective(copy_json(edge), origins)
    return Effective(_walk(root, edge, seen, Path(), origins), origins)
