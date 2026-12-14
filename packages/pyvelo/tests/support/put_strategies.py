from collections.abc import Callable
from typing import Final

from hypothesis import strategies as st
from put_context import Wire
from put_frames import data_of, kind_of
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.helpers import as_list, segment_name
from pyvelo.core.json import is_dict

type Values = Callable[[Wire, Desired], st.SearchStrategy[object]]

VALUES: Final[dict[tuple[str, str], Values]] = {}


def segments_in(wire: Wire, module: str) -> tuple[str, ...]:
    entries = as_list(data_of(wire, module).get("segments"))
    return tuple(segment_name(entry) for entry in entries if is_dict(entry))


def per_segment(
    wire: Wire, module: str, value: st.SearchStrategy[object]
) -> st.SearchStrategy[object]:
    return st.fixed_dictionaries(dict.fromkeys(segments_in(wire, module), value))


def values_for(field: str, wire: Wire, ctx: Desired) -> st.SearchStrategy[object]:
    kind = kind_of(wire)
    if (kind, field) not in VALUES:
        raise LookupError(f"no values for {kind} {field!r}")
    return VALUES[kind, field](wire, ctx)
