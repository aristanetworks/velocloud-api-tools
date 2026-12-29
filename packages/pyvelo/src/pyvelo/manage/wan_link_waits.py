"""An edge's WAN links wait while a change to a port they use cannot be written.

The two are saved in different modules: written alone, a link would sit on a port that
does not have the settings the files give it.
"""

from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import Final

from pyvelo.manage.flatten import FieldPath, Flat, flatten, render_path, under
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.model.edge_overrides import PORTS_STATED
from pyvelo.manage.model.wan_link import linked_ports
from pyvelo.manage.read import Observation, Seen
from pyvelo.manage.steps import holding_field

_LINKS: Final[FieldPath] = ("wan_links",)


def with_waiting_links(
    seen: Seen, desired: Documents, previous: Mapping[ResourceKey, Flat]
) -> dict[ResourceKey, Observation]:
    """*seen* with the links held of each edge that has such a change held."""
    found = dict(seen)
    for name, edge in desired.edges.items():
        key = ResourceKey("Edge", name)
        reading = seen.get(key)
        if reading is None or not edge.wan_links or _LINKS in reading.held:
            continue
        for at in _changed_ports(edge, previous.get(key)):
            held = holding_field(key.kind, at, reading.held)
            held = at if held is None and at in reading.held else held
            if held is None:
                continue
            reason = (
                f"port {at[-1]} of a link has a change that waits on"
                f" {render_path(held) or 'the edge'}: {reading.held[held]}"
            )
            found[key] = replace(reading, held={**reading.held, _LINKS: reason})
            break
    return found


def _changed_ports(edge: Edge, previous: Flat | None) -> Iterator[FieldPath]:
    """Where each port the links of *edge* use has settings not as last applied."""
    now, was = flatten(edge).leaves, {} if previous is None else previous.leaves
    for port in sorted(linked_ports(edge.wan_links or {})):
        for path in PORTS_STATED:
            at = (*path, port)
            if under(now, (at,)) != under(was, (at,)):
                yield at
