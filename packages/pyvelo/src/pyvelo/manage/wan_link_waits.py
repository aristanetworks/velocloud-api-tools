"""An edge's WAN links wait while a change to a port they use cannot be written.

The two are saved in different modules: written alone, a link would sit on a port that
does not have the settings the files give it.
"""

from collections.abc import Mapping
from dataclasses import replace
from typing import Final

from pyvelo.manage.flatten import FieldPath, Flat, flatten, render_path, under
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge import Edge
from pyvelo.manage.model.wan_link import linked_ports
from pyvelo.manage.read import Observation, Seen
from pyvelo.manage.steps import holding, source_of

_LINKS: Final[FieldPath] = ("wan_links",)
_PORTS: Final[FieldPath] = ("overrides", "interfaces")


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
        held = holding(key.kind, reading.held, source_of(key.kind, _PORTS[:1]))
        port = _changed_port(edge, previous.get(key))
        if held is not None and port is not None:
            reason = (
                f"port {port} of a link has a change that waits on"
                f" {render_path(held) or 'the edge'}: {reading.held[held]}"
            )
            found[key] = replace(reading, held={**reading.held, _LINKS: reason})
    return found


def _changed_port(edge: Edge, previous: Flat | None) -> str | None:
    """The first port the links of *edge* use whose settings are not as last applied."""
    now, was = flatten(edge).leaves, {} if previous is None else previous.leaves
    for port in sorted(linked_ports(edge.wan_links or {})):
        at = ((*_PORTS, port),)
        if under(now, at) != under(was, at):
            return port
    return None
