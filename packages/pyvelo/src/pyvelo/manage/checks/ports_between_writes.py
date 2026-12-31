"""The ports that a run would take through a VLAN they neither had nor get.

Their clients would get an address there and keep it when the port comes back.
"""

from collections.abc import Collection, Iterator

from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.edge_overrides import PORT_OVERRIDES
from pyvelo.manage.model.vlan import vlan_label
from pyvelo.manage.port_vlans import Visit, visits
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import Seen
from pyvelo.manage.safety import ScheduleRefused
from pyvelo.manage.steps import Step, Write


def check_ports_between_writes(
    steps: Collection[Step],
    documents: Documents,
    observed: Seen,
) -> None:
    """Raise ScheduleRefused with each port that *steps* take through another VLAN."""
    if found := tuple(map(str, _problems(steps, documents, observed))):
        raise ScheduleRefused("refused", found)


def _problems(
    steps: Collection[Step],
    documents: Documents,
    observed: Seen,
) -> Iterator[Problem]:
    settings = [
        s for s in steps if isinstance(s, Write) and s.source == "deviceSettings"
    ]
    for key in dict.fromkeys(write.resource for write in settings):
        edge = documents.get(key)
        if not isinstance(edge, Edge):
            continue
        profile = ResourceKey("Profile", edge.profile)
        writes = [write for write in settings if write.resource in {key, profile}]
        for visit in visits(key, edge, writes, observed):
            yield Problem(
                documents.files.get(key),
                render_path((*PORT_OVERRIDES, visit.port)),
                f"port {visit.port} would go from {visit.old} through {visit.between}"
                f" to {visit.new}, as this run writes the edge and profile"
                f" {profile.name} one after the other; {_way_out(visit)}",
            )


def _way_out(visit: Visit) -> str:
    if visit.removed:
        kept = " and ".join(map(vlan_label, sorted(visit.removed)))
        return f"keep {kept} in the profile"
    return f"let the edge take {visit.port} over as it is in a run before"
