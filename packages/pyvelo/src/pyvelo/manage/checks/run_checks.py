"""The checks before a run; `hubs_in_use` comes later, as it needs the steps."""

from collections.abc import Iterator
from typing import Final

from pyvelo.manage.checks.edge_subinterfaces import (
    edge_subinterface_problems,
    move_subinterface_problems,
    override_subinterface_problems,
)
from pyvelo.manage.checks.hidden_fixed_ips import hidden_fixed_ip_problems
from pyvelo.manage.checks.high_availability_checks import high_availability_problems
from pyvelo.manage.checks.kept_vlan_refusals import kept_vlan_problems
from pyvelo.manage.checks.port_take_overs import port_take_over_problems
from pyvelo.manage.checks.ports_in_use import port_use_problems
from pyvelo.manage.checks.profile_refusals import profile_refusals
from pyvelo.manage.checks.profile_vlan_refusals import profile_vlan_problems
from pyvelo.manage.checks.proposed_run import Check, ProposedRun, reads_nothing
from pyvelo.manage.checks.shared_vlan_refusals import shared_vlan_problems
from pyvelo.manage.checks.wan_overlay_guard import stranding_problems
from pyvelo.manage.flatten import render_path
from pyvelo.manage.problems import Problem
from pyvelo.manage.safety import ScheduleRefused


def _profile_problems(run: ProposedRun) -> Iterator[Problem]:
    for key, path, message in profile_refusals(
        run.documents, run.seen, run.snapshot, run.after
    ):
        yield Problem(run.documents.files.get(key), render_path(path), message)


CHECKS: Final[tuple[Check, ...]] = (
    reads_nothing(port_take_over_problems),
    reads_nothing(port_use_problems),
    reads_nothing(_profile_problems),
    reads_nothing(profile_vlan_problems),
    reads_nothing(shared_vlan_problems),
    reads_nothing(hidden_fixed_ip_problems),
    reads_nothing(kept_vlan_problems),
    stranding_problems,
    lambda run: edge_subinterface_problems(
        run.documents, run.snapshot, run.plan, run.after, run.edges
    ),
    reads_nothing(
        lambda run: override_subinterface_problems(
            run.documents, run.snapshot, run.plan, run.after
        )
    ),
    reads_nothing(
        lambda run: move_subinterface_problems(run.documents, run.snapshot, run.after)
    ),
    reads_nothing(
        lambda run: high_availability_problems(
            run.documents, run.seen, run.snapshot, run.after
        )
    ),
)
"""Every check, in the order in which a run lists its refusals."""


async def check_run(run: ProposedRun) -> None:
    """Raise ScheduleRefused with everything wrong with *run*, in the checks' order."""
    if problems := [str(p) for check in CHECKS for p in await check(run)]:
        raise ScheduleRefused("refused", tuple(problems))
