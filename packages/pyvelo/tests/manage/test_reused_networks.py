from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path
from typing import Final, NamedTuple

import pytest
from execute_helpers import finished_after_each_stop, run
from port_views import Carried, view, watched
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.run_report import render_report
from schedule_edits import (
    GUEST_VLAN,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_addresses,
)
from schedule_helpers import SPOKE, SPOKE_2, edit, load
from vlan_override_helpers import (
    CORP,
    ON_CORP,
    SPOKE_2_FILE,
    append,
    applied,
    take_over,
)

type Edit = Callable[[Path], None]

ACCESS: Final = "{mode: access, vlan: 20}"
ON_40: Final = "{mode: access, vlan: 40}"
CORP_10: Final = "  10: {address: 10.2.10.1/24}\n"
TWICE: Final = (SPOKE_2, SPOKE, SPOKE_2)
ONCE: Final = (SPOKE, SPOKE_2)
PROFILE_ON_GUEST: Final[Edit] = partial(
    edit, file=SPOKE_FILE, old=ON_CORP, new=f"GE1: {ACCESS}"
)
PROFILE_ON_CORP: Final[Edit] = partial(
    edit, file=SPOKE_FILE, old=f"GE1: {ACCESS}", new=ON_CORP
)
TRUNK_OFF_GUEST: Final[Edit] = partial(
    edit, file=SPOKE_FILE, old="[10, 20, ", new="[10, "
)
OWN_ON_GUEST: Final[Edit] = partial(take_over, port=ACCESS)


def remove_guest(files: Path) -> None:
    edit(files, SPOKE_FILE, GUEST_VLAN, "")
    text = (files / SPOKE_FILE).read_text()
    _ = (files / SPOKE_FILE).write_text(text.replace("[10, 20, ", "[10, "))
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)


def move_own_to(port: str) -> Edit:
    return partial(edit, file=SPOKE_2_FILE, old=ACCESS, new=port)


def visitors(address: str) -> Edit:
    row = f"{{name: visitors, address: {address}, advertise: true}}"
    return partial(append, text=f"local_vlans:\n  40: {row}\n")


def corp_takes_it(files: Path) -> None:
    edit(files, SPOKE_2_FILE, CORP_10, "  10: {address: 10.2.20.1/24}\n")


def corp_taken_over_takes_it(files: Path) -> None:
    edit(files, SPOKE_2_FILE, f"vlans:\n{CORP_10}", "")
    append(
        files,
        "overrides:\n  vlans:\n    10: {address: 10.2.20.1/24, advertise: true}\n",
    )


class Case(NamedTuple):
    before: tuple[Edit, ...]
    changes: tuple[Edit, ...]
    order: tuple[ResourceKey, ...]
    carried: tuple[Carried, Carried]


ON_10: Final = Carried((10,))
ON_20: Final = Carried((20,))
MOVED: Final = (ON_20, Carried((40,)))
CASES: Final[Mapping[str, Case]] = {
    "own port to a new local VLAN": Case(
        (OWN_ON_GUEST,),
        (move_own_to(ON_40), visitors("10.2.20.1/24")),
        TWICE,
        MOVED,
    ),
    "own port to one in a part of it": Case(
        (OWN_ON_GUEST,),
        (move_own_to(ON_40), visitors("10.2.20.1/25")),
        TWICE,
        MOVED,
    ),
    "own port to one beside it": Case(
        (OWN_ON_GUEST,),
        (move_own_to(ON_40), visitors("10.2.44.1/24")),
        (SPOKE_2, SPOKE),
        MOVED,
    ),
    "inherited port to a new local VLAN": Case(
        (PROFILE_ON_GUEST,),
        (PROFILE_ON_CORP, partial(take_over, port=ON_40), visitors("10.2.20.1/24")),
        TWICE,
        MOVED,
    ),
    "own port to an inherited VLAN": Case(
        (OWN_ON_GUEST,),
        (move_own_to(CORP), corp_takes_it),
        TWICE,
        (ON_20, ON_10),
    ),
    "another local VLAN": Case(
        (OWN_ON_GUEST,),
        (move_own_to(CORP), visitors("10.2.20.1/24")),
        TWICE,
        (ON_20, ON_10),
    ),
    "no port, a new local VLAN": Case(
        (TRUNK_OFF_GUEST,), (visitors("10.2.20.1/24"),), ONCE, (ON_10, ON_10)
    ),
    "no port, an inherited VLAN": Case(
        (TRUNK_OFF_GUEST,), (corp_takes_it,), ONCE, (ON_10, ON_10)
    ),
    "no port, a take-over": Case(
        (TRUNK_OFF_GUEST,), (corp_taken_over_takes_it,), ONCE, (ON_10, ON_10)
    ),
}


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_an_edge_gives_the_network_of_a_removed_vlan_to_another(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await applied(tmp_path, *case.before)
    remove_guest(files)
    for change in case.changes:
        change(files)
    await finished_after_each_stop((fake, state), files)
    views = watched(fake, view)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    assert tuple(step.resource for step in report.schedule.steps) == case.order
    assert {now.carried for now in views} == set(case.carried)


async def test_an_edge_gives_the_network_of_a_removed_shared_vlan_to_another(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(
        tmp_path, partial(edit, file=SPOKE_FILE, old=", 30]", new="]")
    )
    text = (files / SPOKE_FILE).read_text()
    start, end = text.index("  30:\n"), text.index("models:\n")
    _ = (files / SPOKE_FILE).write_text(text[:start] + text[end:])
    visitors("172.16.30.1/24")(files)
    await finished_after_each_stop((fake, state), files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    assert tuple(step.resource for step in report.schedule.steps) == ONCE
