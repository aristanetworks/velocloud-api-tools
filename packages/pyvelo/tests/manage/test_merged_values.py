from collections.abc import Callable
from pathlib import Path
from typing import Final, NamedTuple

import pytest
from drift_helpers import rolled
from execute_helpers import run, store_text, u1_applied, writes
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import Named
from schedule_edits import SPOKE_FILE
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import SPOKE_2_FILE, edge_device_settings

GE3: Final = ("overrides", "interfaces", "GE3")
DHCP: Final = "role: wan, addressing: dhcp, advertise: false"
STATIC: Final = "role: wan, addressing: static, address: 192.0.2.2/30, advertise: false"
TRUSTED: Final = f"{DHCP}, trusted: true"
LOOSE: Final = f"{TRUSTED}, reverse_path_forwarding: loose"
PROFILE_GE3: Final = (
    "GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false}"
)
ONLY_TRUSTED: Final = "applies only to a trusted port; state trusted: true or drop it"
NO_GATEWAY: Final = "a dhcp port takes its gateway from the link; drop it"
NO_SEGMENT: Final = "a wan port belongs to no segment; drop segment"


class Applied(NamedTuple):
    fake: FakeVco
    state: Path
    folder: Path

    @property
    def row(self) -> Row:
        return self.port("GE3")

    def port(self, name: str) -> Row:
        rows = edge_device_settings(self.fake, self.state)["routedInterfaces"]
        return row_named(rows, name)

    def state_ge3(self, before: str, after: str) -> None:
        edit(self.folder, SPOKE_2_FILE, f"{before}}}", f"{after}}}")


async def overriding(root: Path, settings: str) -> Applied:
    fake, state = await u1_applied(root)
    folder = copy_hub_and_spokes(root)
    edit(folder, SPOKE_2_FILE, "  GE3: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(
            f"overrides:\n  interfaces:\n    GE3: {{mode: routed, {settings}}}\n"
        )
    assert (await run(fake, load(folder), state)).ok
    return Applied(fake, state, folder)


async def refused(made: Applied, *named: Named) -> str:
    since, stored = len(made.fake.calls), store_text(made.state)
    docs = load(made.folder)
    report = await (
        rolled(made.fake, docs, made.state, *named)
        if named
        else run(made.fake, docs, made.state)
    )
    assert writes(made.fake, since) == []
    assert store_text(made.state) == stored
    assert report.refused is not None
    return report.refused


async def settled(made: Applied, *fields: str) -> RunReport:
    named = [Named(SPOKE_2, (*GE3, field)) for field in fields]
    return await rolled(made.fake, load(made.folder), made.state, *named)


def told(field: str, why: str, left: str) -> str:
    return (
        f"refused: Edge ut1-spoke-2 overrides.interfaces.GE3.{field}: the run would"
        f" leave a value that is not valid ({why}), because it keeps what was changed"
        f" in the VCO: {left}; roll that back too, or make the files state what the VCO"
        " holds"
    )


def rpf_told(files: str = "specific") -> str:
    return told(
        "reverse_path_forwarding",
        ONLY_TRUSTED,
        f"overrides.interfaces.GE3.reverse_path_forwarding (files {files}, VCO loose)",
    )


def _loose(row: Row) -> None:
    row["rpf"] = "LOOSE"


def _untrusted(row: Row) -> None:
    row["trusted"] = False


def _trusted_and_loose(row: Row) -> None:
    row |= {"trusted": True, "rpf": "LOOSE"}


def _gateway(row: Row) -> None:
    row["addressing"]["gateway"] = "192.0.2.1"


class Case(NamedTuple):
    before: str
    after: str
    change: Callable[[Row], None]
    refusal: str
    settles: str


CASES: Final[dict[str, Case]] = {
    "trusted dropped, loose in the VCO": Case(
        TRUSTED, DHCP, _loose, rpf_told(), "reverse_path_forwarding"
    ),
    "loose added, trusted off in the VCO": Case(
        TRUSTED,
        LOOSE,
        _untrusted,
        told(
            "reverse_path_forwarding",
            ONLY_TRUSTED,
            "overrides.interfaces.GE3.trusted (files true, VCO false)",
        ),
        "trusted",
    ),
    "dhcp in the files, a gateway in the VCO": Case(
        STATIC,
        DHCP,
        _gateway,
        told(
            "gateway",
            NO_GATEWAY,
            "overrides.interfaces.GE3.gateway (files absent, VCO 192.0.2.1)",
        ),
        "gateway",
    ),
}


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "with a profile edit"])
@pytest.mark.parametrize("case", CASES.values(), ids=CASES)
async def test_a_change_that_does_not_fit_the_vcos_values_is_refused_before_any_call(
    tmp_path: Path, case: Case, *, beside: bool
) -> None:
    made = await overriding(tmp_path, case.before)
    case.change(made.row)
    made.state_ge3(case.before, case.after)
    if beside:
        edit(made.folder, SPOKE_FILE, "priority: high", "priority: low")
    assert await refused(made) == case.refusal
    assert (await settled(made, case.settles)).ok


async def test_a_roll_back_of_trusted_alone_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, DHCP)
    _trusted_and_loose(made.row)
    assert await refused(made, Named(SPOKE_2, (*GE3, "trusted"))) == rpf_told()
    assert (await settled(made, "trusted", "reverse_path_forwarding")).ok


async def test_a_roll_back_of_the_role_alone_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, DHCP)
    made.row.update(segmentId=0, wanOverlay="DISABLED")
    made.row["v6Detail"]["wanOverlay"] = "DISABLED"
    assert await refused(made, Named(SPOKE_2, (*GE3, "role"))) == told(
        "segment",
        NO_SEGMENT,
        "overrides.interfaces.GE3.segment (files absent, VCO Global Segment)",
    )
    assert (await settled(made, "role", "segment")).ok


async def test_a_field_that_does_not_fit_rolls_back_together_with_an_unread_port(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, TRUSTED)
    _loose(made.row)
    made.state_ge3(TRUSTED, DHCP)
    ge4 = made.port("GE4")
    ge4 |= {"override": True, "addressing": {**ge4["addressing"], "type": "PPPOE"}}
    report = await rolled(
        made.fake,
        load(made.folder),
        made.state,
        Named(SPOKE_2, (*GE3, "reverse_path_forwarding")),
        Named(SPOKE_2, ("interfaces", "GE4")),
    )
    assert report.ok
    assert (made.row["rpf"], made.port("GE4")["override"]) == ("SPECIFIC", False)


async def test_a_file_that_states_what_the_vco_holds_is_not_refused(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, TRUSTED)
    _loose(made.row)
    made.state_ge3(TRUSTED, LOOSE)
    since = len(made.fake.calls)
    assert (await run(made.fake, load(made.folder), made.state)).ok
    assert writes(made.fake, since) == []


async def test_drift_that_no_write_touches_is_not_refused(tmp_path: Path) -> None:
    made = await overriding(tmp_path, TRUSTED)
    _loose(made.row)
    edit(made.folder, SPOKE_FILE, "priority: high", "priority: low")
    edit(made.folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    since = len(made.fake.calls)
    report = await run(made.fake, load(made.folder), made.state)
    assert report.refused is None
    assert writes(made.fake, since) == [UPDATE, UPDATE]
    assert made.row["rpf"] == "LOOSE"


async def test_a_port_the_same_run_changes_in_the_profile_is_checked_at_its_write(
    tmp_path: Path,
) -> None:
    made = await overriding(tmp_path, TRUSTED)
    _loose(made.row)
    made.state_ge3(TRUSTED, DHCP)
    lldp = PROFILE_GE3.replace("}", ", lldp: true}")
    edit(made.folder, SPOKE_FILE, PROFILE_GE3, lldp)
    since = len(made.fake.calls)
    report = await run(made.fake, load(made.folder), made.state)
    assert report.refused is None
    assert writes(made.fake, since) == [UPDATE]
    assert report.executed is not None
    assert report.executed.stop is not None
    assert report.executed.stop.reason == (
        "cannot build the write: overrides.interfaces.GE3.reverse_path_forwarding:"
        f" {ONLY_TRUSTED}"
    )
