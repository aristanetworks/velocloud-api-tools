from pathlib import Path

from execute_helpers import converged, run, writes
from fake_vco import FakeVco
from pyvelo.manage.adopt import Adopted, adopt
from pyvelo.manage.drift_report import drift_lines
from pyvelo.manage.load import Documents
from pyvelo.manage.run import roll_back
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import Named
from pyvelo.manage.state_files import opened_store
from schedule_helpers import load
from state_helpers import stored


async def lines(fake: FakeVco, docs: Documents, state: Path) -> list[str]:
    report = await run(fake, docs, state)
    return [*drift_lines(report.plan, report.guarded, report.files)]


async def adopted(
    fake: FakeVco, docs: Documents, folder: Path, state: Path, *named: Named
) -> Adopted | RunReport:
    return await adopt(
        docs,
        fake.client(),
        stored(state),
        named,
        directory=folder,
        version=lambda: "v",
    )


async def rolled(
    fake: FakeVco, docs: Documents, state: Path, *named: Named
) -> RunReport:
    with opened_store(state, docs.target.name) as store:
        return await roll_back(
            docs, fake.client(), store, named, commit="back", version=lambda: "v"
        )


async def adopted_converge(fake: FakeVco, folder: Path, state: Path) -> bool:
    sent = len(writes(fake))
    return (
        (await run(fake, load(folder), state)).ok
        and len(writes(fake)) == sent
        and await converged(fake, load(folder), state)
    )
