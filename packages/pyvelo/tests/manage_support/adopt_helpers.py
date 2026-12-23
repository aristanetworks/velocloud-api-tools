from pathlib import Path

from execute_helpers import converged, run, writes
from fake_vco import FakeVco
from pyvelo.config.compare import FieldOutcome
from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.state_folder import FolderStore
from pyvelo.core.json import Json
from schedule_helpers import load


async def recorded_as_converged(
    fake: FakeVco, folder: Path, state: Path, key: ResourceKey, path: FieldPath
) -> Json:
    docs, sent = load(folder), len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert report.plan is not None
    assert len(writes(fake)) == sent
    (comparison,) = (c for c in report.plan.resources if c.key == key)
    assert [(c.path, c.outcome) for c in comparison.changes] == [
        (path, FieldOutcome.CONVERGED)
    ]
    assert await converged(fake, docs, state)
    return FolderStore(state, "lab").load().previous[key].leaves[path]
