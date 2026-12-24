from pathlib import Path

from execute_helpers import GROUP_X, group_applied, run, with_group
from pyvelo.manage.plan_run import Planned, plan_unwritten
from schedule_documents import GROUP_ONLY
from schedule_helpers import GROUP
from state_helpers import stored


async def test_planning_a_rename_in_the_files_leaves_the_given_state_unchanged(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    docs = with_group(GROUP_ONLY, GROUP_X.name, GROUP.name)
    given = stored(tmp_path)
    planned = await plan_unwritten(docs, fake.client(), given)
    assert isinstance(planned, Planned)
    assert planned.renames.moved == {GROUP: GROUP_X}
    assert given == stored(tmp_path)
    assert (await run(fake, docs, tmp_path)).ok
    assert given != stored(tmp_path)
