from pathlib import Path

from execute_helpers import GROUP_X, group_applied, rename_group, run, with_group
from pyvelo.manage.plan_run import Planned, plan_unwritten
from schedule_documents import GROUP_ONLY, leaving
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


async def test_planning_without_a_listed_object_leaves_the_given_state_unchanged(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    await rename_group(fake, "elsewhere")
    given = stored(tmp_path)
    planned = await plan_unwritten(leaving(GROUP_ONLY, GROUP), fake.client(), given)
    assert isinstance(planned, Planned)
    assert planned.forgotten == (GROUP,)
    assert planned.plan.resources == ()
    assert given == stored(tmp_path)
