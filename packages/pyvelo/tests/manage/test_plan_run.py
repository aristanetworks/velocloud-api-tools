from pathlib import Path

from execute_helpers import GROUP_X, group_applied, run, store_text, with_group
from pyvelo.config.plan_run import Planned, plan_unwritten
from schedule_documents import GROUP_ONLY
from schedule_helpers import GROUP


async def test_planning_a_rename_in_the_files_writes_nothing_to_the_state_folder(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    docs = with_group(GROUP_ONLY, GROUP_X.name, GROUP.name)
    before = store_text(tmp_path)
    planned = await plan_unwritten(docs, fake.client(), tmp_path)
    assert isinstance(planned, Planned)
    assert planned.renames.moved == {GROUP: GROUP_X}
    assert store_text(tmp_path) == before
    assert not any(p.name.startswith(".tmp-") for p in tmp_path.rglob("*"))
    assert (await run(fake, docs, tmp_path)).ok
    assert store_text(tmp_path) != before
