from pathlib import Path

from execute_helpers import U1, record_all, run
from fake_vco import FakeVco
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.manage import run as run_module
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import EMPTY, StateStore
from pyvelo.manage.state_folder import FolderStore
from pyvelo.manage.state_memory import MemoryStore
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import SPOKE


async def test_a_run_leaves_the_same_state_in_memory_as_in_a_folder(
    tmp_path: Path,
) -> None:
    assert (await run(FakeVco(), DOCS, tmp_path)).ok
    store = MemoryStore({}, {})
    assert store.load() == EMPTY
    report = await run_module.apply(DOCS, FakeVco().client(), store, commit="test")
    assert report.ok
    assert store.load() == FolderStore(tmp_path, DOCS.target.name).load()


async def test_an_edit_leaves_the_same_state_in_memory_as_in_a_folder(
    tmp_path: Path,
) -> None:
    docs = with_profile(U1, with_guest_lease(U1.profiles[SPOKE.name], 12))
    stores: list[StateStore] = [
        MemoryStore({}, {}),
        FolderStore(tmp_path, U1.target.name),
    ]
    for store in stores:
        fake = FakeVco(SPOKE_EDGES_STAGE)
        await record_all(fake, U1, store)
        assert (await run_module.apply(docs, fake.client(), store, commit="c")).ok
    memory, folder = (store.load() for store in stores)
    assert memory == folder


def test_a_rename_moves_what_is_held(tmp_path: Path) -> None:
    new = ResourceKey("Profile", "new")
    loaded = []
    for store in (MemoryStore({}, {}), FolderStore(tmp_path, "lab")):
        store.set_id(SPOKE, 7)
        store.rename(SPOKE, new)
        loaded.append(store.load())
    assert loaded[0] == loaded[1]
    assert loaded[0].ids == {new: 7}
