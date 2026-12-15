import json
from pathlib import Path
from typing import Final

import httpx2
import pytest
from fake_vco import ENABLE_BACKHAUL, FakeVco, rpc
from lab_replay import Exchange, Ids, LabRun, chain, exchange_differences
from pyvelo.client import VcoClient
from pyvelo.config.load import load_documents
from pyvelo.config.run import apply
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.validate import check
from pyvelo.testing import make_transport
from schedule_helpers import HUB_AND_SPOKES, write

DISABLE_BACKHAUL: Final = "edge/disableEdgeForBackHaul"
CHAINS: Final = ("s3e-chain", "s3e-two-hubs")


def by_hand(fake: FakeVco, history: list[Exchange]) -> Exchange:
    params = next(e.params for e in reversed(history) if e.method == ENABLE_BACKHAUL)
    return Exchange(
        DISABLE_BACKHAUL, params, rpc(fake, DISABLE_BACKHAUL, params)["result"]
    )


def files_of(run: LabRun, root: Path) -> Path:
    for path, text in run.files.items():
        write(root, path, text)
    write(root, "target.yaml", (HUB_AND_SPOKES / "target.yaml").read_text())
    return root


async def replayed(name: str, tmp_path: Path) -> list[str]:
    fake, seen, history = FakeVco(), list[Exchange](), list[Exchange]()

    def handler(request: httpx2.Request) -> httpx2.Response:
        answered = fake(request)
        body, got = json.loads(request.content), answered.json()
        result = got.get("result", {"error": got.get("error")})
        seen.append(Exchange(body["method"], body.get("params") or {}, result))
        return answered

    client = VcoClient(
        "vco.example.invalid",
        "test-token",
        max_retries=0,
        transport=make_transport(handler),
        read_only=False,
    )
    store, ids, found = FolderStore(tmp_path / "state", "lab"), Ids(), list[str]()
    for run in chain(name):
        seen.clear()
        if run.hand:
            seen.append(by_hand(fake, history))
        else:
            docs = check(load_documents(files_of(run, tmp_path / run.label)))
            _ = await apply(
                docs,
                client,
                store,
                commit=run.label,
                version=lambda: "v",
                limit=run.limit,
            )
        history += seen
        found += exchange_differences(ids, run.exchanges, seen, run.label)
    return found


@pytest.mark.parametrize("name", CHAINS)
async def test_the_fake_matches_every_recorded_lab_run(
    name: str, tmp_path: Path
) -> None:
    assert await replayed(name, tmp_path) == []
