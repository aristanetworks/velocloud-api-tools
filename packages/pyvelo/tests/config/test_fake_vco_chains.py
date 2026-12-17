import json
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Final

import httpx2
import pytest
import yaml
from fake_vco import ENABLE_BACKHAUL, UNFILLED_RELEASE, FakeVco, rpc
from lab_replay import Exchange, Ids, LabRun, chain, exchange_differences
from lab_vco import RELEASE
from pyvelo.client import VcoClient
from pyvelo.config.run import apply
from pyvelo.config.state_folder import FolderStore
from pyvelo.testing import make_transport
from schedule_helpers import HUB_AND_SPOKES, load, write

DISABLE_BACKHAUL: Final = "edge/disableEdgeForBackHaul"
CHAINS: Final = ("s3e-chain", "s3e-two-hubs", "change-chain")
RECORDED_BEFORE_COMPLETION: Final = frozenset({"s3e-chain", "s3e-two-hubs"})


def by_hand(fake: FakeVco, history: list[Exchange]) -> Exchange:
    params = next(e.params for e in reversed(history) if e.method == ENABLE_BACKHAUL)
    return Exchange(
        DISABLE_BACKHAUL, params, rpc(fake, DISABLE_BACKHAUL, params)["result"]
    )


def files_of(run: LabRun, root: Path, dropped: Iterable[str]) -> Path:
    for path, text in run.files.items():
        write(root, path, text)
    target = yaml.safe_load((HUB_AND_SPOKES / "target.yaml").read_text())
    paths = [PurePosixPath(p) for p in dropped]
    target["retire"] = {
        folder: sorted(p.stem for p in paths if p.parent.name == folder)
        for folder in ("profiles", "edges")
    }
    write(root, "target.yaml", yaml.safe_dump(target))
    return root


async def replayed(name: str, tmp_path: Path) -> list[str]:
    release = UNFILLED_RELEASE if name in RECORDED_BEFORE_COMPLETION else RELEASE
    fake, seen = FakeVco(release=release), list[Exchange]()
    history = list[Exchange]()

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
    stated = set[str]()
    for run in chain(name):
        seen.clear()
        if run.hand:
            seen.append(by_hand(fake, history))
        else:
            stated |= run.files.keys()
            dropped = stated - run.files.keys()
            docs = load(files_of(run, tmp_path / run.label, dropped))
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
