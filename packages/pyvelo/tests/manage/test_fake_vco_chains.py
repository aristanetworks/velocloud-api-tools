import json
import shutil
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Final

import httpx2
import pytest
import yaml
from api_tokens import TOKEN
from execute_helpers import ids_of, store_text
from fake_vco import ENABLE_BACKHAUL, FakeVco, rpc
from fake_vco_ui import ui_rename_profile, ui_save_vlan_address
from lab_replay import Exchange, Ids, LabRun, chain, exchange_differences
from lab_stages import LAB
from lab_vco import RELEASE
from manage_testing import make_transport
from pyvelo.client import VcoClient
from pyvelo.manage import edges_first
from pyvelo.manage.__main__ import main
from pyvelo.manage.load import folder_of
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.target import LIST_FIELDS
from pyvelo.manage.run import apply
from pyvelo.manage.state_store import Store
from schedule_helpers import HUB_AND_SPOKES, SPOKE_1, load, write

DISABLE_BACKHAUL: Final = "edge/disableEdgeForBackHaul"
OVERRIDES: Final = "overrides-routed"
USER_OVERLAY: Final = "overrides-user-overlay"
VLAN_OVERRIDES: Final = "overrides-vlans"
SWITCHED_OVERRIDES: Final = "overrides-switched"
CHAINS: Final = (
    "s3e-chain",
    "s3e-two-hubs",
    "hub-roles-chain",
    "hub-rules-chain",
    "change-chain",
    *(
        pytest.param(
            name,
            marks=pytest.mark.skipif(
                not (LAB / "runs" / name).is_dir(), reason="not recorded yet"
            ),
        )
        for name in (OVERRIDES, USER_OVERLAY, VLAN_OVERRIDES, SWITCHED_OVERRIDES)
    ),
)
EDGES_WRITTEN_ONCE: Final = frozenset({"s3e-chain"})
"""Recorded when an edge had no gateway as its VLAN got another ID."""
type UiEdit = Callable[[FakeVco, Path], None]


def _address_save(address: str) -> UiEdit:
    return lambda fake, state: ui_save_vlan_address(
        fake.store, ids_of(state)[SPOKE_1], address
    )


def _profile_rename(name: str, to: str) -> UiEdit:
    key = ResourceKey("Profile", name)
    return lambda fake, state: ui_rename_profile(fake.store, ids_of(state)[key], to)


ADDRESS: Final = ("edge", "ut1-spoke-1", "vlans.10.address")
DRIFT_COMMANDS: Final[Mapping[str, tuple[str, ...]]] = {
    "drift-0": ("drift",),
    "drift-1": ("drift",),
    "adopt-1": ("adopt", *ADDRESS),
    "apply-1": ("apply", "--commit", "adopt-1"),
    "drift-2": ("drift",),
    "rollback-1": ("rollback", *ADDRESS, "--commit", "adopt-1"),
    "drift-3": ("drift",),
    "drift-4": ("drift",),
    "adopt-2": ("adopt", "profile", "ut1-spoke", "name"),
    "apply-2": ("apply", "--commit", "adopt-2"),
    "drift-5": ("drift",),
    "rollback-2": ("rollback", "profile", "ut1-branch", "name", "--commit", "adopt-2"),
    "drift-6": ("drift",),
}
UI_EDITS_BEFORE: Final[Mapping[str, UiEdit]] = {
    "drift-1": _address_save("10.1.10.5"),
    "drift-2": _address_save("10.1.10.7"),
    "drift-4": _profile_rename("ut1-spoke", "ut1-branch"),
    "drift-5": _profile_rename("ut1-branch", "ut1-elsewhere"),
}


def _drift_runs(count: int) -> Mapping[str, tuple[str, ...]]:
    return {f"drift-{n}": ("drift",) for n in range(1, count + 1)}


COMMAND_CHAINS: Final = (
    ("drift-chain", DRIFT_COMMANDS, UI_EDITS_BEFORE),
    ("service-group-chain", _drift_runs(4), {}),
    ("firewall-match-chain", _drift_runs(5), {}),
    ("business-policy-match-chain", _drift_runs(5), {}),
    ("firewall-comments-chain", _drift_runs(4), {}),
)


def by_hand(fake: FakeVco, history: list[Exchange]) -> Exchange:
    params = next(e.params for e in reversed(history) if e.method == ENABLE_BACKHAUL)
    return Exchange(
        DISABLE_BACKHAUL, params, rpc(fake, DISABLE_BACKHAUL, params)["result"]
    )


def files_of(run: LabRun, root: Path, dropped: Iterable[str]) -> Path:
    for path, text in run.files.items():
        write(root, path, text)
    target = yaml.safe_load((HUB_AND_SPOKES / "target.yaml").read_text())
    renamed = {yaml.safe_load(text).get("renamed_from") for text in run.files.values()}
    paths = [p for p in map(PurePosixPath, dropped) if p.stem not in renamed]
    target["retire"] = {
        field.name: sorted(p.stem for p in paths if p.parent == folder_of(kind))
        for kind, field in LIST_FIELDS.items()
    }
    write(root, "target.yaml", yaml.safe_dump(target))
    return root


def recording_client(fake: FakeVco, seen: list[Exchange]) -> VcoClient:
    def handler(request: httpx2.Request) -> httpx2.Response:
        answered = fake(request)
        body, got = json.loads(request.content), answered.json()
        result = got.get("result", {"error": got.get("error")})
        seen.append(Exchange(body["method"], body.get("params") or {}, result))
        return answered

    return VcoClient(
        "vco.example.invalid",
        TOKEN,
        max_retries=0,
        transport=make_transport(handler),
        read_only=False,
    )


async def replayed(name: str, tmp_path: Path) -> list[str]:
    fake, seen = FakeVco(release=RELEASE), list[Exchange]()
    history = list[Exchange]()
    client = recording_client(fake, seen)
    store, ids, found = Store(), Ids(), list[str]()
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
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if name in EDGES_WRITTEN_ONCE:
        monkeypatch.setattr(edges_first, "renumbered", lambda *_: {})
    assert await replayed(name, tmp_path) == []


@pytest.mark.parametrize(
    ("name", "commands", "edits"), COMMAND_CHAINS, ids=[c[0] for c in COMMAND_CHAINS]
)
def test_the_fake_matches_every_recorded_lab_command_chain(
    name: str,
    commands: Mapping[str, tuple[str, ...]],
    edits: Mapping[str, UiEdit],
    tmp_path: Path,
) -> None:
    fake, seen = FakeVco(release=RELEASE), list[Exchange]()
    folder, state = tmp_path / "files", tmp_path / "state"
    ids, found, stated = Ids(), list[str](), set[str]()
    for run in chain(name):
        words = commands.get(run.label, ("apply", "--commit", run.label))
        if words[0] == "adopt":
            stated = set(run.files)
        else:
            stated |= run.files.keys()
            shutil.rmtree(folder, ignore_errors=True)
            _ = files_of(run, folder, stated - run.files.keys())
        if (edit := edits.get(run.label)) is not None:
            edit(fake, state)
        seen.clear()
        command = [words[0], str(folder), "--state", str(state), *words[1:]]
        _ = main(command, recording_client(fake, seen))
        found += exchange_differences(ids, run.exchanges, seen, run.label)
        files = {k: v for k, v in store_text(folder).items() if k != "target.yaml"}
        found += [f"{run.label}: files differ"] if files != run.files else []
    assert found == []
