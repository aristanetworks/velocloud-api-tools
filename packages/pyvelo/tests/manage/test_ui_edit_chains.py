import asyncio
import copy
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import pytest
from adopt_helpers import recorded_as_converged
from capture_export import PROFILE_NAME, RENAMED
from execute_helpers import (
    converged,
    device_settings_row,
    ids_of,
    sent_since,
    store_text,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_behaviours import NotModelled
from fake_vco_renames import RENAME_PROFILE
from fake_vco_ui import (
    ADDRESS_EDITED,
    ANALYTICS,
    BEFORE,
    CAPTURED_EDGE,
    CAPTURED_PROFILE,
    PROFILE_RENAMED,
    UI_EDITS,
    applied,
    device_data,
    edge_modules,
    ui_address_save,
    ui_rename_profile,
    ui_save_vlan_address,
)
from json_strings import object_at
from lab_stages import stage_json
from pyvelo.core.json import Json
from pyvelo.manage.__main__ import main
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import NAME
from schedule_helpers import HUB_AND_SPOKES, SPOKE, SPOKE_1, load

ADDRESS: Final = ("vlans", "corp", "address")
EDGE_FILE: Final = "edges/ut1-spoke-1.yaml"
MOVED: Final = ResourceKey("Profile", "spoke-elsewhere")


@dataclass
class Chain:
    root: Path
    capsys: pytest.CaptureFixture[str]
    fake: FakeVco = field(default_factory=FakeVco)

    @property
    def folder(self) -> Path:
        return self.root / "docs"

    @property
    def state(self) -> Path:
        return self.root / "state"

    def command(
        self, verb: str, *words: str
    ) -> tuple[int, str, list[tuple[str, dict[str, Json]]]]:
        before = len(self.fake.calls)
        common = [str(self.folder), "--state", str(self.state)]
        status = main([verb, *common, *words], client=self.fake.client())
        sent = sent_since(self.fake, before)
        return status, self.capsys.readouterr().out, sent

    def unwritten(self, verb: str, *words: str) -> tuple[int, str]:
        stored = store_text(self.state)
        status, out, sent = self.command(verb, *words)
        assert (sent, store_text(self.state)) == ([], stored)
        return status, out


def u1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Chain:
    chain = Chain(tmp_path, capsys)
    _ = shutil.copytree(HUB_AND_SPOKES, chain.folder)
    assert chain.command("apply", "--commit", "c1")[0] == 0
    return chain


def files_except(files: Mapping[str, str], *changed: str) -> dict[str, str]:
    return {k: v for k, v in files.items() if k not in changed}


def test_the_ui_save_applied_to_the_captured_edge_gives_the_captured_save() -> None:
    data = copy.deepcopy(device_data(BEFORE))
    applied(data, ui_address_save("10.121.10.5"))
    assert data == device_data(ADDRESS_EDITED)


def test_the_fakes_ui_save_on_the_captured_edge_holds_what_the_vco_held() -> None:
    fake = FakeVco(BEFORE, root=UI_EDITS)
    ui_save_vlan_address(fake.store, CAPTURED_EDGE, "10.121.10.5")
    edge_config = fake.store.stacks[CAPTURED_EDGE].edge
    assert device_settings_row(fake, edge_config)["data"] == device_data(ADDRESS_EDITED)
    analytics = fake.store.module_row(edge_config, ANALYTICS)["data"]
    assert analytics == object_at(edge_modules(ADDRESS_EDITED), ANALYTICS, "data")


def test_a_ui_save_on_an_edge_without_the_captured_vlan_is_not_modelled() -> None:
    fake = FakeVco(BEFORE, root=UI_EDITS)
    edge_config = fake.store.stacks[CAPTURED_EDGE].edge
    networks = device_settings_row(fake, edge_config)["data"]["lan"]["networks"]
    networks[:] = [row for row in networks if row["vlanId"] != 10]
    with pytest.raises(NotModelled):
        ui_save_vlan_address(fake.store, CAPTURED_EDGE, "10.121.10.5")


def test_the_ui_rename_changes_only_the_name_modified_and_version() -> None:
    fake = FakeVco(ADDRESS_EDITED, root=UI_EDITS)
    row = fake.store.configurations[CAPTURED_PROFILE]
    before = dict(row)
    ui_rename_profile(fake.store, CAPTURED_PROFILE, PROFILE_NAME + RENAMED)
    changed = {k for k in before.keys() | row.keys() if before.get(k) != row.get(k)}
    assert changed == {"name", "modified", "version"}
    captured = object_at(stage_json(PROFILE_RENAMED, UI_EDITS), "profiles")
    assert row["name"] in captured


def test_a_ui_vlan_address_edit_is_adopted_then_rolled_back(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    chain = u1(tmp_path, capsys)
    edge = ids_of(chain.state)[SPOKE_1]
    config = chain.fake.store.stacks[edge].edge
    ui_save_vlan_address(chain.fake.store, edge, "10.1.10.5")
    assert chain.unwritten("drift") == (
        5,
        (
            f"{EDGE_FILE} vlans.corp.address (device settings): last applied and files"
            " 10.1.10.1/24, VCO 10.1.10.5/24\n"
        ),
    )
    before = store_text(chain.folder)
    text = (chain.folder / EDGE_FILE).read_text()
    named = ("edge", SPOKE_1.name, "vlans.corp.address")
    assert chain.unwritten("adopt", *named) == (
        0,
        f"adopted {EDGE_FILE}: vlans.corp.address\n",
    )
    assert (chain.folder / EDGE_FILE).read_text() == text.replace(
        "10.1.10.1/24", "10.1.10.5/24"
    )
    after = files_except(store_text(chain.folder), EDGE_FILE)
    assert after == files_except(before, EDGE_FILE)
    stored = asyncio.run(
        recorded_as_converged(chain.fake, chain.folder, chain.state, SPOKE_1, ADDRESS)
    )
    assert stored == "10.1.10.5/24"
    ui_save_vlan_address(chain.fake.store, edge, "10.1.10.9")
    settings = device_settings_row(chain.fake, config)
    edited = copy.deepcopy(settings["data"])
    status, out, sent = chain.command("rollback", *named, "--commit", "c3")
    assert (status, out) == (
        0,
        (
            "update Edge ut1-spoke-1\n"
            '  + vlans.corp.address = "10.1.10.5/24"\n'
            "build\n  1. write Edge ut1-spoke-1 device settings\n"
            "changed\n  Edge ut1-spoke-1\n"
            "    ~ vlans.corp.address: 10.1.10.9/24 -> 10.1.10.5/24\n"
        ),
    )
    assert [(m, p["id"]) for m, p in sent] == [(UPDATE, settings["id"])]
    edited["lan"]["networks"][0]["cidrIp"] = "10.1.10.5"
    assert device_settings_row(chain.fake, config)["data"] == edited
    assert asyncio.run(converged(chain.fake, load(chain.folder), chain.state))


def test_a_ui_profile_rename_is_adopted_then_rolled_back(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    chain = u1(tmp_path, capsys)
    made = ids_of(chain.state)[SPOKE]
    ui_rename_profile(chain.fake.store, made, MOVED.name)
    before = store_text(chain.folder)
    assert chain.unwritten("drift") == (
        5,
        (
            "profiles/ut1-spoke.yaml name: renamed outside the run to"
            " spoke-elsewhere, was ut1-spoke\n"
        ),
    )
    assert chain.unwritten("adopt", "profile", SPOKE.name, "name") == (
        0,
        (
            "moved profiles/ut1-spoke.yaml to profiles/spoke-elsewhere.yaml\n"
            "adopted profiles/spoke-elsewhere.yaml: name, renamed_from\n"
            "adopted edges/ut1-spoke-1.yaml: profile\n"
            "adopted edges/ut1-spoke-2.yaml: profile\n"
        ),
    )
    old, new = "profiles/ut1-spoke.yaml", "profiles/spoke-elsewhere.yaml"
    edges = ("edges/ut1-spoke-1.yaml", "edges/ut1-spoke-2.yaml")
    after = store_text(chain.folder)
    assert (old in after, new in after) == (False, True)
    assert files_except(after, new, *edges) == files_except(before, old, *edges)
    for edge in edges:
        assert after[edge] == before[edge].replace(
            "profile: ut1-spoke\n", "profile: spoke-elsewhere\n"
        )
        assert after[edge] != before[edge]
    _ = asyncio.run(
        recorded_as_converged(chain.fake, chain.folder, chain.state, MOVED, NAME)
    )
    assert ids_of(chain.state).get(SPOKE) is None
    assert ids_of(chain.state)[MOVED] == made
    ui_rename_profile(chain.fake.store, made, "spoke-other")
    status, out, sent = chain.command(
        "rollback", "profile", MOVED.name, "name", "--commit", "c3"
    )
    assert (status, out) == (
        0,
        (
            'update Profile spoke-elsewhere\n  + name = "spoke-elsewhere"\n'
            "build\n  1. rename Profile spoke-other to spoke-elsewhere\n"
            "changed\n  Profile spoke-elsewhere\n"
            "    ~ name: spoke-other -> spoke-elsewhere\n"
            "renamed_from on Profile spoke-elsewhere is applied and can be removed\n"
        ),
    )
    assert [(m, p["id"], p["_update"]) for m, p in sent] == [
        (RENAME_PROFILE, made, {"name": MOVED.name})
    ]
    assert chain.fake.store.configurations[made]["name"] == MOVED.name
    assert asyncio.run(converged(chain.fake, load(chain.folder), chain.state))
