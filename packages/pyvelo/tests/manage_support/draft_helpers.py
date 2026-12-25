import uuid
from pathlib import Path
from typing import Final

from execute_helpers import configuration_named, edge_configuration_named
from fake_vco import FakeVco
from fake_vco_seed import Row
from lab_vco import LOGICAL_ID
from pyvelo.manage.state_files import opened_store
from state_helpers import Act

REOPEN: Final = "in the VCO since the draft read it; open a new draft"


def module(fake: FakeVco, name: str, which: str) -> Row:
    is_edge = any(row["name"] == name for row in fake.store.edges.values())
    find = edge_configuration_named if is_edge else configuration_named
    return fake.store.module_row(find(fake, name), which)


def keep(
    root: Path, act: Act, *, target: str = "lab", enterprise: uuid.UUID = LOGICAL_ID
) -> None:
    with opened_store(root, target) as store:
        store.assign_enterprise(enterprise)
        act(store)


def stored_object(fake: FakeVco, name: str) -> Row:
    (found,) = (row for row in fake.store.objects.values() if row["name"] == name)
    return found


def change_group(fake: FakeVco, name: str) -> None:
    stored_object(fake, name)["data"].append({"domain": "other.example.com"})


def delete_group(fake: FakeVco, name: str) -> None:
    del fake.store.objects[stored_object(fake, name)["id"]]


def replace_group(fake: FakeVco, name: str) -> None:
    old = stored_object(fake, name)
    delete_group(fake, name)
    fake.store.objects[old["id"] + 90_000] = old | {"id": old["id"] + 90_000}
