import uuid
from typing import Final

from lab_vco import LOGICAL_ID
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state_files import opened_store
from saved_token_runs import Runs

FUTURE: Final = "2099-01-28T10:00:00.000Z"
PAST: Final = "2020-12-01T10:00:00.000Z"
KEY: Final = "0000-0000-0000-0001"
SECOND_KEY: Final = "1111-1111-1111-0002"
EXPIRED: Final = "key expired on 2020-12-01; activation renew makes a new one"


def activation(state: str, key: str = KEY, expires: str = FUTURE) -> dict[str, str]:
    return {
        "activationState": state,
        "activationKey": key,
        "activationKeyExpires": expires,
        "edgeState": "NEVER_ACTIVATED" if state == "PENDING" else "CONNECTED",
    }


def record(runs: Runs, ids: dict[str, int]) -> None:
    with opened_store(runs.state, "lab") as store:
        store.assign_enterprise(LOGICAL_ID)
        for name, id_ in ids.items():
            store.set_id(ResourceKey("Edge", name), id_)


def record_pending(runs: Runs, *names: str) -> None:
    with opened_store(runs.state, "lab") as store:
        store.assign_enterprise(LOGICAL_ID)
        for name in names:
            store.set_pending(ResourceKey("Edge", name))


def hold(runs: Runs, edges: dict[str, dict[str, str]]) -> None:
    ids = {name: 700 + number for number, name in enumerate(edges)}
    for name, id_ in ids.items():
        runs.fake.store.add_edge(id_, logical_id=str(uuid.UUID(int=id_)), name=name)
        runs.fake.store.edges[id_].update(edges[name])
    record(runs, ids)
