import functools
import re
from typing import Final

from fake_vco_behaviours import Fake
from manage_testing import ModuleStore
from pyvelo.core.json import Json

DELETE_PROFILE: Final = "configuration/deleteConfiguration"
EDGE_HUB: Final = "edgeHub"


def _drop_listings(store: ModuleStore, params: dict[str, Json], result: Json) -> None:
    del result
    named = re.compile(rf"_{params['id']}_[0-9]+_[0-9]+$")
    listed = [
        object_id
        for object_id, obj in store.objects.items()
        if obj["type"] == EDGE_HUB
        and (
            obj.get("configurationId") == params["id"]
            or named.search(str(obj.get("name"))) is not None
        )
    ]
    for object_id in listed:
        del store.objects[object_id]


def install(fake: Fake) -> None:
    fake.after[DELETE_PROFILE] = functools.partial(_drop_listings, fake.store)
