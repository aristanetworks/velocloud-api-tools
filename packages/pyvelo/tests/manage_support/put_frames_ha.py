from typing import Final

from put_frame_rows import Rows, without
from pyvelo.core.json import Json
from pyvelo.manage.bindings.helpers import as_object

HA_KEYS: Final = frozenset({"enabled", "interface", "vmacoverride"})


def ha_rows(data: dict[str, Json]) -> Rows:
    return {"ha": as_object(data.get("ha"))}


def without_ha(data: dict[str, Json]) -> Json:
    rest = without(data, frozenset({"ha"}))
    unmapped = {k: v for k, v in as_object(data.get("ha")).items() if k not in HA_KEYS}
    return {**as_object(rest), "ha": unmapped} if unmapped else rest
