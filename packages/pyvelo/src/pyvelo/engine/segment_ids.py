import re
from typing import Final, final, override

from pyvelo.engine.json import Json, is_dict

SEGMENT_ID: Final = "segmentId"
_WHOLE_NUMBER: Final = re.compile(r"-?[0-9]+")
_OVERLAYS: Final = ("AUTO_DISCOVERED", "USER_DEFINED")
SECONDARY_IP: Final = "SECONDARY_IP"


@final
class Unbound:
    __slots__ = ()

    @override
    def __repr__(self) -> str:
        return "UNBOUND"


UNBOUND: Final = Unbound()

type SegmentOf = int | Unbound | None


def segment_value(value: Json) -> SegmentOf:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif (isinstance(value, float) and value.is_integer()) or (
        isinstance(value, str) and _WHOLE_NUMBER.fullmatch(value)
    ):
        number = int(value)
    else:
        return None
    if number == -1:
        return UNBOUND
    return number if number >= 0 else None


def segment_of(holder: Json, default: SegmentOf = None) -> SegmentOf:
    if not is_dict(holder) or SEGMENT_ID not in holder:
        return default
    return segment_value(holder[SEGMENT_ID])


def global_if_unbound(value: Json) -> int | None:
    segment = segment_value(value)
    return 0 if isinstance(segment, Unbound) else segment


def interface_segment(row: Json) -> int | None:
    if not is_dict(row) or SEGMENT_ID not in row:
        return 0
    return global_if_unbound(row[SEGMENT_ID])


def is_secondary_ip(row: Json) -> bool:
    return is_dict(row) and row.get("subinterfaceType") == SECONDARY_IP


def subinterface_segment(parent: Json, row: Json) -> int | None:
    if is_secondary_ip(row):
        return interface_segment(parent)
    segment = segment_of(row)
    return segment if isinstance(segment, int) else None


def entry_segment(entry: Json) -> int | None:
    segment = segment_of(entry.get("segment") if is_dict(entry) else None)
    return segment if isinstance(segment, int) else None


def has_wan_overlay(row: Json) -> bool:
    return (
        is_dict(row)
        and row.get("disabled") is not True
        and row.get("wanOverlay") in _OVERLAYS
    )
