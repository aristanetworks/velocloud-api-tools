"""What the configuration modules share: segment metadata, group refs, lookup."""

import re
import uuid
from collections.abc import Sequence
from typing import Annotated, Final, Literal, Protocol

from pydantic import MISSING

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.core import Alias, VcoModel
from pyvelo.core.base import (
    is_dict,
)
from pyvelo.core.fields import NameOf, Resolvable
from pyvelo.core.identity import (
    AddressGroupIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
)

# Firewall rule VLAN scope. "local" restricts the rule to traffic whose
# source/destination VLAN is local to this edge; "end-to-end" matches
# traffic on a VLAN regardless of whether it is local or remote.
VlanType = Literal["local", "end-to-end"]

AddressType = Literal["IPv4", "IPv6", "IPv4v6"]
OverlayAddressPreferenceType = Literal["IPv4", "IPv6"]
RuleMatchType = Literal["prefix", "exact", "network", "netmask", "wildcard"]

# Typed references for address group and service group UUIDs.
# Used by both firewall and QoS rule match models.
AddressGroupRef = Annotated[
    uuid.UUID | MISSING, Resolvable(AddressGroupIdentity, lambda i: i.logical_id)
]
ServiceGroupRef = Annotated[
    uuid.UUID | MISSING, Resolvable(ServiceGroupIdentity, lambda i: i.logical_id)
]


class SegmentMetadata(VcoModel):
    segment_id: Annotated[int, Resolvable(SegmentIdentity, lambda i: i.segment_id)] = 0
    name: Annotated[str, NameOf(SegmentIdentity)]
    type_: Annotated[
        NetworkSegmentType,
        Alias("type"),
        Resolvable(SegmentIdentity, lambda i: i.type_),
    ] = NetworkSegmentType.REGULAR
    segment_logical_id: Annotated[
        uuid.UUID | None, Resolvable(SegmentIdentity, lambda i: i.logical_id)
    ] = None


_WHOLE_NUMBER: Final = re.compile(r"-?[0-9]+")


def segment_id_of(raw_segment: object) -> object | None:
    """The segment ID of a raw segment entry as the model reads it, or None.

    A whole number comes back as an ``int`` whatever form the VCO stored it in
    (a number, a whole-number float, or a text of digits), so a raw entry is
    matched with the parsed one. A ``bool`` and anything else come back as they
    are; None means a step to the ID is missing.
    """
    if not is_dict(raw_segment):
        return None
    descriptor = raw_segment.get("segment")
    if not is_dict(descriptor):
        return None
    value = descriptor.get("segmentId")
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and _WHOLE_NUMBER.fullmatch(value):
        return int(value)
    return value


class _HasSegment(Protocol):
    @property
    def segment(self) -> SegmentMetadata: ...


def find_segment[S: _HasSegment](
    segments: Sequence[S],
    *,
    name: str | None = None,
    segment_id: int | None = None,
) -> S:
    if name is None and segment_id is None:
        raise ValueError("Provide name or segment_id")

    for seg in segments:
        if name is not None and seg.segment.name == name:
            return seg
        if segment_id is not None and seg.segment.segment_id == segment_id:
            return seg

    available = [f"{s.segment.name} (id={s.segment.segment_id})" for s in segments]
    raise ValueError(f"Segment not found. Available: {', '.join(available)}")
