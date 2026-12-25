"""What the configuration modules share: segment metadata, group refs, segment lookup.

``SegmentMetadata`` is the ``segment`` descriptor of a segment entry, and
``find_segment`` finds an entry of a module by its name or ID.
"""

import uuid
from collections.abc import Sequence
from typing import Annotated, Literal, Protocol

from pydantic import MISSING

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.core import Alias, VcoModel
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
