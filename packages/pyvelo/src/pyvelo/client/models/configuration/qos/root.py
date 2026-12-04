"""The ``QOS`` module's data: segments, service rate limit and QoE."""

from typing import Annotated

from pydantic import Field

from pyvelo.client.models.configuration.common import (
    find_segment,
)
from pyvelo.client.models.configuration.profile_segments import template_default
from pyvelo.core import Default, Inheritable, Layered, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.core.layers import L
from pyvelo.engine.annotations import Layering, Presence, RefersTo

from .common import ServiceRateLimitInputType
from .qoe import QoeSettings
from .segment import QosSegment


class ServiceRateLimit(VcoModel):
    enabled: bool = False
    input_type: ServiceRateLimitInputType
    value: int = 1


class QosData(Layered[L]):
    """The QoS module's data.

    The two module-level values are ``Inheritable`` and stored by presence:
    the edge may store its own, and a layer that stores none displays the
    value the packaged profile template holds. A stored ``qosClientConnector``
    is not modeled: it is kept as read.
    """

    segments: Annotated[
        list[QosSegment[L]],
        KeyField("segment.name", alt="segment.segment_id", lasting=True),
        RefersTo("segment_name", at="segment.name", if_loaded=True),
    ] = Field(default_factory=list)
    service_rate_limit: Annotated[
        Inheritable[ServiceRateLimit],
        Layering("inheritable", Presence(null_inherits=True)),
        Default(factory=template_default(ServiceRateLimit, "QOS", "serviceRateLimit")),
    ] = Field(default=...)
    qoe: Annotated[
        Inheritable[QoeSettings],
        Layering("inheritable", Presence(null_inherits=True)),
        Default(factory=template_default(QoeSettings, "QOS", "qoe")),
    ] = Field(default=...)

    def segment(self, name: str) -> QosSegment[L]:
        """The segment called *name*; a draft adds one the layer lacks."""
        return find_segment(self.segments, name=name)

    def get_segment(
        self, *, name: str | None = None, segment_id: int | None = None
    ) -> QosSegment[L]:
        return find_segment(self.segments, name=name, segment_id=segment_id)
