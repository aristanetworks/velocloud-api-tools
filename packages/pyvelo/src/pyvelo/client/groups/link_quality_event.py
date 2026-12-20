"""Operations for link_quality_event."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import LINK_SERIES_READ
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.link_quality import (
    GetLinkQualityEvents,
    GetLinkQualityEventsResult,
)
from pyvelo.client.tags import (
    PM_QOE,
)


@final
class LinkQualityEventGroup(Group):
    """The link_quality_event operations."""

    get_link_quality_events = Call(
        method="linkQualityEvent/getLinkQualityEvents",
        request=GetLinkQualityEvents,
        attributes=LINK_SERIES_READ,
        tags=frozenset({PM_QOE}),
        result=GetLinkQualityEventsResult,
    )
    """Read overall and per-link QoE scores, distributions and samples. Operators
    supply enterprise_id. Limit the selection with links and choose at most one of
    max_samples (default 50) and minutes_per_sample. Set individual_scores for
    per-sample scores.

    Traffic keys 0 through 3 mean voice, video, transactional and other. Quality
    states 0 through 4 mean offline, unknown, unstable, stable and good. An empty
    array means no samples.
    """
