"""Operations for link_quality_event."""

from __future__ import annotations

from typing import final

from pydantic import ValidationError

from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.operations._tagging import (
    PM_QOE,
)
from pyvelo.client.schemas.link_quality import (
    GetLinkQualityEvents,
    GetLinkQualityEventsResult,
)


@final
class LinkQualityEventGroup(Group):
    """The link_quality_event operations."""

    _get_link_quality_events = Call(
        method="linkQualityEvent/getLinkQualityEvents",
        request=GetLinkQualityEvents,
        attributes=OperationAttributes(
            entity="link", kind="series", effect="read", topics=frozenset({"overlay"})
        ),
        tags=frozenset({PM_QOE}),
        result=GetLinkQualityEventsResult,
    )

    @helper(
        OperationAttributes(
            entity="link", kind="series", effect="read", topics=frozenset({"overlay"})
        )
    )
    async def get_link_quality_events(
        self, request: GetLinkQualityEvents
    ) -> GetLinkQualityEventsResult:
        """Get per-link and overall Quality of Experience (QoE) scores for an Edge.

        Fetches link quality data from the VeloCloud Orchestrator that measures the
        quality of each WAN link attached to an Edge over a specified time interval. For
        each link, the response includes an aggregate totalScore, a score breakdown by
        traffic type, a timeseries of samples with pre- and post-SD-WAN-enhancement link
        states, and quality state distributions. It also provides an overallLinkQuality
        summary across all links.

        QoE scores are computed from sampled events stored on the Orchestrator. Scores
        are broken down by traffic type using integer keys: 0=Voice, 1=Video,
        2=Transactional. Quality states in distribution summaries use: 0=Offline,
        1=Unknown, 2=Red (poor), 3=Yellow (fair), 4=Green (good). Timeseries samples
        include pre/post enhancement metrics for latency (Rx/Tx), jitter (Rx/Tx), and
        loss (Rx/Tx), as well as the SD-WAN optimization action applied (None, Avoid,
        Jitter Buffer, Error Correction, Forward Error Correction).

        Use this to assess WAN link health, identify degraded links, and evaluate the
        effectiveness of SD-WAN traffic optimization on each link.

        Args:
            request: The Edge (``edge_id``, and ``enterprise_id`` when the
                caller is an operator) and the ``interval`` to score.
                ``max_samples`` is the most link quality events sampled to
                produce the time series (default 50), and ``minutes_per_sample``
                the length in minutes of the partitions events are sampled
                from; give one of them at most. ``individual_scores`` fills
                each sample with its own aggregate scores and quality state
                distribution (default false). ``links`` limits the result to
                those WAN link IDs.

        Returns:
            Array of link quality objects, one per link, each containing totalScore,
            per-traffic-type score breakdowns, timeseries samples with pre/post
            enhancement metrics, and quality state distributions. Also includes an
            overallLinkQuality summary aggregated across all links.
        """
        try:
            return await self._get_link_quality_events.send(request)
        except ValidationError:
            # VCO returns an empty list [] when no link quality data exists
            return GetLinkQualityEventsResult()

    GET_LINK_QUALITY_EVENTS_METHOD = _get_link_quality_events.method
