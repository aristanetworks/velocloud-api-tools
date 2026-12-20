"""Operations for monitoring."""

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import (
    Counted,
    CountedRead,
    Group,
)
from pyvelo.client.operations._tagging import (
    PM_QOE,
)
from pyvelo.client.operations.monitoring import (
    LINK_INSIGHTS,
)
from pyvelo.client.schemas.monitoring import (
    DegradationDetailItem,
    GetLinkDegradationDetails,
    GetLinkDegradationDetailsResult,
)
from pyvelo.core.base import missing_or
from pyvelo.core.versions import Availability


@final
class MonitoringGroup(Group):
    """The monitoring operations."""

    get_link_degradation_details = CountedRead(
        attributes=OperationAttributes(
            entity="link", kind="status", effect="read", topics=frozenset({"overlay"})
        ),
        method="monitoring/getLinkDegradationDetails",
        request=GetLinkDegradationDetails,
        item=DegradationDetailItem,
        count=Counted(
            answer=GetLinkDegradationDetailsResult,
            total=lambda a: missing_or(a.total_count, None),
        ),
        tags=frozenset({PM_QOE}),
        availability=Availability(LINK_INSIGHTS),
    )
