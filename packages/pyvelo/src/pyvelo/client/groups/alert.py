"""Operations for alert."""

from __future__ import annotations

from collections.abc import Sequence

# ruff: noqa: TC003  # The catalog resolves helper annotations at runtime.
from typing import final

from pyvelo.client.attributes import ALERT_CONFIGURATION_READ, read
from pyvelo.client.endpoints import Call, Group, ListCall, shaped
from pyvelo.client.schemas.alert_definition import (
    AlertableEventItem,
    AlertableEventsResult,
    AlertDefinitionResult,
    GetEnterpriseAlertableEvents,
    GetEnterpriseAlertDefinitions,
)
from pyvelo.client.tags import EVENTS


@final
class AlertGroup(Group):
    """The alert operations."""

    get_enterprise_alert_definitions = ListCall(
        method="alert/getEnterpriseAlertDefinitions",
        request=GetEnterpriseAlertDefinitions,
        attributes=ALERT_CONFIGURATION_READ,
        tags=frozenset({EVENTS}),
        item=AlertDefinitionResult,
    )
    """List supported enterprise alert types with their default severity and
    notification settings.
    """

    _get_enterprise_alertable_events = Call(
        method="alert/getEnterpriseAlertableEvents",
        request=GetEnterpriseAlertableEvents,
        attributes=read("alert", "catalog", "alerts"),
        tags=frozenset({EVENTS}),
        result=AlertableEventsResult,
    )

    @shaped(_get_enterprise_alertable_events)
    async def get_enterprise_alertable_events(
        self, request: GetEnterpriseAlertableEvents
    ) -> Sequence[AlertableEventItem]:
        """List the event names and descriptions available for alert notifications."""
        result = await self._get_enterprise_alertable_events.send(request)
        return result.event_list
