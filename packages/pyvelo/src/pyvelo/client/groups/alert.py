"""Operations for alert."""

from __future__ import annotations

from collections.abc import Sequence

# ruff: noqa: TC003  # The catalog resolves helper annotations at runtime.
from typing import final

from pyvelo.client.attributes import helper, read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.alert_definition import (
    AlertableEventItem,
    AlertableEventsResult,
    AlertDefinitionResult,
    GetEnterpriseAlertableEvents,
    GetEnterpriseAlertDefinitions,
)


@final
class AlertGroup(Group):
    """The alert operations."""

    get_enterprise_alert_definitions = ListCall(
        method="alert/getEnterpriseAlertDefinitions",
        request=GetEnterpriseAlertDefinitions,
        attributes=read("configuration"),
        item=AlertDefinitionResult,
    )
    """List supported enterprise alert types with their default severity and
    notification settings.
    """

    _get_enterprise_alertable_events = Call(
        method="alert/getEnterpriseAlertableEvents",
        request=GetEnterpriseAlertableEvents,
        attributes=read("catalog"),
        result=AlertableEventsResult,
    )

    @helper(_get_enterprise_alertable_events.attributes)
    async def get_enterprise_alertable_events(
        self, request: GetEnterpriseAlertableEvents
    ) -> Sequence[AlertableEventItem]:
        """List the event names and descriptions available for alert notifications."""
        result = await self._get_enterprise_alertable_events.send(request)
        return result.event_list
