"""Operations for alert."""

from __future__ import annotations

from typing import TYPE_CHECKING, final

from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.operations._tagging import EVENTS
from pyvelo.client.schemas.alert_definition import (
    AlertableEventItem,
    AlertableEventsResult,
    AlertDefinitionResult,
    GetEnterpriseAlertableEvents,
    GetEnterpriseAlertDefinitions,
)

if TYPE_CHECKING:
    from collections.abc import Sequence


@final
class AlertGroup(Group):
    """The alert operations."""

    get_enterprise_alert_definitions = ListCall(
        method="alert/getEnterpriseAlertDefinitions",
        request=GetEnterpriseAlertDefinitions,
        attributes=OperationAttributes(
            entity="alert",
            kind="configuration",
            effect="read",
            topics=frozenset({"alerts"}),
        ),
        tags=frozenset({EVENTS}),
        item=AlertDefinitionResult,
    )
    """Get all supported alert definitions and default settings for an enterprise.

    Lists all alert types supported for the target enterprise along with their
    respective default configuration settings. Alert definitions describe the
    available alert types (e.g., EDGE_DOWN, LINK_DOWN, HA_FAILOVER,
    CERTIFICATE_EXPIRY) and their default parameters such as severity, notification
    behavior, and trigger conditions. These definitions serve as templates from
    which enterprise alert configurations are created. Useful for understanding what
    alerts can be configured and their default behavior.

    Returns:
        Array of alert definition objects with alert type, default severity, default
        notification settings, and configurable parameters"""

    _get_enterprise_alertable_events = Call(
        method="alert/getEnterpriseAlertableEvents",
        request=GetEnterpriseAlertableEvents,
        attributes=OperationAttributes(
            entity="alert", kind="catalog", effect="read", topics=frozenset({"alerts"})
        ),
        tags=frozenset({EVENTS}),
        result=AlertableEventsResult,
    )

    @helper(
        OperationAttributes(
            entity="alert", kind="catalog", effect="read", topics=frozenset({"alerts"})
        )
    )
    async def get_enterprise_alertable_events(
        self, request: GetEnterpriseAlertableEvents
    ) -> Sequence[AlertableEventItem]:
        """Get all enterprise event types that can be configured for alerting.

        Returns the list of enterprise event types that support alert notification
        configuration. When these event types are configured for alerting, the system
        will send alert notifications (email, webhook, etc.) whenever such events occur.
        Not all events support alerting -- this method returns only those that do.
        Useful for understanding which events can trigger alert notifications and for
        building alert configuration interfaces.

        Returns:
            Array of alertable event type objects with eventName and severity
        """
        result = await self._get_enterprise_alertable_events.send(request)
        return result.event_list
