r"""What ``enterprise/getEnterpriseAlertsList`` filters and sorts on.

| rule | meaning |
| --- | --- |
| ``EVERY_ALERT`` | lifts the VCO's narrowing to configured alerts |
| sort | ``NEWEST_FIRST`` by default (the VCO's own is by ID); four keys at most |
| ``alert_type``, ``state`` | values outside ``server_values`` tested by pyvelo |
| ``*_name`` | VCO: ``contains``, ``not_contains``; case-blind; negations keep null |
| by pyvelo | other name tests, ``edge_id``, ``trigger_time``, wildcards ``%_\`` |
"""

from typing import Final

from pyvelo.client.enums.event import AlertType
from pyvelo.client.filters.spec import Date, Field, Integer, Text, Widen, client, server
from pyvelo.core.filters import EQUALITY_OPS, NULL_OPS, F, Op, S, SortKey

_NAME_SERVER_OPS: Final[frozenset[Op]] = frozenset({"contains", "not_contains"})

ALERT_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    Field(
        "alert_type",
        Text,
        server("type"),
        ops=EQUALITY_OPS,
        server_values=frozenset(str(alert_type) for alert_type in AlertType),
        sort="server",
        item="alert_type",
    ),
    Field(
        "state",
        Text,
        server("state"),
        ops=EQUALITY_OPS,
        server_values=frozenset({"NO_RECIPIENTS", "PENDING"}),
        sort="server",
        item="state",
    ),
    Field(
        "edge_name",
        Text,
        server("edgeName"),
        server_ops=_NAME_SERVER_OPS,
        item="edge_name",
    ),
    Field(
        "link_name",
        Text,
        server("linkName"),
        server_ops=_NAME_SERVER_OPS,
        item="link_name",
    ),
    Field(
        "alert_configuration_id",
        Integer,
        server("enterpriseAlertConfigurationId"),
        ops=NULL_OPS,
        item="enterprise_alert_configuration_id",
    ),
    Field("edge_id", Integer, client("edge_id"), ops=EQUALITY_OPS),
    Field(
        "trigger_time",
        Date,
        client("trigger_time"),
        ops=frozenset({">=", "<=", "between"}),
        sort="server",
        sort_name="triggerTime",
    ),
)

EVERY_ALERT: Final[Widen] = Widen(
    "alert_configuration_id",
    F.alert_configuration_id.is_null() | F.alert_configuration_id.is_not_null(),
)

NEWEST_FIRST: Final[SortKey] = S.trigger_time.desc()
