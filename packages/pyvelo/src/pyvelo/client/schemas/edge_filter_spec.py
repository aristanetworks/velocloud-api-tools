"""What ``enterprise/getEnterpriseEdges`` filters and sorts on.

| rule | meaning |
| --- | --- |
| default | ``edge_state != NEVER_ACTIVATED`` unless the filter names ``edge_state`` |
| ``EVERY_EDGE_STATE`` | reads past the default, edges with no state included |
| ``ha_state`` | applied by pyvelo: the VCO refuses a ``haState`` filter |
| ``service_state`` | applied by pyvelo: not a VCO filter field |
| text ``==``, ``in``, ``contains`` | the VCO ignores case; pyvelo's text tests do too |
| text ``==`` and ``in`` | the VCO reads no LIKE wildcards in them |
| edge links | each edge field as ``edge.<path>`` of a link item, plus ``link_*`` |
"""

from dataclasses import replace
from typing import Final, Literal

from pyvelo.client.enums.edge import (
    ActivationState,
    EdgeServiceState,
    EdgeState,
    HaState,
    LinkMode,
    LinkNetworkType,
    LinkState,
)
from pyvelo.client.filters.spec import (
    Date,
    EnumOf,
    Field,
    Integer,
    Text,
    client,
    server,
)
from pyvelo.client.filters.wire import SortItem
from pyvelo.core.filters import EQUALITY_OPS, Condition, F, Filter, Op

_DATE_OPS: Final[frozenset[Op]] = frozenset(
    {">=", "<=", "between", "is_null", "is_not_null"}
)

EDGE_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    Field(
        "edge_id",
        Integer,
        server("id"),
        ops=EQUALITY_OPS,
        sort="server",
        item="id_",
    ),
    Field("edge_name", Text, server("name"), sort="server", item="name"),
    Field("edge_logical_id", Text, server("logicalId"), item="logical_id"),
    Field("edge_state", EnumOf(EdgeState), server("edgeState"), sort="server"),
    Field(
        "activation_state",
        EnumOf(ActivationState),
        server("activationState"),
        sort="server",
    ),
    Field(
        "service_state",
        EnumOf(EdgeServiceState),
        client("service_state"),
        sort="client",
    ),
    Field("ha_state", EnumOf(HaState), client("ha_state"), sort="client"),
    Field("model_number", Text, server("modelNumber"), sort="server"),
    Field("software_version", Text, server("softwareVersion"), sort="server"),
    Field("build_number", Text, server("buildNumber"), sort="server"),
    Field("serial_number", Text, server("serialNumber"), sort="server"),
    Field("created", Date, server("created"), ops=_DATE_OPS, sort="server"),
    Field(
        "software_updated",
        Date,
        server("softwareUpdated"),
        ops=_DATE_OPS,
        sort="server",
    ),
)

EDGE_LINK_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    *(replace(field, item="edge." + field.item_path) for field in EDGE_FILTER_FIELDS),
    Field(
        "link_id",
        Integer,
        client("link.id_"),
        ops=EQUALITY_OPS,
        sort="client",
    ),
    Field("link_logical_id", Text, client("link.logical_id"), sort="client"),
    Field("interface", Text, client("link.interface"), sort="client"),
    Field("isp", Text, client("link.isp"), sort="client"),
    Field("link_state", EnumOf(LinkState), client("link.state"), sort="client"),
    Field("link_mode", EnumOf(LinkMode), client("link.link_mode"), sort="client"),
    Field(
        "link_type", EnumOf(LinkNetworkType), client("link.network_type"), sort="client"
    ),
)

EDGE_DEFAULTS: Final[tuple[Condition, ...]] = (
    F.edge_state != EdgeState.NEVER_ACTIVATED.value,
)

# The VCO's isNot keeps rows whose edgeState is null, so the two halves cover them.
EVERY_EDGE_STATE: Final[Filter] = (F.edge_state == EdgeState.NEVER_ACTIVATED.value) | (
    F.edge_state != EdgeState.NEVER_ACTIVATED.value
)


class EdgeSortItem(SortItem):
    """One ``sortBy`` key of ``enterprise/getEnterpriseEdges``."""

    attribute: Literal[
        "id",
        "name",
        "edgeState",
        "activationState",
        "modelNumber",
        "softwareVersion",
        "buildNumber",
        "serialNumber",
        "created",
        "softwareUpdated",
    ]
