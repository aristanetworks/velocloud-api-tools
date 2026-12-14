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
| edge list | ``getEnterpriseEdgeList``: only operators seen honoured on a live VCO |
| edge list ``ha_state`` | applied by pyvelo; the VCO sorts it as ``ha`` |
| joined | ``profile``, ``operator_profile``, ``analytics_mode``: top level only |
| joined sort | only ``analytics_mode`` sorts |
"""

from dataclasses import replace
from typing import Final, Literal

from pyvelo.client.enums.edge import (
    ActivationState,
    EdgeServiceState,
    EdgeState,
    HaState,
    LinkEffectiveState,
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
_IS_OR_CONTAINS: Final[frozenset[Op]] = frozenset({"==", "contains"})
_NULL_TESTS: Final[frozenset[Op]] = frozenset({"is_null", "is_not_null"})
_IS_OR_NOT: Final[frozenset[Op]] = frozenset({"==", "!="})
_NAME_OPS: Final[frozenset[Op]] = EQUALITY_OPS | frozenset[Op](
    {"contains", "not_contains", "starts_with", "ends_with"}
)
_RANGE: Final[frozenset[Op]] = frozenset({"==", ">=", "<="})
_RANGE_DATE: Final[frozenset[Op]] = _RANGE | frozenset[Op]({"between"})
_JOINED_OPS: Final[frozenset[Op]] = frozenset(
    {"==", "contains", "starts_with", "is_null"}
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


def _text(name: str, vco_name: str, ops: frozenset[Op] = _IS_OR_CONTAINS) -> Field:
    return Field(name, Text, server(vco_name), ops=ops, sort="server")


def _joined(name: str, vco_name: str, *, sort: bool = False) -> Field:
    return Field(
        name,
        Text,
        server(vco_name),
        ops=_JOINED_OPS,
        sort="server" if sort else None,
        vco_only=True,
        root_only=True,
    )


EDGE_LIST_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    Field("edge_name", Text, server("name"), ops=_NAME_OPS, sort="server", item="name"),
    Field(
        "description",
        Text,
        server("description"),
        ops=_IS_OR_CONTAINS | _NULL_TESTS,
    ),
    _text("build_number", "buildNumber"),
    _text("software_version", "softwareVersion", frozenset({"contains"})),
    _text(
        "factory_software_version", "factorySoftwareVersion", frozenset({"contains"})
    ),
    _text("factory_build_number", "factoryBuildNumber"),
    _text("platform_firmware_version", "platformFirmwareVersion"),
    _text("platform_build_number", "platformBuildNumber"),
    _text("modem_firmware_version", "modemFirmwareVersion"),
    _text("modem_build_number", "modemBuildNumber"),
    _text("serial_number", "serialNumber"),
    _text("ha_serial_number", "haSerialNumber", _IS_OR_CONTAINS | _NULL_TESTS),
    _text("custom_info", "customInfo", _NULL_TESTS),
    _joined("profile", "profile"),
    _joined("operator_profile", "operatorProfile"),
    _joined("analytics_mode", "analyticsMode", sort=True),
    Field(
        "edge_id",
        Integer,
        server("id"),
        ops=_RANGE,
        sort="server",
        item="id_",
    ),
    Field("created", Date, server("created"), ops=_RANGE_DATE, sort="server"),
    Field(
        "software_updated",
        Date,
        server("softwareUpdated"),
        ops=_RANGE_DATE | frozenset[Op]({"is_null"}),
        sort="server",
    ),
    Field(
        "activation_state",
        EnumOf(ActivationState),
        server("activationState"),
        ops=_IS_OR_NOT,
        sort="server",
    ),
    Field("model_number", Text, server("modelNumber"), ops=_IS_OR_NOT, sort="server"),
    Field(
        "edge_state",
        EnumOf(EdgeState),
        server("edgeState"),
        ops=_IS_OR_NOT,
        sort="server",
    ),
    Field(
        "link_status",
        EnumOf(LinkEffectiveState),
        server("linkStatus"),
        ops=_IS_OR_NOT,
        vco_only=True,
    ),
    Field(
        "activation_time",
        Date,
        client("activation_time"),
        sort="server",
        sort_name="activationTime",
    ),
    Field(
        "ha_state", EnumOf(HaState), client("ha_state"), sort="server", sort_name="ha"
    ),
    Field(
        "edge_logical_id",
        Text,
        client("logical_id"),
        ops=EQUALITY_OPS,
        sort="server",
        sort_name="logicalId",
    ),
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


class EdgeListSortItem(SortItem):
    """One ``sortBy`` key of ``enterprise/getEnterpriseEdgeList``."""

    attribute: Literal[
        "name",
        "id",
        "created",
        "activationState",
        "modelNumber",
        "edgeState",
        "buildNumber",
        "softwareVersion",
        "factorySoftwareVersion",
        "factoryBuildNumber",
        "platformFirmwareVersion",
        "platformBuildNumber",
        "modemFirmwareVersion",
        "modemBuildNumber",
        "serialNumber",
        "haSerialNumber",
        "softwareUpdated",
        "customInfo",
        "activationTime",
        "logicalId",
        "analyticsMode",
        "ha",
    ]
