"""Builders for the module write tests."""

import copy
from typing import Any, overload

from pydantic import MISSING
from pyvelo.client.schemas.configuration import (
    FirewallConfigurationModule,
    QosConfigurationModule,
)
from pyvelo.core.field_kind import Edge, Profile
from pyvelo.testing import make_module_json


@overload
def fw(
    raw: dict[str, Any],
    *,
    layer: type[Edge],
    module_id: int = ...,
    configuration_id: int = ...,
    version: str | None = ...,
    refs: object = ...,
) -> FirewallConfigurationModule[Edge]: ...
@overload
def fw(
    raw: dict[str, Any],
    *,
    layer: type[Profile],
    module_id: int = ...,
    configuration_id: int = ...,
    version: str | None = ...,
    refs: object = ...,
) -> FirewallConfigurationModule[Profile]: ...
def fw(  # noqa: PLR0913 (existing: split it when it next changes)
    raw: dict[str, Any],
    *,
    layer: type[Edge] | type[Profile],
    module_id: int = 1,
    configuration_id: int = 10,
    version: str | None = "v1",
    refs: object = MISSING,
) -> FirewallConfigurationModule[Edge] | FirewallConfigurationModule[Profile]:
    """A firewall module of the layer *layer*, read with *raw* as its data."""
    row = make_module_json(
        "firewall",
        copy.deepcopy(raw),
        module_id=module_id,
        configuration_id=configuration_id,
        version=version,
        refs=copy.deepcopy(refs),
    )
    if layer is Edge:
        return FirewallConfigurationModule[Edge].model_validate(row)
    return FirewallConfigurationModule[Profile].model_validate(row)


@overload
def qos_mod(
    raw: dict[str, Any],
    *,
    layer: type[Edge],
    module_id: int = ...,
    configuration_id: int = ...,
    version: str | None = ...,
) -> QosConfigurationModule[Edge]: ...
@overload
def qos_mod(
    raw: dict[str, Any],
    *,
    layer: type[Profile],
    module_id: int = ...,
    configuration_id: int = ...,
    version: str | None = ...,
) -> QosConfigurationModule[Profile]: ...
def qos_mod(
    raw: dict[str, Any],
    *,
    layer: type[Edge] | type[Profile],
    module_id: int = 1,
    configuration_id: int = 10,
    version: str | None = "v1",
) -> QosConfigurationModule[Edge] | QosConfigurationModule[Profile]:
    """A QoS module of the layer *layer*, read with *raw* as its data."""
    row = make_module_json(
        "QOS",
        copy.deepcopy(raw),
        module_id=module_id,
        configuration_id=configuration_id,
        version=version,
        refs={},
    )
    if layer is Edge:
        return QosConfigurationModule[Edge].model_validate(row)
    return QosConfigurationModule[Profile].model_validate(row)


def desc(sid: int, name: str, **extra: object) -> dict[str, object]:
    return {
        "segmentId": sid,
        "name": name,
        "type": "REGULAR",
        "segmentLogicalId": f"00000000-0000-0000-0000-{sid:012d}",
        **extra,
    }
