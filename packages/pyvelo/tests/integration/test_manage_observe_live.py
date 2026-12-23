"""Live, read-only: VCO_HOST, VCO_TOKEN and PYVELO_IT_CONFIG_PREFIX."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any

import pytest
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import (
    GetEnterprise,
    GetEnterpriseEdgeList,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.observe import observe
from pyvelo.manage.read import read_snapshot

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pyvelo.client import VcoClient
    from pyvelo.manage.ownership import Kind

PREFIX = os.environ.get("PYVELO_IT_CONFIG_PREFIX", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.asyncio(loop_scope="session"),
    pytest.mark.skipif(not PREFIX, reason="PYVELO_IT_CONFIG_PREFIX not set"),
]


def _prefixed(rows: list[dict[str, Any]]) -> frozenset[str]:
    return frozenset(
        name for row in rows if (name := str(row["name"])).startswith(PREFIX)
    )


async def test_lab_enterprise_reads(vco_client: VcoClient) -> None:
    enterprise = await vco_client.enterprise.get_enterprise.send(GetEnterprise())
    profiles = await vco_client.enterprise.get_enterprise_configuration_rows(
        GetEnterpriseConfigurations()
    )
    edges = await vco_client.enterprise.get_enterprise_edge_list_rows(
        GetEnterpriseEdgeList()
    )
    groups = await vco_client.enterprise.get_object_group_rows(
        GetObjectGroups(type_=ObjectGroupType.ADDRESS_GROUP)
    )
    names: Mapping[Kind, frozenset[str]] = {
        "Profile": _prefixed(profiles),
        "Edge": _prefixed(edges),
        "AddressGroup": _prefixed(groups),
    }
    assert names["Profile"]
    assert names["Edge"]

    found = await observe(vco_client, enterprise=enterprise.name, names=names, ids={})
    observations = read_snapshot(found)

    assert set(observations) == {
        ResourceKey(kind, name) for kind, named in names.items() for name in named
    }
    for key, observation in observations.items():
        assert () not in observation.held, key
        if key.kind != "Edge" or ("vlans",) in observation.held:
            continue
        edge = observation.value
        assert isinstance(edge, Edge)
        profile = observations[ResourceKey("Profile", edge.profile)].value
        assert isinstance(profile, Profile)
        per_edge = {
            name
            for name, vlan in profile.vlans.items()
            if vlan.addressing.mode == "per_edge"
        }
        assert set(edge.vlans) <= per_edge, key
        assert edge.vlans or not per_edge, key
