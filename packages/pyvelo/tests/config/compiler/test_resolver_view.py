from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest
from fake_vco import FakeVco
from pyvelo.config.compiler.coverage import Coverage, Need, Population
from pyvelo.config.compiler.keys import Tenant
from pyvelo.config.compiler.resolver_view import Inventory, Listing, resolver_view
from pyvelo.core.identity import (
    AddressGroupId,
    EdgeId,
    ProfileId,
    ProfileName,
    ResolutionError,
    SegmentId,
    SegmentObjectId,
)
from pyvelo.core.json import Json
from pyvelo.resolvers import SegmentResolver

_TENANT = Tenant("fixture", 1, UUID(int=1))


def _listing(population: Population, *rows: dict[str, Json]) -> Listing:
    now = datetime.now(UTC)
    return Listing(
        Coverage(Need(_TENANT, population), now, now, "a", "full", exhausted=True), rows
    )


def _segment(number: int, oid: int) -> dict[str, Json]:
    return {
        "name": str(number),
        "logicalId": str(UUID(int=oid)),
        "id": oid,
        "type": "REGULAR",
        "data": {"segmentId": number},
    }


def test_resolver_view() -> None:
    fake = FakeVco()
    client = fake.client()
    original = SegmentResolver(client)
    group_uuid = UUID(int=8)
    segments = _listing("segments", _segment(3, 30), _segment(30, 3))
    inventory = Inventory(
        _TENANT,
        (
            segments,
            _listing(
                "address_groups",
                {
                    "name": "a",
                    "id": 30,
                    "logicalId": str(group_uuid),
                    "type": "address_group",
                },
            ),
            _listing(
                "profiles",
                {"id": 3, "name": "A"},
                {"id": 4, "name": "A"},
                {"id": 5, "name": "B", "logicalId": None},
            ),
            _listing(
                "edges",
                {
                    "id": 3,
                    "name": "A",
                    "logicalId": str(UUID(int=7)),
                    "modelNumber": "edge6X0",
                },
            ),
        ),
    )
    view = resolver_view(_TENANT, inventory, client)
    assert view.segments.lookup_key(SegmentId(3)).object_id == 30
    assert view.segments.lookup_key(SegmentObjectId(3)).segment_id == 30
    assert view.address_groups.lookup_key(AddressGroupId(30)).logical_id == group_uuid
    assert view.edges.lookup_key(EdgeId(3)).device_family == "edge6X0"
    assert view.profiles.lookup_key(ProfileId(4)).name == "A"
    with pytest.raises(ResolutionError):
        view.profiles.lookup_key(ProfileName("A"))
    with pytest.raises(ResolutionError):
        view.profiles.lookup_key(ProfileName("b"))
    copy = original.unloaded()
    copy.seed(segments.rows)
    assert copy.loaded
    assert not original.loaded
    assert fake.calls == []


def test_malformed_or_duplicate_identities_never_become_a_loaded_view() -> None:
    client = FakeVco().client()
    row: dict[str, Json] = {
        "id": 1,
        "name": "a",
        "logicalId": str(UUID(int=1)),
        "type": "address_group",
    }
    for invalid in (
        {"id": True},
        {"id": 2},
        {"logicalId": str(UUID(int=2))},
        {"name": None},
        {"enterpriseId": 2},
        {"type": "port_group", "id": 2, "logicalId": str(UUID(int=2))},
    ):
        inventory = Inventory(
            _TENANT, (_listing("address_groups", row, row | invalid),)
        )
        with pytest.raises(ValueError, match=r"ID|name|tenant|type"):
            resolver_view(_TENANT, inventory, client)
    with pytest.raises(ValueError, match="tenant"):
        resolver_view(replace(_TENANT, enterprise_id=3), Inventory(_TENANT, ()), client)
    segments = SegmentResolver(client)
    with pytest.raises(ValueError, match="segment"):
        segments.seed([_segment(0, 1), _segment(0, 2)])
    assert not segments.loaded


def test_unknown_hardware_does_not_hide_an_edge() -> None:
    row: dict[str, Json] = {
        "id": 2,
        "name": "B",
        "logicalId": str(UUID(int=2)),
        "modelNumber": "unsupported",
    }
    view = resolver_view(
        _TENANT, Inventory(_TENANT, (_listing("edges", row),)), FakeVco().client()
    )
    assert view.edges.lookup_key(EdgeId(2)).device_family is None


def test_conflicting_tenant_uuid_is_refused() -> None:
    listing = _listing(
        "profiles", {"id": 1, "name": "A", "enterpriseLogicalId": str(UUID(int=2))}
    )
    with pytest.raises(ValueError, match="tenant"):
        resolver_view(_TENANT, Inventory(_TENANT, (listing,)), FakeVco().client())
