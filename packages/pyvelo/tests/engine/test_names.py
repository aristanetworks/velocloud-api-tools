import uuid
from collections.abc import Callable, Collection, Mapping
from typing import ClassVar

import pytest
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.device_settings.segment import VpnHub
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.config.resolver import ResolverRegistry
from pyvelo.core.enums import NetworkSegmentType
from pyvelo.core.identity import ApplicationIdentity, HubIdentity, SegmentIdentity
from pyvelo.engine.json import Json
from pyvelo.engine.names import (
    NameLookup,
    NameNotFound,
    NamesNotLoaded,
    canonical_key,
    fill_named,
    is_name,
    names_of,
    resolve_text,
)
from pyvelo.engine.schema import schema_of
from ui_bases import ui_profile

from .generate import KNOWN_APPLICATION_IDS

SEGMENT = schema_of(SegmentMetadata)
HUB = schema_of(VpnHub)
GLOBAL = SegmentIdentity(
    name="Global Segment",
    segment_id=0,
    object_id=10,
    logical_id=uuid.UUID(int=1),
)
GUEST = SegmentIdentity(
    name="Guest",
    segment_id=3,
    object_id=13,
    logical_id=uuid.UUID(int=2),
    type_=NetworkSegmentType.CDE,
)
HUB_ONE = HubIdentity(
    name="Hub One",
    kind="edge",
    type_="edgeHub",
    logical_id=uuid.UUID(int=3),
    edge_id=30,
    edge_logical_id=uuid.UUID(int=3),
    cluster_id=None,
    cluster_logical_id=None,
)


class StubTable:
    requires_load: ClassVar[bool] = False

    def __init__(self, *, loaded: bool = True) -> None:
        self.loaded: bool = loaded


class StubTableNeedingLoad(StubTable):
    requires_load: ClassVar[bool] = True


class StubLookup:
    def __init__(
        self, *known: object, tables: Mapping[type, StubTable] | None = None
    ) -> None:
        self.known: tuple[object, ...] = known
        self.tables: Mapping[type, StubTable] = (
            {SegmentIdentity: StubTable(), HubIdentity: StubTable()}
            if tables is None
            else tables
        )

    def resolver_for[T](self, identity_type: type[T], /) -> StubTable | None:
        return self.tables.get(identity_type)

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        return [i for i in self.known if isinstance(i, identity_type)]

    def lookup[T](self, key: type[T], name: str, /) -> T:
        found = self.identities(key)
        exact = [i for i in found if getattr(i, "name", None) == name]
        folded = [
            i
            for i in found
            if str(getattr(i, "name", "")).casefold() == name.casefold()
        ]
        for hits in (exact, folded):
            if hits:
                return hits[0]
        raise KeyError(name)

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        for identity in self.identities(identity_type):
            if accessor(identity) == value:
                return identity
        raise KeyError(value)


def _base_segments() -> list[SegmentIdentity]:
    found: dict[int, SegmentIdentity] = {}
    for module in ui_profile().values():
        for entry in module.get("segments", []) if isinstance(module, dict) else []:
            held = entry["segment"]
            if held["segmentId"] and "segmentLogicalId" in held:
                found[held["segmentId"]] = SegmentIdentity(
                    name=held["name"],
                    segment_id=held["segmentId"],
                    object_id=100 + held["segmentId"],
                    logical_id=uuid.UUID(held["segmentLogicalId"]),
                    type_=NetworkSegmentType.REGULAR,
                )
    return list(found.values())


LOOKUP = StubLookup(GLOBAL, GUEST, HUB_ONE, *_base_segments())
LAW_NAMES = StubLookup(
    GLOBAL,
    GUEST,
    HUB_ONE,
    *_base_segments(),
    ApplicationIdentity("Skype", KNOWN_APPLICATION_IDS[0]),
    ApplicationIdentity("Zoom", KNOWN_APPLICATION_IDS[1]),
    tables={
        SegmentIdentity: StubTable(),
        HubIdentity: StubTable(),
        ApplicationIdentity: StubTable(),
    },
)
UNLOADED = StubLookup(
    GLOBAL,
    GUEST,
    tables={SegmentIdentity: StubTableNeedingLoad(loaded=False)},
)
UNREGISTERED = StubLookup(GLOBAL, GUEST, tables={})


def test_the_resolver_registry_is_a_name_lookup() -> None:
    lookup: NameLookup = ResolverRegistry()
    assert lookup is not None


def test_a_name_resolves_to_its_id() -> None:
    field = SEGMENT.field("segment_id")
    assert is_name(field, "Guest")
    assert resolve_text(field, "Guest", LOOKUP) == GUEST.segment_id
    assert not is_name(field, "7")


def test_resolve_text_gives_json() -> None:
    assert resolve_text(SEGMENT.field("segment_logical_id"), "Guest", LOOKUP) == str(
        GUEST.logical_id
    )
    assert resolve_text(SEGMENT.field("type_"), "Guest", LOOKUP) == "CDE"
    assert resolve_text(HUB.field("type_"), "Hub One", LOOKUP) == "edgeHub"


def test_a_value_of_the_field_is_not_a_name() -> None:
    assert not is_name(SEGMENT.field("segment_logical_id"), str(uuid.UUID(int=9)))
    assert not is_name(SEGMENT.field("type_"), "CDE")
    assert not is_name(HUB.field("type_"), "edgeHubCluster")
    assert is_name(HUB.field("type_"), "Hub One")
    assert not is_name(SEGMENT.field("name"), "Guest")


def test_names_of_reads_the_marker() -> None:
    names = names_of(SEGMENT.field("name"))
    assert names is not None
    assert names.identity is SegmentIdentity
    assert names.attribute is None
    assert names_of(None) is None


def test_an_unknown_name_is_not_found() -> None:
    with pytest.raises(NameNotFound) as raised:
        _ = resolve_text(SEGMENT.field("segment_id"), "Nope", LOOKUP)
    assert raised.value.identity is SegmentIdentity
    assert raised.value.text == "Nope"


def test_names_not_loaded() -> None:
    with pytest.raises(NamesNotLoaded) as raised:
        _ = resolve_text(SEGMENT.field("segment_id"), "Guest", None)
    assert raised.value.identity is SegmentIdentity


def test_canonical_key_ignores_case() -> None:
    field = SEGMENT.field("name")
    assert canonical_key(field, "guest", LOOKUP) == "Guest"
    assert canonical_key(field, "Guest", LOOKUP) == "Guest"
    assert canonical_key(field, "nope", LOOKUP) is None
    assert canonical_key(field, "guest", None) is None
    assert canonical_key(SEGMENT.field("segment_id"), "guest", LOOKUP) is None


def test_fill_named_from_the_name() -> None:
    item: dict[str, Json] = {"name": "Guest"}
    assert fill_named(SEGMENT, item, LOOKUP) == {
        "name": "Guest",
        "segmentId": GUEST.segment_id,
        "type": "CDE",
        "segmentLogicalId": str(GUEST.logical_id),
    }
    assert item == {"name": "Guest"}


def test_fill_named_keeps_what_the_item_gives() -> None:
    item: dict[str, Json] = {"name": "Guest", "segmentId": 99}
    filled = fill_named(SEGMENT, item, LOOKUP)
    assert filled["segmentId"] == 99
    assert filled["segmentLogicalId"] == str(GUEST.logical_id)


def test_fill_named_from_an_id() -> None:
    assert fill_named(SEGMENT, {"segmentId": GUEST.segment_id}, LOOKUP) == {
        "segmentId": GUEST.segment_id,
        "name": "Guest",
        "type": "CDE",
        "segmentLogicalId": str(GUEST.logical_id),
    }
    by_uuid = fill_named(SEGMENT, {"segmentLogicalId": str(GUEST.logical_id)}, LOOKUP)
    assert by_uuid["name"] == "Guest"


def test_fill_named_of_an_unknown_name_leaves_the_item() -> None:
    assert fill_named(SEGMENT, {"name": "Nope"}, LOOKUP) == {"name": "Nope"}


def test_fill_named_of_an_unknown_id_is_not_found() -> None:
    with pytest.raises(NameNotFound) as raised:
        _ = fill_named(SEGMENT, {"segmentId": 77}, LOOKUP)
    assert raised.value.identity is SegmentIdentity
    assert raised.value.text == "77"


def test_fill_named_without_names_leaves_the_item() -> None:
    assert fill_named(SEGMENT, {"name": "Guest"}, None) == {"name": "Guest"}


def test_fill_named_does_not_read_a_kind_as_an_id() -> None:
    item: dict[str, Json] = {"type": "edgeHub"}
    assert fill_named(HUB, item, LOOKUP) == {"type": "edgeHub"}


@pytest.mark.parametrize("lookup", [UNLOADED, UNREGISTERED, ResolverRegistry()])
def test_a_name_with_no_loaded_table_is_not_loaded(lookup: NameLookup) -> None:
    with pytest.raises(NamesNotLoaded) as raised:
        _ = resolve_text(SEGMENT.field("segment_id"), "Guest", lookup)
    assert raised.value.identity is SegmentIdentity


@pytest.mark.parametrize(
    "item", [{"name": "Guest"}, {"segmentId": 3}], ids=["name", "id"]
)
def test_fill_named_with_a_table_not_loaded_is_not_loaded(
    item: dict[str, Json],
) -> None:
    with pytest.raises(NamesNotLoaded) as raised:
        _ = fill_named(SEGMENT, item, UNLOADED)
    assert raised.value.identity is SegmentIdentity


@pytest.mark.parametrize("lookup", [UNREGISTERED, ResolverRegistry()])
@pytest.mark.parametrize(
    "item", [{"name": "Guest"}, {"segmentId": 3}], ids=["name", "id"]
)
def test_fill_named_with_no_table_fills_nothing(
    lookup: NameLookup, item: dict[str, Json]
) -> None:
    assert fill_named(SEGMENT, item, lookup) == item


def test_fill_named_fills_a_nested_record_under_its_identitys_name() -> None:
    root = schema_of(FirewallSegment)
    segment = root.field("segment").wire
    filled = fill_named(root, {segment: {"name": "guest"}}, LOOKUP)
    assert filled[segment] == {
        "name": "Guest",
        "segmentId": GUEST.segment_id,
        "type": "CDE",
        "segmentLogicalId": str(GUEST.logical_id),
    }
    assert fill_named(SEGMENT, {"name": "guest"}, LOOKUP)["name"] == "guest"
