import copy
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import replace
from ipaddress import IPv4Network
from typing import Any, Final, cast

import pytest
from fake_vco import (
    CLONE,
    DELETE_EDGE,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    MOVE,
    PROVISION,
    SECRETS,
    UPDATE,
    FakeVco,
    snapshot_of,
)
from fake_vco_behaviours import NotModelled
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from fake_vco_hubs import DELETE_PROFILE
from fake_vco_renames import RENAME_EDGE, RENAME_PROFILE, UPDATE_GROUP
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.core.json import Json
from pyvelo.manage.bindings.calls import ids, send, write_module
from pyvelo.manage.bindings.calls.ids import OperationError
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.helpers import SEGMENT_REF, module_refs
from pyvelo.manage.bindings.module_writes import module_payload
from pyvelo.manage.bindings.put_helpers import with_module
from pyvelo.manage.identity import followed, ids_by_name
from pyvelo.manage.model import ResourceKey, ServiceGroup
from pyvelo.manage.model.common import GLOBAL_SEGMENT, PortRange
from pyvelo.manage.model.service_group import CodeRange, IcmpMatch
from pyvelo.manage.observe import observe
from pyvelo.manage.operations import Operation
from pyvelo.manage.operations.change import (
    AssignProfile,
    GroupUpdate,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmp,
    UpdateServiceGroupIcmpv6,
    UpdateServiceGroupTcp,
    UpdateServiceGroupUdp,
)
from pyvelo.manage.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    CreateServiceGroup,
    ProvisionEdge,
)
from pyvelo.manage.operations.delete import (
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DeleteServiceGroup,
)
from pyvelo.manage.operations.rename import (
    RENAMES,
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
    RenameServiceGroup,
)
from pyvelo.manage.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.verify import call_problems
from schedule_documents import DOCS
from schedule_helpers import GROUP, HUB, HUB_1, SPOKE, SPOKE_1, SPOKE_2

NEW_GROUP = ResourceKey("AddressGroup", "ut1-new-group")
RENAMING: Final = {"Profile": RENAME_PROFILE, "Edge": RENAME_EDGE}
PREFIXES = (IPv4Network("10.9.0.0/24"),)


def prefix_pairs(params: dict[str, Any]) -> list[tuple[str, str]]:
    return [(r["ip"], r["mask"]) for r in cast("list[dict[str, str]]", params["data"])]


def recorded(found: Snapshot, op: Operation) -> dict[ResourceKey, int | None]:
    key = op.resource
    return {key: ids_by_name(key.kind, found).get(key.name)}


async def sent(stage: str, op: Operation) -> tuple[FakeVco, int | None]:
    fake = FakeVco(stage)
    found = await snapshot_of(fake, DOCS)
    fake.calls.clear()
    made = await send(
        fake.client(),
        op,
        found,
        Desired.of(found, "v", comment_stamp=None),
        ids=recorded(found, op),
    )
    return fake, made


async def last_call(stage: str, op: Operation) -> tuple[str, dict[str, Any]]:
    fake, _ = await sent(stage, op)
    assert len(fake.calls) == 1
    return fake.calls[-1]


async def test_enable_hub_names_the_segment_object_not_the_segment() -> None:
    assert await last_call(
        "07-spoke-profile-created", EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT)
    ) == (
        ENABLE_HUB,
        {
            "id": 7590,
            "configurationId": 11871,
            "moduleId": 59415,
            "segmentObjectId": 26614,
            "enterpriseId": 1,
        },
    )


@pytest.mark.parametrize(
    ("op", "method"),
    [
        (EnableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT), ENABLE_BACKHAUL),
        (DisableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT), "edge/disableEdgeForBackHaul"),
    ],
)
async def test_hub_role_calls_take_the_same_ids(op: Operation, method: str) -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    fake.calls.clear()
    with suppress(NotModelled):
        _ = await send(
            fake.client(),
            op,
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )
    called, params = fake.calls[-1]
    assert called == method
    assert params == {
        "id": 7590,
        "configurationId": 11871,
        "moduleId": 59415,
        "segmentObjectId": 26614,
        "enterpriseId": 1,
    }
    assert len(fake.calls) == 1


async def test_provision_edge_returns_the_new_id() -> None:
    op = ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "lab-licence")
    fake, made = await sent("08-hub-designated", op)
    method, params = fake.calls[-1]
    assert len(fake.calls) == 2
    assert fake.calls[0][0] == "license/getEnterpriseEdgeLicenses"
    assert method == PROVISION
    assert params["configurationId"] == 11871
    assert params["modelNumber"] == "edge6X0"
    assert params["name"] == "ut1-spoke-1"
    assert params["edgeLicenseId"] == fake.store.object_store.licenses[0]["id"]
    assert made is not None
    assert made in fake.store.edges


async def test_provisioning_without_a_licence_sends_and_looks_up_none() -> None:
    fake, made = await sent(
        "08-hub-designated", ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", None)
    )
    ((method, params),) = fake.calls
    assert method == PROVISION
    assert "edgeLicenseId" not in params
    assert made in fake.store.edges


async def test_create_profile_returns_the_new_id() -> None:
    fake, made = await sent("00-baseline", CreateProfile(HUB))
    assert fake.calls[-1] == (
        CLONE,
        {"name": "ut1-hub", "enterpriseId": 1},
    )
    assert made is not None


async def test_set_device_secrets_off() -> None:
    assert await last_call("17-spoke-edges", SetDeviceSecretsOff(HUB_1)) == (
        SECRETS,
        {"edgeId": 7590, "value": False, "enterpriseId": 1},
    )


async def test_assign_profile_records_its_request() -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    _ = await send(
        fake.client(),
        AssignProfile(SPOKE_2, HUB),
        found,
        Desired.of(found, "v", comment_stamp=None),
        ids={},
    )
    method, params = fake.calls[-1]
    assert method == MOVE
    assert params["enterpriseId"] == 1
    assert set(params) == {"edgeId", "configurationId", "enterpriseId"}


async def test_create_address_group_returns_the_new_id() -> None:
    fake, made = await sent(
        "17-spoke-edges", CreateAddressGroup(NEW_GROUP, PREFIXES, ())
    )
    method, params = fake.calls[-1]
    assert (method, params["name"], params["type"]) == (
        INSERT_GROUP,
        "ut1-new-group",
        "address_group",
    )
    assert prefix_pairs(params) == [("10.9.0.0", "255.255.255.0")]
    assert made is not None


async def test_create_address_group_writes_addresses_then_domains() -> None:
    op = CreateAddressGroup(NEW_GROUP, PREFIXES, ("a.example.com", "B.example.net"))
    _, params = await last_call("17-spoke-edges", op)
    assert params["data"] == [
        {"ip": "10.9.0.0", "mask": "255.255.255.0", "rule_type": "prefix"},
        {"domain": "B.example.net"},
        {"domain": "a.example.com"},
    ]


STORED_PREFIX: Final[dict[str, Json]] = {
    "ip": "10.98.0.0",
    "mask": "255.255.0.0",
    "rule_type": "prefix",
}
WRITTEN_PREFIX: Final[dict[str, Json]] = {
    "ip": "10.9.0.0",
    "mask": "255.255.255.0",
    "rule_type": "prefix",
}


async def group_stored_as(data: list[dict[str, Json]]) -> tuple[FakeVco, Snapshot]:
    fake = FakeVco("17-spoke-edges")
    number = ids_by_name("AddressGroup", await snapshot_of(fake, DOCS))[GROUP.name]
    _ = await fake.client().enterprise.update_object_group.send(
        UpdateObjectGroup(id_=number, data=data, enterprise_id=1)
    )
    found = await snapshot_of(fake, DOCS)
    fake.calls.clear()
    return fake, found


async def update_stored(
    data: list[dict[str, Json]], op: Operation, *, also: tuple[GroupUpdate, ...] = ()
) -> Json:
    fake, found = await group_stored_as(data)
    _ = await send(
        fake.client(),
        op,
        found,
        Desired.of(found, "v", comment_stamp=None),
        ids={},
        also=also,
    )
    [(method, params)] = fake.calls
    assert method == UPDATE_GROUP
    return params["data"]


async def test_update_address_group_domains_keeps_its_address_rows() -> None:
    op = UpdateAddressGroupDomains(GROUP, ("login.example.com",))
    assert await update_stored([STORED_PREFIX], op) == [
        STORED_PREFIX,
        {"domain": "login.example.com"},
    ]


async def test_update_address_group_prefixes_keeps_a_domain_row_it_cannot_read() -> (
    None
):
    held: dict[str, Json] = {"domain": "*.example.org"}
    op = UpdateAddressGroupPrefixes(GROUP, PREFIXES)
    assert await update_stored([STORED_PREFIX, held], op) == [WRITTEN_PREFIX, held]


async def test_one_update_also_sends_the_runs_later_changes_to_the_group() -> None:
    stored: list[dict[str, Json]] = [STORED_PREFIX, {"domain": "old.example.com"}]
    later = UpdateAddressGroupDomains(GROUP, ("new.example.com",))
    op = UpdateAddressGroupPrefixes(GROUP, PREFIXES)
    assert await update_stored(stored, op, also=(later,)) == [
        WRITTEN_PREFIX,
        {"domain": "new.example.com"},
    ]


async def test_update_address_group_sends_its_id_and_prefixes() -> None:
    method, params = await last_call(
        "17-spoke-edges", UpdateAddressGroupPrefixes(GROUP, PREFIXES)
    )
    assert method == "enterprise/updateObjectGroup"
    assert prefix_pairs(params) == [("10.9.0.0", "255.255.255.0")]
    assert set(params) == {"id", "data", "enterpriseId"}


@pytest.mark.parametrize(
    ("stage", "op", "method"),
    [
        ("17-spoke-edges", DeleteEdge(SPOKE_1), DELETE_EDGE),
        (
            "07-spoke-profile-created",
            DeleteProfile(SPOKE),
            DELETE_PROFILE,
        ),
        (
            "07-spoke-profile-created",
            DeleteAddressGroup(GROUP),
            DELETE_GROUP,
        ),
    ],
)
async def test_deletes_send_the_resources_id(
    stage: str, op: Operation, method: str
) -> None:
    called, params = await last_call(stage, op)
    assert called == method
    assert params["enterpriseId"] == 1
    assert isinstance(params["id"], int)


async def test_another_failure_deleting_a_group_is_not_mapped() -> None:
    fake = FakeVco("07-spoke-profile-created")
    found = await snapshot_of(fake, DOCS)
    fake.fail_next(DELETE_GROUP)
    op = DeleteAddressGroup(GROUP)
    with pytest.raises(VcoOperationError, match="simulated failure"):
        _ = await send(
            fake.client(),
            op,
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids=recorded(found, op),
        )


@pytest.mark.parametrize("held", [{}, {GROUP: None}, {GROUP: 987654}])
async def test_a_delete_is_not_sent_to_an_object_that_is_not_recorded(
    held: Mapping[ResourceKey, int | None],
) -> None:
    fake = FakeVco("07-spoke-profile-created")
    found = await snapshot_of(fake, DOCS)
    fake.calls.clear()
    with pytest.raises(OperationError, match="is not the one recorded; not deleted"):
        _ = await send(
            fake.client(),
            DeleteAddressGroup(GROUP),
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids=held,
        )
    assert fake.calls == []


async def test_an_unknown_hub_is_named() -> None:
    ghost = ResourceKey("Edge", "ut1-hub-9")
    fake = FakeVco("07-spoke-profile-created")
    found = await snapshot_of(fake, DOCS)
    with pytest.raises(OperationError, match="no Edge named 'ut1-hub-9' in the VCO"):
        _ = await send(
            fake.client(),
            EnableHub(SPOKE, ghost, GLOBAL_SEGMENT),
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )
    assert fake.calls[-1][0] != ENABLE_HUB


async def test_a_profile_without_device_settings_is_named() -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    wire = found.profiles["ut1-spoke"]
    modules = {k: v for k, v in wire.modules.items() if k != "deviceSettings"}
    profiles = {**found.profiles, "ut1-spoke": replace(wire, modules=modules)}
    found = replace(found, profiles=profiles)
    with pytest.raises(OperationError, match="'ut1-spoke' has no device settings"):
        _ = await send(
            fake.client(),
            EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT),
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )


async def test_a_segment_with_no_object_id_stops_the_call() -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    wire = found.profiles["ut1-spoke"]

    def strip(module: dict[str, Json]) -> None:
        for row in module_refs(module, SEGMENT_REF):
            _ = row.pop("enterpriseObjectId", None)

    found = replace(
        found,
        profiles={
            **found.profiles,
            "ut1-spoke": with_module(wire, "deviceSettings", strip),
        },
    )
    with pytest.raises(OperationError, match="has no enterprise object ID"):
        _ = await send(
            fake.client(),
            EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT),
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )


async def test_an_address_group_row_that_is_not_an_object_stops_the_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    monkeypatch.setattr(ids, "put_address_group_prefixes", lambda *_: {"data": [1]})
    with pytest.raises(OperationError, match="not an object"):
        _ = await send(
            fake.client(),
            UpdateAddressGroupPrefixes(GROUP, PREFIXES),
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )


async def test_an_unknown_licence_is_named() -> None:
    fake = FakeVco("08-hub-designated")
    found = await snapshot_of(fake, DOCS)
    op = ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", "no-such-licence")
    with pytest.raises(OperationError, match="no licence named 'no-such-licence'"):
        _ = await send(
            fake.client(),
            op,
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )


@pytest.mark.parametrize("sends_refs", [True, False])
async def test_write_module_sends_the_version_and_the_refs_given(
    *, sends_refs: bool
) -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    module_id, data, refs = module_payload(
        found.profiles["ut1-spoke"], "deviceSettings"
    )
    version = fake.store.rows[module_id]["version"]
    await write_module(
        fake.client(),
        module_id,
        data,
        refs=refs if sends_refs else None,
        version=version,
        enterprise_id=1,
    )
    method, params = fake.calls[-1]
    assert method == UPDATE
    assert params["id"] == module_id
    assert params["enterpriseId"] == 1
    assert params["_update"] == {"data": data} | ({"refs": refs} if sends_refs else {})
    assert params["version"] == version


def new_key(old: ResourceKey) -> ResourceKey:
    return ResourceKey(old.kind, f"{old.name}-x")


RECORDED_RENAMES: Final = [
    RenameProfile(new_key(SPOKE), SPOKE.name),
    RenameEdge(new_key(SPOKE_1), SPOKE_1.name),
]


@pytest.mark.parametrize("op", RECORDED_RENAMES)
@pytest.mark.parametrize("recorded_new", [True, False])
async def test_a_profile_or_edge_rename_sends_its_id_and_new_name(
    op: RenameProfile | RenameEdge, *, recorded_new: bool
) -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    old = ResourceKey(op.resource.kind, op.old)
    number = ids_by_name(old.kind, found)[old.name]
    ids = {op.resource if recorded_new else old: number}
    fake.calls.clear()
    found = followed(found, ids)
    made = await send(
        fake.client(),
        op,
        found,
        Desired.of(found, "v", comment_stamp=None),
        ids=ids,
    )
    assert made is None
    assert fake.calls == [
        (
            RENAMING[old.kind],
            {"id": number, "enterpriseId": 1, "_update": {"name": op.resource.name}},
        )
    ]


async def test_a_group_rename_sends_its_entries_as_read() -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    number = ids_by_name("AddressGroup", found)[GROUP.name]
    entries = copy.deepcopy(fake.store.objects[number]["data"])
    fake.calls.clear()
    new = new_key(GROUP)
    _ = await send(
        fake.client(),
        RenameAddressGroup(new, GROUP.name),
        found,
        Desired.of(found, "v", comment_stamp=None),
        ids={new: number},
    )
    assert fake.calls == [
        (
            UPDATE_GROUP,
            {"id": number, "enterpriseId": 1, "name": new.name, "data": entries},
        )
    ]


@pytest.mark.parametrize("old", [SPOKE, SPOKE_1, GROUP])
async def test_a_rename_with_no_object_read_under_the_recorded_id_is_not_sent(
    old: ResourceKey,
) -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    other = ids_by_name(old.kind, found)[old.name] + 1000
    op = RENAMES[old.kind](new_key(old), old.name)
    fake.calls.clear()
    with pytest.raises(OperationError, match="with the ID recorded"):
        _ = await send(
            fake.client(),
            op,
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={op.resource: other},
        )
    with pytest.raises(OperationError, match="with the ID recorded"):
        _ = await send(
            fake.client(),
            op,
            found,
            Desired.of(found, "v", comment_stamp=None),
            ids={},
        )
    assert fake.calls == []


@pytest.mark.parametrize("old", [SPOKE, SPOKE_1, GROUP])
async def test_a_sent_rename_reads_back_as_renamed(old: ResourceKey) -> None:
    fake = FakeVco("17-spoke-edges")
    found = await snapshot_of(fake, DOCS)
    ids = {new_key(old): ids_by_name(old.kind, found)[old.name]}
    op = RENAMES[old.kind](new_key(old), old.name)
    ctx = Desired.of(found, "v", comment_stamp=None)
    _ = await send(
        fake.client(),
        op,
        followed(found, ids),
        ctx,
        ids=ids,
    )
    reread = await observe(
        fake.client(),
        enterprise=DOCS.target.enterprise,
        names=DOCS.resource_names(),
        ids=ids,
    )
    assert call_problems(op, followed(reread, ids), None, seen={}, desired={}) == ()


WEB: Final = ServiceGroup(kind="ServiceGroup", name="web", udp=(53,), tcp=(443,))
WEB_KEY: Final = ResourceKey("ServiceGroup", WEB.name)
UDP_53: Final = {"proto": 17, "port_low": 53, "port_high": 53}
TCP_443: Final = {"proto": 6, "port_low": 443, "port_high": 443}
ECHO: Final = {"proto": 1, "type": 8, "code_low": None, "code_high": None}
ECHO_V6: Final = {"proto": 58, "type": 128, "code_low": 0, "code_high": 5}


async def service_group_call(op: Operation) -> tuple[FakeVco, int]:
    fake = FakeVco("17-spoke-edges")
    made = await fake.client().enterprise.insert_object_group.send(
        InsertObjectGroup(
            name=WEB.name,
            type_=ObjectGroupType.PORT_GROUP,
            data=[UDP_53, TCP_443],
            enterprise_id=1,
        )
    )
    found = await snapshot_of(fake, replace(DOCS, service_groups={WEB.name: WEB}))
    fake.calls.clear()
    ids = {WEB_KEY: made.id_}
    _ = await send(
        fake.client(), op, found, Desired.of(found, "v", comment_stamp=None), ids=ids
    )
    return fake, made.id_


async def test_create_service_group_writes_tcp_udp_icmp_then_icmpv6_rows() -> None:
    group = ServiceGroup(
        kind="ServiceGroup",
        name="new",
        icmpv6=(IcmpMatch(type=128, code=CodeRange(low=0, high=5)),),
        icmp=(IcmpMatch(type=8),),
        udp=(53,),
        tcp=(PortRange(low=8000, high=8100), 443),
    )
    op = CreateServiceGroup(ResourceKey("ServiceGroup", "new"), group)
    _, params = await last_call("17-spoke-edges", op)
    assert (params["name"], params["type"]) == ("new", "port_group")
    assert params["data"] == [
        TCP_443,
        {"proto": 6, "port_low": 8000, "port_high": 8100},
        UDP_53,
        ECHO,
        ECHO_V6,
    ]


@pytest.mark.parametrize(
    ("op", "data"),
    [
        (
            UpdateServiceGroupTcp(WEB_KEY, (80,)),
            [{**TCP_443, "port_low": 80, "port_high": 80}, UDP_53],
        ),
        (UpdateServiceGroupUdp(WEB_KEY, ()), [TCP_443]),
        (
            UpdateServiceGroupIcmp(WEB_KEY, (IcmpMatch(type=8),)),
            [TCP_443, UDP_53, ECHO],
        ),
        (
            UpdateServiceGroupIcmpv6(
                WEB_KEY, (IcmpMatch(type=128, code=CodeRange(low=0, high=5)),)
            ),
            [TCP_443, UDP_53, ECHO_V6],
        ),
    ],
)
async def test_a_service_group_update_sends_every_row_without_its_name(
    op: Operation, data: list[Json]
) -> None:
    fake, number = await service_group_call(op)
    assert fake.calls == [
        (UPDATE_GROUP, {"id": number, "enterpriseId": 1, "data": data})
    ]


async def test_a_service_group_rename_sends_its_rows_as_read() -> None:
    renamed = ResourceKey("ServiceGroup", "web-2")
    fake, number = await service_group_call(RenameServiceGroup(renamed, WEB.name))
    assert fake.calls == [
        (
            UPDATE_GROUP,
            {
                "id": number,
                "enterpriseId": 1,
                "name": renamed.name,
                "data": [UDP_53, TCP_443],
            },
        )
    ]


async def test_a_service_group_delete_sends_its_id() -> None:
    fake, number = await service_group_call(DeleteServiceGroup(WEB_KEY))
    assert fake.calls == [(DELETE_GROUP, {"id": number, "enterpriseId": 1})]
