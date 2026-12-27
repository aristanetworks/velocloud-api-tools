"""How a module fills its ``RefOnly`` fields from the refs read with it.

A provider's data holds a stub (``{"ref": "deviceSettings:dns:primaryProvider"}``)
and nothing that says which service it is: the row of that name says it. A
module read with its refs fills ``service`` from the row of its segment.
"""

import copy
from typing import Any, cast
from uuid import UUID

import pytest
from pydantic import MISSING
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.models.configuration import (
    DeviceSettingsData,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    CssProviderRef,
    DeviceSegment,
    DnsBackupProvider,
    DnsPrimaryProvider,
    DnsProvider,
    SegmentAuthentication,
    SegmentDns,
)
from pyvelo.client.models.configuration.ref_only import (
    fill_ref_only,
)
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleList,
    ConfigurationModuleUpdate,
    DeviceSettingsConfigurationModule,
    FirewallConfigurationModule,
    GetConfiguration,
    GetConfigurationModules,
    InsertFirewallConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.core import ConfigContext, OwnsRef, RefOnly
from pyvelo.core.field_kind import Profile
from pyvelo.core.fields import get_owns_ref, get_ref_only, get_resolvable
from pyvelo.core.identity import NetworkServiceIdentity, SegmentIdentity
from pyvelo.testing import MockVcoClientFactory
from refs_helpers import (
    AUTH,
    CONFIG,
    DNS_A,
    DNS_B,
    DS_ID,
    SEG0,
    SEG0_OBJECT,
    SEG1,
    SEG1_OBJECT,
    dns,
    ds_module,
    segment_entry,
    segment_row,
    service_row,
    store_with_services,
)

PRIMARY = "deviceSettings:dns:primaryProvider"
BACKUP = "deviceSettings:dns:backupProvider"
AUTHENTICATION = "deviceSettings:authentication"
CSS_PROVIDER = "deviceSettings:css:provider"


def primary_row(logical_id: str = DNS_A, object_id: int = 701) -> dict[str, Any]:
    return service_row(PRIMARY, logical_id, object_id, SEG0_OBJECT, SEG0)


def global_segment_refs(**extra: Any) -> dict[str, Any]:
    return {"deviceSettings:segment": segment_row(0, SEG0_OBJECT, SEG0), **extra}


def primary_module(**kw: Any) -> DeviceSettingsConfigurationModule:
    """A module with a primary provider on the Global Segment, and the row of it."""
    return ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))],
        global_segment_refs(**{PRIMARY: primary_row()}),
        **kw,
    )


def dns_of(data: DeviceSettingsData, index: int = 0) -> SegmentDns:
    found = data.segments[index].dns
    assert isinstance(found, SegmentDns)
    return found


def primary_of(
    module: DeviceSettingsConfigurationModule | DeviceSettingsData, index: int = 0
) -> DnsPrimaryProvider:
    data = module if isinstance(module, DeviceSettingsData) else module.data
    found = dns_of(data, index).primary_provider
    assert isinstance(found, DnsPrimaryProvider)
    return found


def backup_of(module: DeviceSettingsConfigurationModule) -> DnsBackupProvider:
    found = dns_of(module.data).backup_provider
    assert isinstance(found, DnsBackupProvider)
    return found


def test_a_provider_is_filled_from_the_row_of_its_segment() -> None:
    module = primary_module()
    assert primary_of(module).service == UUID(DNS_A)


def test_a_provider_is_filled_with_the_row_of_its_own_segment_only() -> None:
    module = ds_module(
        [
            segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True)),
            segment_entry(1, "Voice", SEG1, dns=dns(primary=True)),
        ],
        {
            "deviceSettings:segment": [
                segment_row(0, SEG0_OBJECT, SEG0),
                segment_row(1, SEG1_OBJECT, SEG1),
            ],
            PRIMARY: [
                service_row(PRIMARY, DNS_B, 702, SEG1_OBJECT, SEG1),
                primary_row(),
            ],
        },
    )
    services = [primary_of(module, index).service for index in (0, 1)]
    assert services == [UUID(DNS_A), UUID(DNS_B)]


def test_a_provider_with_no_row_is_none() -> None:
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))],
        global_segment_refs(),
    )
    provider = primary_of(module)
    assert provider.service is None


def test_a_module_with_no_refs_key_has_none_for_every_provider() -> None:
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))], MISSING
    )
    provider = primary_of(module)
    assert provider.service is None


def test_a_module_whose_refs_were_not_read_leaves_the_field_missing() -> None:
    module = primary_module(refs_loaded=False)
    provider = primary_of(module)
    assert provider.service is MISSING
    assert module.refs_loaded is False
    assert primary_module().refs_loaded is True


def test_refs_loaded_is_in_no_dump() -> None:
    module = primary_module(refs_loaded=False)
    assert "refs_loaded" not in module.model_dump()
    assert "refsLoaded" not in module.model_dump(by_alias=True)
    assert "service" not in str(module.data.model_dump(mode="json", by_alias=True))


def test_a_module_validated_with_no_context_counts_as_loaded() -> None:
    row = primary_module().model_dump(mode="json", by_alias=True)
    module = DeviceSettingsConfigurationModule.model_validate(row)
    assert module.refs_loaded is True


def test_the_level_of_the_context_is_kept_beside_refs_loaded() -> None:
    module = primary_module(refs_loaded=False, level=ConfigContext.EDGE)
    assert module.config_context is ConfigContext.EDGE
    assert module.data.config_context is ConfigContext.EDGE


def test_data_validated_alone_leaves_the_field_missing() -> None:
    module = primary_module()
    again = type(module.data).model_validate(
        module.data.model_dump(mode="json", by_alias=True)
    )
    assert primary_of(again).service is MISSING


def test_fill_falls_back_to_the_segment_logical_id() -> None:
    # No deviceSettings:segment row: the row's segmentLogicalId names the segment.
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))],
        {PRIMARY: primary_row()},
    )
    assert primary_of(module).service == UUID(DNS_A)


def test_a_row_of_another_segment_is_not_taken_by_logical_id_when_its_object_is_known() -> (  # noqa: E501 (a test's name)
    None
):
    # The segment rows say object 502 is segment 1; the row's logical ID is
    # that of segment 0, but the object ID is looked at first.
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))],
        {
            "deviceSettings:segment": [
                segment_row(0, SEG0_OBJECT, SEG0),
                segment_row(1, SEG1_OBJECT, SEG1),
            ],
            PRIMARY: service_row(PRIMARY, DNS_A, 701, SEG1_OBJECT, SEG0),
        },
    )
    assert primary_of(module).service is None


def test_the_first_matching_row_in_read_order_is_taken() -> None:
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))],
        global_segment_refs(
            **{
                PRIMARY: [
                    primary_row(DNS_B, 702),
                    primary_row(DNS_A, 701),
                ]
            }
        ),
    )
    assert primary_of(module).service == UUID(DNS_B)


def test_a_stub_ref_names_the_row() -> None:
    module = ds_module(
        [
            segment_entry(
                0,
                "Global Segment",
                SEG0,
                dns={
                    **dns(),
                    "primaryProvider": {"ref": BACKUP},
                },
            )
        ],
        global_segment_refs(
            **{
                PRIMARY: primary_row(DNS_A, 701),
                BACKUP: service_row(BACKUP, DNS_B, 702, SEG0_OBJECT, SEG0),
            }
        ),
    )
    assert primary_of(module).service == UUID(DNS_B)


def test_an_effective_style_stub_with_no_ref_is_filled_and_keeps_no_ref() -> None:
    module = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns())],
        global_segment_refs(
            **{BACKUP: service_row(BACKUP, DNS_B, 702, SEG0_OBJECT, SEG0)}
        ),
    )
    backup = backup_of(module)
    assert backup.service == UUID(DNS_B)
    assert backup.ref is MISSING
    assert "service" not in backup.model_fields_set


def test_authentication_is_filled_from_its_row() -> None:
    module = ds_module(
        [
            segment_entry(
                0,
                "Global Segment",
                SEG0,
                authentication={"ref": AUTHENTICATION},
            )
        ],
        global_segment_refs(
            **{
                AUTHENTICATION: service_row(
                    AUTHENTICATION, AUTH, 703, SEG0_OBJECT, SEG0
                )
            }
        ),
    )
    authentication = module.data.segments[0].authentication
    assert isinstance(authentication, SegmentAuthentication)
    assert authentication.service == UUID(AUTH)


def test_a_field_outside_any_segment_takes_a_row_with_no_segment() -> None:
    holder = DnsPrimaryProvider(ref=PRIMARY)
    refs = {
        PRIMARY: [
            primary_row(DNS_A, 701),
            {**primary_row(DNS_B, 702), "segmentObjectId": None},
        ]
    }
    fill_ref_only(holder, refs)
    assert holder.service == UUID(DNS_B)
    refs = {PRIMARY: [primary_row(DNS_A, 701)]}
    fill_ref_only(holder, refs)
    assert holder.service is None


def test_the_fill_is_not_an_edit() -> None:
    module = primary_module()
    provider = primary_of(module)
    assert provider.ref == PRIMARY
    assert provider.model_fields_set == {"ref"}


def test_the_data_is_dumped_as_it_was_read() -> None:
    module = primary_module()
    dumped = module.data.model_dump(mode="json", by_alias=True)
    raw = module.raw_data
    assert isinstance(raw, dict)
    assert dumped["segments"][0]["dns"]["primaryProvider"] == {"ref": PRIMARY}
    assert (
        dumped["segments"][0]["dns"]["primaryProvider"]
        == (raw["segments"][0]["dns"]["primaryProvider"])
    )


# --- the declarations ------------------------------------------------------


def test_the_declarations_are_the_specs() -> None:
    assert get_owns_ref(DeviceSegment.model_fields["segment"]) == OwnsRef(
        "deviceSettings:segment",
        SegmentIdentity,
        by=lambda i: i.segment_id,
        value="segment_id",
        row="data.segmentId",
        level=ConfigContext.PROFILE,
    )
    assert get_owns_ref(CssProviderRef.model_fields["logical_id"]) == OwnsRef(
        CSS_PROVIDER,
        NetworkServiceIdentity,
        by=lambda i: i.logical_id,
        row="logicalId",
        per_segment=True,
    )
    css_resolvable = get_resolvable(CssProviderRef.model_fields["logical_id"])
    assert css_resolvable is not None
    assert css_resolvable.identity_type is NetworkServiceIdentity
    assert css_resolvable.attribute == "logical_id"
    for cls, name in (
        (SegmentAuthentication, AUTHENTICATION),
        (DnsPrimaryProvider, PRIMARY),
        (DnsBackupProvider, BACKUP),
    ):
        field = cls.model_fields["service"]
        assert get_ref_only(field) == RefOnly(default=name)
        resolvable = get_resolvable(field)
        assert resolvable is not None
        assert resolvable.identity_type is NetworkServiceIdentity
    assert issubclass(DnsPrimaryProvider, DnsProvider)
    assert issubclass(DnsBackupProvider, DnsProvider)


# --- the owners ------------------------------------------------------------


def test_a_provider_given_as_a_list_is_not_filled() -> None:
    module = ds_module(
        [
            segment_entry(
                0,
                "Global Segment",
                SEG0,
                dns={
                    **dns(),
                    "primaryProvider": [{"ref": PRIMARY}],
                },
            )
        ],
        global_segment_refs(**{PRIMARY: primary_row()}),
    )
    (listed,) = cast("list[DnsProvider]", dns_of(module.data).primary_provider)
    assert type(listed) is DnsProvider
    assert listed.ref == PRIMARY
    assert "service" not in type(listed).model_fields
    assert backup_of(module).service is None


# --- the client ------------------------------------------------------------


async def test_get_configuration_modules_and_an_insert_answer_are_not_loaded(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = store_with_services()
    store.add_configuration({"id": CONFIG, "name": "Profile"})
    ds = ds_module(
        [segment_entry(0, "Global Segment", SEG0, dns=dns(primary=True))],
        global_segment_refs(**{PRIMARY: primary_row()}),
    )
    store.rows[DS_ID] = copy.deepcopy(
        ds.model_dump(mode="json", by_alias=True) | {"refs": ds.raw_refs}
    )
    client = await mock_vco_client(store)

    listed = await client.configuration.get_configuration_modules(
        GetConfigurationModules(configuration_id=CONFIG, no_data=False),
        layer=Profile,
    )
    (read,) = listed
    assert isinstance(read, DeviceSettingsConfigurationModule)
    assert read.refs_loaded is False
    assert primary_of(read.data).service is MISSING

    config = await client.configuration.get_configuration(
        GetConfiguration(id_=CONFIG, with_=[GetConfigurationWith.MODULES])
    )
    assert config.modules is not MISSING
    (loaded,) = config.modules
    assert isinstance(loaded, DeviceSettingsConfigurationModule)
    assert loaded.refs_loaded is True
    assert primary_of(loaded.data).service == UUID(DNS_A)

    inserted = await client.configuration.insert_configuration_module(
        InsertFirewallConfigurationModule(
            configuration_id=CONFIG, data={"segments": []}, return_data=True
        ),
        level=ConfigContext.PROFILE,
    )
    assert isinstance(inserted, FirewallConfigurationModule)
    assert inserted.refs_loaded is False

    updated = await client.configuration.update_configuration_module(
        UpdateConfigurationModule(
            configuration_module_id=DS_ID,
            version="v1",
            update=ConfigurationModuleUpdate(
                data=ds.data.model_dump(mode="json", by_alias=True)
            ),
            return_data=True,
        )
    )
    assert isinstance(updated, DeviceSettingsConfigurationModule)
    assert updated.refs_loaded is True


def test_a_module_list_validated_with_the_flag_is_not_loaded() -> None:
    row = primary_module().model_dump(mode="json", by_alias=True)
    parsed = ConfigurationModuleList[Profile].model_validate(
        [row], context={"refs_loaded": False}
    )
    assert parsed.root[0].refs_loaded is False


@pytest.mark.parametrize("loaded", [True, False])
def test_a_module_copy_keeps_whether_its_refs_were_read(*, loaded: bool) -> None:
    module = primary_module(refs_loaded=loaded)
    assert copy.deepcopy(module).refs_loaded is loaded
