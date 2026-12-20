"""The configuration mixin's reads of module rows as stored and of their versions.

A module write reads back only the row it wrote, so these two reads leave the
rows unparsed: a row of another module that does not parse is no concern of
the write.
"""

import copy
from typing import Any

from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.module_reads import ModuleReads
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleVersion,
    DeviceSettingsConfigurationModule,
    GetConfiguration,
    GetConfigurationModules,
)
from pyvelo.testing import MockVcoClientFactory, ModuleStore, make_module_json
from refs_helpers import CONFIG, DS_ID, unset_provider_module

from .test_version_read import a_store_holding, methods

BROKEN_ID = DS_ID + 50


def with_a_row_that_does_not_parse(store: ModuleStore) -> dict[str, object]:
    """Add a QoS row whose data no model reads to *store*; return the row."""
    row = make_module_json(
        "QOS", {"segments": "not a list"}, module_id=BROKEN_ID, configuration_id=CONFIG
    )
    store.rows[BROKEN_ID] = row
    return copy.deepcopy(row)


async def test_the_rows_of_a_configuration_are_as_stored(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = a_store_holding(unset_provider_module())
    broken = with_a_row_that_does_not_parse(store)
    stored = copy.deepcopy(store.rows[DS_ID])
    client = await mock_vco_client(store)
    rows = await client.configuration.get_configuration_rows(
        GetConfiguration(id_=CONFIG, with_=[GetConfigurationWith.MODULES])
    )
    assert methods(store) == ["configuration/getConfiguration"]
    assert {row["id"]: row for row in rows} == {DS_ID: stored, BROKEN_ID: broken}


async def test_a_configuration_without_modules_has_no_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = a_store_holding(unset_provider_module())
    client = await mock_vco_client(store)
    assert (
        await client.configuration.get_configuration_rows(GetConfiguration(id_=CONFIG))
        == []
    )


async def test_the_versions_of_a_configurations_modules_are_read_without_data(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = a_store_holding(unset_provider_module())
    _ = with_a_row_that_does_not_parse(store)
    client = await mock_vco_client(store)
    versions = await client.configuration.get_configuration_module_versions.send(
        GetConfigurationModules(configuration_id=CONFIG)
    )
    assert sorted(versions, key=lambda v: v.id_) == [
        ConfigurationModuleVersion(id_=DS_ID, name="deviceSettings", version="v1"),
        ConfigurationModuleVersion(id_=BROKEN_ID, name="QOS", version="v1"),
    ]
    ((_, params),) = store.requests
    assert params["noData"] is True
    named = await client.configuration.get_configuration_module_versions.send(
        GetConfigurationModules(
            configuration_id=CONFIG, modules=[ConfigurationModuleName.QOS]
        )
    )
    assert [v.id_ for v in named] == [BROKEN_ID]


async def test_the_versions_of_all_a_configurations_modules_take_one_request(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = a_store_holding(unset_provider_module())
    _ = with_a_row_that_does_not_parse(store)
    store.rows[BROKEN_ID]["version"] = "v7"
    client = await mock_vco_client(store)
    assert await ModuleReads().versions(
        client.configuration.get_configuration_module_versions.send, CONFIG, None
    ) == {
        DS_ID: "v1",
        BROKEN_ID: "v7",
    }
    assert methods(store) == ["configuration/getConfigurationModules"]
    assert "modules" not in store.requests[0][1]
    named = await ModuleReads().versions(
        client.configuration.get_configuration_module_versions.send,
        CONFIG,
        None,
        modules=[ConfigurationModuleName.QOS],
    )
    assert named == {BROKEN_ID: "v7"}
    assert store.requests[1][1]["modules"] == ["QOS"]


VERSIONS = "configuration/getConfigurationModules"
ROWS = "configuration/getConfiguration"


def another(module: DeviceSettingsConfigurationModule, **fields: object) -> Any:
    """*module* with other *fields*: a second module of the same configuration."""
    return module.model_copy(update=fields)


async def test_one_read_gives_the_version_of_every_module_of_a_configuration(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    module = unset_provider_module()
    store = a_store_holding(module)
    _ = with_a_row_that_does_not_parse(store)
    store.rows[BROKEN_ID]["version"] = "v7"
    client = await mock_vco_client(store)
    reads = ModuleReads()
    qos = another(module, id_=BROKEN_ID, name="QOS")
    assert (
        await reads.version(
            client.configuration.get_configuration_module_versions.send, module, None
        )
        == "v1"
    )
    assert (
        await reads.version(
            client.configuration.get_configuration_module_versions.send, qos, None
        )
        == "v7"
    )
    assert methods(store) == [VERSIONS]
    assert "modules" not in store.requests[0][1]


async def test_a_module_about_to_be_written_is_read_again_and_the_others_are_not(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    module = unset_provider_module()
    store = a_store_holding(module)
    _ = with_a_row_that_does_not_parse(store)
    client = await mock_vco_client(store)
    reads = ModuleReads()
    qos = another(module, id_=BROKEN_ID, name="QOS")
    _ = await reads.version(
        client.configuration.get_configuration_module_versions.send, module, None
    )
    reads.sending(qos, None, insert=False)
    store.rows[BROKEN_ID]["version"] = "v2"
    assert (
        await reads.version(
            client.configuration.get_configuration_module_versions.send, module, None
        )
        == "v1"
    )
    assert methods(store) == [VERSIONS]
    assert (
        await reads.version(
            client.configuration.get_configuration_module_versions.send, qos, None
        )
        == "v2"
    )
    assert methods(store) == [VERSIONS, VERSIONS]
    # The version a write stored is kept.
    reads.sending(qos, None, insert=False)
    reads.stored(another(qos, version="v3"), None)
    assert (
        await reads.version(
            client.configuration.get_configuration_module_versions.send, qos, None
        )
        == "v3"
    )
    assert methods(store) == [VERSIONS, VERSIONS]


async def test_a_device_settings_write_or_an_insert_forgets_the_configuration(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    module = unset_provider_module()
    store = a_store_holding(module)
    _ = with_a_row_that_does_not_parse(store)
    client = await mock_vco_client(store)
    reads = ModuleReads()
    qos = another(module, id_=BROKEN_ID, name="QOS")
    _ = await reads.version(
        client.configuration.get_configuration_module_versions.send, qos, None
    )
    reads.sending(module, None, insert=False)  # device settings
    _ = await reads.version(
        client.configuration.get_configuration_module_versions.send, qos, None
    )
    reads.sending(qos, None, insert=True)
    _ = await reads.version(
        client.configuration.get_configuration_module_versions.send, module, None
    )
    reads.forget()
    _ = await reads.version(
        client.configuration.get_configuration_module_versions.send, module, None
    )
    assert methods(store) == [VERSIONS] * 4


async def test_rows_read_once_serve_every_module_and_a_read_back_reads_again(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    module = unset_provider_module()
    store = a_store_holding(module)
    broken = with_a_row_that_does_not_parse(store)
    client = await mock_vco_client(store)
    reads = ModuleReads()
    qos = another(module, id_=BROKEN_ID, name="QOS")
    assert (
        await reads.row(
            client.configuration.get_configuration_rows, CONFIG, None, BROKEN_ID
        )
        == broken
    )
    assert (
        await reads.row(
            client.configuration.get_configuration_rows, CONFIG, None, DS_ID
        )
        or {}
    )["id"] == DS_ID
    assert (
        len(
            await reads.all_rows(
                client.configuration.get_configuration_rows, CONFIG, None
            )
        )
        == 2
    )
    assert (
        await reads.version(
            client.configuration.get_configuration_module_versions.send, qos, None
        )
        == "v1"
    )  # from the rows
    assert methods(store) == [ROWS]
    reads.sending(qos, None, insert=False)
    assert (
        await reads.row(
            client.configuration.get_configuration_rows, CONFIG, None, DS_ID
        )
        or {}
    )["id"] == DS_ID
    assert methods(store) == [ROWS]
    _ = await reads.all_rows(
        client.configuration.get_configuration_rows, CONFIG, None
    )  # one row is unread
    _ = await reads.fresh_rows(
        client.configuration.get_configuration_rows, CONFIG, None
    )  # always reads
    assert methods(store) == [ROWS, ROWS, ROWS]
    assert (
        await reads.row(
            client.configuration.get_configuration_rows, CONFIG, None, DS_ID + 999
        )
        is None
    )
    assert methods(store) == [ROWS, ROWS, ROWS]
