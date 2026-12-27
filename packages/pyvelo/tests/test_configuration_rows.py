"""The reads of a configuration's module rows and of their versions leave rows unparsed.

So a row of another module that does not parse does not stop them.
"""

import copy

from manage_testing import ModuleStore, store_of
from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleVersion,
    GetConfiguration,
    GetConfigurationModules,
)
from pyvelo.testing import MockVcoClientFactory, make_module_json
from refs_helpers import CONFIG, DS_ID, unset_provider_module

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
    store = store_of(unset_provider_module())
    broken = with_a_row_that_does_not_parse(store)
    stored = copy.deepcopy(store.rows[DS_ID])
    client = await mock_vco_client(store)
    rows = await client.configuration.get_configuration_rows(
        GetConfiguration(id_=CONFIG, with_=[GetConfigurationWith.MODULES])
    )
    assert [method for method, _ in store.requests] == [
        "configuration/getConfiguration"
    ]
    assert {row["id"]: row for row in rows} == {DS_ID: stored, BROKEN_ID: broken}


async def test_a_configuration_without_modules_has_no_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = store_of(unset_provider_module())
    client = await mock_vco_client(store)
    assert (
        await client.configuration.get_configuration_rows(GetConfiguration(id_=CONFIG))
        == []
    )


async def test_the_versions_of_a_configurations_modules_are_read_without_data(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = store_of(unset_provider_module())
    _ = with_a_row_that_does_not_parse(store)
    client = await mock_vco_client(store)
    send_versions = client.configuration.get_configuration_module_versions.send
    versions = await send_versions(GetConfigurationModules(configuration_id=CONFIG))
    assert sorted(versions, key=lambda v: v.id_) == [
        ConfigurationModuleVersion(id_=DS_ID, name="deviceSettings", version="v1"),
        ConfigurationModuleVersion(id_=BROKEN_ID, name="QOS", version="v1"),
    ]
    ((_, params),) = store.requests
    assert params["noData"] is True
    named = await send_versions(
        GetConfigurationModules(
            configuration_id=CONFIG, modules=[ConfigurationModuleName.QOS]
        )
    )
    assert [v.id_ for v in named] == [BROKEN_ID]


def test_a_version_row_has_no_data() -> None:
    row = ConfigurationModuleVersion.model_validate(
        {"id": 10, "name": "deviceSettings", "version": "5", "configurationId": 1}
    )
    assert (row.id_, row.name, row.version) == (10, "deviceSettings", "5")
    empty = ConfigurationModuleVersion.model_validate(
        {"id": 10, "name": "QOS", "version": None}
    )
    assert empty.version is None
