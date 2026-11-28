"""The configuration mixin's reads of module rows as stored and of their versions.

A module write reads back only the row it wrote, so these two reads leave the
rows unparsed: a row of another module that does not parse is no concern of
the write.
"""

import copy

from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.operations.configuration import (
    _read_versions,  # pyright: ignore[reportPrivateUsage]
)
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleVersion,
    GetConfiguration,
    GetConfigurationModules,
)
from pyvelo.testing import ModuleStore, make_module_json
from refs_helpers import CONFIG, DS_ID, unset_provider_module

from ._type_support import MockVcoClientFactory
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
    rows = await client.get_configuration_rows(
        GetConfiguration(id_=CONFIG, with_=[GetConfigurationWith.MODULES])
    )
    assert methods(store) == ["configuration/getConfiguration"]
    assert {row["id"]: row for row in rows} == {DS_ID: stored, BROKEN_ID: broken}


async def test_a_configuration_without_modules_has_no_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = a_store_holding(unset_provider_module())
    client = await mock_vco_client(store)
    assert await client.get_configuration_rows(GetConfiguration(id_=CONFIG)) == []


async def test_the_versions_of_a_configurations_modules_are_read_without_data(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = a_store_holding(unset_provider_module())
    _ = with_a_row_that_does_not_parse(store)
    client = await mock_vco_client(store)
    versions = await client.get_configuration_module_versions(
        GetConfigurationModules(configuration_id=CONFIG)
    )
    assert sorted(versions, key=lambda v: v.id_) == [
        ConfigurationModuleVersion(id_=DS_ID, name="deviceSettings", version="v1"),
        ConfigurationModuleVersion(id_=BROKEN_ID, name="QOS", version="v1"),
    ]
    ((_, params),) = store.requests
    assert params["noData"] is True
    named = await client.get_configuration_module_versions(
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
    assert await _read_versions(client, CONFIG, None) == {
        DS_ID: "v1",
        BROKEN_ID: "v7",
    }
    assert methods(store) == ["configuration/getConfigurationModules"]
    assert "modules" not in store.requests[0][1]
    named = await _read_versions(
        client, CONFIG, None, modules=[ConfigurationModuleName.QOS]
    )
    assert named == {BROKEN_ID: "v7"}
    assert store.requests[1][1]["modules"] == ["QOS"]
