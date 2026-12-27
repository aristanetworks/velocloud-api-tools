"""The reads of a configuration and its modules give the JSON the VCO sent."""

import copy

from manage_testing import ModuleStore
from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleVersion,
    GetConfiguration,
    GetConfigurationModules,
)
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.testing import MockVcoClientFactory, make_module_json

CONFIG = 100


def two_module_store() -> ModuleStore:
    store = ModuleStore()
    store.add_configuration({"id": CONFIG, "name": "Profile 100"})
    for module_id, name, data in (
        (10, "deviceSettings", {"segments": [], "vendorKey": 1}),
        (11, "QOS", {"segments": "not a list"}),
    ):
        store.rows[module_id] = make_module_json(
            name, data, module_id=module_id, configuration_id=CONFIG
        )
    return store


async def test_the_rows_of_a_configuration_are_as_stored(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = two_module_store()
    stored = copy.deepcopy(store.rows)
    client = await mock_vco_client(store)
    rows = await client.configuration.get_configuration_rows(
        GetConfiguration(id_=CONFIG, with_=[GetConfigurationWith.MODULES])
    )
    assert [method for method, _ in store.requests] == [
        "configuration/getConfiguration"
    ]
    assert {row["id"]: row for row in rows} == stored


async def test_a_configuration_without_modules_has_no_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(two_module_store())
    assert (
        await client.configuration.get_configuration_rows(GetConfiguration(id_=CONFIG))
        == []
    )


async def test_a_configuration_is_read_whole(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = two_module_store()
    client = await mock_vco_client(store)
    found = await client.configuration.get_configuration(
        GetConfiguration(id_=CONFIG, with_=[GetConfigurationWith.MODULES])
    )
    assert (found["id"], found["name"]) == (CONFIG, "Profile 100")
    assert found["modules"] == list(store.rows.values())


async def test_the_modules_of_a_configuration_are_as_stored(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = two_module_store()
    client = await mock_vco_client(store)
    read = client.configuration.get_configuration_modules
    assert await read(GetConfigurationModules(configuration_id=CONFIG)) == list(
        store.rows.values()
    )
    assert await read(
        GetConfigurationModules(
            configuration_id=CONFIG, modules=[ConfigurationModuleName.QOS]
        )
    ) == [store.rows[11]]


async def test_the_versions_of_a_configurations_modules_are_read_without_data(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = two_module_store()
    client = await mock_vco_client(store)
    versions = await client.configuration.get_configuration_module_versions.send(
        GetConfigurationModules(configuration_id=CONFIG)
    )
    assert versions == [
        ConfigurationModuleVersion(
            id_=row["id"], name=row["name"], version=row["version"]
        )
        for row in store.rows.values()
    ]
    ((_, params),) = store.requests
    assert params["noData"] is True


async def test_an_edges_stack_is_its_own_configuration_and_its_profiles(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    store = two_module_store()
    store.add_configuration({"id": 200, "name": "Edge Specific Profile"})
    store.add_stack(200, CONFIG, edge_id=7)
    client = await mock_vco_client(store)
    own, profile = await client.edge.get_edge_configuration_stack(
        GetEdgeConfigurationStack(edge_id=7)
    )
    assert (own["id"], own["modules"]) == (200, [])
    assert (profile["id"], profile["modules"]) == (CONFIG, list(store.rows.values()))
