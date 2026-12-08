import copy
from typing import TYPE_CHECKING, Any, Final, cast

import pytest
from engine_save_support import EDGE_CONFIG, EDGE_ID, world
from pyvelo.client.models.configuration.device_settings import families
from pyvelo.client.schemas.edge import (
    CompositeDeviceSettingsModule,
    EdgeConfigurationModulesResult,
)
from pyvelo.config import build_default_pipeline
from pyvelo.engine.diff import Add, Remove, Set
from pyvelo.engine.effective import compare_effective, effective
from pyvelo.engine.effective_comparison import project
from pyvelo.engine.inventory import block_view
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import view as real_view
from pyvelo.testing import MockVcoClient, make_module_json
from refs_helpers import CONFIG

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

STACK: Final = "edge/getEdgeConfigurationStack"
EDGE_DS_ID: Final = 77
COMPOSED: Final = "edge/getEdgeConfigurationModules"
EDGE_NAME: Final = "Branch One"
SETTINGS: Final[dict[str, Any]] = {
    "segments": [
        {
            "segment": {"segmentId": 0, "name": "Global Segment"},
            "routes": {"static": [], "staticV6": []},
        }
    ],
    "routedInterfaces": [{"name": "GE3", "segmentId": -1}],
    "lan": {"interfaces": [], "networks": []},
}


def stocked() -> MockVcoClient:
    client = world()
    client.store.rows[EDGE_DS_ID] = make_module_json(
        "deviceSettings",
        copy.deepcopy(SETTINGS),
        module_id=EDGE_DS_ID,
        configuration_id=EDGE_CONFIG,
    )
    client.store.add_edge(
        EDGE_ID,
        logical_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        name=EDGE_NAME,
        model_number="edge520",
    )
    composed = copy.deepcopy(SETTINGS)
    composed["segments"][0]["segment"]["serviceVlan"] = None
    client.store.composed[EDGE_ID] = {"deviceSettings": composed}
    return client


def count(client: MockVcoClient, method: str) -> int:
    return sum(1 for each, _ in client.store.requests if each == method)


async def test_compare_effective_reads_the_stack_and_the_composed_once() -> None:
    client = stocked()
    pipeline = build_default_pipeline(client)
    state = await pipeline.load(EDGE_ID)
    client.store.requests.clear()
    edits = await pipeline.compare_effective(EDGE_ID)
    assert (count(client, STACK), count(client, COMPOSED)) == (1, 1)
    held = state.loaded.units["deviceSettings"].raw
    inherited = state.loaded.profile_units
    assert inherited is not None
    expected = compare_effective(
        schema_of(MODULE_ROOTS["deviceSettings"]),
        held,
        inherited["deviceSettings"].raw,
        cast("Json", client.store.composed[EDGE_ID]["deviceSettings"]),
        "edge520",
        edge_refs=state.loaded.units["deviceSettings"].refs,
        profile_refs=inherited["deviceSettings"].refs,
    )
    assert isinstance(edits, tuple)
    assert edits == expected


async def test_a_view_of_an_edge_sees_its_model_block_as_reading_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = stocked()
    (profile_id,) = [
        key
        for key, row in client.store.rows.items()
        if row.get("name") == "deviceSettings" and row.get("configurationId") == CONFIG
    ]
    data = client.store.rows[profile_id]["data"]
    data["routedInterfaces"] = [{"name": "ROOT", "segmentId": -1}]
    data["models"] = {
        families.block_key("edge520"): {
            "routedInterfaces": [{"name": "GE3", "segmentId": -1, "override": False}],
            "lan": {"interfaces": [], "networks": []},
        }
    }
    state = await build_default_pipeline(client).load(EDGE_ID)
    seen: dict[str, Any] = {}

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return real_view(*args, **kwargs)

    monkeypatch.setattr("pyvelo.config.state.view", spy)
    _ = state.view("deviceSettings")
    assert state.profile_units is not None
    model = state.facts.models.get(state.configuration_id)
    assert seen["profile"] == block_view(
        state.profile_units["deviceSettings"].raw, model
    )


async def test_compare_effective_of_an_unknown_edge_is_refused_naming_it() -> None:
    pipeline = build_default_pipeline(stocked())
    with pytest.raises(LookupError, match="No Such Edge"):
        _ = await pipeline.compare_effective("No Such Edge")


@pytest.mark.xfail(strict=True, reason="edge row outside the model block")
async def test_compare_effective_names_the_difference_from_the_composed_settings() -> (
    None
):
    client = stocked()
    pipeline = build_default_pipeline(client)
    loaded = (await pipeline.load(EDGE_ID)).loaded
    inherited = loaded.profile_units
    assert inherited is not None
    seen = effective(
        schema_of(MODULE_ROOTS["deviceSettings"]),
        loaded.units["deviceSettings"].raw,
        inherited["deviceSettings"].raw,
        "edge520",
    ).value
    project(
        seen,
        loaded.units["deviceSettings"].raw,
        "edge520",
        loaded.units["deviceSettings"].refs,
        inherited["deviceSettings"].refs,
        merged=True,
        country=None,
    )
    changed = copy.deepcopy(seen)
    assert isinstance(changed, dict)
    segments = changed["segments"]
    assert isinstance(segments, list)
    first = segments[0]
    assert isinstance(first, dict)
    segment = first["segment"]
    assert isinstance(segment, dict)
    segment["serviceVlan"] = None
    interfaces = changed["routedInterfaces"]
    assert isinstance(interfaces, list)
    interface = interfaces[0]
    assert isinstance(interface, dict)
    interface["name"] = "GE4"
    client.store.composed[EDGE_ID] = {"deviceSettings": changed}
    edits = await pipeline.compare_effective(EDGE_ID)
    assert edits == (
        Remove(
            Path((FieldStep("routedInterfaces"), ItemStep("GE3"))),
            {"name": "GE3", "segmentId": -1},
        ),
        Add(
            Path((FieldStep("routedInterfaces"),)),
            {"name": "GE4", "segmentId": -1},
            None,
        ),
    )


async def test_compare_effective_without_composed_settings_is_refused() -> None:
    client = stocked()
    client.store.composed[EDGE_ID] = {"deviceSettings": None}
    with pytest.raises(
        LookupError, match=f"no composed device settings for edge {EDGE_ID}"
    ):
        _ = await build_default_pipeline(client).compare_effective(EDGE_ID)


async def test_compare_effective_with_a_composed_module_lacking_data_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = stocked()
    answer = EdgeConfigurationModulesResult.model_construct(
        device_settings=CompositeDeviceSettingsModule.model_construct()
    )

    async def modules(_request: object) -> EdgeConfigurationModulesResult:
        return answer

    monkeypatch.setattr(client, "get_edge_configuration_modules", modules)
    with pytest.raises(
        LookupError, match=f"no composed device settings for edge {EDGE_ID}"
    ):
        _ = await build_default_pipeline(client).compare_effective(EDGE_ID)


async def test_compare_effective_uses_raw_reference_rows_without_writes() -> None:
    client = stocked()
    client.store.rows[EDGE_DS_ID]["refs"] = {
        "deviceSettings:segment": {
            "data": {"segmentId": 0, "serviceVlan": 42},
            "id": 12,
            "configurationId": EDGE_CONFIG,
            "moduleId": EDGE_DS_ID,
            "logicalId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab",
            "enterpriseObjectId": 123,
        },
    }
    pipeline = build_default_pipeline(client)
    edits = await pipeline.compare_effective(EDGE_ID)
    path = Path(
        (
            FieldStep("segments"),
            ItemStep("Global Segment"),
            FieldStep("segment"),
            FieldStep("serviceVlan"),
        )
    )
    assert Set(path, before=42, after=None) in edits
    assert (count(client, STACK), count(client, COMPOSED)) == (1, 1)
    assert all("update" not in method.lower() for method, _ in client.store.requests)
