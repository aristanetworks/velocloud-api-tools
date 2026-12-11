import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from itertools import count
from typing import Any, Final, get_args

import ui_bases
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pyvelo.client.engine_save import secret_run
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    SaveResult,
    send_plan,
)
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.secrets import MASK, HeldSecrets, SecretRun, as_provider
from pyvelo.testing import MockVcoClient, make_module_json

from .engine.laws import judged
from .engine.strategies import (
    PROPERTY_SETTINGS,
    STORED_PLACEHOLDER,
    documents,
    raw_and_edits,
    referenced_secrets,
    strip_secrets,
)
from .engine.test_names import LOOKUP
from .sequence_agreement import blank_new_ids

CONFIG: Final = 100
SAVED: Final = ("firewall", "QOS", "WAN")
EDGE_ONLY: Final = ("WAN",)
IDS: Final = {"firewall": 11, "QOS": 12, "WAN": 13}
LAYERS: Final[tuple[Layer, ...]] = get_args(Layer.__value__)


@dataclass(frozen=True)
class Save:
    layer: Layer
    stored: Mapping[str, Json | None]
    documents: Mapping[str, Json]
    profile: Mapping[str, Json] | None = None
    held: HeldSecrets = field(default_factory=HeldSecrets, compare=False)

    @property
    def target(self) -> ModuleTarget:
        if self.layer == "edge":
            return ModuleTarget(edge_id=7)
        return ModuleTarget(profile_id=CONFIG)


@st.composite
def saves(draw: st.DrawFn, layers: tuple[Layer, ...] = LAYERS) -> Save:
    layer = draw(st.sampled_from(layers))
    stored: dict[str, Json | None] = {}
    wanted_documents: dict[str, Json] = {}
    profile: dict[str, Json] | None = {} if layer == "edge" else None
    held = HeldSecrets()
    numbers = count()
    for module in SAVED:
        if layer == "profile" and module in EDGE_ONLY:
            continue
        root = schema_of(MODULE_ROOTS[module])
        inherited: Value = ABSENT
        if profile is not None and module not in EDGE_ONLY:
            inherited = profile[module] = strip_secrets(
                root, draw(documents(root, "profile"))
            )
        raw, wanted = draw(raw_and_edits(root, layer=layer, profile=inherited))
        present = module == "WAN" or draw(st.booleans())
        stored[module] = strip_secrets(root, raw) if present else None
        wanted_documents[module] = referenced_secrets(
            named(root, wanted, Scope(layer, module), profile=inherited),
            held,
            numbers,
        )
        event(f"{module}: {'stored' if present else 'inserted'}")
    return Save(layer, stored, wanted_documents, profile, held)


def store_for(save: Save) -> MockVcoClient:
    client = MockVcoClient()
    modules = [
        make_module_json(
            module,
            data,
            module_id=IDS[module],
            configuration_id=CONFIG,
            version="1",
            refs={},
        )
        for module, data in save.stored.items()
        if data is not None
    ]
    client.store.object_store.ciphertexts[STORED_PLACEHOLDER] = "STORED-PLACEHOLDER"
    client.store.add_configuration({"id": CONFIG, "name": "C", "modules": modules})
    return client


def units_of(client: MockVcoClient) -> dict[str, Unit]:
    found = {module: Unit(module, None, None, {}, {}) for module in SAVED}
    for row in client.store.rows.values():
        if row["configurationId"] == CONFIG and row["name"] in SAVED:
            found[row["name"]] = Unit(
                row["name"], row["id"], row["version"], row["data"], {}
            )
    return found


def run_of(client: MockVcoClient, save: Save) -> SecretRun:
    return secret_run(client, None, as_provider(save.held))


async def planned_with(client: MockVcoClient, save: Save) -> ConfigurationPlan:
    run = run_of(client, save)
    while True:
        plan = plan_configuration(
            save.layer,
            CONFIG,
            units_of(client),
            save.documents,
            Facts(),
            Context(names=LOOKUP, secrets=run),
            profile=save.profile,
        )
        if not await run.resolve():
            return ConfigurationPlan(plan, units_of(client), CONFIG, run)


def plan_of(client: MockVcoClient, save: Save) -> ConfigurationPlan:
    return asyncio.run(planned_with(client, save))


async def saved_async(client: MockVcoClient, save: Save) -> SaveResult:
    async def replan() -> ConfigurationPlan:
        return await planned_with(client, save)

    return await send_plan(client, save.target, await replan(), replan=replan)


def saved(client: MockVcoClient, save: Save) -> SaveResult:
    return asyncio.run(saved_async(client, save))


def first_plan(save: Save) -> ConfigurationPlan:
    planned = plan_of(store_for(save), save)
    found = refusals(planned.plan.findings)
    if found:
        event(f"refused: {found[0].rule}")
        reject()
    judged()
    return planned


def writes_of(planned: ConfigurationPlan) -> int:
    return sum(
        isinstance(step, ModuleStep) for each in planned.plan.rounds for step in each
    )


def stored_rows(client: MockVcoClient) -> dict[str, list[Any]]:
    rows: dict[str, list[Any]] = {}
    for row in client.store.rows.values():
        if row["configurationId"] == CONFIG:
            rows.setdefault(row["name"], []).append(row["data"])
    return rows


def lasting_rows(client: MockVcoClient, save: Save) -> dict[str, list[Any]]:
    return {
        module: [
            blank_new_ids(
                schema_of(MODULE_ROOTS[module]), save.stored.get(module), data
            )
            for data in held
        ]
        for module, held in stored_rows(client).items()
    }


def leftovers(value: object) -> bool:
    if is_dict(value):
        return (
            "_placeholder" in value
            or "_secret" in value
            or any(leftovers(item) for item in value.values())
        )
    if is_list(value):
        return any(leftovers(item) for item in value)
    return value == MASK


def requests_of(client: MockVcoClient) -> list[dict[str, Any]]:
    return [params for _, params in client.store.requests]


@PROPERTY_SETTINGS
@given(data=st.data())
def test_s2_a_saved_document_plans_nothing_after_a_fresh_read(
    data: st.DataObject,
) -> None:
    save = data.draw(saves())
    planned = first_plan(save)
    event(f"writes: {writes_of(planned)}")
    client = store_for(save)
    result = saved(client, save)
    assert result.failed is None
    assert result.ok
    assert plan_of(client, save).plan.rounds == ()


@PROPERTY_SETTINGS
@given(data=st.data())
def test_s3_a_save_failed_at_any_step_then_run_again_ends_as_an_unbroken_save(
    data: st.DataObject,
) -> None:
    save = data.draw(saves())
    planned = first_plan(save)
    writes = writes_of(planned)
    event(f"writes: {writes}")
    unbroken = store_for(save)
    assert saved(unbroken, save).failed is None
    for fault in range(1, writes + 1):
        client = store_for(save)
        client.store.fail_writes = {fault}
        broken = saved(client, save)
        assert broken.failed is not None
        client.store.fail_writes = set()
        again = saved(client, save)
        assert again.failed is None
        assert again.ok
        rows = stored_rows(client)
        assert all(len(held) == 1 for held in rows.values())
        assert lasting_rows(client, save) == lasting_rows(unbroken, save)


@PROPERTY_SETTINGS
@given(data=st.data())
def test_s4_no_placeholder_mask_or_secret_token_is_sent(data: st.DataObject) -> None:
    save = data.draw(saves())
    planned = first_plan(save)
    writes = writes_of(planned)
    clients: list[MockVcoClient] = []
    for fault in range(writes + 1):
        client = store_for(save)
        client.store.fail_writes = {fault} if fault else set()
        _ = saved(client, save)
        client.store.fail_writes = set()
        _ = saved(client, save)
        clients.append(client)
    for client in clients:
        assert not any(leftovers(params) for params in requests_of(client))


def _wan(classes: list[Json], *, wire: bool) -> Json:
    link = ui_bases.ui_wan_link()
    link["classesOfService"]["classesOfService"] = classes if wire else []
    wan: Json = {
        "links": [
            link | {"internalId": "00000000-0000-0000-0000-000000000043", "name": "w"}
        ]
    }
    if wire:
        return wan
    document = named(schema_of(MODULE_ROOTS["WAN"]), wan, Scope("edge", "WAN"))
    assert is_dict(document)
    links = document["links"]
    assert is_list(links)
    (exported,) = links
    assert is_dict(exported)
    exported["classes_of_service"] = {"class_id": None, "classes_of_service": classes}
    return document


def test_a_class_inserted_before_an_edited_class_saves_ok() -> None:
    old = "00000000-0000-0000-0000-00000000000f"
    new = "00000000-0000-0000-0000-00000000000e"
    stored: list[Json] = [
        {"name": "a", "bandwidthPct": 1, "dscpTags": []},
        {"name": "b", "bandwidthPct": 2, "dscpTags": [], "id": old},
    ]
    wanted: list[Json] = [
        {"name": "a", "bandwidth_percent": 1, "dscp_tags": []},
        {"name": "n", "bandwidth_percent": 5, "dscp_tags": [], "id": new},
        {"name": "b", "bandwidth_percent": 2, "dscp_tags": ["b"], "id": old},
    ]
    save = Save(
        "edge", {"WAN": _wan(stored, wire=True)}, {"WAN": _wan(wanted, wire=False)}
    )
    result = saved(store_for(save), save)
    assert result.failed is None
    assert result.ok


def test_a_first_profile_save_failed_then_run_again_holds_the_qos_segments() -> None:
    entry: Json = {
        "segment": {"segment_id": 0, "name": "Global Segment", "type_": "REGULAR"},
        "outbound": [],
    }
    save = Save(
        "profile",
        {"firewall": None, "QOS": None},
        {
            "firewall": {"segments": [entry]},
            "QOS": {"service_rate_limit": {"input_type": "rate"}, "qoe": {}},
        },
    )
    unbroken = store_for(save)
    assert saved(unbroken, save).ok
    for fault in range(1, writes_of(plan_of(store_for(save), save)) + 1):
        client = store_for(save)
        client.store.fail_writes = {fault}
        assert saved(client, save).failed is not None
        client.store.fail_writes = set()
        assert saved(client, save).ok
        assert lasting_rows(client, save) == lasting_rows(unbroken, save)
