import asyncio
import logging
from collections.abc import Callable
from typing import Final, override

from hypothesis import HealthCheck, event, given, reject, settings
from hypothesis import strategies as st
from pyvelo.client.engine_save import secret_run
from pyvelo.client.plan_send import ConfigurationPlan, SaveResult, send_plan
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.secrets import (
    is_mask,
    masked,
    reference_keys,
)
from pyvelo.testing import MockVcoClient
from secret_support import provider_of

from tests.test_laws_save import (  # pyright: ignore[reportImplicitRelativeImport] (tests is a package)
    SAVED,
    Save,
    first_plan,
    planned_with,
    saved,
    saved_async,
    saves,
    store_for,
)

from .laws import judged
from .strategies import PROPERTY_SETTINGS

SECRET_LAWS: Final = settings(
    PROPERTY_SETTINGS,
    suppress_health_check=[HealthCheck.filter_too_much, HealthCheck.too_slow],
)
BANNED: Final = ("SENTINEL-", "DECRYPTED-", "STORED-PLACEHOLDER", "FLIPPED-")


class Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.texts: list[str] = []

    @override
    def emit(self, record: logging.LogRecord) -> None:
        self.texts.extend((self.format(record), repr(record.args), str(record.msg)))


def _cipher(value: Json, marked: Json, make: Callable[[str], str]) -> Json:
    if is_mask(marked):
        if isinstance(value, str) and value.startswith("SENTINEL-"):
            return make(value)
        if is_list(value):
            return [_cipher(item, marked, make) for item in value]
        return value
    if is_dict(value) and is_dict(marked):
        return {
            key: _cipher(item, marked.get(key), make) for key, item in value.items()
        }
    if is_list(value) and is_list(marked) and len(value) == len(marked):
        return [_cipher(item, marked[i], make) for i, item in enumerate(value)]
    return value


def ciphered(client: MockVcoClient, answer: Callable[[int, str], str]) -> int:
    made: list[str] = []

    def make(plain: str) -> str:
        number = len(made)
        text = f"{{ENCRYPTED}}c-{number}"
        client.store.object_store.ciphertexts[text] = answer(number, plain)
        made.append(text)
        return text

    for row in client.store.rows.values():
        if row.get("name") in SAVED:
            root = schema_of(MODULE_ROOTS[row["name"]])
            row["data"] = _cipher(row["data"], masked(root, row["data"], Scope()), make)
    return len(made)


def secret_saves() -> st.SearchStrategy[Save]:
    # Only the edge-only WAN module holds secret fields.
    return saves(layers=("edge",)).filter(
        lambda save: any(reference_keys(d) for d in save.documents.values())
    )


def shown(planned: ConfigurationPlan) -> list[str]:
    texts = [repr(planned), repr(planned.plan), repr(planned.plan.findings)]
    for each in planned.plan.rounds:
        texts.extend(repr(getattr(step, "data", step)) for step in each)
    for finding in planned.plan.findings:
        texts.extend((repr(finding), repr(finding.data), str(finding)))
    return texts


def result_shown(result: SaveResult) -> list[str]:
    texts = [repr(result), repr(result.secrets), repr(result.lost)]
    for finding in result.findings:
        texts.extend((repr(finding), repr(finding.data)))
    if result.failed is not None:
        texts.extend((str(result.failed[1]), repr(result.failed[1])))
    return texts


async def _outputs(save: Save) -> list[str]:
    texts: list[str] = []
    client = store_for(save)
    first = await planned_with(client, save)
    texts.extend(shown(first))
    texts.extend(result_shown(await saved_async(client, save)))
    ciphered(client, lambda number, _: f"DECRYPTED-{number}")
    again = await planned_with(client, save)
    texts.extend(shown(again))
    texts.extend(result_shown(await saved_async(client, save)))
    broken = store_for(save)
    broken.store.fail_writes = {1}
    texts.extend(result_shown(await saved_async(broken, save)))
    bare = store_for(save)
    run = secret_run(bare, None, provider_of({}))
    missing = ConfigurationPlan(first.plan, first.units, first.configuration_id, run)
    texts.extend(shown(missing))
    texts.extend(result_shown(await send_plan(bare, save.target, missing)))
    return texts


@SECRET_LAWS
@given(save=secret_saves())
def test_no_secret_value_in_any_output(save: Save) -> None:
    first_plan(save)
    records = Records()
    root = logging.getLogger()
    before = root.level
    root.addHandler(records)
    root.setLevel(logging.DEBUG)
    try:
        texts = asyncio.run(_outputs(save))
    finally:
        root.removeHandler(records)
        root.setLevel(before)
    event(f"references: {sum(len(reference_keys(d)) for d in save.documents.values())}")
    for text in [*texts, *records.texts]:
        assert not any(word in text for word in BANNED)


def _converted(save: Save, flip: int) -> tuple[MockVcoClient, int, list[str]]:
    client = store_for(save)
    assert saved(client, save).failed is None
    if refusals(asyncio.run(planned_with(client, save)).plan.findings):
        reject()
    plains: set[str] = set()

    def answer(number: int, plain: str) -> str:
        if (flip >> number) & 1:
            plains.add(plain)
            return f"FLIPPED-{number}"
        return plain

    total = ciphered(client, answer)
    flipped = sorted(
        key
        for document in save.documents.values()
        for key in reference_keys(document)
        if save.held.value(key) in plains
    )
    return client, total, flipped


def _references_planned(planned: ConfigurationPlan) -> list[str]:
    return sorted(
        key
        for each in planned.plan.rounds
        for step in each
        if isinstance(step, ModuleStep)
        for key in reference_keys(step.data)
    )


@SECRET_LAWS
@given(save=secret_saves())
def test_equal_secrets_plan_nothing(save: Save) -> None:
    first_plan(save)
    client, total, _ = _converted(save, 0)
    event(f"ciphertexts: {min(total, 3)}")
    planned = asyncio.run(planned_with(client, save))
    assert planned.plan.rounds == ()
    run = planned.secrets
    assert run is not None
    assert (run.counts.decrypts > 0) == (total > 0)
    judged()


@SECRET_LAWS
@given(save=secret_saves(), flip=st.integers(min_value=0, max_value=2**32 - 1))
def test_each_differing_secret_is_one_set(save: Save, flip: int) -> None:
    first_plan(save)
    client, total, flipped = _converted(save, flip)
    event(f"flipped: {min(len(flipped), 3)} of {min(total, 3)}")
    planned = asyncio.run(planned_with(client, save))
    assert _references_planned(planned) == flipped
    assert (planned.plan.rounds == ()) == (not flipped)
    judged()
