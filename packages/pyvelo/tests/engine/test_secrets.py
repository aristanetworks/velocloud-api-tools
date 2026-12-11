from typing import Annotated

import pytest
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import WanData
from pyvelo.core import VcoModel
from pyvelo.core.fields import KeyField, Secret
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Field, List, Object, schema_of
from pyvelo.engine.secrets import (
    MASK,
    HeldSecrets,
    SecretRun,
    as_provider,
    confirmed_held,
    filled,
    is_mask,
    is_secret,
    masked,
    reference,
    reference_key,
    referenced,
)
from secret_support import provider_of

from .schema_support import reachable_classes

UNSCOPED = Scope()


class Holder(VcoModel):
    password: Annotated[str, Secret()] = ""
    note: str = ""


class Outer(VcoModel):
    items: list[Holder] = ModelField(default_factory=list)
    by_name: dict[str, Holder] = ModelField(default_factory=dict)


OUTER = schema_of(Outer)


def _secret_holder() -> tuple[Object, Field]:
    return next(
        (schema_of(cls), field)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if is_secret(field)
    )


def _secret_in_items() -> tuple[Object, Field, Field]:
    return next(
        (schema_of(cls), field, secret)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if isinstance(field.node, List) and isinstance(field.node.item, Object)
        for secret in field.node.item.fields
        if is_secret(secret)
    )


def test_masked_hides_a_secret_and_nothing_else() -> None:
    root, secret = _secret_holder()
    value: dict[str, Json] = {secret.wire: "hunter2", "__other": {"a": [1, "x"]}}
    before = copy_json(value)
    out = masked(root, value, UNSCOPED)
    assert isinstance(out, dict)
    assert out[secret.wire] == MASK
    assert same_json(value, before)
    rest = {k: v for k, v in out.items() if k != secret.wire}
    assert same_json(rest, {k: v for k, v in value.items() if k != secret.wire})


def test_masked_leaves_null_as_null() -> None:
    root, secret = _secret_holder()
    value: dict[str, Json] = {secret.wire: None}
    assert same_json(masked(root, value, UNSCOPED), value)


@pytest.mark.parametrize("held", ["", []])
def test_masked_shows_an_empty_secret_as_itself(held: Json) -> None:
    root, secret = _secret_holder()
    value: dict[str, Json] = {secret.wire: held}
    assert same_json(masked(root, value, UNSCOPED), value)


@pytest.mark.parametrize("held", [["x"], [""], ["", "y"]])
def test_masked_hides_a_non_empty_secret_list(held: Json) -> None:
    root, secret = _secret_holder()
    out = masked(root, {secret.wire: held}, UNSCOPED)
    assert same_json(out, {secret.wire: MASK})


def test_masked_walks_into_list_items() -> None:
    root, field, secret = _secret_in_items()
    value: dict[str, Json] = {field.wire: [{secret.wire: "a"}, {secret.wire: None}]}
    assert same_json(
        masked(root, value, UNSCOPED),
        {field.wire: [{secret.wire: MASK}, {secret.wire: None}]},
    )


def test_is_mask_is_exactly_the_mask() -> None:
    assert is_mask(MASK)
    assert not is_mask("**")
    assert not is_mask(None)
    assert not is_secret(None)


def test_an_object_where_a_list_is_declared_is_read_both_ways() -> None:
    value: Json = {"networks": {"ispKey": "hunter2", "name": "a"}}
    assert masked(schema_of(WanData), value, UNSCOPED) == {
        "networks": {"ispKey": MASK, "name": "a"}
    }
    items: Json = {"items": {"x": {"password": "a", "note": "n"}, "password": "b"}}
    assert masked(OUTER, items, UNSCOPED) == {
        "items": {"x": {"password": MASK, "note": "n"}, "password": MASK}
    }


def test_a_list_where_a_map_is_declared_is_read_both_ways() -> None:
    value: Json = {"byName": [{"password": "a"}, {"k": {"password": "b"}}, 1]}
    assert masked(OUTER, value, UNSCOPED) == {
        "byName": [{"password": MASK}, {"k": {"password": MASK}}, 1]
    }


def test_an_entry_that_is_no_object_is_read_as_a_field() -> None:
    value: Json = {"byName": {"password": "a", "note": "n", "k": {"password": "b"}}}
    assert masked(OUTER, value, UNSCOPED) == {
        "byName": {"password": MASK, "note": "n", "k": {"password": MASK}}
    }


class Named(VcoModel):
    name: str
    password: Annotated[str, Secret()] = ""


class Roster(VcoModel):
    users: Annotated[list[Named], KeyField("name")] = ModelField(default_factory=list)


ROSTER = schema_of(Roster)


async def resolved(answers: dict[str, str], *keys: str) -> SecretRun:
    run = SecretRun(provider_of(answers), None)
    for key in keys:
        _ = run.same(key, None)
    _ = await run.resolve()
    return run


async def test_a_reordered_answer_holds_each_reference_at_its_own_item() -> None:
    sent: Json = {
        "users": [
            {"name": "a", "password": reference("ka")},
            {"name": "b", "password": reference("kb")},
        ]
    }
    stored: Json = {
        "users": [{"name": "b", "password": "pb"}, {"name": "a", "password": "pa"}]
    }
    run = await resolved({"ka": "pa", "kb": "pb"}, "ka", "kb")
    assert await confirmed_held(ROSTER, stored, sent, UNSCOPED, run) == {
        "users": [
            {"name": "b", "password": reference("kb")},
            {"name": "a", "password": reference("ka")},
        ]
    }


async def test_a_reference_is_not_held_where_the_vco_stored_nothing() -> None:
    sent: Json = {"users": [{"name": "a", "password": reference("ka")}]}
    stored: Json = {"users": [{"name": "a", "password": None}, {"name": "c"}]}
    run = await resolved({"ka": "pa"}, "ka")
    assert await confirmed_held(ROSTER, stored, sent, UNSCOPED, run) == stored


async def test_a_reference_is_not_held_where_the_vco_stored_another_value() -> None:
    sent: Json = {"users": [{"name": "a", "password": reference("ka")}]}
    stored: Json = {"users": [{"name": "a", "password": "other"}]}
    run = await resolved({"ka": "pa"}, "ka")
    assert await confirmed_held(ROSTER, stored, sent, UNSCOPED, run) == stored


async def test_a_written_int_secret_is_held() -> None:
    sent: Json = {"users": [{"name": "a", "password": reference("ka")}]}
    stored: Json = {"users": [{"name": "a", "password": 1234}]}
    run = await resolved({"ka": "1234"}, "ka")
    assert await confirmed_held(ROSTER, stored, sent, UNSCOPED, run) == sent


async def test_an_int_secret_and_each_literal_item_of_a_list_are_referenced() -> None:
    provider = HeldSecrets()
    held = referenced(1234, provider)
    listed = referenced(["a", MASK, "{ENCRYPTED}b"], provider)
    assert is_dict(held)
    assert is_list(listed)
    assert listed[1:] == [MASK, "{ENCRYPTED}b"]
    keys = [k for k in (reference_key(held), reference_key(listed[0])) if k]
    run = SecretRun(as_provider(provider), None)
    for key in keys:
        _ = run.same(key, None)
    _ = await run.resolve()
    assert filled(held, MASK, run) == "1234"
    assert filled(listed, MASK, run) == ["a", MASK, "{ENCRYPTED}b"]
