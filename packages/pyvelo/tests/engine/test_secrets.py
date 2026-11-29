from pyvelo.engine.json import Json, copy_json, same_json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Field, List, Object, schema_of
from pyvelo.engine.secrets import MASK, is_mask, is_secret, masked

from .schema_support import reachable_classes

UNSCOPED = Scope()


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
