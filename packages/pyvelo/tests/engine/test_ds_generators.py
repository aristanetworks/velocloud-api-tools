import random
from typing import Final, override

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, document, target
from pyvelo.engine.json import ABSENT, Json, is_dict, is_list
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.validate import Sets, violations

from .ds_typical import (
    SelectorCase,
    device_settings_cases,
    ds_typical,
    inactive_places,
    nsd_edited,
    nsd_lists,
    selector_case,
    selector_cases,
    with_inactive,
)
from .laws import judged
from .strategies import PROPERTY_SETTINGS, strip_secrets

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
EDITABLE: Final = ("cost", "preferred", "advertise")
FIXED: Final = frozenset(
    {
        "fixed_list_item_added",
        "fixed_list_item_removed",
        "fixed_list_order",
        "fixed_list_item_changed",
    }
)


def _scope(layer: Layer) -> Scope:
    return Scope(layer, "deviceSettings")


@given(device_settings_cases())
@PROPERTY_SETTINGS
def test_v1_every_drawn_device_settings_value_is_valid(
    case: tuple[Layer, Json, Sets],
) -> None:
    layer, value, sets = case
    judged()
    edge = layer == "edge"
    found = violations(DS, value, _scope(layer), sets, stored=ABSENT, complete=edge)
    assert found == ()


@given(selector_cases())
@PROPERTY_SETTINGS
def test_v1_holds_for_drawn_selectors(case: SelectorCase) -> None:
    event("names a member" if case.named else "sentinels only")
    judged()
    modules = case.modules
    found = judge_save(case.kind, modules, modules, case.profile, model=case.model)
    assert found == ()


def test_a_quarter_of_drawn_configurations_name_a_member() -> None:
    drawn = [selector_case(random.Random(seed)) for seed in range(200)]
    assert sum(1 for case in drawn if case.named) >= len(drawn) / 4


def _key(route: Json) -> tuple[Json, ...]:
    assert is_dict(route)
    parts = ("nsdLogicalId", "gatewayLogicalId", "gateway", "cidrIp", "cidrPrefix")
    return tuple(route.get(part) for part in parts)


def _fixed_part(route: Json) -> Json:
    assert is_dict(route)
    return {k: v for k, v in route.items() if k not in EDITABLE}


@given(device_settings_cases(), st.data())
@PROPERTY_SETTINGS
def test_v3_a_document_changes_only_the_editable_fields_of_nsd_routes(
    case: tuple[Layer, Json, Sets], data: st.DataObject
) -> None:
    layer, value, sets = case
    scope = _scope(layer)
    s = strip_secrets(DS, value)
    t = nsd_edited(data.draw(st.randoms(use_true_random=False)), s)
    judged()
    doc = document(DS, diff(DS, s, t, scope), s, scope)
    got = target(DS, doc, s, ctx=Context(scope))
    before, after = nsd_lists(s), nsd_lists(got)
    assert before.keys() == after.keys()
    event("nsd routes held" if any(before.values()) else "no nsd routes")
    for at, held in before.items():
        now = after[at]
        assert [_key(r) for r in now] == [_key(r) for r in held]
        assert [_fixed_part(r) for r in now] == [_fixed_part(r) for r in held]
    found = violations(DS, got, scope, sets, stored=s)
    assert [v for v in found if v.rule in FIXED] == []


@given(device_settings_cases(), st.data())
@PROPERTY_SETTINGS
def test_v2_an_inactive_field_changes_no_violation(
    case: tuple[Layer, Json, Sets], data: st.DataObject
) -> None:
    layer, value, sets = case
    scope = _scope(layer)
    places = inactive_places(DS, value, scope)
    if not places:
        event("no inactive field")
        return
    event("an inactive field changed")
    judged()
    rng = data.draw(st.randoms(use_true_random=False))
    changed = with_inactive(DS, value, rng.choice(places), rng)
    assert is_dict(changed) or is_list(changed)
    assert violations(DS, changed, scope, sets, stored=ABSENT) == violations(
        DS, value, scope, sets, stored=ABSENT
    )


class _ZeroIds(random.Random):
    @override
    def randrange(self, start: int, stop: int | None = None, step: int = 1) -> int:
        if stop is None and start == 2**128:
            return 0
        return super().randrange(start, stop, step)


@pytest.mark.parametrize("seed", range(40))
def test_the_builder_gives_each_bgp_filter_its_own_id(seed: int) -> None:
    value = ds_typical(_ZeroIds(seed), "profile", "edge1000", 2)
    assert is_dict(value)
    held = value.get("segments")
    for entry in held if is_list(held) else []:
        bgp = entry.get("bgp") if is_dict(entry) else None
        filters = bgp.get("filters") if is_dict(bgp) else None
        ids = [f["id"] for f in filters if is_dict(f)] if is_list(filters) else []
        assert len(ids) == len(set(ids))
