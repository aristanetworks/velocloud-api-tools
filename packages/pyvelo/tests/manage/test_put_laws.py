import functools
import pickle
from typing import TYPE_CHECKING, Any, Final

import pytest
from fill_helpers import edge_filled
from hypothesis import given
from hypothesis import strategies as st
from lab_pair_rows import Pair
from lab_pairs import NORMALISATIONS, PAIRS, after_of, before_of
from lab_replay import unexpected
from lab_stages import FIXTURES, ROOTS, STAGES, Stage
from put_context import (
    LAWS,
    REGISTRIES,
    AnyPut,
    desired_at,
    held_skips,
    names_at,
    readings,
    resources_at,
    wire_of,
)
from put_frames import (
    PUT_FRAMES,
    data_of,
    frame_violations,
    generated,
    kind_of,
    modules_of,
)
from put_frames_lan import ignored_blocks_deleted
from put_strategies import stated, values_for
from pyvelo.core.json import Json
from pyvelo.manage.bindings.backhaul_refs import BACKHAUL_REF
from pyvelo.manage.bindings.put_helpers import put_refs
from pyvelo.manage.bindings.puts import (
    ADDRESS_GROUP_PUTS,
    ALL_PUTS,
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    INTERFACES_PUT,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
    SERVICE_GROUP_PUTS,
    LanPut,
    SegmentPut,
)
from pyvelo.manage.identity import Wire
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.read import field_adapter
from pyvelo.manage.snapshot import EDGE_MODULES_IF_PRESENT, EdgeWire
from wire_approx import FIRST_SAVES, differences, first_save_paths

if TYPE_CHECKING:
    from pyvelo.manage.bindings.desired import Desired

SECRET_FIELDS: Final[frozenset[str]] = frozenset()
GENERATED_STAGE: Final = "20-spoke1-css-automation"
KINDED: Final[tuple[tuple[str, AnyPut], ...]] = (
    *(("Profile", p) for p in (*PROFILE_PUTS, *PROFILE_SEGMENT_PUTS)),
    *(("Edge", p) for p in (*EDGE_PUTS, *EDGE_SEGMENT_PUTS)),
    *(("AddressGroup", p) for p in ADDRESS_GROUP_PUTS),
    *(("ServiceGroup", p) for p in SERVICE_GROUP_PUTS),
)


def skipped(put: AnyPut, stage: Stage, key: ResourceKey) -> bool:
    return (key, put.binding.field) in held_skips(stage)


@functools.cache
def _wire(stage: Stage, key: ResourceKey) -> Wire:
    return wire_of(stage[1], key, stage[0])


def _distinct(stages: tuple[Stage, ...]) -> list[tuple[Stage, ResourceKey]]:
    found: list[tuple[Stage, ResourceKey]] = []
    seen: dict[ResourceKey, list[tuple[Wire, Desired]]] = {}
    for stage in stages:
        for key in resources_at(stage[1], stage[0]):
            inputs = (_wire(stage, key), desired_at(stage[1], stage[0]))
            if inputs not in seen.setdefault(key, []):
                seen[key].append(inputs)
                found.append((stage, key))
    return found


def _cases(stages: tuple[Stage, ...]) -> list[Any]:
    distinct = _distinct(stages)
    return [
        pytest.param(
            kind,
            put,
            stage,
            key,
            id=f"{kind}-{put.binding.field}-{stage[1]}-{key.name}",
        )
        for kind, put in KINDED
        for stage, key in distinct
        if key.kind == kind
    ]


CASES: Final = _cases(ROOTS)
GENERATED: Final = _cases(((FIXTURES, GENERATED_STAGE),))


def source_module(put: AnyPut, wire: Wire) -> dict[str, Json]:
    source = put.binding.source
    return modules_of(wire)["object" if source == "object" else source]


def read(put: AnyPut, wire: Wire, stage: Stage) -> Any:
    names = names_at(stage[1], stage[0])
    if isinstance(put, SegmentPut):
        return put.binding.get(wire, names)
    if isinstance(put, LanPut):
        assert isinstance(wire, EdgeWire)
        value = put.binding.read(wire, names).value
    else:
        value = put.binding.read(wire, names).value
    return field_adapter(RESOURCES[kind_of(wire)], put.binding.field).validate_python(
        value
    )


def present(put: AnyPut, value: Any) -> Any:
    if not isinstance(put, SegmentPut):
        return value
    return {name: v for name, v in value.items() if v not in (None, ())}


@functools.cache
def _values(field: str, stage: Stage, key: ResourceKey) -> st.SearchStrategy[object]:
    return values_for(field, _wire(stage, key), desired_at(stage[1], stage[0]))


def _fingerprint(wire: Wire) -> bytes:
    return pickle.dumps(wire, pickle.HIGHEST_PROTOCOL)


def law_case(kind: str, put: AnyPut, stage: Stage, key: ResourceKey) -> Wire:
    assert key.kind == kind
    if skipped(put, stage, key):
        pytest.skip(f"{key.kind} {key.name}: {put.binding.source} holds")
    wire = _wire(stage, key)
    source = put.binding.source
    if source in EDGE_MODULES_IF_PRESENT and source not in modules_of(wire):
        pytest.skip(f"{key.kind} {key.name}: no {put.binding.source} module read")
    return wire


def test_every_put_is_kinded() -> None:
    assert tuple(put for _, put in KINDED) == ALL_PUTS


def test_every_binding_outside_the_record_has_a_put() -> None:
    bound = {(type(p.binding), p.binding.field, p.binding.source) for p in ALL_PUTS}
    wanted = {
        (type(b), b.field, b.source)
        for r in REGISTRIES.values()
        for b in r
        if b.source != "record"
    }
    assert bound == wanted


@pytest.mark.parametrize("stage", STAGES)
def test_no_lab_stage_holds_a_slice_the_laws_skip(stage: str) -> None:
    assert held_skips((FIXTURES, stage)) == frozenset()


@pytest.mark.parametrize(("kind", "put", "stage", "key"), CASES)
@LAWS
@given(data=st.data())
def test_put_reads_back_keeps_its_frame_and_leaves_its_input(
    kind: str, put: AnyPut, stage: Stage, key: ResourceKey, data: st.DataObject
) -> None:
    wire = law_case(kind, put, stage, key)
    value: Any = data.draw(_values(put.binding.field, stage, key))
    before = _fingerprint(wire)
    written = put.put(wire, value, desired_at(stage[1], stage[0]))
    assert _fingerprint(wire) == before
    frame = PUT_FRAMES[kind, put.binding.field]
    assert frame_violations(frame, wire, written) == []
    if put.binding.field not in SECRET_FIELDS:
        assert read(put, written, stage) == present(put, value)


@pytest.mark.parametrize(("kind", "put", "stage", "key"), CASES)
def test_no_op(kind: str, put: AnyPut, stage: Stage, key: ResourceKey) -> None:
    if put.binding.field in SECRET_FIELDS:
        pytest.skip("secret field")
    wire = law_case(kind, put, stage, key)
    before = _fingerprint(wire)
    written = put.put(wire, read(put, wire, stage), desired_at(stage[1], stage[0]))
    assert _fingerprint(wire) == before
    unchanged = source_module(put, wire)
    assert source_module(put, written) == (
        ignored_blocks_deleted(unchanged) if put is INTERFACES_PUT else unchanged
    )


@pytest.mark.parametrize(("kind", "put", "stage", "key"), GENERATED)
@LAWS
@given(data=st.data())
def test_frame_keeps_generated_content(
    kind: str, put: AnyPut, stage: Stage, key: ResourceKey, data: st.DataObject
) -> None:
    wire = law_case(kind, put, stage, key)
    value: Any = data.draw(_values(put.binding.field, stage, key))
    before = _fingerprint(wire)
    after = put.put(wire, value, desired_at(stage[1], stage[0]))
    assert _fingerprint(wire) == before
    assert generated(kind, after, after) == generated(kind, wire, after)


def label(pair: Pair) -> str:
    if pair.steps is not None:
        return f"{pair.after[1][:2]}-step-{pair.steps[1]}"
    return f"{pair.before[1][:2]}-{pair.after[1]}"


def pair_cases(*, ui: bool) -> list[Any]:
    return [
        pytest.param(
            pair,
            put,
            id=f"{label(pair)}-{pair.key.name}-{put.binding.field}",
        )
        for pair in PAIRS
        if pair.ui == ui
        for kind, put in KINDED
        if kind == pair.key.kind and put.binding.field in pair.fields
    ]


def earlier_puts(pair: Pair, put: AnyPut) -> list[AnyPut]:
    found = [p for kind, p in KINDED if kind == pair.key.kind]
    return [
        p
        for p in found[: found.index(put)]
        if p.binding.field in pair.fields and p.binding.source == put.binding.source
    ]


def stored_value(put: AnyPut, after: Wire, stage: Stage) -> Any:
    value = read(put, after, stage)
    if not isinstance(put, SegmentPut):
        return value
    module = "object" if put.binding.source == "object" else put.binding.source
    return stated(put.binding.field, after, module, value)


def written_as_stored(pair: Pair, put: AnyPut, *, lenient: bool) -> list[str]:
    kind = pair.key.kind
    if skipped(put, pair.before, pair.key) or skipped(put, pair.after, pair.key):
        pytest.skip(f"{kind} {pair.key.name}: {put.binding.source} holds")
    after = after_of(pair)
    ctx = desired_at(pair.after[1], pair.after[0])
    written = before_of(pair)
    for earlier in earlier_puts(pair, put):
        written = earlier.put(written, stored_value(earlier, after, pair.after), ctx)
    written = edge_filled(put.put(written, stored_value(put, after, pair.after), ctx))
    after = edge_filled(after)
    module = "object" if put.binding.source == "object" else put.binding.source
    if not pair.clean:
        rows = PUT_FRAMES[kind, put.binding.field].rows
        expected: Json = {str(k): v for k, v in rows(data_of(after, module)).items()}
        found: Json = {str(k): v for k, v in rows(data_of(written, module)).items()}
        return differences(expected, found)
    paths = (
        first_save_paths(kind, module)
        if lenient
        and (kind, pair.key.name, module, pair.before[1], pair.after[1]) in FIRST_SAVES
        else frozenset()
    )
    stored, sent = source_module(put, after), source_module(put, written)
    if pair.steps is not None:
        sent = dict(sent)
        put_refs(sent, BACKHAUL_REF, [])
    return differences(stored, sent, lenient=paths)


@pytest.mark.parametrize(("pair", "put"), pair_cases(ui=True))
def test_creation(pair: Pair, put: AnyPut) -> None:
    if put.binding.field in SECRET_FIELDS:
        pytest.skip("secret field")
    assert written_as_stored(pair, put, lenient=True) == []


@pytest.mark.parametrize(("pair", "put"), pair_cases(ui=False))
def test_writes_the_stored_shape(pair: Pair, put: AnyPut) -> None:
    assert unexpected(written_as_stored(pair, put, lenient=False)) == []


@pytest.mark.parametrize("normalisation", NORMALISATIONS, ids=lambda n: n[3][:2])
def test_normalisations_change_no_reading(normalisation: Any) -> None:
    kind, name, _, before, after = normalisation
    key = ResourceKey(kind, name)
    old = readings(wire_of(before, key), names_at(before))
    new = readings(wire_of(after, key), names_at(after))
    changed = [f for f, r in old.resource.items() if new.resource[f] != r]
    changed += [f for f, r in old.segment.items() if new.segment[f] != r]
    assert changed == []
