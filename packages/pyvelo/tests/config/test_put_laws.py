import copy
import os
from typing import Any, Final

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from lab_pair_rows import SPOKE_2, Pair
from lab_pairs import NORMALISATIONS, PAIRS, after_of, before_of
from lab_stages import CHECK_STAGES, FIXTURES, STAGES, WRITE_CHECKS
from put_context import (
    REGISTRIES,
    Stage,
    Wire,
    desired_at,
    held_skips,
    names_at,
    resources_at,
    wire_of,
)
from put_frame_rows import without
from put_frames import FRAMES, data_of, frame_violations, modules_of
from put_strategies import stated, values_for
from pyvelo.config.bindings.helpers import as_list
from pyvelo.config.bindings.puts import (
    ADDRESS_GROUP_PUTS,
    ALL_PUTS,
    EDGE_PUTS,
    EDGE_SEGMENT_PUTS,
    PROFILE_PUTS,
    PROFILE_SEGMENT_PUTS,
    Put,
    SegmentPut,
)
from pyvelo.config.model import ResourceKey
from pyvelo.core.json import Json, is_dict
from wire_approx import FIRST_SAVES, differences, first_save_paths

type AnyPut = Put[Any, Any] | SegmentPut[Any, Any]

EXAMPLES: Final = 500 if os.environ.get("HYPOTHESIS_PROFILE") == "deep" else 10
LAWS: Final = settings(
    max_examples=EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
SECRET_FIELDS: Final[frozenset[str]] = frozenset()
GENERATED_STAGE: Final = "20-spoke1-css-automation"
GENERATED_DATA: Final = ("vnfs", "zscaler")
GENERATED_REFS: Final = (
    "deviceSettings:vnfs:edge",
    "deviceSettings:css:site",
    "deviceSettings:zscaler:location",
    "deviceSettings:vpn:edgeHub",
)
KINDED: Final[tuple[tuple[str, AnyPut], ...]] = (
    *(("Profile", p) for p in (*PROFILE_PUTS, *PROFILE_SEGMENT_PUTS)),
    *(("Edge", p) for p in (*EDGE_PUTS, *EDGE_SEGMENT_PUTS)),
    *(("AddressGroup", p) for p in ADDRESS_GROUP_PUTS),
)
SPOKE_2_HELD: Final = frozenset((SPOKE_2, f) for f in ("vlans", "interfaces", "bgp"))
ROOTS: Final[tuple[Stage, ...]] = (
    *((FIXTURES, s) for s in STAGES),
    *((WRITE_CHECKS, s) for s in CHECK_STAGES),
)


def skipped(put: AnyPut, stage: Stage, key: ResourceKey) -> bool:
    return (key, put.binding.field) in held_skips(stage)


def _cases(stages: tuple[Stage, ...]) -> list[Any]:
    return [
        pytest.param(
            kind,
            put,
            stage,
            key,
            id=f"{kind}-{put.binding.field}-{stage[1]}-{key.name}",
        )
        for kind, put in KINDED
        for stage in stages
        for key in resources_at(stage[1], stage[0])
        if key.kind == kind
    ]


CASES: Final = _cases(ROOTS)
GENERATED: Final = _cases(((FIXTURES, GENERATED_STAGE),))


def source_module(put: AnyPut, wire: Wire) -> dict[str, Json]:
    source = put.binding.source
    return modules_of(wire)["object" if source == "object" else source]


def read(put: AnyPut, wire: Wire, stage: Stage) -> Any:
    return put.binding.get(wire, names_at(stage[1], stage[0]))


def present(put: AnyPut, value: Any) -> Any:
    if not isinstance(put, SegmentPut):
        return value
    return {name: v for name, v in value.items() if v not in (None, ())}


def law_case(kind: str, put: AnyPut, stage: Stage, key: ResourceKey) -> Wire:
    assert key.kind == kind
    if skipped(put, stage, key):
        pytest.skip(f"{key.kind} {key.name}: {put.binding.source} holds")
    return wire_of(stage[1], key, stage[0])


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
def test_laws_skip_held_slices_by_name(stage: str) -> None:
    expected = SPOKE_2_HELD if stage >= "18" else frozenset()
    assert held_skips((FIXTURES, stage)) == expected


@pytest.mark.parametrize(("kind", "put", "stage", "key"), CASES)
@LAWS
@given(data=st.data())
def test_read_after_write(
    kind: str, put: AnyPut, stage: Stage, key: ResourceKey, data: st.DataObject
) -> None:
    if put.binding.field in SECRET_FIELDS:
        pytest.skip("secret field")
    wire = law_case(kind, put, stage, key)
    ctx = desired_at(stage[1], stage[0])
    value: Any = data.draw(values_for(put.binding.field, wire, ctx))
    assert read(put, put.put(wire, value, ctx), stage) == present(put, value)


@pytest.mark.parametrize(("kind", "put", "stage", "key"), CASES)
def test_no_op(kind: str, put: AnyPut, stage: Stage, key: ResourceKey) -> None:
    if put.binding.field in SECRET_FIELDS:
        pytest.skip("secret field")
    wire = law_case(kind, put, stage, key)
    written = put.put(wire, read(put, wire, stage), desired_at(stage[1], stage[0]))
    assert differences(source_module(put, written), source_module(put, wire)) == []


@pytest.mark.parametrize(("kind", "put", "stage", "key"), CASES)
@LAWS
@given(data=st.data())
def test_frame(
    kind: str, put: AnyPut, stage: Stage, key: ResourceKey, data: st.DataObject
) -> None:
    wire = law_case(kind, put, stage, key)
    ctx = desired_at(stage[1], stage[0])
    value: Any = data.draw(values_for(put.binding.field, wire, ctx))
    frame = FRAMES[kind, put.binding.field]
    assert frame_violations(frame, wire, put.put(wire, value, ctx)) == []


@pytest.mark.parametrize(("kind", "put", "stage", "key"), CASES)
@LAWS
@given(data=st.data())
def test_put_leaves_its_input_untouched(
    kind: str, put: AnyPut, stage: Stage, key: ResourceKey, data: st.DataObject
) -> None:
    wire = law_case(kind, put, stage, key)
    ctx = desired_at(stage[1], stage[0])
    value: Any = data.draw(values_for(put.binding.field, wire, ctx))
    before = copy.deepcopy(wire)
    put.put(wire, value, ctx)
    assert wire == before


@pytest.mark.parametrize(("kind", "put", "stage", "key"), GENERATED)
@LAWS
@given(data=st.data())
def test_frame_keeps_generated_content(
    kind: str, put: AnyPut, stage: Stage, key: ResourceKey, data: st.DataObject
) -> None:
    wire = law_case(kind, put, stage, key)
    ctx = desired_at(stage[1], stage[0])
    value: Any = data.draw(values_for(put.binding.field, wire, ctx))
    assert generated(kind, put.put(wire, value, ctx)) == generated(kind, wire)


def generated(kind: str, wire: Wire) -> dict[str, Json]:
    modules = modules_of(wire)
    found: dict[str, Json] = {}
    if "deviceSettings" in modules:
        data = data_of(wire, "deviceSettings")
        refs = modules["deviceSettings"].get("refs")
        found |= {name: data.get(name) for name in GENERATED_DATA}
        found["sites"] = [
            css.get("sites") if is_dict(css := s.get("css")) else None
            for s in segments(data)
        ]
        found |= {r: refs.get(r) if is_dict(refs) else None for r in GENERATED_REFS}
    if "QOS" in modules:
        frame = FRAMES.get((kind, "default_rules"))
        mapped = frame.mapped if frame else frozenset()
        found["defaults"] = [
            [without(d, mapped) for d in as_list(s.get("defaults")) if is_dict(d)]
            for s in segments(data_of(wire, "QOS"))
        ]
    return found


def segments(data: dict[str, Json]) -> list[dict[str, Json]]:
    return [s for s in as_list(data.get("segments")) if is_dict(s)]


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
    written = put.put(written, stored_value(put, after, pair.after), ctx)
    module = "object" if put.binding.source == "object" else put.binding.source
    if not pair.clean:
        rows = FRAMES[kind, put.binding.field].rows
        expected: Json = {str(k): v for k, v in rows(data_of(after, module)).items()}
        found: Json = {str(k): v for k, v in rows(data_of(written, module)).items()}
        return differences(expected, found)
    paths = (
        first_save_paths(kind, module)
        if lenient
        and (kind, pair.key.name, module, pair.before[1], pair.after[1]) in FIRST_SAVES
        else frozenset()
    )
    return differences(
        source_module(put, after), source_module(put, written), lenient=paths
    )


@pytest.mark.parametrize(("pair", "put"), pair_cases(ui=True))
def test_creation(pair: Pair, put: AnyPut) -> None:
    if put.binding.field in SECRET_FIELDS:
        pytest.skip("secret field")
    assert written_as_stored(pair, put, lenient=True) == []


@pytest.mark.parametrize(("pair", "put"), pair_cases(ui=False))
def test_writes_the_stored_shape(pair: Pair, put: AnyPut) -> None:
    assert written_as_stored(pair, put, lenient=False) == []


@pytest.mark.parametrize("normalisation", NORMALISATIONS, ids=lambda n: n[3][:2])
def test_normalisations_change_no_reading(normalisation: Any) -> None:
    kind, name, _, before, after = normalisation
    key = ResourceKey(kind, name)
    old: Any = wire_of(before, key)
    new: Any = wire_of(after, key)
    readings: dict[str, tuple[Any, Any]] = {
        b.field: (b.get(old, names_at(before)), b.get(new, names_at(after)))
        for b in REGISTRIES[kind]
    }
    assert {f: r for f, r in readings.items() if r[0] != r[1]} == {}
