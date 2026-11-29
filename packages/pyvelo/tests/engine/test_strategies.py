import json
import random
from typing import cast

from hypothesis import HealthCheck, find, given, settings
from hypothesis import strategies as st
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.schema import MODULE_ROOTS, List, Object, Union, schema_of

from .strategies import (
    MUTATIONS,
    conforms,
    documents,
    edit,
    edited,
    generate,
    opaque_json,
    values,
)

ROOT_SCHEMAS = [schema_of(cls) for cls in MODULE_ROOTS.values()]
DEVICE = schema_of(DeviceSettingsData)
QOS = schema_of(QosData)


def depth_of(value: Json) -> int:
    if is_list(value):
        return 1 + max(map(depth_of, value), default=0)
    if is_dict(value):
        return 1 + max(map(depth_of, value.values()), default=0)
    return 0


@given(
    st.sampled_from(ROOT_SCHEMAS).flatmap(lambda r: st.tuples(st.just(r), documents(r)))
)
def test_documents_have_their_root_shape(case: tuple[Object, Json]) -> None:
    root, doc = case
    assert conforms(root, doc)


@given(
    st.sampled_from(ROOT_SCHEMAS).flatmap(
        lambda r: documents(r).flatmap(
            lambda d: st.tuples(st.just(r), st.just(d), edited(r, d))
        )
    )
)
def test_an_edited_document_keeps_its_shape_and_differs(
    case: tuple[Object, Json, Json],
) -> None:
    root, doc, changed = case
    assert conforms(root, changed)
    assert not same_json(doc, changed)


def test_keyed_items_have_distinct_keys() -> None:
    rules = cast(
        "List",
        cast("Object", cast("List", schema_of(QosData).field("segments").node).item)
        .field("rules")
        .node,
    )

    @given(values(rules))
    def check(items: Json) -> None:
        names = [
            cast("dict[str, Json]", i).get("name") for i in cast("list[Json]", items)
        ]
        present = [n for n in names if n is not None]
        assert len(present) == len(set(map(json.dumps, present)))

    check()


def list_at(root: Object, *path: str) -> List:
    node = root
    for attr in path[:-1]:
        node = cast("Object", node.field(attr).node)
    return cast("List", node.field(path[-1]).node)


SEGMENT = cast("Object", list_at(DEVICE, "segments").item)
TAGGED_LISTS = [
    list_at(DEVICE, "lan", "interfaces"),
    list_at(DEVICE, "routed_interfaces"),
    list_at(SEGMENT, "routes", "nsd"),
]


@given(
    st.sampled_from(TAGGED_LISTS).flatmap(
        lambda node: st.tuples(st.just(node), values(node))
    )
)
def test_a_value_of_a_callable_tagged_union_is_read_as_its_variant(
    case: tuple[List, Json],
) -> None:
    node, items = case
    union = cast("Union", node.item)
    assert union.tag is not None
    for item in cast("list[Json]", items):
        index = union.tag.read(item)
        assert index is not None
        assert conforms(union.variants[index], item)


def test_every_variant_of_a_callable_tagged_union_is_generated() -> None:
    for node in TAGGED_LISTS:
        union = cast("Union", node.item)
        assert union.tag is not None
        seen: set[int | None] = set()
        for seed in range(200):
            items = generate(node, random.Random(seed))
            seen.update(union.tag.read(item) for item in cast("list[Json]", items))
        assert seen == set(range(len(union.variants)))


def test_documents_carry_extra_keys() -> None:
    _ = find(
        documents(QOS),
        lambda doc: "__extra_1" in cast("dict[str, Json]", doc),
        settings=settings(max_examples=100),
    )


@given(opaque_json())
def test_opaque_json_is_json_of_depth_at_most_three(value: Json) -> None:
    assert depth_of(value) <= 3
    assert same_json(json.loads(json.dumps(value)), value)


def test_edits_run_outside_hypothesis() -> None:
    for seed in range(40):
        rng = random.Random(seed)
        root = ROOT_SCHEMAS[seed % len(ROOT_SCHEMAS)]
        doc = generate(root, rng, extras=True)
        before = copy_json(doc)
        changed = edit(root, doc, rng)
        assert same_json(doc, before)
        assert conforms(root, changed)
        assert not same_json(doc, changed)


def test_an_edit_leaves_the_edited_document_alone() -> None:
    rng = random.Random(7)
    doc = generate(QOS, rng, extras=True)
    before = copy_json(doc)
    for _ in range(20):
        _ = edit(QOS, doc, rng)
    assert same_json(doc, before)


def test_an_edit_keeps_sibling_keys_distinct() -> None:
    for seed in range(60):
        rng = random.Random(seed)
        doc = generate(QOS, rng)
        changed = cast("dict[str, Json]", edit(QOS, doc, rng))
        for segment in cast("list[dict[str, Json]]", changed.get("segments", [])):
            names = [
                cast("dict[str, Json]", r).get("name")
                for r in cast("list[Json]", segment.get("rules", []))
            ]
            present = [json.dumps(n) for n in names if n is not None]
            assert len(present) == len(set(present))


def test_an_edit_of_a_document_the_generator_never_makes() -> None:
    odd: Json = {
        "segments": [
            {"segment": {"name": 5, "segmentId": None}, "rules": "not a list"},
            7,
            None,
            {"rules": [{"name": "a"}, {"name": "a"}, 3, None]},
        ],
        "unknown": [1, {"x": None}],
    }
    for seed in range(40):
        rng = random.Random(seed)
        changed = edit(QOS, odd, rng)
        assert not same_json(odd, changed)


@settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@given(st.randoms())
def test_an_edit_always_differs_even_for_a_small_document(rng: random.Random) -> None:
    doc = generate(QOS, rng, max_depth=1)
    assert not same_json(doc, edit(QOS, doc, rng))


def test_generated_device_settings_have_keyed_lists_of_several_items() -> None:
    def several(doc: Json) -> bool:
        segments = cast("dict[str, Json]", doc).get("segments", [])
        return len(cast("list[Json]", segments)) >= 2

    _ = find(documents(DEVICE), several, settings=settings(max_examples=100))


def test_every_kind_of_edit_applies_to_some_document() -> None:
    applied: set[str] = set()
    for seed in range(100):
        rng = random.Random(seed)
        doc = generate(DEVICE, rng, extras=True)
        applied.update(
            mutation.__name__
            for mutation in MUTATIONS
            if mutation(DEVICE, doc, rng) is not ABSENT
        )
    assert applied == {mutation.__name__ for mutation in MUTATIONS}
