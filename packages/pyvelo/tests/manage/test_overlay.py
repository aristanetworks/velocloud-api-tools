import shutil
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final, get_args

import pytest
from config_strategies import address_groups, edges, profiles
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel
from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings import BY_KIND
from pyvelo.manage.bindings.base import Source, is_module
from pyvelo.manage.compare import FieldChange, FieldOutcome, compare_resource
from pyvelo.manage.flatten import (
    FieldPath,
    flatten,
    shape_of,
    starts_with,
    under,
    within,
)
from pyvelo.manage.life import Life
from pyvelo.manage.load import load_documents
from pyvelo.manage.model import RESOURCES, Profile, Resource, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge import EdgeSegment
from pyvelo.manage.model.profile import Segment, Trunk
from pyvelo.manage.overlay import (
    UnfitValue,
    binding_fields,
    field_value,
    resource_of,
    written,
)
from pyvelo.manage.owned import kept
from pyvelo.manage.ownership import KeyedMap, Ordered, Set
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.snapshot import Module
from pyvelo.manage.state import state_after, with_changes
from pyvelo.manage.steps import Write
from pyvelo.manage.validate import check
from schedule_documents import DEFAULTED
from schedule_helpers import HUB, HUB_AND_SPOKES, SPOKE, stage_read

SEGMENT_MODELS: Final[Mapping[str, type[BaseModel]]] = {
    "Profile": Segment,
    "Edge": EdgeSegment,
}
SOURCES: Final[Mapping[str, tuple[Source, ...]]] = {
    kind: tuple(sorted({b.source for b in (*r.resource, *r.segment)}))
    for kind, r in BY_KIND.items()
}


def resources() -> st.SearchStrategy[Resource]:
    return st.one_of(address_groups(), profiles(), profiles().flatmap(edges))


def modules_of(kind: str) -> list[Module]:
    return [source for source in SOURCES[kind] if is_module(source)]


def same_named() -> st.SearchStrategy[tuple[Resource, Resource]]:
    def edge_pair(profile: Profile) -> st.SearchStrategy[tuple[Resource, Resource]]:
        return edges(profile, name="e1").flatmap(
            lambda e: st.tuples(st.just(e), edges(profile, name="e1", model=e.model))
        )

    return st.one_of(
        st.tuples(profiles(name="p1"), profiles(name="p1")),
        profiles(name="p1").flatmap(edge_pair),
    )


def kept_vcos_value(resource: Resource, path: FieldPath) -> bool:
    model = type(resource) if len(path) == 1 else SEGMENT_MODELS[resource.kind]
    return kept(model, path[-1], value_at(resource, path))


def every_field(resource: Resource) -> tuple[FieldPath, ...]:
    return tuple(
        path
        for source in SOURCES[resource.kind]
        for path in binding_fields(resource, source)
    )


def value_at(resource: Resource, path: FieldPath) -> object:
    if len(path) == 1:
        return getattr(resource, path[0])
    segments: Mapping[str, BaseModel] = getattr(resource, "segments", {})
    if path[1] not in segments:
        model = SEGMENT_MODELS[resource.kind]
        return model.model_fields[path[2]].get_default(call_default_factory=True)
    return getattr(segments[path[1]], path[2])


def rebuilt(resource: Resource, path: FieldPath) -> object:
    leaves = under(flatten(resource).leaves, (path,))
    if len(path) == 1:
        return field_value(type(resource), path[0], leaves)
    own = {p[2:]: v for p, v in leaves.items()}
    return field_value(SEGMENT_MODELS[resource.kind], path[2], own)


@given(resources())
def test_field_value_inverts_flatten(resource: Resource) -> None:
    for path in every_field(resource):
        assert rebuilt(resource, path) == value_at(resource, path), path


@given(resources())
def test_resource_of_inverts_flatten(resource: Resource) -> None:
    assert resource_of(resource.kind, flatten(resource).leaves) == resource


def test_field_value_of_an_empty_collection_is_its_default() -> None:
    assert field_value(Segment, "firewall", {}) == ()
    assert field_value(Profile, "vlans", {}) == {}
    assert field_value(Trunk, "vlans", {}) == ()


def _refuses_empty_default_rules(tmp_path: Path) -> None:
    root = tmp_path / "docs"
    shutil.copytree(HUB_AND_SPOKES, root)
    spoke = root / "profiles" / "ut1-spoke.yaml"
    text = spoke.read_text(encoding="utf-8")
    stated = text.replace(
        "      conditional_backhaul: true\n",
        "      conditional_backhaul: true\n    default_rules: {}\n",
    )
    assert stated != text
    _ = spoke.write_text(stated, encoding="utf-8")
    with pytest.raises(DocumentError) as raised:
        _ = load_documents(root)
    assert any(
        p.location == 'segments["Global Segment"].default_rules'
        and "give all of" in p.message
        for p in raised.value.problems
    )


def _refuses_empty_wan_links(tmp_path: Path) -> None:
    root = tmp_path / "docs"
    shutil.copytree(HUB_AND_SPOKES, root)
    edge = root / "edges" / "ut1-spoke-1.yaml"
    _ = edge.write_text(
        edge.read_text(encoding="utf-8") + "wan_links: {}\n", encoding="utf-8"
    )
    with pytest.raises(DocumentError) as raised:
        _ = check(load_documents(root))
    assert any(
        p.location == "wan_links" and "not supported" in p.message
        for p in raised.value.problems
    )


EMPTY_REFUSED: Final[Mapping[tuple[str, str], Callable[[Path], None]]] = {
    ("Segment", "default_rules"): _refuses_empty_default_rules,
    ("Edge", "wan_links"): _refuses_empty_wan_links,
}


def optional_collections() -> set[tuple[str, type[BaseModel], str]]:
    found: set[tuple[str, type[BaseModel], str]] = set()
    for kind, registries in BY_KIND.items():
        bound = [(RESOURCES[kind], b.field) for b in registries.resource]
        bound += [(SEGMENT_MODELS[kind], b.field) for b in registries.segment]
        for model, field in bound:
            annotation = model.model_fields[field].annotation
            _, shape = shape_of(annotation, model.model_fields[field].metadata)
            collection = isinstance(shape, KeyedMap | Set | Ordered)
            if collection and type(None) in get_args(annotation):
                found.add((kind, model, field))
    return found


def test_the_optional_collection_binding_fields() -> None:
    assert {(k, f) for k, _, f in optional_collections()} == {
        ("Profile", "default_rules"),
        ("Edge", "wan_links"),
    }


def test_no_binding_field_confuses_none_with_empty(tmp_path: Path) -> None:
    found = {(m.__name__, f) for _, m, f in optional_collections()}
    assert found <= EMPTY_REFUSED.keys(), found
    for key in found:
        EMPTY_REFUSED[key](tmp_path / "_".join(key))


def test_empty_default_rules_plan_as_unstated_ones_do() -> None:
    hub = stage_read("17-spoke-edges", HUB).value
    assert isinstance(hub, Profile)
    segment = hub.segments[GLOBAL_SEGMENT]
    assert segment.default_rules
    seen = flatten(hub)

    def planned(rules: object) -> tuple[FieldChange, ...]:
        stated = segment.model_copy(update={"default_rules": rules})
        wanted = flatten(hub.model_copy(update={"segments": {GLOBAL_SEGMENT: stated}}))
        return compare_resource(
            HUB, seen, wanted, seen, unfinished=False, life=Life.RECORDED
        ).changes

    empty, unstated = planned({}), planned(None)
    assert empty == unstated
    assert {c.outcome for c in empty} == {FieldOutcome.RELEASED}


def apply_changes(
    v1: Resource, v2: Resource, source: Module
) -> tuple[FieldChange, ...]:
    key = ResourceKey(v1.kind, v1.name)
    comparison = compare_resource(
        key,
        flatten(v1),
        flatten(v2),
        flatten(v1),
        unfinished=False,
        life=Life.RECORDED,
    )
    fields = set(binding_fields(v1, source)) | set(binding_fields(v2, source))
    return tuple(
        c
        for c in comparison.changes
        if c.outcome is FieldOutcome.APPLY and within(c.path, fields)
    )


@given(same_named(), st.data())
def test_written_takes_the_changes_and_keeps_the_rest(
    pair: tuple[Resource, Resource], data: st.DataObject
) -> None:
    v1, v2 = pair
    holds_written_law(v1, v2, data.draw(st.sampled_from(modules_of(v1.kind))))


def test_written_keeps_the_default_rules_of_a_dropped_segment() -> None:
    v1 = stage_read("17-spoke-edges", HUB).value
    assert isinstance(v1, Profile)
    assert v1.segments[GLOBAL_SEGMENT].default_rules
    v2 = v1.model_copy(update={"segments": {}})
    for source in modules_of("Profile"):
        holds_written_law(v1, v2, source)


@pytest.mark.parametrize("stated", [{}, {GLOBAL_SEGMENT: Segment()}])
def test_a_rules_only_segment_left_unstated_is_unchanged_or_released(
    stated: dict[str, Segment],
) -> None:
    hub = stage_read("17-spoke-edges", HUB).value
    assert isinstance(hub, Profile)
    rules = hub.segments[GLOBAL_SEGMENT].default_rules
    assert rules
    only = {GLOBAL_SEGMENT: Segment(default_rules=rules)}
    seen = flatten(hub.model_copy(update={"segments": only}))
    wanted = flatten(hub.model_copy(update={"segments": stated}))
    for previous in (None, state_after(None, wanted, ())):
        comparison = compare_resource(
            HUB, previous, wanted, seen, unfinished=previous is None, life=Life.RECORDED
        )
        assert comparison.changes == ()
    comparison = compare_resource(
        HUB, seen, wanted, seen, unfinished=False, life=Life.RECORDED
    )
    assert comparison.changes
    assert {c.outcome for c in comparison.changes} == {FieldOutcome.RELEASED}


def holds_written_law(v1: Resource, v2: Resource, source: Module) -> None:
    key = ResourceKey(v1.kind, v1.name)
    write = Write(key, source, apply_changes(v1, v2, source), "build")
    ours = set(binding_fields(v1, source)) | set(binding_fields(v2, source))
    result = written(v1, v2, write, new=False, held=())
    for path in {*every_field(v1), *every_field(v2)}:
        taken = path in ours and not kept_vcos_value(v2, path)
        assert value_at(result, path) == value_at(v2 if taken else v1, path), path


def spoke() -> Profile:
    found = DEFAULTED.get(SPOKE)
    assert isinstance(found, Profile)
    return found


def with_lease(profile: Profile, vlan: str, lease: str) -> Profile:
    data = profile.model_dump(mode="json")
    data["vlans"][vlan]["dhcp"]["lease"] = lease
    return Profile.model_validate(data)


def test_written_keeps_a_drifted_leaf() -> None:
    lease = ("vlans", "corp", "dhcp")
    guest = ("vlans", "guest", "dhcp")
    observed = with_lease(spoke(), "corp", "12h")
    desired = with_lease(spoke(), "guest", "12h")
    change = FieldChange(
        guest,
        FieldOutcome.APPLY,
        flatten(observed).leaves[guest],
        flatten(desired).leaves[guest],
        flatten(observed).leaves[guest],
    )
    write = Write(SPOKE, "deviceSettings", (change,), "build")
    result = flatten(written(observed, desired, write, new=False, held=())).leaves
    assert result[lease] == flatten(observed).leaves[lease]
    assert result[guest] == flatten(desired).leaves[guest]


CORP_DHCP: Final = ("vlans", "corp", "dhcp")


def _corp_dhcp(lease: str) -> dict[str, Json]:
    return {"mode": "server", "lease": lease, "options": []}


def test_written_sends_a_resent_leaf_over_the_reading() -> None:
    observed = with_lease(spoke(), "corp", "12h")
    resent: dict[FieldPath, Json] = {CORP_DHCP: _corp_dhcp("4h")}
    write = Write(SPOKE, "deviceSettings", (), "build", resent=resent)
    result = flatten(written(observed, observed, write, new=False, held=())).leaves
    assert result[CORP_DHCP] == _corp_dhcp("4h")


def test_written_sends_a_change_over_a_resent_leaf() -> None:
    observed = with_lease(spoke(), "corp", "12h")
    change = FieldChange(
        CORP_DHCP, FieldOutcome.APPLY, ABSENT, _corp_dhcp("12h"), _corp_dhcp("12h")
    )
    resent: dict[FieldPath, Json] = {CORP_DHCP: _corp_dhcp("4h")}
    write = Write(SPOKE, "deviceSettings", (change,), "build", resent=resent)
    result = flatten(written(observed, observed, write, new=False, held=())).leaves
    assert result[CORP_DHCP] == _corp_dhcp("12h")


def test_written_overlays_the_changes_as_the_state_does() -> None:
    guest = ("vlans", "guest", "dhcp")
    security = ("segments", GLOBAL_SEGMENT, "cloud_security")
    observed = with_lease(spoke(), "corp", "12h")
    seen = flatten(observed)
    dropped = [p for p in seen.leaves if starts_with(p, security)]
    changes = (
        FieldChange(
            guest,
            FieldOutcome.APPLY,
            seen.leaves[guest],
            {"mode": "server", "lease": "12h", "options": []},
            {"mode": "server", "lease": "4h", "options": []},
        ),
        *(
            FieldChange(p, FieldOutcome.APPLY, seen.leaves[p], ABSENT, seen.leaves[p])
            for p in dropped
        ),
    )
    write = Write(SPOKE, "deviceSettings", changes, "build")
    fields = binding_fields(observed, "deviceSettings")
    result = flatten(written(observed, observed, write, new=False, held=()))
    expected = with_changes(seen, changes)
    assert dropped
    assert under(result.leaves, fields) == under(expected.leaves, fields)
    assert not under(result.leaves, (security,))


def test_written_of_a_new_resource_takes_desired_whole() -> None:
    observed = stage_read("07-spoke-profile-created", SPOKE).value
    assert isinstance(observed, Profile)
    write = Write(SPOKE, "deviceSettings", (), "build", creation=False)
    result = written(observed, spoke(), write, new=True, held=())
    assert isinstance(result, Profile)
    assert result.vlans == spoke().vlans
    assert observed.vlans.keys() - spoke().vlans.keys()


def observed_spoke(stage: str) -> Profile:
    found = stage_read(stage, SPOKE).value
    assert isinstance(found, Profile)
    assert found.segments[GLOBAL_SEGMENT].default_rules
    return found


def test_a_new_resources_unstated_default_rules_keep_the_vcos() -> None:
    observed = observed_spoke("07-spoke-profile-created")
    assert spoke().segments[GLOBAL_SEGMENT].default_rules is None
    write = Write(SPOKE, "QOS", (), "build")
    result = written(observed, spoke(), write, new=True, held=())
    assert isinstance(result, Profile)
    assert (
        result.segments[GLOBAL_SEGMENT].default_rules
        == observed.segments[GLOBAL_SEGMENT].default_rules
    )


def test_a_new_resources_unstated_vpn_and_cloud_security_turn_them_off() -> None:
    observed = observed_spoke("17-spoke-edges")
    segment = observed.segments[GLOBAL_SEGMENT]
    assert segment.vpn is not None
    assert segment.cloud_security is not None
    desired = spoke()
    off = desired.segments[GLOBAL_SEGMENT].model_copy(
        update={"vpn": None, "cloud_security": None}
    )
    desired = desired.model_copy(
        update={"segments": {**desired.segments, GLOBAL_SEGMENT: off}}
    )
    write = Write(SPOKE, "deviceSettings", (), "build")
    result = written(observed, desired, write, new=True, held=())
    assert isinstance(result, Profile)
    found = result.segments[GLOBAL_SEGMENT]
    assert (found.vpn, found.cloud_security) == (None, None)


def test_written_refuses_a_value_the_model_refuses() -> None:
    observed = spoke()
    paths = [p for p in flatten(observed).leaves if starts_with(p, ("vlans", "guest"))]
    changes = tuple(
        FieldChange(
            p,
            FieldOutcome.APPLY,
            flatten(observed).leaves[p],
            ABSENT,
            flatten(observed).leaves[p],
        )
        for p in paths
    )
    assert GLOBAL_SEGMENT in observed.segments
    write = Write(SPOKE, "deviceSettings", changes, "build")
    with pytest.raises(UnfitValue):
        _ = written(observed, observed, write, new=False, held=())
