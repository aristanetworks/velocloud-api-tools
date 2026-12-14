from ipaddress import IPv4Address
from pathlib import Path

from lab_stages import snapshot
from pyvelo.config.bindings import (
    ADDRESS_GROUP,
    EDGE,
    EDGE_SEGMENT,
    PROFILE,
    PROFILE_SEGMENT,
)
from pyvelo.config.compare import (
    Action,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
)
from pyvelo.config.defaults import with_defaults
from pyvelo.config.flatten import FieldPath, flatten
from pyvelo.config.load import load_documents
from pyvelo.config.model import Edge, Resource, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.edge import Neighbor
from pyvelo.config.model.profile import Segment
from pyvelo.config.operations import DeleteEdge, Refused
from pyvelo.config.ownership import Kind
from pyvelo.config.read import Observation, observed_flat, read_snapshot
from pyvelo.config.steps import (
    FIELD_OPERATIONS,
    Call,
    Write,
    render_step,
    source_of,
    steps_for,
)
from pyvelo.config.validate import check
from pyvelo.core.json import ABSENT
from schedule_helpers import observed

DATA = Path(__file__).parent / "hub_and_spokes"
DOCS = check(load_documents(DATA))
D = with_defaults(DOCS, {})
SEEN = observed(DOCS)
SPOKE = ResourceKey("Profile", "ut1-spoke")
HUB = ResourceKey("Profile", "ut1-hub")
SPOKE_1 = ResourceKey("Edge", "ut1-spoke-1")
HUB_1 = ResourceKey("Edge", "ut1-hub-1")
KINDS: tuple[Kind, ...] = ("Profile", "Edge", "AddressGroup")
BINDINGS = {
    "Profile": (PROFILE, PROFILE_SEGMENT),
    "Edge": (EDGE, EDGE_SEGMENT),
    "AddressGroup": (ADDRESS_GROUP, ()),
}


def desired(key: ResourceKey) -> Resource:
    found = D.get(key)
    assert found is not None
    return found


def created(key: ResourceKey) -> ResourceComparison:
    return compare_resource(key, None, flatten(desired(key)), None, engine_created=True)


def resumed(key: ResourceKey, seen: Observation) -> ResourceComparison:
    return compare_resource(
        key,
        None,
        flatten(desired(key)),
        observed_flat(seen),
        engine_created=True,
        held=seen.held,
    )


def updated(
    key: ResourceKey, wanted: Resource, seen: Observation
) -> ResourceComparison:
    return compare_resource(
        key,
        flatten(SEEN[key].value),
        flatten(wanted),
        observed_flat(seen),
        engine_created=True,
        held=seen.held,
    )


def segment_path(field: str) -> FieldPath:
    return ("segments", GLOBAL_SEGMENT, field)


def test_sources_of_every_binding_field() -> None:
    profile = {
        ("vlans",): "deviceSettings",
        ("models",): "deviceSettings",
        segment_path("vpn"): "deviceSettings",
        segment_path("cloud_security"): "deviceSettings",
        segment_path("firewall"): "firewall",
        segment_path("business_policy"): "QOS",
        segment_path("default_rules"): "QOS",
        ("name",): None,
    }
    edge = {
        ("vlans",): "deviceSettings",
        ("interfaces",): "deviceSettings",
        segment_path("bgp"): "deviceSettings",
        ("profile",): "record",
        ("model",): "record",
        ("licence",): "record",
        ("name",): None,
    }
    assert {f: source_of("Profile", f) for f in profile} == profile
    assert {f: source_of("Edge", f) for f in edge} == edge
    assert source_of("AddressGroup", ("prefixes",)) == "object"
    assert source_of("AddressGroup", ("name",)) is None


def test_every_registered_binding_field_has_a_source() -> None:
    for kind in KINDS:
        resource, segment = BINDINGS[kind]
        for binding in resource:
            assert source_of(kind, (binding.field,)) == binding.source
        for binding in segment:
            assert source_of(kind, segment_path(binding.field)) == binding.source


def test_field_operations_cover_the_operation_fields() -> None:
    fields = {
        (kind, b.field)
        for kind, registries in BINDINGS.items()
        for registry in registries
        for b in registry
    }
    assert FIELD_OPERATIONS.keys() <= fields
    operated = {
        (kind, b.field)
        for kind, registries in BINDINGS.items()
        for registry in registries
        for b in registry
        if b.source in {"record", "object"}
    } - {("Edge", "model")}
    assert operated <= FIELD_OPERATIONS.keys()
    assert operated == {
        ("Edge", "profile"),
        ("Edge", "licence"),
        ("AddressGroup", "prefixes"),
    }


def test_creating_the_spoke_profile() -> None:
    steps = steps_for(created(SPOKE), desired(SPOKE), None)
    assert [render_step(s) for s in steps.build] == [
        "create Profile ut1-spoke",
        "write Profile ut1-spoke firewall (creation settings)",
        "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
        "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
        "write Profile ut1-spoke deviceSettings",
        "write Profile ut1-spoke QOS",
        "write Profile ut1-spoke firewall",
    ]
    assert steps.remove == steps.held == steps.refused == ()


def test_creating_the_hub_profile_writes_every_source() -> None:
    build = steps_for(created(HUB), desired(HUB), None).build
    assert [render_step(s) for s in build] == [
        "create Profile ut1-hub",
        "write Profile ut1-hub firewall (creation settings)",
        "write Profile ut1-hub deviceSettings",
        "write Profile ut1-hub QOS",
        "write Profile ut1-hub firewall",
    ]
    for step in build[-2:]:
        assert isinstance(step, Write)
        assert (step.changes, step.phase, step.creation) == ((), "build", False)


def test_a_resumed_profile_writes_its_creation_settings_again() -> None:
    seen = read_snapshot(snapshot("07-spoke-profile-created"))[SPOKE]
    comparison = resumed(SPOKE, seen)
    assert (comparison.action, comparison.new) == (Action.UPDATE, True)
    rendered = [
        render_step(s) for s in steps_for(comparison, desired(SPOKE), seen).build
    ]
    assert rendered[:2] == [
        "write Profile ut1-spoke firewall (creation settings)",
        "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    ]
    assert "create Profile ut1-spoke" not in rendered


def test_a_resumed_profile_builds_with_writes_that_only_remove() -> None:
    seen = read_snapshot(snapshot("02-hub-profile-created"))[HUB]
    assert seen.held == {}
    steps = steps_for(resumed(HUB, seen), desired(HUB), seen)
    writes = {
        s.source: s for s in steps.build if isinstance(s, Write) and not s.creation
    }
    for source in ("QOS", "firewall"):
        assert writes[source].changes
        assert all(c.desired is ABSENT for c in writes[source].changes)
        assert writes[source].phase == "build"
    assert steps.remove == ()


def test_provisioning_an_edge() -> None:
    build = steps_for(created(SPOKE_1), desired(SPOKE_1), None).build
    assert [render_step(s) for s in build] == [
        "provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence lab-licence)",
        "turn device secrets off on Edge ut1-spoke-1",
        "write Edge ut1-spoke-1 deviceSettings",
    ]
    assert not any(isinstance(s, Write) and s.creation for s in build)


def test_a_resumed_edge_turns_its_device_secrets_off_again() -> None:
    record = Edge.model_construct(
        kind="Edge",
        name="ut1-spoke-1",
        profile="ut1-spoke",
        model="edge6X0",
        licence="lab-licence",
    )
    seen = Observation(record, {})
    steps = steps_for(resumed(SPOKE_1, seen), desired(SPOKE_1), seen)
    assert [render_step(s) for s in steps.build] == [
        "turn device secrets off on Edge ut1-spoke-1",
        "write Edge ut1-spoke-1 deviceSettings",
    ]


def test_removing_the_only_firewall_rule_is_a_remove_write() -> None:
    spoke = D.profiles["ut1-spoke"]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"firewall": ()})
    wanted = spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    comparison = updated(SPOKE, wanted, SEEN[SPOKE])
    steps = steps_for(comparison, wanted, SEEN[SPOKE])
    assert steps.remove == (Write(SPOKE, "firewall", comparison.changes, "remove"),)
    assert steps.build == ()


def test_a_held_slice_holds_its_module() -> None:
    hub = D.edges["ut1-hub-1"]
    segment = hub.segments[GLOBAL_SEGMENT]
    assert segment.bgp is not None
    neighbors = {
        **segment.bgp.neighbors,
        IPv4Address("192.0.2.5"): Neighbor(remote_as=65200),
    }
    bgp = segment.bgp.model_copy(update={"neighbors": neighbors})
    wanted = hub.model_copy(
        update={"segments": {GLOBAL_SEGMENT: segment.model_copy(update={"bgp": bgp})}}
    )
    seen = Observation(SEEN[HUB_1].value, {("vlans",): "r"})
    steps = steps_for(updated(HUB_1, wanted, seen), wanted, seen)
    assert steps.build == ()
    assert steps.held
    assert {c.reason for c in steps.held} == {"held with vlans: r"}
    assert all(c.path[3:5] == ("neighbors", "192.0.2.5") for c in steps.held)
    assert all(c.outcome is FieldOutcome.HELD for c in steps.held)


def test_a_licence_change_is_refused() -> None:
    wanted = D.edges["ut1-spoke-1"].model_copy(update={"licence": "pro"})
    steps = steps_for(updated(SPOKE_1, wanted, SEEN[SPOKE_1]), wanted, SEEN[SPOKE_1])
    assert steps.refused == (
        Refused(SPOKE_1, "changing an Edge's licence is not supported yet"),
    )
    assert steps.build == steps.remove == ()


def test_a_licence_change_under_a_whole_hold_is_still_refused() -> None:
    wanted = D.edges["ut1-spoke-1"].model_copy(update={"licence": "pro"})
    seen = Observation(SEEN[SPOKE_1].value, {(): "r"})
    steps = steps_for(updated(SPOKE_1, wanted, seen), wanted, seen)
    assert steps.refused == (
        Refused(SPOKE_1, "changing an Edge's licence is not supported yet"),
    )
    assert ("licence",) not in {c.path for c in steps.held}
    assert steps.build == steps.remove == ()


def test_removed_resource_is_one_delete() -> None:
    seen = flatten(SEEN[SPOKE_1].value)
    removed = compare_resource(SPOKE_1, seen, None, seen, engine_created=True)
    abandoned = compare_resource(SPOKE_1, None, None, seen, engine_created=True)
    assert (removed.action, abandoned.action) == (Action.REMOVE, Action.REMOVE)
    assert abandoned.abandoned
    for comparison in (removed, abandoned):
        steps = steps_for(comparison, None, SEEN[SPOKE_1])
        assert steps.remove == (Call(DeleteEdge(SPOKE_1)),)
        assert steps.build == ()


def resumed_spoke_build(held: dict[FieldPath, str]) -> list[str]:
    template = read_snapshot(snapshot("07-spoke-profile-created"))[SPOKE]
    seen = Observation(template.value, held)
    steps = steps_for(resumed(SPOKE, seen), desired(SPOKE), seen)
    return [render_step(s) for s in steps.build if isinstance(s, Write)]


def test_a_held_slice_on_a_new_profile_drops_only_its_module_write() -> None:
    assert resumed_spoke_build({("vlans",): "r"}) == [
        "write Profile ut1-spoke firewall (creation settings)",
        "write Profile ut1-spoke QOS",
        "write Profile ut1-spoke firewall",
    ]


def test_a_held_firewall_slice_drops_both_firewall_writes() -> None:
    assert resumed_spoke_build({segment_path("firewall"): "r"}) == [
        "write Profile ut1-spoke deviceSettings",
        "write Profile ut1-spoke QOS",
    ]


def test_a_whole_hold_on_a_new_profile_writes_nothing() -> None:
    assert resumed_spoke_build({(): "r"}) == []


def test_an_emptied_segment_writes_the_removals_of_its_fields() -> None:
    emptied = desired(SPOKE).model_copy(
        update={"segments": {GLOBAL_SEGMENT: Segment()}}
    )
    comparison = updated(SPOKE, emptied, SEEN[SPOKE])
    assert ("segments", GLOBAL_SEGMENT) in {c.path for c in comparison.changes}
    assert source_of("Profile", ("segments", GLOBAL_SEGMENT)) is None
    steps = steps_for(comparison, emptied, SEEN[SPOKE])
    assert steps.build == steps.held == steps.refused == ()
    assert [render_step(s) for s in steps.remove] == [
        "write Profile ut1-spoke deviceSettings",
        "write Profile ut1-spoke QOS",
        "write Profile ut1-spoke firewall",
    ]
    written = [c.path for s in steps.remove if isinstance(s, Write) for c in s.changes]
    assert ("segments", GLOBAL_SEGMENT) not in written
