from ipaddress import IPv4Network

import pytest
from pyvelo.core.json import ABSENT
from pyvelo.manage import steps, steps_calls
from pyvelo.manage.bindings import BY_KIND, Registries, field_ops
from pyvelo.manage.bindings.base import OPERATED
from pyvelo.manage.bindings.resources_ops import licence_operations
from pyvelo.manage.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
)
from pyvelo.manage.flatten import FieldPath, flatten
from pyvelo.manage.life import Life
from pyvelo.manage.model import Profile, Resource, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.model.wan_link import WanLink
from pyvelo.manage.operations import Outcomes, Refused
from pyvelo.manage.operations.delete import DeleteEdge
from pyvelo.manage.read import Observation, observed_flat
from pyvelo.manage.renames import renamed_observation
from pyvelo.manage.steps import (
    Call,
    Hold,
    HoldCause,
    Write,
    render_step,
    source_of,
    steps_for,
)
from pyvelo.manage.steps_calls import FIELD_OPERATIONS
from schedule_documents import (
    DEFAULTED,
    SEEN,
    SPOKE_PROFILE_SETTINGS,
    with_guest_lease,
    with_new_neighbor,
)
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    just_provisioned,
    rendered,
    stage_read,
)


def desired(key: ResourceKey) -> Resource:
    return dict(DEFAULTED.resources())[key]


def created(key: ResourceKey, seen: Observation | None = None) -> ResourceComparison:
    found = None if seen is None else observed_flat(seen)
    held = None if seen is None else seen.held
    return compare_resource(
        key,
        None,
        flatten(desired(key)),
        found,
        unfinished=True,
        life=Life.TO_CREATE if seen is None else Life.BUILDING,
        held=held,
    )


def updated(
    key: ResourceKey, wanted: Resource, seen: Observation
) -> ResourceComparison:
    return compare_resource(
        key,
        flatten(SEEN[key].value),
        flatten(wanted),
        observed_flat(seen),
        unfinished=False,
        life=Life.RECORDED,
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
    for kind, (resource, segment) in BY_KIND.items():
        for binding in resource:
            assert source_of(kind, (binding.field,)) == binding.source
        for binding in segment:
            assert source_of(kind, segment_path(binding.field)) == binding.source


def test_field_operations_cover_the_operation_fields() -> None:
    operated = {
        (kind, b.field)
        for kind, registries in BY_KIND.items()
        for registry in registries
        for b in registry
        if b.source in OPERATED
    } - {("Edge", "model")}
    assert operated <= FIELD_OPERATIONS.keys()
    assert operated == {
        ("Edge", "profile"),
        ("Edge", "licence"),
        ("AddressGroup", "prefixes"),
        ("AddressGroup", "domains"),
        ("ServiceGroup", "tcp"),
        ("ServiceGroup", "udp"),
        ("ServiceGroup", "icmp"),
        ("ServiceGroup", "icmpv6"),
    }


def test_creating_the_spoke_profile() -> None:
    steps = steps_for(created(SPOKE), desired(SPOKE), None)
    assert rendered(steps.build) == [
        "create Profile ut1-spoke",
        *SPOKE_PROFILE_SETTINGS,
    ]
    assert steps.remove == steps.held == steps.refused == ()


def test_creating_the_hub_profile_writes_every_source() -> None:
    build = steps_for(created(HUB), desired(HUB), None).build
    assert rendered(build) == [
        "create Profile ut1-hub",
        "write Profile ut1-hub firewall (creation settings)",
        "write Profile ut1-hub device settings",
        "write Profile ut1-hub business policy",
        "write Profile ut1-hub firewall",
    ]
    for step in build[-2:]:
        assert isinstance(step, Write)
        assert (step.changes, step.phase, step.creation) == ((), "build", False)


def test_a_resumed_profile_writes_its_creation_settings_again() -> None:
    seen = stage_read("07-spoke-profile-created", SPOKE)
    comparison = created(SPOKE, seen)
    assert (comparison.action, comparison.life) == (Action.UPDATE, Life.BUILDING)
    lines = rendered(steps_for(comparison, desired(SPOKE), seen).build)
    assert lines[:2] == [
        "write Profile ut1-spoke firewall (creation settings)",
        "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    ]
    assert "create Profile ut1-spoke" not in lines


def test_a_resumed_profile_builds_with_writes_that_only_remove() -> None:
    seen = stage_read("02-hub-profile-created", HUB)
    steps = steps_for(created(HUB, seen), desired(HUB), seen)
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
    assert rendered(build) == [
        "provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence lab-licence)",
        "turn device secrets off on Edge ut1-spoke-1",
        "write Edge ut1-spoke-1 device settings",
    ]
    assert not any(isinstance(s, Write) and s.creation for s in build)


def test_provisioning_an_edge_that_states_wan_links_writes_its_wan_module() -> None:
    link = WanLink(mode="public", interfaces=("GE3",))
    wanted = desired(SPOKE_1).model_copy(update={"wan_links": {"l1": link}})
    comparison = compare_resource(
        SPOKE_1,
        None,
        flatten(wanted),
        None,
        unfinished=True,
        life=Life.TO_CREATE,
    )
    assert rendered(steps_for(comparison, wanted, None).build)[-2:] == [
        "write Edge ut1-spoke-1 device settings",
        "write Edge ut1-spoke-1 WAN links",
    ]


def test_a_resumed_edge_turns_its_device_secrets_off_again() -> None:
    seen = Observation(just_provisioned(DEFAULTED.edges[SPOKE_1.name]), {})
    steps = steps_for(created(SPOKE_1, seen), desired(SPOKE_1), seen)
    assert rendered(steps.build) == [
        "turn device secrets off on Edge ut1-spoke-1",
        "write Edge ut1-spoke-1 device settings",
    ]


def test_removing_the_only_firewall_rule_is_a_remove_write() -> None:
    spoke = DEFAULTED.profiles["ut1-spoke"]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"firewall": ()})
    wanted = spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    comparison = updated(SPOKE, wanted, SEEN[SPOKE])
    steps = steps_for(comparison, wanted, SEEN[SPOKE])
    assert steps.remove == (Write(SPOKE, "firewall", comparison.changes, "remove"),)
    assert steps.build == ()


def test_a_held_slice_holds_its_module() -> None:
    wanted = with_new_neighbor(DEFAULTED.edges[HUB_1.name])
    seen = Observation(SEEN[HUB_1].value, {("vlans",): "r"})
    steps = steps_for(updated(HUB_1, wanted, seen), wanted, seen)
    assert steps.build == ()
    assert steps.held
    assert {(h.cause, h.field, h.change.reason) for h in steps.held} == {
        (HoldCause.SAME_MODULE, ("vlans",), "r")
    }
    assert all(h.change.path[3:5] == ("neighbors", "192.0.2.5") for h in steps.held)
    assert all(h.change.outcome is FieldOutcome.HELD for h in steps.held)


def test_a_held_key_of_a_keyed_field_leaves_its_module_written() -> None:
    wanted = with_new_neighbor(DEFAULTED.edges[HUB_1.name])
    seen = Observation(SEEN[HUB_1].value, {("vlans", "elsewhere"): "r"})
    steps = steps_for(updated(HUB_1, wanted, seen), wanted, seen)
    assert steps.held == ()
    assert [(s.resource, s.source) for s in steps.build if isinstance(s, Write)] == [
        (HUB_1, "deviceSettings")
    ]


def test_a_licence_change_is_refused() -> None:
    wanted = DEFAULTED.edges[SPOKE_1.name].model_copy(update={"licence": "pro"})
    steps = steps_for(updated(SPOKE_1, wanted, SEEN[SPOKE_1]), wanted, SEEN[SPOKE_1])
    assert steps.refused == (
        Refused(SPOKE_1, "changing an Edge's licence is not supported yet"),
    )
    assert steps.build == steps.remove == ()


def test_a_held_field_the_files_left_as_it_was_is_one_unreadable_hold() -> None:
    wanted = DEFAULTED.edges[SPOKE_1.name]
    seen = Observation(SEEN[SPOKE_1].value, {("vlans",): "r"})
    steps = steps_for(updated(SPOKE_1, wanted, seen), wanted, seen)
    change = FieldChange(("vlans",), FieldOutcome.HELD, ABSENT, ABSENT, ABSENT, "r")
    assert steps.held == (Hold(SPOKE_1, change, HoldCause.UNREADABLE, ("vlans",)),)
    assert steps.build == steps.remove == ()


def test_a_licence_change_under_a_whole_hold_is_still_refused() -> None:
    wanted = DEFAULTED.edges[SPOKE_1.name].model_copy(update={"licence": "pro"})
    seen = Observation(SEEN[SPOKE_1].value, {(): "r"})
    steps = steps_for(updated(SPOKE_1, wanted, seen), wanted, seen)
    assert steps.refused == (
        Refused(SPOKE_1, "changing an Edge's licence is not supported yet"),
    )
    assert ("licence",) not in {h.change.path for h in steps.held}
    assert steps.build == steps.remove == ()


def test_removed_resource_is_one_delete() -> None:
    seen = flatten(SEEN[SPOKE_1].value)
    removed = compare_resource(
        SPOKE_1, seen, None, seen, unfinished=False, life=Life.REMOVING, retired=True
    )
    abandoned = compare_resource(
        SPOKE_1, None, None, seen, unfinished=True, life=Life.ABANDONED
    )
    assert (removed.action, abandoned.action) == (Action.REMOVE, Action.REMOVE)
    for comparison in (removed, abandoned):
        steps = steps_for(comparison, None, SEEN[SPOKE_1])
        assert steps.remove == (Call(DeleteEdge(SPOKE_1)),)
        assert steps.build == ()


def resumed_spoke_build(held: dict[FieldPath, str]) -> list[str]:
    template = stage_read("07-spoke-profile-created", SPOKE)
    seen = Observation(template.value, held)
    steps = steps_for(created(SPOKE, seen), desired(SPOKE), seen)
    return rendered(s for s in steps.build if isinstance(s, Write))


def test_a_held_slice_on_a_new_profile_drops_only_its_module_write() -> None:
    assert resumed_spoke_build({("vlans",): "r"}) == [
        "write Profile ut1-spoke firewall (creation settings)",
        "write Profile ut1-spoke business policy",
        "write Profile ut1-spoke firewall",
    ]


def test_a_held_firewall_slice_drops_both_firewall_writes() -> None:
    assert resumed_spoke_build({segment_path("firewall"): "r"}) == [
        "write Profile ut1-spoke device settings",
        "write Profile ut1-spoke business policy",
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
    assert rendered(steps.remove) == [
        "write Profile ut1-spoke device settings",
        "write Profile ut1-spoke business policy",
        "write Profile ut1-spoke firewall",
        "disable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    ]
    written = [c.path for s in steps.remove if isinstance(s, Write) for c in s.changes]
    assert ("segments", GLOBAL_SEGMENT) not in written


def test_a_resource_field_operation_skips_a_segment_field_of_its_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ran: list[str | None] = []

    def licence(_key: ResourceKey, before: str | None, _after: str | None) -> Outcomes:
        ran.append(before)
        return []

    entry = field_ops.ResourceFieldOperations(licence_operations.holds, licence)
    monkeypatch.setattr(steps_calls, "FIELD_OPERATIONS", {("Edge", "licence"): entry})
    monkeypatch.setattr(steps, "_RESOURCE_SOURCES", {"Edge": {}})
    monkeypatch.setattr(steps, "_SEGMENT_SOURCES", {"Edge": {"licence": "QOS"}})
    path = ("segments", GLOBAL_SEGMENT, "licence")
    change = FieldChange(path, FieldOutcome.APPLY, "a", "b", "a")
    comparison = ResourceComparison(SPOKE_1, Action.UPDATE, (change,), Life.RECORDED)
    found = steps_for(comparison, desired(SPOKE_1), SEEN[SPOKE_1])
    assert ran == []
    assert found.build == (Write(SPOKE_1, "QOS", (change,), "build"),)


def test_a_field_operation_bound_off_its_level_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    segment = field_ops.SegmentFieldOperations(licence_operations.holds, lambda *_: [])
    with pytest.raises(TypeError, match=r"^Edge licence is not bound on the segment"):
        _ = field_ops.checked_operations({("Edge", "licence"): segment})
    both = Registries(BY_KIND["Edge"].resource, BY_KIND["Edge"].resource)
    monkeypatch.setattr(field_ops, "BY_KIND", {"Edge": both})
    with pytest.raises(TypeError, match=r"^Edge licence is not bound on the resource"):
        _ = field_ops.checked_operations({("Edge", "licence"): licence_operations})


def test_a_hold_on_an_identity_field_holds_every_write() -> None:
    wanted = with_new_neighbor(DEFAULTED.edges[HUB_1.name])
    seen = Observation(SEEN[HUB_1].value, {("name",): "r"})
    steps = steps_for(updated(HUB_1, wanted, seen), wanted, seen)
    assert steps.build == ()
    assert HoldCause.SAME_MODULE in {h.cause for h in steps.held}
    assert {h.field for h in steps.held} == {("name",)}


def renamed_steps(key: ResourceKey, wanted: Resource) -> list[str]:
    named = wanted.model_copy(update={"name": f"{key.name}-x"})
    new = ResourceKey(key.kind, named.name)
    seen = renamed_observation(SEEN[key], {key: new})
    comparison = compare_resource(
        new,
        flatten(seen.value),
        flatten(named),
        observed_flat(seen),
        unfinished=False,
        life=Life.RECORDED,
        held=seen.held,
    )
    return rendered(steps_for(comparison, named, seen).build)


def test_a_name_change_is_one_rename_call() -> None:
    assert renamed_steps(SPOKE, desired(SPOKE)) == [
        "rename Profile ut1-spoke to ut1-spoke-x"
    ]


def test_a_rename_comes_before_the_resources_module_writes() -> None:
    profile = desired(SPOKE)
    assert isinstance(profile, Profile)
    assert renamed_steps(SPOKE, with_guest_lease(profile, 12)) == [
        "rename Profile ut1-spoke to ut1-spoke-x",
        "write Profile ut1-spoke-x device settings",
    ]


def test_an_edge_rename_comes_before_its_profile_assignment() -> None:
    wanted = desired(SPOKE_1).model_copy(update={"profile": HUB.name})
    assert renamed_steps(SPOKE_1, wanted)[:2] == [
        "rename Edge ut1-spoke-1 to ut1-spoke-1-x",
        "assign Edge ut1-spoke-1-x to ut1-hub",
    ]


def test_a_group_rename_comes_before_its_prefix_update() -> None:
    prefixes = (IPv4Network("10.9.0.0/24"),)
    wanted = desired(GROUP).model_copy(update={"prefixes": prefixes})
    assert renamed_steps(GROUP, wanted) == [
        "rename AddressGroup ut1-dc-servers to ut1-dc-servers-x",
        "update AddressGroup ut1-dc-servers-x prefixes",
    ]


@pytest.mark.parametrize(
    ("step", "shown", "named"),
    [
        (Write(SPOKE, "deviceSettings", (), "build"), "device settings", None),
        (Write(SPOKE, "QOS", (), "build"), "business policy", None),
        (Write(SPOKE, "firewall", (), "build"), "firewall", None),
        (Write(SPOKE_1, "WAN", (), "build"), "WAN links", None),
        (
            Write(SPOKE, "QOS", (), "build", completes=None),
            "business policy (also adds defaults, as a save in the VCO does)",
            None,
        ),
        (
            Write(SPOKE, "QOS", (), "build", completes=(("qoe",),)),
            "business policy (also adds 1 default, as a save in the VCO does)",
            "business policy (also adds qoe, as a save in the VCO does)",
        ),
        (
            Write(
                SPOKE, "deviceSettings", (), "build", completes=(("ha",), ("a", "b"))
            ),
            "device settings (also adds 2 defaults, as a save in the VCO does)",
            "device settings (also adds ha, a.b, as a save in the VCO does)",
        ),
    ],
)
def test_a_write_reads_in_the_names_a_velocloud_user_knows(
    step: Write, shown: str, named: str | None
) -> None:
    label = f"write {step.resource.label}"
    assert render_step(step) == f"{label} {shown}"
    assert render_step(step, show_defaults=True) == f"{label} {named or shown}"
