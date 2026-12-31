from dataclasses import replace
from ipaddress import IPv4Interface
from typing import Final

import pytest
from lab_stages import snapshot
from pyvelo.manage.bindings.interfaces_put import PORT_TEMPLATES
from pyvelo.manage.load import Documents, load_documents
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.edge_overrides import (
    AnyRoutedOverride,
    EdgeOverrides,
    PortOverride,
    RoutedLanOverride,
    RoutedWanOverride,
)
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, VlanOverride
from pyvelo.manage.model.profile import (
    Access,
    Disabled,
    RoutedLan,
    RoutedWan,
    Trunk,
)
from pyvelo.manage.plan import plan_offline
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.schedule import schedule
from pyvelo.manage.supported import (
    PORT_KINDS_CHANGEABLE,
    unsupported,
    unsupported_changes,
)
from pyvelo.manage.validate import validate
from schedule_documents import DOCS, SEEN, with_edge
from schedule_helpers import HUB_AND_SPOKES, refusal

GE4_DHCP: Final = RoutedWanOverride(mode="wan", addressing="dhcp", advertise=False)


def profile_at(stage: str, name: str) -> Profile:
    value = read_snapshot(snapshot(stage))[ResourceKey("Profile", name)].value
    assert isinstance(value, Profile)
    return value


def edge_at(stage: str, name: str) -> Edge:
    value = read_snapshot(snapshot(stage))[ResourceKey("Edge", name)].value
    assert isinstance(value, Edge)
    return value


def documents_with_corp_prefix(length: int) -> Documents:
    base = load_documents(HUB_AND_SPOKES)
    spoke = profile_at("10-vlans", "ut1-spoke")
    corp = spoke.vlans[10]
    vlans = {
        **spoke.vlans,
        10: corp.model_copy(
            update={
                "addressing": corp.addressing.model_copy(
                    update={"prefix_length": length}
                )
            }
        ),
    }
    return Documents(
        target=base.target,
        address_groups={},
        service_groups={},
        profiles={"ut1-spoke": spoke.model_copy(update={"vlans": vlans})},
        edges={},
        files={},
    )


def messages(problems: object) -> list[str]:
    assert isinstance(problems, list | tuple)
    return [p.message for p in problems if isinstance(p, Problem)]


@pytest.mark.parametrize("length", [8, 15, 31, 32])
def test_a_vlan_prefix_outside_the_checked_range_is_refused(length: int) -> None:
    found = list(unsupported(documents_with_corp_prefix(length)))
    assert messages(found) == [
        f"VLAN 10 (corp): a /{length} prefix is not supported yet"
    ]
    assert found[0].location == "vlans.10.addressing.prefix_length"


@pytest.mark.parametrize("length", [16, 24, 30])
def test_a_vlan_prefix_in_the_checked_range_passes(length: int) -> None:
    assert list(unsupported(documents_with_corp_prefix(length))) == []


def test_a_shared_vlan_prefix_outside_the_checked_range_is_refused() -> None:
    docs = documents_with_corp_prefix(24)
    spoke = docs.profiles["ut1-spoke"]
    shared = spoke.vlans[30]
    assert shared.addressing.mode == "shared"
    address = IPv4Interface(f"{shared.addressing.address.ip}/31")
    moved = shared.model_copy(
        update={"addressing": shared.addressing.model_copy(update={"address": address})}
    )
    changed = spoke.model_copy(update={"vlans": {**spoke.vlans, 30: moved}})
    only = Documents(
        target=docs.target,
        address_groups={},
        service_groups={},
        profiles={"ut1-spoke": changed},
        edges={},
        files={},
    )
    assert messages(list(unsupported(only))) == [
        "VLAN 30 (voice): a /31 prefix is not supported yet"
    ]


def test_validate_reports_an_unsupported_prefix() -> None:
    problems = validate(documents_with_corp_prefix(31))
    assert "VLAN 10 (corp): a /31 prefix is not supported yet" in messages(problems)


def test_the_lab_documents_refuse_nothing() -> None:
    documents = load_documents(HUB_AND_SPOKES)
    observed = read_snapshot(snapshot("38-transport-groups"))
    assert list(unsupported(documents)) == []
    assert [
        problem
        for key, resource in documents.resources()
        for problem in unsupported_changes(
            resource, observed[key].value if key in observed else None, held=()
        )
    ] == []


def test_adding_a_family_the_profile_lacks_is_refused() -> None:
    read = profile_at("11-spoke-prune-models", "ut1-spoke")
    section = profile_at("10-vlans", "ut1-spoke").models["edge840"]
    desired = read.model_copy(update={"models": {**read.models, "edge840": section}})
    found = list(unsupported_changes(desired, read, held=()))
    assert messages(found) == ["adding device family edge840 is not supported yet"]
    assert found[0].location == "models.edge840"


def test_pruning_a_family_passes() -> None:
    desired = profile_at("11-spoke-prune-models", "ut1-spoke")
    observed = profile_at("10-vlans", "ut1-spoke")
    assert list(unsupported_changes(desired, observed, held=())) == []


def test_a_port_changing_kind_outside_edge6x0_is_refused() -> None:
    observed = profile_at("10-vlans", "ut1-spoke")
    section = observed.models["edge840"]
    port = next(p for p, m in section.interfaces.items() if isinstance(m, Access))
    routed = RoutedLan(mode="lan", addressing="dhcp", advertise=True, segment="global")
    changed = section.model_copy(
        update={"interfaces": {**section.interfaces, port: routed}}
    )
    desired = observed.model_copy(
        update={"models": {**observed.models, "edge840": changed}}
    )
    found = messages(list(unsupported_changes(desired, observed, held=())))
    message = f"edge840 {port}: changing a port between switched and routed"
    assert found == [f"{message} is not supported yet"]


@pytest.mark.parametrize(
    ("family", "expected"),
    [
        (
            "edge510",
            [
                (
                    "edge510 GE3: changing a routed port between LAN and WAN"
                    " is not supported yet"
                )
            ],
        ),
        ("edge6X0", []),
    ],
)
def test_a_change_of_side_outside_the_changeable_families_is_refused(
    family: str, expected: list[str]
) -> None:
    observed = profile_at("10-vlans", "ut1-spoke")
    section = observed.models[family]
    assert section.interfaces["GE3"] == RoutedWan(
        mode="wan", addressing="dhcp", advertise=False
    )
    lan = RoutedLan(mode="lan", addressing="dhcp", advertise=True, segment="global")
    changed = section.model_copy(
        update={"interfaces": {**section.interfaces, "GE3": lan}}
    )
    desired = observed.model_copy(
        update={"models": {**observed.models, family: changed}}
    )
    found = list(unsupported_changes(desired, observed, held=()))
    assert messages(found) == expected
    assert [p.location for p in found] == [
        f"models.{family}.interfaces.GE3" for _ in expected
    ]


def test_an_edge6x0_port_changing_kind_passes() -> None:
    desired = profile_at("03-hub-ge4-routed", "ut1-hub")
    observed = profile_at("02-hub-profile-created", "ut1-hub")
    assert list(unsupported_changes(desired, observed, held=())) == []


def test_removing_an_edge_interface_address_is_refused() -> None:
    observed = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    bare = observed.interfaces["GE4"].model_copy(update={"address": None})
    desired = observed.model_copy(
        update={"interfaces": {**observed.interfaces, "GE4": bare}}
    )
    found = list(unsupported_changes(desired, observed, held=()))
    assert messages(found) == [
        "GE4: removing an edge interface address is not supported yet"
    ]
    assert found[0].location == "interfaces.GE4.address"


def test_a_new_resource_refuses_nothing() -> None:
    assert (
        list(
            unsupported_changes(edge_at("17-spoke-edges", "ut1-spoke-1"), None, held=())
        )
        == []
    )


def test_every_changeable_port_family_has_templates() -> None:
    assert {family for _, family in PORT_TEMPLATES} == PORT_KINDS_CHANGEABLE


def overriding(
    edge: Edge, port: str, override: AnyRoutedOverride, **update: str
) -> Edge:
    interfaces = {p: i for p, i in edge.interfaces.items() if p != port}
    overrides = EdgeOverrides(interfaces={port: override})
    return edge.model_copy(
        update={"interfaces": interfaces, "overrides": overrides, **update}
    )


def test_moving_an_address_into_an_override_is_not_removing_it() -> None:
    observed = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    address = observed.interfaces["GE4"].address
    static = RoutedLanOverride(
        mode="lan", addressing="static", advertise=True, address=address
    )
    desired = overriding(observed, "GE4", static)
    assert list(unsupported_changes(desired, observed, held=())) == []
    assert list(unsupported_changes(observed, desired, held=())) == []


def test_overriding_a_static_port_as_dhcp_is_not_removing_its_address() -> None:
    observed = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    assert (
        list(
            unsupported_changes(
                overriding(observed, "GE4", GE4_DHCP), observed, held=()
            )
        )
        == []
    )


def test_moving_an_edge_that_states_an_override_is_refused() -> None:
    observed = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    desired = overriding(observed, "GE4", GE4_DHCP, profile="ut1-spoke")
    found = list(unsupported_changes(desired, observed, held=()))
    assert messages(found) == [
        (
            "moving to profile ut1-spoke while overriding GE4 is not supported yet;"
            " move the edge in a run that states no overrides or lags"
        )
    ]
    assert found[0].location == "profile"


def test_moving_an_edge_without_overrides_refuses_nothing() -> None:
    observed = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    desired = observed.model_copy(update={"profile": "ut1-spoke"})
    assert list(unsupported_changes(desired, observed, held=())) == []


def test_a_move_with_overrides_refuses_the_schedule_before_any_call() -> None:
    hub = DOCS.edges["ut1-hub-1"]
    docs = with_edge(DOCS, overriding(hub, "GE4", GE4_DHCP, profile="ut1-spoke"))
    assert refusal(lambda: schedule(plan_offline(docs), docs, SEEN)).problems == (
        (
            "Edge ut1-hub-1: moving to profile ut1-spoke while overriding GE4 is not"
            " supported yet; move the edge in a run that states no overrides or lags"
        ),
    )


def test_moving_an_edge_whose_vco_overrides_a_port_the_file_gives_back_is_refused() -> (
    None
):
    desired = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    observed = overriding(desired, "GE4", GE4_DHCP)
    moved = desired.model_copy(update={"profile": "ut1-spoke"})
    found = list(unsupported_changes(moved, observed, held=()))
    assert messages(found) == [
        (
            "moving to profile ut1-spoke while turning off the overrides of GE4 is"
            " not supported yet; turn them off in a run before the move"
        )
    ]


def test_moving_an_edge_whose_vco_override_cannot_be_read_is_refused() -> None:
    desired = edge_at("05-hub-edge-ge4-bgp", "ut1-hub-1")
    moved = desired.model_copy(update={"profile": "ut1-spoke"})
    held = {("interfaces", "GE5"), ("overrides", "interfaces", "GE5")}
    assert messages(list(unsupported_changes(moved, desired, held=held))) == [
        (
            "moving to profile ut1-spoke while turning off the overrides of GE5 is"
            " not supported yet; turn them off in a run before the move"
        )
    ]


def test_a_move_over_a_held_vco_override_refuses_the_schedule_before_any_call() -> None:
    hub = DOCS.edges["ut1-hub-1"]
    docs = with_edge(DOCS, hub.model_copy(update={"profile": "ut1-spoke"}))
    key = ResourceKey("Edge", "ut1-hub-1")
    held = {("overrides", "interfaces", "GE5"): "cannot be read"}
    seen = {**SEEN, key: replace(SEEN[key], held=held)}
    assert refusal(lambda: schedule(plan_offline(docs), docs, seen)).problems == (
        (
            "Edge ut1-hub-1: moving to profile ut1-spoke while turning off the"
            " overrides of GE5 is not supported yet; turn them off in a run before"
            " the move"
        ),
    )


def spoke_2_with(**update: object) -> Documents:
    base = load_documents(HUB_AND_SPOKES)
    edge = base.edges["ut1-spoke-2"].model_copy(update=update)
    return replace(base, edges={**base.edges, "ut1-spoke-2": edge})


CAMS: Final = LocalVlan(
    name="cams", address=IPv4Interface("10.2.40.1/26"), advertise=True
)


def test_an_edge_vlan_address_outside_the_checked_range_is_refused() -> None:
    narrow = CAMS.model_copy(update={"address": IPv4Interface("10.2.40.1/31")})
    docs = spoke_2_with(local_vlans={40: narrow})
    assert messages(list(unsupported(docs))) == [
        "local VLAN 40 (cams): a /31 prefix is not supported yet"
    ]


@pytest.mark.parametrize(
    "update",
    [
        {"vlans": {20: EdgeVlan(address=IPv4Interface("10.2.20.1/31"))}},
        {
            "overrides": EdgeOverrides(
                vlans={
                    20: VlanOverride(
                        address=IPv4Interface("10.2.20.1/31"), advertise=True
                    )
                }
            )
        },
    ],
    ids=["address", "take-over"],
)
def test_an_address_outside_the_checked_range_names_the_profiles_vlan(
    update: dict[str, object],
) -> None:
    assert messages(list(unsupported(spoke_2_with(**update)))) == [
        "VLAN 20 (guest): a /31 prefix is not supported yet"
    ]


@pytest.mark.parametrize("model", ["edge6X0", "edge510"])
def test_overriding_a_shared_vlan_is_refused(model: str) -> None:
    voice = VlanOverride(address=IPv4Interface("172.16.30.1/24"), advertise=True)
    docs = spoke_2_with(model=model, overrides=EdgeOverrides(vlans={30: voice}))
    shared = "VLAN 30 (voice) is shared on profile ut1-spoke; overriding a shared VLAN"
    assert messages(list(unsupported(docs))) == [f"{shared} is not supported yet"]


GUEST_TAKEN: Final = EdgeOverrides(
    vlans={20: VlanOverride(address=IPv4Interface("10.2.20.1/24"), advertise=True)}
)


@pytest.mark.parametrize(
    ("update", "refused"),
    [
        ({"overrides": GUEST_TAKEN}, "while overriding VLAN 20"),
        ({"local_vlans": {40: CAMS}}, "with local VLANs 40 (cams)"),
    ],
)
def test_moving_an_edge_with_overrides_or_local_vlans_is_refused(
    update: dict[str, object], refused: str
) -> None:
    observed = edge_at("17-spoke-edges", "ut1-spoke-2")
    desired = observed.model_copy(update={"profile": "ut1-hub", **update})
    [problem] = messages(list(unsupported_changes(desired, observed, held=())))
    assert f"moving to profile ut1-hub {refused} is not supported yet" in problem


def test_moving_an_edge_whose_vco_has_a_local_vlan_the_file_drops_is_refused() -> None:
    desired = edge_at("17-spoke-edges", "ut1-spoke-2")
    observed = desired.model_copy(update={"local_vlans": {40: CAMS}})
    moved = desired.model_copy(update={"profile": "ut1-hub"})
    [problem] = messages(list(unsupported_changes(moved, observed, held=())))
    assert "turning off the overrides of VLAN 40" in problem


@pytest.mark.parametrize("field", ["overrides", "local_vlans"])
def test_moving_an_edge_whose_vco_overrides_cannot_be_read_at_all_is_refused(
    field: str,
) -> None:
    observed = edge_at("17-spoke-edges", "ut1-spoke-2")
    moved = observed.model_copy(update={"profile": "ut1-hub"})
    assert messages(list(unsupported_changes(moved, observed, held={(field,)}))) == [
        f"moving to profile ut1-hub while {field} cannot be read is not supported yet"
    ]


@pytest.mark.parametrize(
    ("port", "override", "mode"),
    [
        ("GE3", Trunk(mode="trunk", vlans=(10,)), "trunk"),
        ("GE3", Disabled(mode="disabled"), "disabled"),
        ("GE1", GE4_DHCP, "wan"),
    ],
)
def test_overriding_a_port_across_switched_and_routed_is_refused(
    port: str, override: PortOverride, mode: str
) -> None:
    docs = spoke_2_with(overrides=EdgeOverrides(interfaces={port: override}))
    was = "access" if port == "GE1" else "wan"
    assert messages(list(unsupported(docs))) == [
        (
            f"{port} is {was} on profile ut1-spoke; overriding it as {mode} is not"
            " supported yet"
        )
    ]


@pytest.mark.parametrize(
    "override",
    [Trunk(mode="trunk", vlans=(10, 20)), Disabled(mode="disabled")],
)
def test_overriding_a_switched_port_as_switched_is_supported(
    override: PortOverride,
) -> None:
    docs = spoke_2_with(overrides=EdgeOverrides(interfaces={"GE1": override}))
    assert list(unsupported(docs)) == []


def test_the_vlans_that_stop_a_move_sort_digits_as_numbers() -> None:
    edge = edge_at("17-spoke-edges", "ut1-spoke-2")
    with_vlans = edge.model_copy(update={"local_vlans": {10: CAMS, 2: CAMS}})
    moved = edge.model_copy(update={"profile": "ut1-hub"})
    [problem] = messages(list(unsupported_changes(moved, with_vlans, held=())))
    assert "turning off the overrides of VLAN 2 (cams), VLAN 10 (cams) is" in problem
