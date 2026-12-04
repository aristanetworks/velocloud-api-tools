# ruff: noqa: E402 (skipped before it imports what the switch removed)
import pytest

pytest.skip(reason="ported in the switch", allow_module_level=True)

"""A hub list edit that breaks the UI's rules is refused at ``plan()``, before any call.

One broken as read is a warning.

``check_hub_lists`` runs in ``state.plan()`` for a profile, so a ``save``
refuses with no request sent: no version read, no services read.
"""

import json
import re
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from hub_helpers import (
    CLUSTER,
    HUB_A,
    HUB_B,
    MEMBER,
    NOT_A_HUB,
    Hub,
    ds_with_vpn,
    hub_entry,
    hub_row,
)
from hub_state import (
    ALL_HUBS,
    hub_pipeline,
    hub_profile_state,
    profile_hub_rows,
)
from profile_state import profile_state
from pyvelo.client.exceptions import HubListError
from pyvelo.client.models.configuration.device_settings.segment import VpnHub
from pyvelo.config.pipeline import ConfigPipeline
from pyvelo.config.resolvers.hub import HubResolver
from pyvelo.config.state import ConfigState
from pyvelo.config.validation_warning import ValidationWarning
from pyvelo.core import delete
from pyvelo.core.identity import ResolverNotLoadedError
from refs_helpers import segment_row
from segment_helpers import GLOBAL, GUEST, ds_entry, firewall_entry, qos_entry

DS = "deviceSettings"
SERVICE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
HUB_LIST = "vpn.hub_edges.vpn_hubs"
BRIDGE_LIST = "vpn.edge_to_edge_detail.vpn_hubs"
BACKHAUL_LIST = "vpn.backhaul_edges"


def service_row(hub: Hub, n: int) -> dict[str, Any]:
    return hub_row(
        hub,
        service_id=600 + n,
        service_logical_id=SERVICE,
        segment=GLOBAL,
        roles=("hub", "bridge", "backhaul"),
    )


async def profile_of(
    ds: dict[str, Any], *hubs: Hub, loaded: tuple[Hub, ...] | None = None
) -> ConfigState:
    """A profile whose Global Segment is *ds* (and Guest the default).

    It has a service row for each of *hubs*.

    The hub resolver holds *loaded* (every hub unless given).
    """
    refs = profile_hub_rows(
        segment_row(GLOBAL[0], GLOBAL[3], GLOBAL[2]),
        segment_row(GUEST[0], GUEST[3], GUEST[2]),
        *(service_row(h, n) for n, h in enumerate(hubs, 1)),
    )
    return await hub_profile_state(
        [ds, ds_entry(GUEST)],
        [qos_entry(GLOBAL), qos_entry(GUEST)],
        [firewall_entry(GLOBAL), firewall_entry(GUEST)],
        ds_refs=refs,
        hubs=ALL_HUBS if loaded is None else loaded,
    )


async def edit(
    state: ConfigState, vpn: dict[str, Any], segment: str = GLOBAL[1]
) -> None:
    patch = {"segments": {segment: {"vpn": vpn}}}
    _ = await ConfigPipeline(client=None).apply(state, module=DS, patch=patch)


def hub_list_patch(change: dict[str, Any]) -> dict[str, Any]:
    return {"edgeToEdgeHub": change}


def add(name: str) -> dict[str, Any]:
    return {"+": {"_op": "add", "name": name}}


def remove(*names: str) -> dict[str, Any]:
    return {name: delete() for name in names}


async def refused(state: ConfigState) -> HubListError:
    """The ``HubListError`` that ``plan()`` raises.

    Before it, a ``save`` raises it and sends no request at all.
    """
    with pytest.raises(HubListError) as planned:
        _ = state.plan()
    pipeline, store = hub_pipeline(state)
    with pytest.raises(HubListError):
        _ = await pipeline.save(state)
    assert store.requests == []
    return planned.value


def assert_names(error: HubListError, *texts: str, lists: tuple[str, ...] = ()) -> None:
    assert error.segment == GLOBAL[1]
    assert GLOBAL[1] in str(error)
    for text in texts:
        assert text in str(error)
    assert set(lists) <= set(error.lists)


def as_read_warnings(state: ConfigState) -> list[ValidationWarning]:
    return [w for w in state.plan().check_warnings if w.code == "hub_list_as_read"]


# --- rule 1: the Branch-to-Hub list and its flag -----------------------------------


async def test_a_hub_listed_with_the_hub_list_off_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await edit(state, {"edgeToEdgeHub": {"vpnHubs": add(HUB_A.name)}})

    error = await refused(state)

    assert_names(error, "Hub-A", "hub_edges.enabled", lists=(HUB_LIST,))
    assert error.hubs == ("Hub-A",)


async def test_the_hub_list_on_with_no_hub_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await edit(state, {"edgeToEdgeHub": {"enabled": True}})

    error = await refused(state)

    assert_names(error, "hub_edges.enabled", "empty", lists=(HUB_LIST,))


async def test_turning_the_hub_list_off_while_it_lists_hubs_says_to_remove_them_first() -> (  # noqa: E501 (a test's name)
    None
):
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"edgeToEdgeHub": {"enabled": False}})

    error = await refused(state)

    assert_names(error, "Remove the hubs first", "Hub-A", lists=(HUB_LIST,))
    assert '"_op": "delete"' in str(error)


async def test_the_hub_list_emptied_while_it_is_on_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"edgeToEdgeHub": {"vpnHubs": remove(HUB_A.name)}})

    assert_names(await refused(state), "empty", lists=(HUB_LIST,))


# --- rule 2: no logical ID twice -------------------------------------------------


@pytest.mark.parametrize(
    ("list_path", "ds"),
    [
        (HUB_LIST, ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        (
            BRIDGE_LIST,
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), bridges=(HUB_A,)),
        ),
        (
            BACKHAUL_LIST,
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,)),
        ),
    ],
)
async def test_a_hub_listed_twice_raises(list_path: str, ds: dict[str, Any]) -> None:
    state = await profile_of(ds, HUB_A)
    vpn = state.profile.device_settings.segments[0].vpn
    holder = {
        HUB_LIST: vpn.hub_edges.vpn_hubs,
        BRIDGE_LIST: vpn.edge_to_edge_detail.vpn_hubs,
        BACKHAUL_LIST: vpn.backhaul_edges,
    }[list_path]
    holder.append(VpnHub.model_validate(hub_entry(HUB_A)))

    error = await refused(state)

    assert_names(error, "Hub-A", "twice", lists=(list_path,))


@pytest.mark.parametrize(
    ("list_path", "ds"),
    [
        (HUB_LIST, ds_with_vpn(GLOBAL, hubs=(HUB_A,))),
        (BRIDGE_LIST, ds_with_vpn(GLOBAL, hubs=(HUB_A,), bridges=(HUB_A,))),
        (BACKHAUL_LIST, ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,))),
    ],
)
async def test_the_advice_for_a_hub_listed_twice_is_accepted_and_mends_it(
    list_path: str, ds: dict[str, Any]
) -> None:
    state = await profile_of(ds, HUB_A)
    vpn = state.profile.device_settings.segments[0].vpn
    holder = {
        HUB_LIST: vpn.hub_edges.vpn_hubs,
        BRIDGE_LIST: vpn.edge_to_edge_detail.vpn_hubs,
        BACKHAUL_LIST: vpn.backhaul_edges,
    }[list_path]
    holder.append(VpnHub.model_validate(hub_entry(HUB_A)))
    error = await refused(state)
    text = str(error)

    # The patch the message gives, as a text-only caller would send it.
    patch, _ = json.JSONDecoder().raw_decode(text[text.index('{"segments"') :])
    assert patch == {
        "segments": {GLOBAL[1]: {"vpn": _nested(list_path, {"#1": {"_op": "delete"}})}}
    }
    _ = await ConfigPipeline(client=None).apply(state, module=DS, patch=patch)

    assert state.plan().steps == ()
    assert [h.name for h in holder] == [HUB_A.name]


def _nested(list_path: str, change: dict[str, Any]) -> dict[str, Any]:
    """*change* at the dotted *list_path* below ``vpn``."""
    node: dict[str, Any] = change
    for key in reversed(list_path.split(".")[1:]):
        node = {key: node}
    return node


# --- rule 3: Edge to Edge through hubs needs a bridge hub ------------------------


async def test_edge_to_edge_through_hubs_with_no_bridge_hub_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(
        state, {"edgeToEdge": True, "edgeToEdgeDetail": {"useCloudGateway": False}}
    )

    assert_names(await refused(state), "use_cloud_gateway", lists=(BRIDGE_LIST,))


async def test_edge_to_edge_through_the_cloud_gateway_needs_no_bridge_hub() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"edgeToEdge": True})

    assert state.plan().steps == ()


# --- rule 4: a backhaul or bridge hub is a hub of the segment --------------------


@pytest.mark.parametrize(
    ("path", "list_path"),
    [
        (("edgeToEdgeDetail", "vpnHubs"), BRIDGE_LIST),
        (("backHaulEdges",), BACKHAUL_LIST),
    ],
    ids=["bridge", "backhaul"],
)
async def test_a_hub_that_is_not_in_the_hub_list_cannot_be_added_to_another(
    path: tuple[str, ...], list_path: str
) -> None:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    change: Any = add(HUB_B.name)
    for key in reversed(path):
        change = {key: change}
    await edit(state, change)

    error = await refused(state)

    assert_names(error, "Hub-B", HUB_LIST, lists=(HUB_LIST, list_path))
    assert error.hubs == ("Hub-B",)


async def test_a_hub_left_in_backhaul_after_leaving_the_hub_list_raises() -> None:
    ds = ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), backhaul=(HUB_A,))
    state = await profile_of(ds, HUB_A, HUB_B)
    await edit(state, {"edgeToEdgeHub": {"vpnHubs": remove(HUB_A.name)}})

    error = await refused(state)

    assert_names(error, "Hub-A", "backhaul", lists=(HUB_LIST, BACKHAUL_LIST))


async def test_a_hub_removed_from_every_list_is_allowed() -> None:
    ds = ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), backhaul=(HUB_A,))
    state = await profile_of(ds, HUB_A, HUB_B)
    await edit(
        state,
        {
            "edgeToEdgeHub": {"vpnHubs": remove(HUB_A.name)},
            "backHaulEdges": remove(HUB_A.name),
        },
    )

    assert [s.render() for s in state.plan().steps] == [
        "disable hub for Hub-A on segment Global Segment"
    ]


# --- rule 5: a segment with hubs has its VPN on ----------------------------------


async def test_a_hub_listed_with_the_vpn_off_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL, enabled=False))
    await edit(state, {"edgeToEdgeHub": {"enabled": True, "vpnHubs": add(HUB_A.name)}})

    assert_names(await refused(state), "vpn.enabled", lists=(HUB_LIST,))


async def test_turning_the_vpn_off_while_it_lists_hubs_says_to_remove_them_first() -> (
    None
):
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"enabled": False})

    error = await refused(state)

    assert_names(error, "Remove the hubs first", "Hub-A", lists=(HUB_LIST,))


# --- rule 6: an added hub is a hub of the enterprise ----------------------------


async def with_entry_added(
    state: ConfigState, entry: dict[str, Any], *, to_list: str = "hub"
) -> None:
    """Give the Global Segment the list *entry* as it is, and turn the list on.

    A patch names a hub, so it could not give a wrong one.
    """
    vpn = state.profile.device_settings.segments[0].vpn
    vpn.enabled = True
    vpn.hub_edges.enabled = True
    hub = VpnHub.model_validate(entry)
    vpn.hub_edges.vpn_hubs.append(hub)
    if to_list == "backhaul":
        vpn.backhaul_edges.append(hub)


async def test_an_added_cluster_member_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await with_entry_added(state, hub_entry(MEMBER))

    error = await refused(state)

    assert_names(error, "Member-1", "member of a hub cluster", lists=(HUB_LIST,))


async def test_an_added_edge_that_is_no_hub_of_the_enterprise_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL), loaded=(HUB_A, HUB_B, CLUSTER))
    await with_entry_added(state, hub_entry(NOT_A_HUB))

    error = await refused(state)

    assert_names(error, "Branch-1", "no Edge or hub cluster", lists=(HUB_LIST,))


async def test_an_added_edge_listed_as_a_cluster_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await with_entry_added(state, hub_entry(HUB_A) | {"type": "edgeHubCluster"})

    error = await refused(state)

    assert_names(error, "Hub-A", "edgeHubCluster", "an Edge", lists=(HUB_LIST,))
    assert error.hubs == ("Hub-A",)


async def test_an_added_cluster_listed_as_an_edge_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await with_entry_added(state, hub_entry(CLUSTER) | {"type": "edgeHub"})

    error = await refused(state)

    assert_names(error, "Cluster-1", "edgeHub", "a hub cluster", lists=(HUB_LIST,))


async def test_an_added_hub_with_another_hubs_name_raises() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await with_entry_added(state, hub_entry(HUB_A) | {"name": HUB_B.name})

    error = await refused(state)

    assert_names(error, "Hub-B", "Hub-A", lists=(HUB_LIST,))


async def test_an_added_hubs_name_is_compared_without_regard_to_case() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await with_entry_added(state, hub_entry(HUB_A) | {"name": HUB_A.name.upper()})

    assert [s.render() for s in state.plan().steps] == [
        "enable hub for Hub-A on segment Global Segment"
    ]


async def test_an_added_hub_of_the_enterprise_passes() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await edit(
        state,
        {"enabled": True, "edgeToEdgeHub": {"enabled": True, "vpnHubs": add("Hub-A")}},
    )

    assert state.plan().check_warnings == ()


# --- a rule broken as read is a warning --------------------------------------------


def broken_as_read() -> dict[str, Any]:
    """A segment whose backhaul list holds Hub-A.

    Its hub list (Hub-B) does not hold it.
    """
    return ds_with_vpn(GLOBAL, hubs=(HUB_B,), backhaul=(HUB_A,))


async def test_a_rule_already_broken_as_read_warns() -> None:
    state = await profile_of(broken_as_read(), HUB_A, HUB_B)
    await edit(state, {"conditionalBackhaul": True})

    (warning,) = as_read_warnings(state)

    assert warning.code == "hub_list_as_read"
    assert "Hub-A" in warning.message
    assert GLOBAL[1] in warning.message
    assert warning in state.plan().warnings
    assert state.plan().steps == ()


async def test_a_rule_broken_as_read_with_no_edit_warns_nowhere() -> None:
    state = await profile_of(broken_as_read(), HUB_A, HUB_B)

    assert as_read_warnings(state) == []


async def test_another_hub_broken_the_same_way_is_an_error() -> None:
    state = await profile_of(broken_as_read(), HUB_A, HUB_B)
    await edit(state, {"backHaulEdges": add(CLUSTER.name)})

    error = await refused(state)

    assert_names(error, "Cluster-1", lists=(HUB_LIST, BACKHAUL_LIST))
    assert error.hubs == ("Cluster-1",)
    assert "Hub-A" not in str(error)  # as read, so only a warning


@pytest.mark.parametrize(
    ("ds", "text"),
    [
        (
            ds_with_vpn(GLOBAL, hubs=(HUB_A,), hub_list_enabled=False),
            "hub_edges.enabled",
        ),
        (ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,)), "vpn.enabled"),
    ],
    ids=["hub-list-off", "vpn-off"],
)
async def test_a_segment_with_its_hub_list_or_vpn_off_as_read_warns_for_an_unrelated_edit(  # noqa: E501 (a test's name)
    ds: dict[str, Any], text: str
) -> None:
    state = await profile_of(ds, HUB_A)
    await edit(state, {"conditionalBackhaul": True})

    (warning,) = as_read_warnings(state)

    assert text in warning.message
    assert "Hub-A" in warning.message


@pytest.mark.parametrize(
    ("ds", "text"),
    [
        (ds_with_vpn(GLOBAL, hubs=(HUB_A,), hub_list_enabled=False), "hub_edges"),
        (ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,)), "vpn.enabled"),
    ],
    ids=["hub-list-off", "vpn-off"],
)
async def test_adding_a_hub_to_a_segment_already_off_as_read_raises(
    ds: dict[str, Any], text: str
) -> None:
    state = await profile_of(ds, HUB_A, HUB_B)
    await edit(state, {"edgeToEdgeHub": {"vpnHubs": add(HUB_B.name)}})

    error = await refused(state)

    assert_names(error, text, "Hub-B", lists=(HUB_LIST,))


async def test_adding_a_listed_hub_to_another_list_of_a_segment_with_the_vpn_off_raises() -> (  # noqa: E501 (a test's name)
    None
):
    # Hub-A is in the hub list as read, with vpn.enabled off: the backhaul
    # enable for it would be planned on a segment whose VPN is off.
    ds = ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,))
    state = await profile_of(ds, HUB_A)
    await edit(state, {"backHaulEdges": add(HUB_A.name)})

    error = await refused(state)

    assert_names(error, "vpn.enabled", "Hub-A", lists=(BACKHAUL_LIST,))


@pytest.mark.parametrize(
    "path",
    [("edgeToEdgeDetail", "vpnHubs"), ("backHaulEdges",)],
    ids=["bridge", "backhaul"],
)
async def test_adding_a_listed_hub_to_another_list_of_a_segment_with_the_hub_list_off_raises(  # noqa: E501 (a test's name)
    path: tuple[str, ...],
) -> None:
    # Enabling a bridge or backhaul sets the hub role too, on a segment whose
    # Branch-to-Hub list is off.
    ds = ds_with_vpn(GLOBAL, hubs=(HUB_A,), hub_list_enabled=False)
    state = await profile_of(ds, HUB_A)
    change: Any = add(HUB_A.name)
    for key in reversed(path):
        change = {key: change}
    await edit(state, change)

    error = await refused(state)

    assert_names(error, "hub_edges.enabled", "Hub-A", lists=(HUB_LIST,))


@pytest.mark.parametrize(
    "ds",
    [
        ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,), hub_list_enabled=False),
        ds_with_vpn(GLOBAL, enabled=False, hubs=(HUB_A,), backhaul=(HUB_A,)),
    ],
    ids=["hub-list-off", "vpn-off"],
)
async def test_removing_a_hub_from_one_list_of_a_segment_already_off_still_warns(
    ds: dict[str, Any],
) -> None:
    state = await profile_of(ds, HUB_A)
    await edit(state, {"backHaulEdges": remove(HUB_A.name)})

    (warning,) = as_read_warnings(state)

    assert "Hub-A" in warning.message
    assert [s.render() for s in state.plan().steps] == [
        "disable backhaul for Hub-A on segment Global Segment"
    ]


async def test_segments_with_no_vpn_change_are_not_checked() -> None:
    state = await profile_of(broken_as_read(), HUB_A, HUB_B)
    patch = {"segments": {GLOBAL[1]: {"ospf": {"enabled": True}}}}
    _ = await ConfigPipeline(client=None).apply(state, module=DS, patch=patch)
    assert state.plan().modules  # the edit is a change of the module

    assert as_read_warnings(state) == []


# --- the checks need the hub resolver only for an added hub --------------------------


async def test_a_plan_with_no_hub_change_needs_no_hub_resolver() -> None:
    # profile_state registers no HubIdentity resolver at all.
    state = await profile_state(
        [ds_with_vpn(GLOBAL, hubs=(HUB_A,)), ds_entry(GUEST)],
        [qos_entry(GLOBAL), qos_entry(GUEST)],
        [firewall_entry(GLOBAL), firewall_entry(GUEST)],
        ds_refs=profile_hub_rows(
            segment_row(GLOBAL[0], GLOBAL[3], GLOBAL[2]), service_row(HUB_A, 1)
        ),
    )
    await edit(state, {"conditionalBackhaul": True})

    plan = state.plan()

    assert plan.steps == ()
    assert [w for w in plan.check_warnings if w.code == "hub_list_as_read"] == []


async def test_an_added_hub_needs_a_loaded_hub_resolver_to_be_checked() -> None:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await edit(
        state,
        {"enabled": True, "edgeToEdgeHub": {"enabled": True, "vpnHubs": add("Hub-A")}},
    )
    resolver = state.resolvers.get_resolver(HubResolver)
    state.resolvers.register(resolver.unloaded())

    with pytest.raises(ResolverNotLoadedError):
        _ = state.plan()


# --- what a refusal and a warning print is in python names ---------------------------


def shown_patches(text: str) -> list[str]:
    """Every patch a message shows, as JSON text, in the message's order."""
    decoder = json.JSONDecoder()
    found: list[str] = []
    at = text.find('{"segments"')
    while at != -1:
        _, end = decoder.raw_decode(text, at)
        found.append(text[at:end])
        at = text.find('{"segments"', end)
    return found


def shown_modules(text: str) -> set[str]:
    """The modules a message says to send its patches to."""
    return set(re.findall(r'module="([^"]*)"', text))


PLACEHOLDERS = {
    "<hub name>": HUB_B.name,
    "<cluster name>": CLUSTER.name,
    "<Edge or cluster name>": HUB_B.name,
}
"""A hub of the enterprise for each name a message leaves its reader to fill."""

PYTHON_KEYS = {
    "hub_edges",
    "edge_to_edge_detail",
    "backhaul_edges",
    "vpn_hubs",
    "enabled",
    "use_cloud_gateway",
}
"""The fields of a segment's ``vpn`` that the patches of these messages name."""
ITEM_KEYS = {"+", "#1", "_op", "name", HUB_A.name, HUB_B.name}
"""The selectors of the items those patches name, and the keys of an item's body."""


def keys_of(node: object) -> set[str]:
    """Every key of the patch *node*, at any depth."""
    if not isinstance(node, dict):
        return set()
    return set(node) | {key for value in node.values() for key in keys_of(value)}


async def hub_added_with_the_list_off() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await edit(state, {"edgeToEdgeHub": {"vpnHubs": add(HUB_A.name)}})
    return state


async def hub_list_turned_off() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"edgeToEdgeHub": {"enabled": False}})
    return state


async def hub_list_on_and_empty() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await edit(state, {"edgeToEdgeHub": {"enabled": True}})
    return state


async def hub_listed_twice() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    vpn = state.profile.device_settings.segments[0].vpn
    vpn.hub_edges.vpn_hubs.append(VpnHub.model_validate(hub_entry(HUB_A)))
    return state


async def no_bridge_hub() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(
        state, {"edgeToEdge": True, "edgeToEdgeDetail": {"useCloudGateway": False}}
    )
    return state


async def backhaul_hub_that_is_no_hub() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"backHaulEdges": add(HUB_B.name)})
    return state


async def vpn_turned_off() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL, hubs=(HUB_A,)), HUB_A)
    await edit(state, {"enabled": False})
    return state


async def hub_added_with_the_vpn_off() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL, enabled=False))
    await edit(state, {"edgeToEdgeHub": {"enabled": True, "vpnHubs": add(HUB_A.name)}})
    return state


async def cluster_member_added() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL))
    await with_entry_added(state, hub_entry(MEMBER))
    return state


async def edge_that_is_no_hub_added() -> ConfigState:
    state = await profile_of(ds_with_vpn(GLOBAL), loaded=(HUB_A, HUB_B, CLUSTER))
    await with_entry_added(state, hub_entry(NOT_A_HUB))
    return state


BROKEN = [
    hub_added_with_the_list_off,
    hub_list_turned_off,
    hub_list_on_and_empty,
    hub_listed_twice,
    no_bridge_hub,
    backhaul_hub_that_is_no_hub,
    vpn_turned_off,
    hub_added_with_the_vpn_off,
    cluster_member_added,
    edge_that_is_no_hub_added,
]


@pytest.mark.parametrize("broken", BROKEN, ids=lambda make: make.__name__)
async def test_a_refusal_names_the_module_and_its_fields_as_a_patch_is_written(
    broken: Callable[[], Awaitable[ConfigState]],
) -> None:
    error = await refused(await broken())
    text = str(error)

    assert text.startswith("device_settings: segment 'Global Segment': ")
    assert shown_modules(text) == {"device_settings"}
    assert set(error.lists) <= {
        "vpn.hub_edges.vpn_hubs",
        "vpn.edge_to_edge_detail.vpn_hubs",
        "vpn.backhaul_edges",
    }
    for shown in shown_patches(text):
        vpn = json.loads(shown)["segments"][GLOBAL[1]]["vpn"]
        assert keys_of(vpn) <= PYTHON_KEYS | ITEM_KEYS


@pytest.mark.parametrize("broken", BROKEN, ids=lambda make: make.__name__)
async def test_each_patch_a_refusal_shows_is_accepted_by_the_module_it_names(
    broken: Callable[[], Awaitable[ConfigState]],
) -> None:
    text = str(await refused(await broken()))
    (module,) = shown_modules(text)
    patches = shown_patches(text)
    assert patches

    for shown in patches:
        for placeholder, name in PLACEHOLDERS.items():
            shown = shown.replace(placeholder, name)  # noqa: PLW2901 (the patch as its reader would send it)
        state = await broken()  # the state the refusal was raised on, for each patch
        before = state.profile.device_settings.segments[0].vpn.model_dump()

        _ = await ConfigPipeline(client=None).apply(
            state, module=module, patch=json.loads(shown)
        )

        assert state.profile.device_settings.segments[0].vpn.model_dump() != before


async def test_a_rule_broken_as_read_names_its_module_its_segment_and_its_place() -> (
    None
):
    state = await profile_of(broken_as_read(), HUB_A, HUB_B)
    await edit(state, {"conditionalBackhaul": True})

    (warning,) = as_read_warnings(state)

    assert (warning.module, warning.path, warning.segment) == (
        "device_settings",
        'segments["Global Segment"].vpn',
        "Global Segment",
    )
    assert warning.message.startswith(
        "device_settings: segment 'Global Segment': the backhaul list "
        "(`vpn.backhaul_edges`) holds 'Hub-A', which the Branch-to-Hub list "
        "(`vpn.hub_edges.vpn_hubs`) does not."
    )
