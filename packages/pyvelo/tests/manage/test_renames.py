from collections.abc import Collection, Mapping
from dataclasses import replace
from typing import Final

from lab_stages import renamed_in_vco, snapshot
from pyvelo.core.json import Json
from pyvelo.manage.compare import Action, FieldOutcome, RefusalKind
from pyvelo.manage.flatten import FieldPath, Flat, flatten
from pyvelo.manage.identity import followed
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT, NAME
from pyvelo.manage.model.policy import PolicyAction, PolicyRoutes
from pyvelo.manage.model.rule_match import GroupRef
from pyvelo.manage.operations.roles import EnableBackhaul, EnableHub
from pyvelo.manage.read import observed_flats
from pyvelo.manage.renames import (
    Renames,
    rekeyed,
    renamed_flat,
    renamed_observation,
    renamed_value,
    resolve,
)
from pyvelo.manage.run_renames import rekeyed_seen
from pyvelo.manage.schedule import schedule
from pyvelo.manage.state import Building, State
from schedule_documents import DEFAULTED, DOCS, SEEN
from schedule_helpers import (
    GROUP,
    HUB_1,
    SPOKE,
    SPOKE_1,
    checked_steps,
    planned_from,
    rendered,
)

SPOKE_X: Final = ResourceKey("Profile", "ut1-spoke-x")
CORE_1: Final = ResourceKey("Edge", "ut1-core-1")
SPOKE_ID: Final = 11871
STAGE: Final = "17-spoke-edges"


def _renamed_spoke(docs: Documents) -> Documents:
    spoke = docs.profiles[SPOKE.name].model_copy(
        update={"name": SPOKE_X.name, "renamed_from": SPOKE.name}
    )
    edges = {
        name: edge.model_copy(update={"profile": SPOKE_X.name})
        if edge.profile == SPOKE.name
        else edge
        for name, edge in docs.edges.items()
    }
    profiles = {n: p for n, p in docs.profiles.items() if n != SPOKE.name}
    return replace(docs, profiles={**profiles, SPOKE_X.name: spoke}, edges=edges)


RENAMED: Final = _renamed_spoke(DOCS)
PREVIOUS: Final = observed_flats(SEEN)


def _state(
    ids: dict[ResourceKey, int],
    *,
    pending: Collection[ResourceKey] = (),
    previous: Collection[ResourceKey] = (),
    building: Collection[ResourceKey] = (),
) -> State:
    return State(
        None,
        ids,
        frozenset(pending),
        {key: Flat({}, frozenset()) for key in previous},
        {key: Building({}) for key in building},
        unfinished=frozenset(building),
    )


def test_a_recorded_old_name_is_moved() -> None:
    state = _state({SPOKE: SPOKE_ID}, previous=(SPOKE,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == Renames(
        {SPOKE: SPOKE_X}, frozenset()
    )


def test_a_rename_the_vco_already_shows_is_moved() -> None:
    ids = {SPOKE: SPOKE_ID}
    state = _state(ids, previous=(SPOKE,))
    found = followed(renamed_in_vco(snapshot(STAGE), SPOKE, SPOKE_X.name), ids)
    assert resolve(RENAMED, state, found) == Renames(
        {SPOKE: SPOKE_X}, frozenset(), frozenset({SPOKE_X})
    )


def test_an_old_name_gone_from_the_vco_is_refused() -> None:
    state = _state({SPOKE: SPOKE_ID}, previous=(SPOKE,))
    stage = snapshot(STAGE)
    gone = replace(
        stage, profiles={n: p for n, p in stage.profiles.items() if n != SPOKE.name}
    )
    assert resolve(RENAMED, state, gone) == (
        (
            "renamed_from names Profile ut1-spoke, which is gone from the VCO;"
            " restore it, or drop renamed_from to create ut1-spoke-x"
        ),
    )


def test_an_applied_rename_is_done() -> None:
    state = _state({SPOKE_X: SPOKE_ID}, previous=(SPOKE_X,))
    found = renamed_in_vco(snapshot(STAGE), SPOKE, SPOKE_X.name)
    assert resolve(RENAMED, state, found) == Renames({}, frozenset({SPOKE_X}))


def test_a_replaced_old_name_is_refused() -> None:
    state = _state({SPOKE: 99999}, previous=(SPOKE,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        (
            "Profile ut1-spoke: replaced outside the run: its ID line holds 99999,"
            " but the VCO object with its name has ID 11871;"
            " restore the object before renaming it"
        ),
    )


def test_files_without_renamed_from_locate_nothing() -> None:
    state = _state({SPOKE: 99999}, previous=(SPOKE,))
    assert resolve(DOCS, state, snapshot(STAGE)) == Renames({}, frozenset())


def test_a_pending_new_name_is_refused() -> None:
    state = _state({SPOKE: SPOKE_ID}, pending=(SPOKE_X,), previous=(SPOKE,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        "finish building Profile ut1-spoke-x before renaming onto it",
    )


def test_a_building_new_name_with_a_never_applied_old_name_is_refused() -> None:
    state = _state({SPOKE_X: SPOKE_ID}, building=(SPOKE_X,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        "renamed_from names Profile ut1-spoke, which these files never applied",
    )


def test_a_never_applied_old_name_is_refused() -> None:
    assert resolve(RENAMED, _state({}), snapshot(STAGE)) == (
        "renamed_from names Profile ut1-spoke, which these files never applied",
    )


def test_a_pending_old_name_is_refused() -> None:
    state = _state({}, pending=(SPOKE,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        "finish building Profile ut1-spoke before renaming it",
    )


def test_a_building_old_name_is_refused() -> None:
    state = _state({SPOKE: SPOKE_ID}, building=(SPOKE,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        "finish building Profile ut1-spoke before renaming it",
    )


def test_a_building_old_name_the_vco_shows_renamed_is_refused() -> None:
    ids = {SPOKE: SPOKE_ID}
    state = _state(ids, building=(SPOKE,))
    found = followed(renamed_in_vco(snapshot(STAGE), SPOKE, SPOKE_X.name), ids)
    assert resolve(RENAMED, state, found) == (
        "finish building Profile ut1-spoke before renaming it",
    )


def test_an_old_name_with_nothing_recorded_is_refused() -> None:
    state = _state({SPOKE: SPOKE_ID})
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        f"Profile ut1-spoke: {RefusalKind.UNRECORDED}",
    )


def test_a_rename_onto_an_applied_name_is_refused() -> None:
    state = _state({SPOKE: SPOKE_ID, SPOKE_X: 99999}, previous=(SPOKE,))
    assert resolve(RENAMED, state, snapshot(STAGE)) == (
        "Profile ut1-spoke-x is applied, so it cannot be renamed from ut1-spoke",
    )


def test_a_vco_object_with_the_new_name_is_refused() -> None:
    found = snapshot(STAGE)
    hub = found.profiles["ut1-hub"]
    taken = replace(hub, record=hub.record | {"name": SPOKE_X.name, "id": 99999})
    found = replace(found, profiles={**found.profiles, SPOKE_X.name: taken})
    state = _state({SPOKE: SPOKE_ID}, previous=(SPOKE,))
    assert resolve(RENAMED, state, found) == (
        "Profile ut1-spoke-x already exists in the VCO under another ID",
    )


def test_files_without_renamed_from_resolve_to_nothing() -> None:
    state = _state({SPOKE: SPOKE_ID}, previous=(SPOKE,))
    assert resolve(DOCS, state, snapshot(STAGE)) == Renames({}, frozenset())


def _leaves(flat: Flat, changed: Mapping[FieldPath, Json]) -> Flat:
    return replace(flat, leaves={**flat.leaves, **changed})


def test_renamed_flat_rewrites_a_name_and_a_list_element() -> None:
    edge = PREVIOUS[SPOKE_1]
    assert renamed_flat(edge, "Edge", {SPOKE: SPOKE_X}) == _leaves(
        edge, {("profile",): "ut1-spoke-x"}
    )
    spoke = PREVIOUS[SPOKE]
    vpn = ("segments", GLOBAL_SEGMENT, "vpn")
    assert renamed_flat(spoke, "Profile", {HUB_1: CORE_1}) == _leaves(
        spoke, {(*vpn, "hubs"): ["ut1-core-1"], (*vpn, "backhaul"): ["ut1-core-1"]}
    )


def test_renamed_flat_without_a_moved_reference_is_unchanged() -> None:
    edge = PREVIOUS[SPOKE_1]
    assert renamed_flat(edge, "Edge", {HUB_1: CORE_1}) is edge


def _backhauled_spoke() -> Profile:
    spoke = DEFAULTED.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT]
    rule = segment.business_policy[0]
    action = PolicyAction(
        priority="high",
        scope="internet",
        routes=PolicyRoutes(internet="backhaul"),
        backhaul_hubs=(HUB_1.name,),
    )
    policy = (rule.model_copy(update={"action": action}), *segment.business_policy[1:])
    segments = {GLOBAL_SEGMENT: segment.model_copy(update={"business_policy": policy})}
    return Profile.model_validate(
        spoke.model_copy(update={"segments": segments}).model_dump()
    )


def test_renamed_flat_reaches_inside_a_rule_leaf() -> None:
    profile = _backhauled_spoke()
    flat = flatten(profile)
    rule = profile.segments[GLOBAL_SEGMENT].business_policy[0].name
    at = ("segments", GLOBAL_SEGMENT, "business_policy", rule)
    renamed = renamed_flat(flat, "Profile", {HUB_1: CORE_1})
    leaf = renamed.leaves[at]
    assert isinstance(leaf, dict)
    action = leaf["action"]
    assert isinstance(action, dict)
    assert action["backhaul_hubs"] == ["ut1-core-1"]
    assert {p for p, v in renamed.leaves.items() if v != flat.leaves.get(p)} == {
        at,
        ("segments", GLOBAL_SEGMENT, "vpn", "hubs"),
        ("segments", GLOBAL_SEGMENT, "vpn", "backhaul"),
    }


def test_renamed_flat_with_nothing_moved_is_the_same_flat() -> None:
    assert renamed_flat(PREVIOUS[SPOKE], "Profile", {}) is PREVIOUS[SPOKE]


def test_renamed_value_reaches_inside_rules() -> None:
    profile = _backhauled_spoke()
    moved = {GROUP: ResourceKey("AddressGroup", "ut1-dc"), HUB_1: CORE_1}
    renamed = renamed_value(profile, moved)
    after = renamed.segments[GLOBAL_SEGMENT]
    block_x = next(r for r in after.firewall if r.name == "block-x")
    assert block_x.match.destination == GroupRef(address_group="ut1-dc")
    assert after.business_policy[0].action.backhaul_hubs == ("ut1-core-1",)
    assert after.vpn is not None
    assert after.vpn.hubs == ("ut1-core-1",)
    assert renamed.name == SPOKE.name


def test_renamed_value_without_a_moved_reference_is_the_same_value() -> None:
    spoke = DEFAULTED.profiles[SPOKE.name]
    assert renamed_value(spoke, {SPOKE_1: CORE_1}) is spoke


def test_renamed_observation_rekeys_hub_objects() -> None:
    moved = {SPOKE: SPOKE_X, HUB_1: CORE_1}
    observation = renamed_observation(SEEN[SPOKE], moved)
    assert observation.shown == {
        EnableHub(SPOKE_X, CORE_1, GLOBAL_SEGMENT),
        EnableBackhaul(SPOKE_X, CORE_1, GLOBAL_SEGMENT),
    }
    assert isinstance(observation.value, Profile)
    assert observation.value.name == SPOKE.name


def test_rekeyed_moves_a_key_and_its_moved_entry_wins() -> None:
    values = {SPOKE: 1, SPOKE_X: 2, HUB_1: 3}
    assert rekeyed(values, {SPOKE: SPOKE_X}) == {SPOKE_X: 1, HUB_1: 3}


def test_a_renamed_profile_with_unchanged_edges_schedules_one_call() -> None:
    moved = {SPOKE: SPOKE_X}
    seen = rekeyed_seen(SEEN, moved)
    previous = rekeyed(
        {k: renamed_flat(f, k.kind, moved) for k, f in PREVIOUS.items()}, moved
    )
    planned = planned_from(RENAMED, previous, seen, tuple(seen))
    assert [
        (r.key, r.action, [(c.path, c.outcome) for c in r.changes])
        for r in planned.resources
    ] == [(SPOKE_X, Action.UPDATE, [(NAME, FieldOutcome.APPLY)])]
    found = schedule(planned, RENAMED, seen, None)
    assert checked_steps(found.steps, planned, RENAMED, seen) == ()
    assert rendered(found.steps) == ["rename Profile ut1-spoke to ut1-spoke-x"]
