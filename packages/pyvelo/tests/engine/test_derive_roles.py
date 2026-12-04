from collections.abc import Mapping
from typing import Any, Final

import pytest
from hub_helpers import CLUSTER, HUB_A, HUB_B, MEMBER, Hub, ds_with_vpn
from pyvelo.engine.derive import RowKey
from pyvelo.engine.facts import (
    ClusterFact,
    EdgeFact,
    Facts,
    HubServiceFact,
    SegmentFact,
)
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.roles import (
    RoleEdit,
    RoleKey,
    hub_roles,
    hub_rows,
    role_disagreements,
    role_edits,
)
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, GUEST, VOICE, Segment
from timing import fastest

ROOT: Final = schema_of(MODULE_ROOTS["deviceSettings"])
CONFIG: Final = 100
DS_ID: Final = 10
SERVICE: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
FACTS: Final = Facts(
    segments={
        GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1], GLOBAL[2]),
        GUEST[0]: SegmentFact(GUEST[3], GUEST[1], GUEST[2]),
    },
    edges={
        HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name),
        HUB_B.logical_id: EdgeFact(HUB_B.id, HUB_B.name),
        MEMBER.logical_id: EdgeFact(MEMBER.id, MEMBER.name, cluster=CLUSTER.logical_id),
    },
    clusters={CLUSTER.logical_id: ClusterFact(CLUSTER.id, CLUSTER.name)},
    hub_services={
        (GLOBAL[3], HUB_A.logical_id): HubServiceFact(601, SERVICE, "edge", HUB_A.name)
    },
)


def ds(*segments: dict[str, Any]) -> Json:
    return {"segments": list(segments)}


def entry(hub: Hub, role: str, segment: Segment = GLOBAL) -> dict[str, Json]:
    return {
        "hub": hub.logical_id,
        "kind": hub.kind,
        "name": hub.name,
        "configurationId": CONFIG,
        "segmentId": segment[0],
        "segmentObjectId": segment[3],
        "segmentLogicalId": segment[2],
        "role": role,
        "targetId": hub.id,
    }


def key(hub: Hub, role: Any, segment: Segment = GLOBAL) -> RoleKey:
    return RoleKey(hub.logical_id, CONFIG, segment[0], role)


def roles_of(data: Json, facts: Facts = FACTS) -> Mapping[RoleKey, Json]:
    found, findings = hub_roles(ROOT, data, CONFIG, facts)
    assert findings == ()
    return found


def hub_path(segment: Segment, hub: Hub) -> Path:
    return Path(
        (
            FieldStep("segments"),
            ItemStep(segment[1]),
            FieldStep("vpn"),
            FieldStep("edgeToEdgeHub"),
            FieldStep("vpnHubs"),
            ItemStep(hub.logical_id),
        )
    )


def test_an_added_hub_gives_an_entry() -> None:
    before = roles_of(ds(ds_with_vpn(GLOBAL)))
    after = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(CLUSTER,))))

    assert dict(after) == {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(CLUSTER, "backhaul"): entry(CLUSTER, "backhaul"),
    }
    assert role_edits(before, after, {}) == (
        RoleEdit(key(HUB_A, "hub"), None, entry(HUB_A, "hub")),
        RoleEdit(key(CLUSTER, "backhaul"), None, entry(CLUSTER, "backhaul")),
    )


def test_a_role_in_place_plans_no_call() -> None:
    before = roles_of(ds(ds_with_vpn(GLOBAL)))
    after = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_A,))))
    stored = {key(HUB_A, "hub"): entry(HUB_A, "hub")}

    assert role_edits(before, after, stored) == ()


def test_a_removed_hub_removes_its_entry() -> None:
    before = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B))))
    after = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_B,))))
    stored = {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(HUB_B, "hub"): entry(HUB_B, "hub"),
    }

    assert key(HUB_A, "hub") not in after
    assert role_edits(before, after, stored) == (
        RoleEdit(key(HUB_A, "hub"), entry(HUB_A, "hub"), None),
    )
    assert role_edits(before, after, {}) == ()


def test_a_hub_removed_from_the_hub_list_takes_no_other_disable() -> None:
    before = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_A,), backhaul=(HUB_A,))))
    after = roles_of(ds(ds_with_vpn(GLOBAL)))
    stored = {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(HUB_A, "backhaul"): entry(HUB_A, "backhaul"),
    }

    assert role_edits(before, after, stored) == (
        RoleEdit(key(HUB_A, "hub"), entry(HUB_A, "hub"), None),
    )


def test_a_reordered_hub_list_is_no_change() -> None:
    before = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B))))
    after = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_B, HUB_A))))

    assert dict(before) == dict(after)
    assert role_edits(before, after, {}) == ()


def test_an_edge_has_no_roles() -> None:
    data = ds(ds_with_vpn(GLOBAL, hubs=(HUB_A,)))

    assert hub_roles(ROOT, data, CONFIG, FACTS, layer="edge") == ({}, ())


def test_an_unknown_hub_is_refused() -> None:
    stranger = Hub("edge", 77, "f6f6f6f6-f6f6-4f6f-8f6f-f6f6f6f6f6f6", "Stranger")
    renamed = HUB_A._replace(name="hub-a")
    wrong_kind = HUB_B._replace(kind="cluster")
    data = ds(ds_with_vpn(GLOBAL, hubs=(stranger, renamed, wrong_kind)))
    mismatched = Facts(
        segments=FACTS.segments,
        edges={
            HUB_A.logical_id: EdgeFact(HUB_A.id, "Hub-Z"),
            HUB_B.logical_id: EdgeFact(HUB_B.id, HUB_B.name),
        },
    )

    found, findings = hub_roles(ROOT, data, CONFIG, mismatched)

    assert found == {}
    assert findings == (
        Finding(
            Path(()),
            hub_path(GLOBAL, stranger),
            "unknown_hub",
            "refusal",
            {"hub": stranger.logical_id, "name": "Stranger", "kind": "edge"},
        ),
        Finding(
            Path(()),
            hub_path(GLOBAL, renamed),
            "hub_mismatch",
            "refusal",
            {
                "hub": HUB_A.logical_id,
                "name": "hub-a",
                "kind": "edge",
                "found_name": "Hub-Z",
                "found_kind": "edge",
            },
        ),
        Finding(
            Path(()),
            hub_path(GLOBAL, wrong_kind),
            "hub_mismatch",
            "refusal",
            {
                "hub": HUB_B.logical_id,
                "name": HUB_B.name,
                "kind": "cluster",
                "found_name": HUB_B.name,
                "found_kind": "edge",
            },
        ),
    )


def test_a_name_differing_only_in_case_is_the_same_hub() -> None:
    data = ds(ds_with_vpn(GLOBAL, hubs=(HUB_A._replace(name="HUB-a"),)))

    assert dict(roles_of(data)) == {key(HUB_A, "hub"): entry(HUB_A, "hub")}


def test_an_edge_hub_is_not_matched_by_its_service_id() -> None:
    by_service = HUB_A._replace(logical_id=SERVICE)
    facts = Facts(
        segments=FACTS.segments,
        edges=FACTS.edges,
        hub_services_by_id={
            (GLOBAL[3], SERVICE): HubServiceFact(601, SERVICE, "edge", HUB_A.name)
        },
    )

    found, findings = hub_roles(
        ROOT, ds(ds_with_vpn(GLOBAL, hubs=(by_service,))), CONFIG, facts
    )

    assert found == {}
    assert [(f.rule, f.data["hub"]) for f in findings] == [("unknown_hub", SERVICE)]


def test_a_cluster_member_is_refused() -> None:
    found, findings = hub_roles(
        ROOT, ds(ds_with_vpn(GLOBAL, bridges=(MEMBER,))), CONFIG, FACTS
    )

    assert found == {}
    assert findings == (
        Finding(
            Path(()),
            Path(
                (
                    FieldStep("segments"),
                    ItemStep(GLOBAL[1]),
                    FieldStep("vpn"),
                    FieldStep("edgeToEdgeDetail"),
                    FieldStep("vpnHubs"),
                    ItemStep(MEMBER.logical_id),
                )
            ),
            "hub_in_cluster",
            "refusal",
            {
                "hub": MEMBER.logical_id,
                "name": MEMBER.name,
                "cluster": CLUSTER.logical_id,
            },
        ),
    )


def test_a_kept_hub_is_not_looked_up() -> None:
    gone = Hub("edge", 78, "f7f7f7f7-f7f7-4f7f-8f7f-f7f7f7f7f7f7", "Gone")
    as_read = ds(ds_with_vpn(GLOBAL, hubs=(gone,)))
    edited = ds(ds_with_vpn(GLOBAL, hubs=(gone, HUB_A)))

    found, findings = hub_roles(ROOT, edited, CONFIG, FACTS, before=as_read)

    assert findings == ()
    assert dict(found) == {
        key(gone, "hub"): {**entry(gone, "hub"), "targetId": None},
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
    }
    assert hub_roles(ROOT, as_read, CONFIG, FACTS, before=as_read)[1] == ()
    _, unknown = hub_roles(ROOT, as_read, CONFIG, FACTS)
    assert [f.rule for f in unknown] == ["unknown_hub"]


def test_disagreements_as_read_are_warned() -> None:
    before = roles_of(
        ds(
            ds_with_vpn(GLOBAL, hubs=(HUB_A, HUB_B), bridges=(HUB_A,)),
            ds_with_vpn(GUEST, hubs=(CLUSTER,)),
        )
    )
    stored = {
        key(HUB_A, "hub"): entry(HUB_A, "hub"),
        key(HUB_A, "backhaul"): entry(HUB_A, "backhaul"),
        key(CLUSTER, "hub", GUEST): entry(CLUSTER, "hub", GUEST),
    }

    assert role_disagreements(before, stored, CONFIG) == (
        Finding(
            Path(()),
            Path(()),
            "hub_roles_disagree",
            "warning",
            {
                "hub": HUB_A.logical_id,
                "name": HUB_A.name,
                "segmentId": GLOBAL[0],
                "missing": ["bridge"],
                "extra": ["backhaul"],
            },
        ),
    )


def test_a_hub_list_item_implies_its_row() -> None:
    roles = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_A, CLUSTER), bridges=(HUB_B,))))

    assert dict(hub_rows(roles, DS_ID, FACTS)) == {
        RowKey("deviceSettings:vpn:edgeHub", HUB_A.logical_id, GLOBAL[0]): {
            "configurationId": CONFIG,
            "moduleId": DS_ID,
            "enterpriseObjectId": 601,
            "ref": "deviceSettings:vpn:edgeHub",
            "segmentObjectId": GLOBAL[3],
            "segmentLogicalId": GLOBAL[2],
            "data": {
                "logicalId": HUB_A.logical_id,
                "roles": {
                    "edgeHub": True,
                    "edgeToEdgeBridge": False,
                    "backHaulEdge": False,
                },
            },
        },
        RowKey("deviceSettings:vpn:edgeHubCluster", CLUSTER.logical_id, GLOBAL[0]): {
            "configurationId": CONFIG,
            "moduleId": DS_ID,
            "enterpriseObjectId": CLUSTER.id,
            "ref": "deviceSettings:vpn:edgeHubCluster",
            "segmentObjectId": GLOBAL[3],
            "segmentLogicalId": GLOBAL[2],
        },
    }


def test_a_hub_with_no_service_yet_waits_for_its_enable() -> None:
    roles = roles_of(ds(ds_with_vpn(GLOBAL, hubs=(HUB_B,), bridges=(HUB_B,))))

    (row,) = hub_rows(roles, DS_ID, FACTS).values()

    assert row == {
        "configurationId": CONFIG,
        "moduleId": DS_ID,
        "enterpriseObjectId": {
            "_placeholder": ["answer", "hub_roles", HUB_B.logical_id, CONFIG, 0, "hub"]
        },
        "ref": "deviceSettings:vpn:edgeHub",
        "segmentObjectId": GLOBAL[3],
        "segmentLogicalId": GLOBAL[2],
        "data": {
            "logicalId": HUB_B.logical_id,
            "roles": {"edgeHub": True, "edgeToEdgeBridge": True, "backHaulEdge": False},
        },
    }


@pytest.mark.slow
def test_hub_roles_of_fifty_segments_and_twenty_hubs_take_under_50_ms() -> None:
    hubs = tuple(
        Hub("edge", 1000 + n, f"{n:08x}-0000-4000-8000-{n:012x}", f"Hub-{n}")
        for n in range(20)
    )
    segments = [
        (n, f"Segment-{n}", f"{n:08x}-1111-4111-8111-{n:012x}", 5000 + n)
        for n in range(50)
    ]
    facts = Facts(
        segments={s[0]: SegmentFact(s[3], s[1], s[2]) for s in segments},
        edges={h.logical_id: EdgeFact(h.id, h.name) for h in hubs},
    )
    data = ds(
        *(
            ds_with_vpn(s, hubs=hubs, bridges=hubs[:5], backhaul=hubs[5:10])
            for s in segments
        )
    )

    (found, findings), took = fastest(lambda: hub_roles(ROOT, data, CONFIG, facts))

    assert findings == ()
    assert len(found) == 50 * 30
    assert took < 0.05


def test_a_hub_in_an_unknown_segment_is_refused() -> None:
    found, findings = hub_roles(
        ROOT, ds(ds_with_vpn(VOICE, hubs=(HUB_A,))), CONFIG, FACTS
    )

    assert found == {}
    assert findings == (
        Finding(
            Path(()),
            hub_path(VOICE, HUB_A),
            "unknown_segment",
            "refusal",
            {"hub": HUB_A.logical_id, "segment_id": VOICE[0]},
        ),
    )


def test_a_hub_in_a_segment_without_a_logical_id_is_refused() -> None:
    facts = Facts(
        segments={GLOBAL[0]: SegmentFact(GLOBAL[3], GLOBAL[1])},
        edges={HUB_A.logical_id: EdgeFact(HUB_A.id, HUB_A.name)},
    )

    found, findings = hub_roles(
        ROOT, ds(ds_with_vpn(GLOBAL, hubs=(HUB_A,))), CONFIG, facts
    )

    assert found == {}
    assert findings == (
        Finding(
            Path(()),
            hub_path(GLOBAL, HUB_A),
            "segment_logical_id_unknown",
            "refusal",
            {"hub": HUB_A.logical_id, "segment_id": GLOBAL[0]},
        ),
    )
