import copy
from typing import Any, Final

from pyvelo.client.engine_save import ModuleTarget
from pyvelo.client.models.configuration.profile_segments import segment_template
from pyvelo.client.schemas.configuration import (
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.testing import MockVcoClient, make_module_json
from refs_helpers import CONFIG, QOS_ID
from segment_helpers import (
    FW_ID,
    GLOBAL,
    GUEST,
    descriptor,
    ds_entry,
    firewall_entry,
    profile_rows,
    qos_entry,
)

EDGE_ID: Final = 7
EDGE_CONFIG: Final = 50
EDGE_FW_ID: Final = 61
EDGE_QOS_ID: Final = 62
TARGETS: Final = {
    "edge": ModuleTarget(edge_id=EDGE_ID),
    "profile": ModuleTarget(profile_id=CONFIG),
}
MODULE_IDS: Final = {
    ("edge", "firewall"): EDGE_FW_ID,
    ("edge", "QOS"): EDGE_QOS_ID,
    ("profile", "firewall"): FW_ID,
    ("profile", "QOS"): QOS_ID,
}
GLOBAL_NAME: Final = GLOBAL[1]


def rule_id(letter: str) -> str:
    return f"{letter * 8}-0000-4000-8000-{letter * 12}"


def firewall_rule(name: str, letter: str, action: str = "allow") -> dict[str, Any]:
    return {
        "name": name,
        "action": {"allow_or_deny": action},
        "match": {},
        "ruleLogicalId": rule_id(letter),
    }


def qos_rule(name: str, letter: str) -> dict[str, Any]:
    rule = segment_template("QOS")["rules"][0]
    rule["name"] = name
    rule["ruleLogicalId"] = rule_id(letter)
    return rule


def firewall_global() -> dict[str, Any]:
    return {
        "segment": descriptor(GLOBAL),
        "outbound": [firewall_rule("a", "a"), firewall_rule("b", "b")],
    }


def qos_global(*more: dict[str, Any]) -> dict[str, Any]:
    return qos_entry(
        GLOBAL, rules=[qos_rule("voice", "c"), qos_rule("web", "d"), *more]
    )


def world(
    *,
    conditional_check: bool = False,
    issue_rule_ids: bool = False,
    qos_rules: tuple[dict[str, Any], ...] = (),
    edge_firewall: list[dict[str, Any]] | None = None,
) -> MockVcoClient:
    profile = EnterpriseConfigurationProfile.model_validate(
        {
            "name": "P",
            "id": CONFIG,
            "modules": profile_rows(
                [ds_entry(GLOBAL), ds_entry(GUEST)],
                [qos_global(*qos_rules), qos_entry(GUEST)],
                [
                    firewall_global(),
                    firewall_entry(GUEST, rule_logical_id=rule_id("f")),
                ],
            ),
        }
    )
    edge = EdgeConfiguration.model_validate(
        {
            "name": "Edge Specific Profile",
            "id": EDGE_CONFIG,
            "modules": [
                make_module_json(
                    "firewall",
                    {
                        "segments": [firewall_global()]
                        if edge_firewall is None
                        else edge_firewall
                    },
                    module_id=EDGE_FW_ID,
                    configuration_id=EDGE_CONFIG,
                    version="e1",
                ),
                make_module_json(
                    "QOS",
                    {"segments": [qos_global(*qos_rules)]},
                    module_id=EDGE_QOS_ID,
                    configuration_id=EDGE_CONFIG,
                    version="e2",
                    refs={},
                ),
            ],
        }
    )
    client = MockVcoClient((edge, profile), conditional_check=conditional_check)
    client.store.issue_rule_ids = issue_rule_ids
    for segment_id, name, logical_id, object_id in (GLOBAL, GUEST):
        client.store.add_object(
            object_id,
            logical_id=logical_id,
            name=name,
            type_="REGULAR",
            object_="NETWORK_SEGMENT",
            data={"segmentId": segment_id},
        )
    return client


def updates(client: MockVcoClient) -> list[dict[str, Any]]:
    return [
        copy.deepcopy(params)
        for method, params in client.store.requests
        if method.endswith("updateConfigurationModule")
    ]


def stored_data(client: MockVcoClient, layer: str, module: str) -> dict[str, Any]:
    return copy.deepcopy(client.store.rows[MODULE_IDS[layer, module]]["data"])


def global_rules(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    (entry,) = [s for s in data["segments"] if s["segment"]["name"] == GLOBAL_NAME]
    return entry[key]


def in_global(key: str, items: dict[str, Any]) -> dict[str, Any]:
    return {"segments": {GLOBAL_NAME: {key: items}}}
