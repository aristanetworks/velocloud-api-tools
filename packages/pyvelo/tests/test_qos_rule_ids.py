"""A QoS rule's ``ruleLogicalId`` is the VCO's: a parse makes none and keeps any."""

from pydantic import MISSING
from pyvelo.client.models.configuration.qos.rule import QosRule

RULE = {
    "name": "R",
    "match": {},
    "action": {
        "edge2EdgeRouteAction": {},
        "edge2DataCenterRouteAction": {},
        "edge2CloudRouteAction": {},
        "QoS": {},
    },
}
VCO_ID = "AbCdEfGhIjKlMnOpQrStUv"
"""A rule ID as the VCO makes one: 22 characters of base64, not a UUID."""


def test_a_rule_read_without_an_id_has_none() -> None:
    assert QosRule.model_validate(RULE).rule_logical_id is MISSING


def test_a_rule_id_the_vco_made_in_base64_is_kept_as_read() -> None:
    rule = QosRule.model_validate({**RULE, "ruleLogicalId": VCO_ID})
    assert rule.rule_logical_id == VCO_ID
    assert rule.model_dump(mode="json", by_alias=True)["ruleLogicalId"] == VCO_ID
