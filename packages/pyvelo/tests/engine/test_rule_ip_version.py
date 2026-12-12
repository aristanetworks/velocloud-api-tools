from typing import Final

import pytest
from pyvelo.engine.document import Context, target
from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

from .test_names import GLOBAL, StubLookup

NAMES: Final = StubLookup(GLOBAL)
V4: Final = frozenset({"sip", "dip", "sip_prenat_enabled", "dip_prenat_enabled"})
V6: Final = frozenset(
    {"sipV6", "dipV6", "sip_prenat_enabledV6", "dip_prenat_enabledV6"}
)
CASES: Final = [
    ("firewall", "outbound", "IPv4", V6),
    ("firewall", "outbound", "IPv6", V4),
    ("QOS", "rules", "IPv4", V6),
    ("QOS", "rules", "IPv6", V4),
]


def _match(module: str, rules: str, version: str) -> dict[str, Json]:
    rule: dict[str, Json] = {"name": "r", "match": {"ip_version": version}}
    if module == "firewall":
        rule["action"] = {"allow_or_deny": "allow"}
    document: Json = {
        "_form": "complete",
        "segments": [{"segment": {"name": "Global Segment"}, rules: [rule]}],
    }
    scope = Scope("profile", module)
    value = target(
        schema_of(MODULE_ROOTS[module]), document, {}, ctx=Context(scope, names=NAMES)
    )
    assert is_dict(value)
    segments = value["segments"]
    assert is_list(segments)
    segment = segments[0]
    assert is_dict(segment)
    held = segment[rules]
    assert is_list(held)
    first = held[0]
    assert is_dict(first)
    match = first["match"]
    assert is_dict(match)
    return match


@pytest.mark.parametrize(("module", "rules", "version", "left_out"), CASES)
def test_a_new_rule_states_no_address_of_the_family_its_ip_version_leaves_out(
    module: str, rules: str, version: str, left_out: frozenset[str]
) -> None:
    match = _match(module, rules, version)
    assert match["ipVersion"] == version
    assert set(match) & left_out == set()


@pytest.mark.parametrize(
    ("module", "rules"), [("firewall", "outbound"), ("QOS", "rules")]
)
def test_a_new_dual_stack_rule_states_both_families(module: str, rules: str) -> None:
    match = _match(module, rules, "IPv4v6")
    assert {"sip", "dip", "sipV6", "dipV6"} <= set(match)
