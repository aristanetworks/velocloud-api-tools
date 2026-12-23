from typing import Final

POLICY_RULE_KEYS: Final = frozenset(
    {
        "name",
        "action",
        "match.appid",
        "match.classid",
        "match.dip",
        "match.dsm",
        "match.dAddressGroup",
        "match.ipVersion",
        "match.dipV6",
        "match.sipV6",
        "match.dip_prenat_enabledV6",
        "match.sip_prenat_enabledV6",
    }
)
DEFAULT_RULE_KEYS: Final = frozenset({"action"})
