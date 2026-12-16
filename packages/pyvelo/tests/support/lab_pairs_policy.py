import itertools
from typing import Final

from lab_pair_rows import BUSINESS_POLICY, RULE_STEPS, check, lab, stepped
from schedule_documents import SPOKE

POLICY_PAIRS: Final = (
    lab("15-css-profile", "16-rules", SPOKE, BUSINESS_POLICY, clean=True),
    lab(
        "26-delete-address-group",
        "27-delete-box-rule",
        SPOKE,
        BUSINESS_POLICY,
        clean=True,
    ),
    lab(
        "30-default-rules-saved",
        "31-network-service",
        SPOKE,
        BUSINESS_POLICY,
        clean=True,
    ),
    lab("37-cbh-stuck", "38-transport-groups", SPOKE, BUSINESS_POLICY, clean=True),
    *(stepped(before, after) for before, after in itertools.pairwise(RULE_STEPS)),
    check(
        "09-qos-rule-address-group",
        ("0-setup", "1-qos-group-rule-no-ref"),
        "chk-9-p",
        BUSINESS_POLICY,
    ),
    check(
        "09-qos-rule-address-group",
        ("1-qos-group-rule-no-ref", "2-qos-group-rule-with-ref"),
        "chk-9-p",
        BUSINESS_POLICY,
    ),
)
