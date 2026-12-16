from typing import Final

from lab_pair_rows import FIREWALL, check, lab
from schedule_documents import SPOKE

FIREWALL_PAIRS: Final = (
    lab("15-css-profile", "16-rules", SPOKE, FIREWALL, clean=False),
    lab("20-spoke1-css-automation", "22-remove-block-x", SPOKE, FIREWALL, clean=True),
    check(
        "13-firewall-prefix-destination",
        ("0-setup", "1-prefix-dotted-mask"),
        "chk-13-p",
        FIREWALL,
    ),
    check(
        "09-qos-rule-address-group",
        ("2-qos-group-rule-with-ref", "3-firewall-group-rule-with-ref"),
        "chk-9-p",
        FIREWALL,
    ),
)
