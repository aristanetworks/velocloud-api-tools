from typing import Final

from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import load_documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.validate import check
from schedule_helpers import HUB_AND_SPOKES, observed

DOCS: Final = check(load_documents(HUB_AND_SPOKES))
DEFAULTED: Final = with_defaults(DOCS, {})
SEEN: Final = observed(DOCS)
GROUP: Final = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB: Final = ResourceKey("Profile", "ut1-hub")
SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
HUB_1: Final = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1: Final = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")
SPOKE_PROFILE_SETTINGS: Final = [
    "write Profile ut1-spoke firewall (creation settings)",
    "enable hub ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    "enable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)",
    "write Profile ut1-spoke deviceSettings",
    "write Profile ut1-spoke QOS",
    "write Profile ut1-spoke firewall",
]
