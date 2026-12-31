from pathlib import Path
from typing import Final

from execute_helpers import configuration_named, device_settings_row
from fake_vco import FakeVco
from pyvelo.core.json import Json
from schedule_edits import SPOKE_EDGE_FILES, remove_guest_addresses, remove_guest_vlan
from schedule_helpers import SPOKE, write
from vlan_override_helpers import SPOKE_2_FILE

HELD_WITH: Final = (
    'segments["Global Segment"].cloud_security:'
    " cloud security: no service with logicalId None"
)
SPOKE_3_FILE: Final = "edges/ut1-spoke-3.yaml"


def make_readable(fake: FakeVco, provider: Json) -> None:
    settings = device_settings_row(fake, configuration_named(fake, SPOKE.name))
    settings["data"]["segments"][0]["css"]["provider"] = provider


def remove_guest(files: Path) -> None:
    remove_guest_vlan(files)
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)


def add_spoke_3(files: Path) -> None:
    text = (files / SPOKE_2_FILE).read_text()
    write(files, SPOKE_3_FILE, text.replace("spoke-2", "spoke-3"))
