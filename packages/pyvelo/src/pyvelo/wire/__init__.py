"""Raw VCO data the bindings read."""

import json
from functools import cache
from importlib.resources import files
from typing import Literal

from pyvelo.core.json import Json, copy_json

type TemplateName = Literal[
    "address_group_entry",
    "bgp_block",
    "bgp_filter",
    "bgp_neighbor",
    "business_policy_rule",
    "css_block",
    "default_rule_action",
    "edge_routed_first_address",
    "firewall_rule",
    "firewall_settings",
    "per_edge_vlan_row",
    "routed_lan_port_edge6X0",
    "routed_wan_port_edge6X0",
    "shared_vlan_row",
    "switched_port_edge6X0",
]


@cache
def _parsed(name: TemplateName) -> Json:
    path = files(__name__).joinpath("templates", f"{name}.json")
    return json.loads(path.read_text(encoding="utf-8"))["template"]


def template(name: TemplateName) -> Json:
    """A fresh copy of the new-item template file *name*, parsed."""
    return copy_json(_parsed(name))
