"""Raw VCO data the bindings read."""

import json
from functools import cache
from importlib.resources import files
from typing import Literal

from pyvelo.core.json import Json, copy_json, is_dict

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
    "wan_link_row",
]


def resource_json(*parts: str) -> Json:
    """The JSON file at *parts* under pyvelo.wire, parsed."""
    path = files(__name__).joinpath(*parts)
    return json.loads(path.read_text(encoding="utf-8"))


@cache
def _parsed(name: TemplateName) -> Json:
    parsed = resource_json("templates", f"{name}.json")
    if not is_dict(parsed) or "template" not in parsed:
        raise ValueError(f"template {name} holds no template")
    return parsed["template"]


def template(name: TemplateName) -> Json:
    """A fresh copy of the new-item template file *name*, parsed."""
    return copy_json(_parsed(name))
