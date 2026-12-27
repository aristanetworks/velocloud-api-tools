"""The states, types, module names and rule vocabularies of a VCO configuration."""

from enum import StrEnum
from typing import Literal


class ConfigurationBastionState(StrEnum):
    UNCONFIGURED = "UNCONFIGURED"
    STAGE_REQUESTED = "STAGE_REQUESTED"
    UNSTAGE_REQUESTED = "UNSTAGE_REQUESTED"
    STAGED = "STAGED"
    UNSTAGED = "UNSTAGED"


class ConfigurationModuleType(StrEnum):
    ENTERPRISE = "ENTERPRISE"
    OPERATOR = "OPERATOR"
    GATEWAY = "GATEWAY"


class ConfigurationType(StrEnum):
    SEGMENT_BASED = "SEGMENT_BASED"
    NETWORK_BASED = "NETWORK_BASED"


class ConfigurationModuleName(StrEnum):
    META_DATA = "metaData"
    PROPERTIES = "properties"
    ANALYTICS_SETTINGS = "analyticsSettings"
    IMAGE_UPDATE = "imageUpdate"
    CONTROL_PLANE = "controlPlane"
    MANAGEMENT_PLANE = "managementPlane"
    DEVICE_SETTINGS = "deviceSettings"
    WAN = "WAN"
    QOS = "QOS"
    FIREWALL = "firewall"
    ATP_METADATA = "atpMetadata"


class ConfigurationScope(StrEnum):
    ENTERPRISE = "ENTERPRISE"


AddressType = Literal["IPv4", "IPv6", "IPv4v6"]
RuleMatchType = Literal["prefix", "exact", "network", "netmask", "wildcard"]
FirewallRuleAction = Literal["allow", "deny", "drop", "reject", "skip"]
