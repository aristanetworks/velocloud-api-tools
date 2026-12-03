"""Edge field names, Edge and link states, HA modes and ``with`` options."""

from enum import StrEnum

from pyvelo.core.enums import ModelNumber

__all__ = ["EdgeField", "GetEdgesWith", "GetEnterpriseEdgeListWith", "ModelNumber"]


class EdgeField(StrEnum):
    ID = "id"
    CREATED = "created"
    ENTERPRISE_ID = "enterpriseId"
    ENTERPRISE_LOGICAL_ID = "enterpriseLogicalId"
    SITE_ID = "siteId"
    ACTIVATION_KEY = "activationKey"
    ACTIVATION_KEY_EXPIRES = "activationKeyExpires"
    ACTIVATION_STATE = "activationState"
    ACTIVATION_TIME = "activationTime"
    SOFTWARE_VERSION = "softwareVersion"
    BUILD_NUMBER = "buildNumber"
    FACTORY_SOFTWARE_VERSION = "factorySoftwareVersion"
    FACTORY_BUILD_NUMBER = "factoryBuildNumber"
    PLATFORM_FIRMWARE_VERSION = "platformFirmwareVersion"
    PLATFORM_BUILD_NUMBER = "platformBuildNumber"
    MODEM_FIRMWARE_VERSION = "modemFirmwareVersion"
    MODEM_BUILD_NUMBER = "modemBuildNumber"
    SOFTWARE_UPDATED = "softwareUpdated"
    SELF_MAC_ADDRESS = "selfMacAddress"
    DEVICE_ID = "deviceId"
    LOGICAL_ID = "logicalId"
    SERIAL_NUMBER = "serialNumber"
    MODEL_NUMBER = "modelNumber"
    DEVICE_FAMILY = "deviceFamily"
    LTE_REGION = "lteRegion"
    NAME = "name"
    DNS_NAME = "dnsName"
    DESCRIPTION = "description"
    ALERTS_ENABLED = "alertsEnabled"
    OPERATOR_ALERTS_ENABLED = "operatorAlertsEnabled"
    EDGE_STATE = "edgeState"
    EDGE_STATE_TIME = "edgeStateTime"
    IS_LIVE = "isLive"
    SYSTEM_UP_SINCE = "systemUpSince"
    SERVICE_UP_SINCE = "serviceUpSince"
    LAST_CONTACT = "lastContact"
    SERVICE_STATE = "serviceState"
    ENDPOINT_PKI_MODE = "endpointPkiMode"
    HA_STATE = "haState"
    HA_PREVIOUS_STATE = "haPreviousState"
    HA_LAST_CONTACT = "haLastContact"
    HA_SERIAL_NUMBER = "haSerialNumber"
    BASTION_STATE = "bastionState"
    MODIFIED = "modified"
    CUSTOM_INFO = "customInfo"
    HA_MODE = "haMode"
    STANDBY_SYSTEM_UP_SINCE = "standbySystemUpSince"
    STANDBY_SERVICE_UP_SINCE = "standbyServiceUpSince"
    STANDBY_SOFTWARE_VERSION = "standbySoftwareVersion"
    STANDBY_FACTORY_SOFTWARE_VERSION = "standbyFactorySoftwareVersion"
    STANDBY_FACTORY_BUILD_NUMBER = "standbyFactoryBuildNumber"
    STANDBY_BUILD_NUMBER = "standbyBuildNumber"
    STANDBY_MODEL_NUMBER = "standbyModelNumber"
    STANDBY_DEVICE_ID = "standbyDeviceId"
    HA_WIFI_CAPABILITY_MISMATCH = "haWifiCapabilityMismatch"


class GetEdgesWith(StrEnum):
    SITE = "site"
    LINKS = "links"
    RECENT_LINKS = "recentLinks"
    CONFIGURATION = "configuration"
    CLOUD_SERVICES = "cloudServices"
    CLOUD_SERVICE_SITE_STATUS = "cloudServiceSiteStatus"
    NVS_FROM_EDGE = "nvsFromEdge"
    CERTIFICATES = "certificates"
    LICENSES = "licenses"
    WAN_LINKS = "wanLinks"


class GetEnterpriseEdgeListWith(StrEnum):
    CERTIFICATES = "certificates"
    CERTIFICATE_SUMMARY = "certificateSummary"
    CONFIGURATION = "configuration"
    CLOUD_SERVICES = "cloudServices"
    NVS_FROM_EDGE = "nvsFromEdge"
    HIGH_AVAILABILITY = "ha"
    IS_HUB = "isHub"
    IS_SOFTWARE_VERSION_SUPPORTED_BY_VCO = "isSoftwareVersionSupportedByVco"
    LICENSES = "licenses"
    LINKS = "links"
    RECENT_LINKS = "recentLinks"
    SITE = "site"
    IS_ASSIGNED_GATEWAY_QUIESCED = "isAssignedGatewayQuiesced"
    WAN_LINKS = "wanLinks"
    SECURE_DEVICE_SECRETS = "secureDeviceSecrets"


class ActivationState(StrEnum):
    UNASSIGNED = "UNASSIGNED"
    PENDING = "PENDING"
    ACTIVATED = "ACTIVATED"
    REACTIVATION_PENDING = "REACTIVATION_PENDING"


class EdgeBastionState(StrEnum):
    UNCONFIGURED = "UNCONFIGURED"
    STAGE_REQUESTED = "STAGE_REQUESTED"
    UNSTAGE_REQUESTED = "UNSTAGE_REQUESTED"
    STAGED = "STAGED"
    UNSTAGED = "UNSTAGED"
    PROMOTION_REQUESTED = "PROMOTION_REQUESTED"
    PROMOTION_PENDING = "PROMOTION_PENDING"
    PROMOTED = "PROMOTED"


class EdgeServiceState(StrEnum):
    IN_SERVICE = "IN_SERVICE"
    OUT_OF_SERVICE = "OUT_OF_SERVICE"
    PENDING_SERVICE = "PENDING_SERVICE"


class EdgeState(StrEnum):
    NEVER_ACTIVATED = "NEVER_ACTIVATED"
    DEGRADED = "DEGRADED"
    OFFLINE = "OFFLINE"
    DISABLED = "DISABLED"
    EXPIRED = "EXPIRED"
    CONNECTED = "CONNECTED"


class EndpointPkiMode(StrEnum):
    CERTIFICATE_DISABLED = "CERTIFICATE_DISABLED"
    CERTIFICATE_OPTIONAL = "CERTIFICATE_OPTIONAL"
    CERTIFICATE_REQUIRED = "CERTIFICATE_REQUIRED"


class HaState(StrEnum):
    UNCONFIGURED = "UNCONFIGURED"
    PENDING_INIT = "PENDING_INIT"
    PENDING_CONFIRMATION = "PENDING_CONFIRMATION"
    PENDING_CONFIRMED = "PENDING_CONFIRMED"
    PENDING_DISSOCIATION = "PENDING_DISSOCIATION"
    READY = "READY"
    FAILED = "FAILED"


class HaType(StrEnum):
    ACTIVE_ACTIVE = "ACTIVE_ACTIVE"
    ACTIVE_STANDBY = "ACTIVE_STANDBY"
    VRRP = "VRRP"
    CLUSTER = "CLUSTER"
    NONE = "NONE"


class HaMode(StrEnum):
    STANDARD = "standard"
    ENHANCED = "enhanced"


class HaRole(StrEnum):
    ACTIVE = "ACTIVE"
    STANDBY = "STANDBY"


class SdwanPeerType(StrEnum):
    BRANCH = "BRANCH"
    HUB = "HUB"
    GATEWAY = "GATEWAY"


class SortDirection(StrEnum):
    ASC = "ASC"
    DESC = "DESC"


class GetEdgeWith(StrEnum):
    RECENT_LINKS = "recentLinks"
    LINKS = "links"
    SERVICE_GROUPS = "serviceGroups"
    SITE = "site"
    ENTERPRISE = "enterprise"
    CONFIGURATION = "configuration"
    CONFIGURATION_WITH_MODULES = "configurationWithModules"
    SELF_HEALING = "selfHealing"
    HIGH_AVAILABILITY = "ha"


class LinkState(StrEnum):
    STABLE = "STABLE"
    UNSTABLE = "UNSTABLE"
    QUIET = "QUIET"
    INITIAL = "INITIAL"
    STANDBY = "STANDBY"
    DISCONNECTED = "DISCONNECTED"
    DOWN = "DOWN"
    DEAD = "DEAD"
    UNKNOWN = "UNKNOWN"


class LinkBackupState(StrEnum):
    UNCONFIGURED = "UNCONFIGURED"
    STANDBY = "STANDBY"
    ACTIVE = "ACTIVE"


class LinkMode(StrEnum):
    ACTIVE = "ACTIVE"
    BACKUP = "BACKUP"
    HOTSTANDBY = "HOTSTANDBY"


class LinkVpnState(StrEnum):
    UNKNOWN = "UNKNOWN"
    STABLE = "STABLE"
    UNSTABLE = "UNSTABLE"
    DEAD = "DEAD"
    STANDBY = "STANDBY"
    NONE = ""


class LinkEffectiveState(StrEnum):
    STABLE = "STABLE"
    UNSTABLE = "UNSTABLE"
    DISCONNECTED = "DISCONNECTED"
    UNKNOWN = "UNKNOWN"
    STANDBY = "STANDBY"


class LinkNetworkSide(StrEnum):
    UNKNOWN = "UNKOWN"
    WAN = "WAN"
    LAN = "LAN"


class LinkNetworkType(StrEnum):
    UNKNOWN = "UNKNOWN"
    WIRELESS = "WIRELESS"
    ETHERNET = "ETHERNET"
    WIFI = "WIFI"


class LinkServiceState(StrEnum):
    IN_SERVICE = "IN_SERVICE"
    OUT_OF_SERVICE = "OUT_OF_SERVICE"
    HISTORICAL = "HISTORICAL"


class LinkType(StrEnum):
    PUBLIC = "PUBLIC"
    PRIVATE = "PRIVATE"


class InterfaceState(StrEnum):
    DOWN = "DOWN"
    UP = "UP"
    LOWER_UP = "LOWER_UP"
    UNKNOWN = "UNKNOWN"


class NetworkSide(StrEnum):
    WAN = "WAN"
    LAN = "LAN"


class NetworkType(StrEnum):
    WAN = "WAN"
    LAN = "LAN"
    WLAN = "WLAN"
    ETHERNET = "ETHERNET"
