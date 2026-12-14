"""The labels of a firewall log entry, as either search reply form spells them."""

from enum import StrEnum


class FirewallAction(StrEnum):
    DENY = "DENY"
    ALLOW = "ALLOW"
    OPEN = "OPEN"
    CLOSE = "CLOSE"
    UPDATE = "UPDATE"


class FilteringAction(StrEnum):
    ALLOW = "ALLOW"
    MONITOR = "MONITOR"
    DENY = "DENY"


class FirewallSeverity(StrEnum):
    CRITICAL = "CRITICAL"
    MAJOR = "MAJOR"
    MINOR = "MINOR"
    INFORMATIONAL = "INFORMATIONAL"


class SecurityEngine(StrEnum):
    FIREWALL = "FIREWALL"
    IDPS = "IDPS"
    URL_CATEGORY = "URL_CATEGORY"
    URL_REPUTATION = "URL_REPUTATION"
    MALICIOUS_IP = "MALICIOUS_IP"


class UrlReputationBand(StrEnum):
    HIGH = "HIGH"
    SUSPICIOUS = "SUSPICIOUS"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    TRUSTWORTHY = "TRUSTWORTHY"
    UNRATED = "UNRATED"
