"""Display names for frame columns, composed from one registry.

- METRIC_NAMES: a measure's metric to its name, before facets.
- FACET_NAMES: a facet value to the word appended for it.
- COLUMN_NAMES: a non-measure column's name to its display name.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from pyvelo.frames.meta import ColumnMeta, Display

SEPARATOR: Final = " · "

METRIC_NAMES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "auto_dual_mode": "Auto dual mode",
        "avg_pkt_size": "Average packet size",
        "best_jitter_ms": "Best-path jitter",
        "best_latency_ms": "Best-path latency",
        "best_loss_pct": "Best-path loss",
        "blocked_threats_count": "Blocked threats",
        "bps": "Rate",
        "bps_of_best_path": "Best-path rate",
        "bytes": "Bytes",
        "bytes_received": "Bytes received",
        "bytes_sent": "Bytes sent",
        "connected_edges": "Connected edges",
        "control_bytes": "Control bytes",
        "control_encrypted_bytes": "Control encrypted bytes",
        "control_encrypted_packets": "Control encrypted packets",
        "control_packets": "Control packets",
        "cpu_core_temp": "CPU core temperature",
        "cpu_pct": "CPU",
        "critical_threats_count": "Critical threats",
        "degradation_min": "Degradation",
        "degraded_edges": "Degraded edges",
        "degraded_isps": "Degraded ISPs",
        "degraded_links": "Degraded links",
        "detected_threats_count": "Detected threats",
        "dropped": "Dropped packets",
        "encrypted_bytes": "Encrypted bytes",
        "encrypted_packets": "Encrypted packets",
        "errors": "Errors",
        "flapping_edges": "Flapping edges",
        "flapping_isps": "Flapping ISPs",
        "flapping_links": "Flapping links",
        "flow_count": "Flows",
        "flow_util_pct": "Flow table use",
        "handoff_queue_drops": "Handoff queue drops",
        "health_samples": "Health samples",
        "impacted_edges_count": "Impacted edges",
        "informational_threats_count": "Informational threats",
        "interface_state": "Interface state",
        "jitter_ms": "Jitter",
        "latency_ms": "Latency",
        "major_threats_count": "Major threats",
        "max_interval_bps": "Max interval rate",
        "memory_pct": "Memory",
        "min_interval_bps": "Min interval rate",
        "minor_threats_count": "Minor threats",
        "monitored_threats_count": "Monitored threats",
        "mos_score": "MOS score",
        "nat_count": "NAT entries",
        "num_degraded_edges": "Degraded edges",
        "num_degraded_links": "Degraded links",
        "num_edges": "Edges",
        "num_flapping_edges": "Flapping edges",
        "num_flapping_links": "Flapping links",
        "num_links": "Links",
        "open_flows": "Open flows",
        "p1_bytes": "P1 bytes",
        "p1_encrypted_bytes": "P1 encrypted bytes",
        "p1_encrypted_packets": "P1 encrypted packets",
        "p1_packets": "P1 packets",
        "p2_bytes": "P2 bytes",
        "p2_encrypted_bytes": "P2 encrypted bytes",
        "p2_encrypted_packets": "P2 encrypted packets",
        "p2_packets": "P2 packets",
        "p3_bytes": "P3 bytes",
        "p3_encrypted_bytes": "P3 encrypted bytes",
        "p3_encrypted_packets": "P3 encrypted packets",
        "p3_packets": "P3 packets",
        "packet_loss_pct": "Packet loss",
        "packets": "Packets",
        "path_state": "Path state",
        "prevented_threats_count": "Prevented threats",
        "quality": "Quality",
        "route_count": "Routes",
        "route_count_v6": "IPv6 routes",
        "sample_score": "Sample QoE score",
        "score": "QoE score",
        "session_duration_secs": "Session duration",
        "seconds_down": "Time down",
        "seconds_unknown": "Time unknown",
        "seconds_up": "Time up",
        "signal_strength": "Signal strength",
        "state": "Link state",
        "threats_count": "Threats",
        "total_bytes": "Total bytes",
        "total_dropped": "Total dropped packets",
        "total_edges": "Edges",
        "total_edges_count": "Edges",
        "total_errors": "Total errors",
        "total_flaps": "Flaps",
        "total_isps": "ISPs",
        "total_links": "Links",
        "total_packets": "Total packets",
        "transactional_score": "Transactional score",
        "tunnel_count": "Tunnels",
        "tunnel_count_v6": "IPv6 tunnels",
        "tunnel_util_pct": "Tunnel use",
        "unencrypted_bytes": "Unencrypted bytes",
        "unencrypted_packets": "Unencrypted packets",
        "uptime_pct": "Uptime",
        "url_reputation_score": "URL reputation score",
        "urls_allowed_count": "URLs allowed",
        "urls_blocked_count": "URLs blocked",
        "urls_high_risk_count": "High-risk URLs",
        "urls_low_risk_count": "Low-risk URLs",
        "urls_medium_risk_count": "Medium-risk URLs",
        "urls_monitored_count": "URLs monitored",
        "urls_suspicious_count": "Suspicious URLs",
        "urls_trustworthy_count": "Trustworthy URLs",
        "video_score": "Video score",
        "voice_score": "Voice score",
    }
)

FACET_NAMES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "before": "before",
        "after": "after",
        "fair": "fair",
        "critical": "critical",
        "total": "total",
        "rx": "received",
        "tx": "sent",
    }
)

COLUMN_NAMES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "action_taken": "Action taken",
        "activation_state": "Activation state",
        "app_category": "App category",
        "app_category_id": "App category ID",
        "app_id": "App ID",
        "app_name": "App",
        "application": "Application",
        "attack_source": "Attack source",
        "attack_target": "Attack target",
        "bucket_end": "Bucket end",
        "category": "Category",
        "close_reason": "Close reason",
        "created": "Created",
        "current_state": "Current state",
        "current_state_since": "In current state since",
        "description": "Description",
        "dest_domain": "Destination domain",
        "dest_fqdn": "Destination FQDN",
        "dest_ip": "Destination IP",
        "dest_port": "Destination port",
        "destination": "Destination",
        "destination_ip": "Destination IP",
        "destination_port": "Destination port",
        "detail": "Detail",
        "device_family": "Device family",
        "device_model": "Device model",
        "device_type": "Device type",
        "domain_name": "Domain name",
        "dst_interface_name": "Destination interface",
        "dst_link_logical_id": "Destination link logical ID",
        "dst_link_name": "Destination link",
        "edge_id": "Edge ID",
        "edge_ip": "Edge IP",
        "edge_logical_id": "Edge logical ID",
        "edge_name": "Edge",
        "edge_state": "Edge state",
        "engine_types": "Engines",
        "enterprise_id": "Enterprise ID",
        "enterprise_name": "Enterprise",
        "enterprise_username": "User",
        "event": "Event",
        "event_id": "Event ID",
        "event_logical_id": "Event logical ID",
        "extension_header": "Extension header",
        "firewall_log_version": "Log version",
        "firewall_policy_name": "Firewall policy",
        "gateway_id": "Gateway ID",
        "gateway_ip": "Gateway IP",
        "gateway_logical_id": "Gateway logical ID",
        "ha_state": "HA state",
        "host_name": "Host name",
        "ids_alert": "IDS alert",
        "input_interface": "Input interface",
        "interface": "Interface",
        "interface_name": "Interface name",
        "interface_type": "Interface type",
        "ip_categories": "IP categories",
        "ip_preference": "IP preference",
        "ips_alert": "IPS alert",
        "isp": "ISP",
        "last_active": "Last active",
        "last_contact": "Last contact",
        "last_updated": "Last updated",
        "link_id": "Link ID",
        "link_internal_id": "Link internal ID",
        "link_ip_address": "Link IP address",
        "link_logical_id": "Link logical ID",
        "link_mode": "Link mode",
        "link_name": "Link",
        "link_state": "Link state",
        "link_type": "Link type",
        "malicious_ip_action": "Malicious IP action",
        "message": "Message",
        "model_number": "Model number",
        "name": "Name",
        "nsd_logical_id": "NSD logical ID",
        "nsd_public_ip": "NSD public IP",
        "os_name": "OS",
        "path_type": "Path type",
        "peer_logical_id": "Peer logical ID",
        "peer_name": "Peer",
        "protocol": "Protocol",
        "rank": "Rank",
        "rule_id": "Rule ID",
        "rule_version": "Rule version",
        "segment_id": "Segment ID",
        "segment_logical_id": "Segment logical ID",
        "segment_name": "Segment",
        "serial_number": "Serial number",
        "service_groups": "Service groups",
        "service_state": "Service state",
        "session_id": "Session ID",
        "severity": "Severity",
        "signature": "Signature",
        "signature_category": "Signature category",
        "signature_id": "Signature ID",
        "site_id": "Site ID",
        "site_latitude": "Site latitude",
        "site_longitude": "Site longitude",
        "software_version": "Software version",
        "src_interface_name": "Source interface",
        "src_link_logical_id": "Source link logical ID",
        "src_link_name": "Source link",
        "source_ip": "Source IP",
        "source_mac": "Source MAC",
        "source_port": "Source port",
        "threat_impact": "Threat impact",
        "threat_impact_alias": "Threat impact level",
        "time_zone": "Time zone",
        "timestamp": "Time",
        "traffic_type": "Traffic type",
        "ts": "Time",
        "url": "URL",
        "url_categories": "URL categories",
        "url_category_action": "URL category action",
        "url_reputation": "URL reputation",
        "url_reputation_action": "URL reputation action",
        "verdict": "Verdict",
        "vni_id": "VNI ID",
        "wan_link_mode": "WAN link mode",
        "wan_link_type": "WAN link type",
    }
)


def humanise(key: str) -> str:
    """Return *key* with underscores as spaces and its first letter upper case."""
    text = key.replace("_", " ")
    return text[:1].upper() + text[1:]


def _key(meta: ColumnMeta) -> tuple[str, Mapping[str, str]]:
    if meta.role == "measure" and meta.metric is not None:
        return meta.metric, METRIC_NAMES
    return meta.name, COLUMN_NAMES


def uses_fallback(meta: ColumnMeta) -> bool:
    """Whether *meta*'s name comes from no table and is humanised from its key."""
    key, table = _key(meta)
    return key not in table


def display_for(meta: ColumnMeta) -> Display:
    """Return the display block the registry composes for *meta*."""
    key, table = _key(meta)
    name = table.get(key) or humanise(key)
    if meta.role == "measure":
        facets = meta.facets
        parts = [facets.stage, facets.severity, facets.direction]
        name = SEPARATOR.join([name, *(FACET_NAMES.get(p, p) for p in parts if p)])
    return Display(name=name)


def with_stat_display(meta: ColumnMeta) -> ColumnMeta:
    """Return *meta* with its display name followed by its stat, as in "CPU · min"."""
    base = (meta.display or display_for(meta)).name
    name = SEPARATOR.join([base, *([meta.stat] if meta.stat else [])])
    return meta.model_copy(update={"display": Display(name=name)})


def with_display(meta: ColumnMeta) -> ColumnMeta:
    """Return *meta* unchanged when it has a display, else a copy with one."""
    if meta.display is not None:
        return meta
    return meta.model_copy(update={"display": display_for(meta)})
