VCO_RANK_NAMES: dict[str, dict[str, str]] = {
    "idps": {"threats_count": "threatsCount"},
    "malicious_ip": {
        "threats_count": "threatsCount",
        "monitored_threats_count": "monitoredThreatsCount",
        "blocked_threats_count": "blockedThreatsCount",
    },
    "url_reputation": {
        "threats_count": "threatsCount",
        "urls_blocked_count": "urlsBlockedCount",
        "urls_monitored_count": "urlsMonitoredCount",
        "urls_allowed_count": "urlsAllowedCount",
        "urls_high_risk_count": "urlsHighRiskCount",
        "urls_medium_risk_count": "urlsMediumRiskCount",
        "urls_low_risk_count": "urlsLowRiskCount",
        "urls_trustworthy_count": "urlsTrustworthyCount",
        "urls_suspicious_count": "urlsSuspiciousCount",
    },
    "edge_summary": {"total_threats_count": "totalActions"},
}
