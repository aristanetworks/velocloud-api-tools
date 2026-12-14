"""A firewall log read, and its entry read from either form of search reply."""

from datetime import UTC, datetime
from typing import Any, ClassVar, Final, Literal, Self

from pydantic import MISSING

from pyvelo.client.enums.firewall_log import (
    FilteringAction,
    FirewallAction,
    FirewallSeverity,
    SecurityEngine,
    UrlReputationBand,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.core import ApiInterval, PaginatedVcoModel, VcoModel

__all__ = ["FirewallLogEntry", "GetFirewallLogs"]

_METHOD: Final = "search/edgeFirewall"

_SEVERITY_BY_CODE = {
    1: FirewallSeverity.CRITICAL,
    11: FirewallSeverity.CRITICAL,
    2: FirewallSeverity.MAJOR,
    3: FirewallSeverity.MAJOR,
    12: FirewallSeverity.MAJOR,
    4: FirewallSeverity.MINOR,
    13: FirewallSeverity.MINOR,
    5: FirewallSeverity.INFORMATIONAL,
    14: FirewallSeverity.INFORMATIONAL,
}
_FILTERING_ACTION_BY_CODE = {
    0: FilteringAction.ALLOW,
    1: FilteringAction.MONITOR,
    2: FilteringAction.DENY,
}
_ENGINE_BY_CODE = {
    1: SecurityEngine.FIREWALL,
    2: SecurityEngine.IDPS,
    3: SecurityEngine.URL_CATEGORY,
    4: SecurityEngine.URL_REPUTATION,
    5: SecurityEngine.MALICIOUS_IP,
}
_BAND_UPPER_BOUNDS = (
    (20, UrlReputationBand.HIGH),
    (40, UrlReputationBand.SUSPICIOUS),
    (60, UrlReputationBand.MEDIUM),
    (80, UrlReputationBand.LOW),
    (100, UrlReputationBand.TRUSTWORTHY),
)


def _label[
    E: (
        FirewallAction,
        FilteringAction,
        FirewallSeverity,
        SecurityEngine,
        UrlReputationBand,
    )
](enum: type[E], by_code: dict[int, E], value: object) -> E | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return by_code.get(value)
    try:
        return enum(value)
    except ValueError:
        return None


def _band(score: object) -> UrlReputationBand | None:
    if not isinstance(score, int) or isinstance(score, bool):
        return None
    if score < 1:
        return UrlReputationBand.UNRATED
    for upper, band in _BAND_UPPER_BOUNDS:
        if score <= upper:
            return band
    return UrlReputationBand.UNRATED


def _engines(codes: object) -> tuple[SecurityEngine, ...]:
    if not isinstance(codes, list):
        return ()
    labelled = (
        _label(SecurityEngine, _ENGINE_BY_CODE, code)
        for code in codes  # pyright: ignore[reportUnknownVariableType] (JSON list)
    )
    return tuple(engine for engine in labelled if engine is not None)


def _ints(values: object) -> tuple[int, ...]:
    if not isinstance(values, list):
        return ()
    return tuple(
        v
        for v in values  # pyright: ignore[reportUnknownVariableType] (JSON list)
        if isinstance(v, int)
    )


def _timestamp(source: dict[str, Any]) -> datetime:
    value = source.get("timestamp") or source.get("@timestamp")
    if value is None:
        raise VcoOperationError(_METHOD, "the row has no timestamp")
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        raise VcoOperationError(
            _METHOD, f"the row's timestamp {value!r} is not ISO 8601"
        ) from None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _section(source: dict[str, Any], key: str) -> dict[str, Any]:
    value = source.get(key)
    return value if isinstance(value, dict) else {}  # pyright: ignore[reportUnknownVariableType] (JSON object)


class FirewallLogEntry(VcoModel):
    """One firewall log entry; fields a reply form lacks are None or empty."""

    search_id: str | None = None
    """``{_index}/{_id}`` on a hit reply; None on a row reply."""
    timestamp: datetime
    """When the entry was logged, in UTC."""
    session_id: int | None = None
    action_taken: FirewallAction | None = None
    severity: FirewallSeverity | None = None
    engine_types: tuple[SecurityEngine, ...] = ()
    url_category_action: FilteringAction | None = None
    url_reputation_action: FilteringAction | None = None
    malicious_ip_action: FilteringAction | None = None
    url_reputation: UrlReputationBand | None = None
    url_reputation_score: int | None = None
    """The raw score; hit replies only."""
    url_categories: tuple[int, ...] = ()
    ip_categories: tuple[int, ...] = ()
    rule_id: str | None = None
    rule_version: int | None = None
    firewall_log_version: int | None = None
    firewall_policy_name: str | None = None
    segment_logical_id: str | None = None
    segment_name: str | None = None
    edge_logical_id: str | None = None
    edge_name: str | None = None
    input_interface: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    destination: str | None = None
    domain_name: str | None = None
    url: str | None = None
    extension_header: str | None = None
    application: str | None = None
    protocol: int | None = None
    close_reason: str | None = None
    verdict: str | None = None
    session_duration_secs: int | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None
    signature: str | None = None
    signature_id: int | None = None
    category: str | None = None
    attack_source: str | None = None
    attack_target: str | None = None
    ids_alert: int | None = None
    ips_alert: int | None = None

    @classmethod
    def of(cls, row: dict[str, Any], form: Literal["hit", "row"]) -> Self:
        """Build an entry from one reply row, hit or row form."""
        if "_source" not in row:
            raise VcoOperationError(_METHOD, "the row has no _source")
        source: dict[str, Any] = {
            key: None if value == "" else value for key, value in row["_source"].items()
        }
        url_cat = _section(source, "urlCatFiltering")
        url_rep = _section(source, "urlRepFiltering")
        mal_ip = _section(source, "malIpFiltering")
        score = url_rep.get("urlReputation") if form == "hit" else None
        band = (
            _band(score)
            if form == "hit"
            else _label(UrlReputationBand, {}, url_rep.get("urlReputation"))
        )
        search_id = f"{row['_index']}/{row['_id']}" if form == "hit" else None
        return cls.model_validate(
            {
                **source,
                "searchId": search_id,
                "timestamp": _timestamp(source),
                "actionTaken": _label(FirewallAction, {}, source.get("actionTaken")),
                "severity": _label(
                    FirewallSeverity, _SEVERITY_BY_CODE, source.get("severity")
                ),
                "engineTypes": _engines(source.get("engineType")),
                "urlCategoryAction": _label(
                    FilteringAction,
                    _FILTERING_ACTION_BY_CODE,
                    url_cat.get("urlCatFilterAction"),
                ),
                "urlReputationAction": _label(
                    FilteringAction,
                    _FILTERING_ACTION_BY_CODE,
                    url_rep.get("urlRepAction"),
                ),
                "maliciousIpAction": _label(
                    FilteringAction,
                    _FILTERING_ACTION_BY_CODE,
                    mal_ip.get("malIpAction"),
                ),
                "urlReputation": band,
                "urlReputationScore": score if isinstance(score, int) else None,
                "urlCategories": _ints(url_cat.get("urlCategories")),
                "ipCategories": _ints(mal_ip.get("ipCategories")),
            }
        )


class GetFirewallLogs(PaginatedVcoModel):
    """A read of an enterprise's firewall logs over an interval."""

    enterprise_id: int | MISSING = MISSING
    """The enterprise; the session's own when unset."""
    interval: ApiInterval
    """Both ends inclusive; an unset end is now."""
    limit: int | MISSING = MISSING
    """Rows per page."""
    max_page_size: ClassVar[int] = 1000
