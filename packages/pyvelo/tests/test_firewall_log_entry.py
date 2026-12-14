import json
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from pyvelo.client.enums.firewall_log import (
    FilteringAction,
    FirewallAction,
    FirewallSeverity,
    SecurityEngine,
    UrlReputationBand,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.firewall_log import (
    ENGINE_CODES,
    FILTERING_ACTION_CODES,
    REPUTATION_SCORES,
    SEVERITY_CODES,
    FirewallLogEntry,
)
from pyvelo.client.schemas.search import ReplyForm, SearchRow

from .test_search_transport import built_row_reply_page

_HIT_ROWS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures/firewall_search/hit_reply_page.json").read_text(
        encoding="utf-8"
    )
)["data"]

built_row_reply_row: dict[str, Any] = built_row_reply_page["data"][0]


def _of(row: dict[str, Any], form: ReplyForm) -> FirewallLogEntry:
    return FirewallLogEntry.of(SearchRow.model_validate(row), form)


def _hit_with(**source: Any) -> dict[str, Any]:
    row = json.loads(json.dumps(_HIT_ROWS[0]))
    row["_source"].update(source)
    return row


def test_a_hit_row_maps_its_integer_codes_to_labels() -> None:
    entry = _of(_HIT_ROWS[0], "hit")

    assert entry.action_taken == FirewallAction.ALLOW
    assert entry.url_category_action == FilteringAction.MONITOR
    assert entry.url_reputation_action == FilteringAction.MONITOR
    assert entry.severity == FirewallSeverity.MAJOR
    assert entry.engine_types == (
        SecurityEngine.URL_REPUTATION,
        SecurityEngine.URL_CATEGORY,
    )
    assert entry.url_reputation == UrlReputationBand.HIGH
    assert entry.url_reputation_score == 15
    assert entry.url_categories == (11,)
    assert entry.ip_categories == ()
    assert entry.malicious_ip_action is None


def test_a_hit_row_carries_its_values_and_search_id() -> None:
    entry = _of(_HIT_ROWS[0], "hit")

    assert entry.search_id == "firewall-logs-example-000001/example-id-0001"
    assert entry.timestamp == datetime(2026, 1, 1, 0, 0, 3, tzinfo=UTC)
    assert entry.session_id == 1001
    assert entry.source_port == 50001
    assert entry.bytes_sent == 1000
    assert entry.edge_name == "edge-a"
    assert entry.domain_name == "https://site-1.example.invalid/path"
    assert entry.ids_alert == 0
    assert entry.protocol == 6


def test_a_row_reply_row_maps_its_labels_to_the_same_enums() -> None:
    entry = _of(built_row_reply_row, "row")

    assert entry.action_taken == FirewallAction.DENY
    assert entry.severity == FirewallSeverity.MINOR
    assert entry.url_category_action == FilteringAction.DENY
    assert entry.url_reputation_action == FilteringAction.MONITOR
    assert entry.malicious_ip_action == FilteringAction.ALLOW
    assert entry.url_reputation == UrlReputationBand.LOW
    assert entry.engine_types == (SecurityEngine.URL_CATEGORY,)
    assert entry.ip_categories == (7,)


def test_a_row_reply_row_has_no_score_or_search_id_and_lacks_absent_fields() -> None:
    entry = _of(built_row_reply_row, "row")

    assert entry.url_reputation_score is None
    assert entry.search_id is None
    assert entry.verdict is None
    assert entry.rule_version is None
    assert entry.firewall_log_version is None


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (1, FirewallSeverity.CRITICAL),
        (2, FirewallSeverity.MAJOR),
        (3, FirewallSeverity.MAJOR),
        (4, FirewallSeverity.MINOR),
        (5, FirewallSeverity.INFORMATIONAL),
        (11, FirewallSeverity.CRITICAL),
        (12, FirewallSeverity.MAJOR),
        (13, FirewallSeverity.MINOR),
        (14, FirewallSeverity.INFORMATIONAL),
    ],
)
def test_every_severity_code_maps_to_its_label(
    code: int, expected: FirewallSeverity
) -> None:
    assert _of(_hit_with(severity=code), "hit").severity == expected


@pytest.mark.parametrize("code", [0, 6, 10, 99])
def test_an_unknown_severity_code_is_none(code: int) -> None:
    assert _of(_hit_with(severity=code), "hit").severity is None


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (0, UrlReputationBand.UNRATED),
        (1, UrlReputationBand.HIGH),
        (20, UrlReputationBand.HIGH),
        (21, UrlReputationBand.SUSPICIOUS),
        (40, UrlReputationBand.SUSPICIOUS),
        (41, UrlReputationBand.MEDIUM),
        (60, UrlReputationBand.MEDIUM),
        (61, UrlReputationBand.LOW),
        (80, UrlReputationBand.LOW),
        (81, UrlReputationBand.TRUSTWORTHY),
        (100, UrlReputationBand.TRUSTWORTHY),
        (101, UrlReputationBand.UNRATED),
    ],
)
def test_a_reputation_score_falls_in_its_band(
    score: int, band: UrlReputationBand
) -> None:
    row = _hit_with(urlRepFiltering={"urlRepAction": 0, "urlReputation": score})

    entry = _of(row, "hit")

    assert entry.url_reputation == band
    assert entry.url_reputation_score == score


@pytest.mark.parametrize(
    ("code", "action"),
    [
        (0, FilteringAction.ALLOW),
        (1, FilteringAction.MONITOR),
        (2, FilteringAction.DENY),
    ],
)
def test_every_filtering_action_code_maps_to_its_label(
    code: int, action: FilteringAction
) -> None:
    row = _hit_with(urlCatFiltering={"urlCategories": [], "urlCatFilterAction": code})

    assert _of(row, "hit").url_category_action == action


def test_every_engine_code_maps_to_its_label() -> None:
    entry = _of(_hit_with(engineType=[1, 2, 3, 4, 5]), "hit")

    assert entry.engine_types == tuple(SecurityEngine)


def test_unknown_labels_are_none_and_unknown_engine_codes_are_dropped() -> None:
    row = _hit_with(
        actionTaken="BOGUS",
        engineType=[9, 2],
        urlCatFiltering={"urlCategories": [], "urlCatFilterAction": 7},
    )

    entry = _of(row, "hit")

    assert entry.action_taken is None
    assert entry.url_category_action is None
    assert entry.engine_types == (SecurityEngine.IDPS,)


def test_a_row_without_filtering_sections_has_no_filtering_labels() -> None:
    row = {"_source": {"timestamp": "2026-01-01T00:00:00Z", "actionTaken": "OPEN"}}

    entry = _of(row, "row")

    assert entry.action_taken == FirewallAction.OPEN
    assert entry.url_reputation is None
    assert entry.url_categories == ()
    assert entry.engine_types == ()


def test_an_entry_dumps_its_labels_as_strings() -> None:
    dumped = _of(_HIT_ROWS[0], "hit").model_dump(mode="json")

    assert dumped["severity"] == "MAJOR"
    assert dumped["engineTypes"] == ["URL_REPUTATION", "URL_CATEGORY"]


def test_a_timestamp_falls_back_to_the_at_timestamp_field() -> None:
    row = {"_source": {"@timestamp": "2026-01-01T00:00:09Z"}}

    entry = _of(row, "row")

    assert entry.timestamp == datetime(2026, 1, 1, 0, 0, 9, tzinfo=UTC)


def test_a_row_without_a_timestamp_is_refused() -> None:
    with pytest.raises(VcoOperationError, match="no timestamp"):
        _ = _of({"_source": {"edgeName": "edge-a"}}, "row")


def test_a_row_with_a_malformed_timestamp_is_refused() -> None:
    with pytest.raises(VcoOperationError, match="'yesterday' is not ISO 8601"):
        _ = _of({"_source": {"timestamp": "yesterday"}}, "row")


def test_a_row_without_a_source_is_refused() -> None:
    with pytest.raises(ValidationError, match="_source"):
        _ = _of({"edgeName": "edge-a"}, "row")


def test_an_offset_timestamp_is_converted_to_utc() -> None:
    row = {"_source": {"timestamp": "2026-01-01T02:00:00+02:00"}}

    entry = _of(row, "row")

    assert entry.timestamp == datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    assert entry.timestamp.utcoffset() == timedelta(0)


def test_engines_read_as_labels_or_codes() -> None:
    labels = {
        "_source": {
            "timestamp": "2026-01-01T00:00:00Z",
            "engineType": ["IDPS", "URL_CATEGORY"],
        }
    }
    codes = {"_source": {"timestamp": "2026-01-01T00:00:00Z", "engineType": [2, 3]}}

    assert (
        _of(labels, "row").engine_types
        == _of(codes, "row").engine_types
        == (SecurityEngine.IDPS, SecurityEngine.URL_CATEGORY)
    )


def test_empty_text_fields_are_none() -> None:
    entry = _of(_HIT_ROWS[0], "hit")

    assert entry.verdict is None
    assert entry.signature is None
    assert entry.close_reason is None
    assert entry.edge_name == "edge-a"


def test_a_hit_row_reads_its_malicious_ip_section() -> None:
    entry = _of(_HIT_ROWS[1], "hit")

    assert entry.malicious_ip_action == FilteringAction.DENY
    assert entry.ip_categories == (21, 22)


def test_every_sent_code_decodes_to_its_member() -> None:
    for member, code in SEVERITY_CODES.items():
        assert _of(_hit_with(severity=code), "hit").severity == member
    for member, code in FILTERING_ACTION_CODES.items():
        section = {"urlCategories": [], "urlCatFilterAction": code}
        row = _hit_with(urlCatFiltering=section)
        assert _of(row, "hit").url_category_action == member
    for member, code in ENGINE_CODES.items():
        assert _of(_hit_with(engineType=[code]), "hit").engine_types == (member,)


def test_legacy_severity_codes_decode() -> None:
    severities = [_of(_hit_with(severity=code), "hit").severity for code in range(1, 6)]

    assert severities == [
        FirewallSeverity.CRITICAL,
        FirewallSeverity.MAJOR,
        FirewallSeverity.MAJOR,
        FirewallSeverity.MINOR,
        FirewallSeverity.INFORMATIONAL,
    ]


def test_reputation_scores_cover_1_to_100_once() -> None:
    ranges = list(REPUTATION_SCORES.values())

    assert ranges[0][0] == 1
    assert ranges[-1][1] == 100
    assert all(low == high + 1 for (_, high), (low, _) in pairwise(ranges))


def test_a_bool_score_is_no_score() -> None:
    row = _hit_with(urlRepFiltering={"urlRepAction": 0, "urlReputation": True})

    entry = _of(row, "hit")

    assert entry.url_reputation_score is None
    assert entry.url_reputation is None


@pytest.mark.parametrize("key", ["_index", "_id"])
def test_a_hit_row_without_an_id_is_refused(key: str) -> None:
    row = _hit_with()
    del row[key]

    with pytest.raises(VcoOperationError, match="no _index or _id"):
        _ = _of(row, "hit")
