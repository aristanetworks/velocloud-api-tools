"""The firewall log filters per reply form; pyvelo tests what a form does not send.

| kind | fields | hit replies, text tested again | row replies |
| --- | --- | --- | --- |
| logical ID | rule, segment, edge | ``==``, ``contains`` | ``==``, ``!=``, null tests |
| caseless text | source, destination IP | ``==``, ``contains`` | as IDs, and patterns |
| free text | names, URLs, verdict and the rest | ``==``, ``contains`` | none |
| action | ``action_taken`` | ``==`` | ``==``, ``!=`` |
| coded, integer | labels as codes, a band (not UNRATED) as a range | ``==`` | ``==`` |
| list | engine types, URL and IP categories; VCO only | ``in`` | ``in`` |

Row replies match an ID or IP ``==`` as sent, case and all, though pyvelo ignores case.
"""

from collections.abc import Mapping
from dataclasses import replace
from enum import StrEnum
from typing import Final, Literal

from pyvelo.client.enums.firewall_log import (
    FilteringAction,
    FirewallAction,
    FirewallSeverity,
    SecurityEngine,
    UrlReputationBand,
)
from pyvelo.client.filters.spec import (
    EnumOf,
    Field,
    FilterSpec,
    Integer,
    Text,
    ValueType,
    client,
    server,
)
from pyvelo.client.filters.wire import SearchCode, SearchWire
from pyvelo.client.schemas.firewall_log import (
    ENGINE_CODES,
    FILTERING_ACTION_CODES,
    REPUTATION_SCORES,
    SEVERITY_CODES,
    FirewallLogEntry,
)
from pyvelo.client.schemas.search import ReplyForm
from pyvelo.core.filters import NULL_OPS, PATTERN_OPS, Op

type _Kind = Literal["id", "caseless", "free", "action", "coded", "integer", "list"]


def _wire_codes[E: StrEnum](
    table: Mapping[E, int], *, as_text: bool = False
) -> dict[str, SearchCode]:
    return {
        str(member): str(code) if as_text else code for member, code in table.items()
    }


_FILTERING_CODES: Final = _wire_codes(FILTERING_ACTION_CODES, as_text=True)

_WIRE: Final = SearchWire(
    {
        "==": "IS",
        "!=": "IS_NOT",
        "in": "IN",
        "contains": "CONTAINS",
        "not_contains": "NOT_CONTAINS",
        "starts_with": "STARTS_WITH",
        "not_starts_with": "NOT_STARTS_WITH",
        "ends_with": "ENDS_WITH",
        "not_ends_with": "NOT_ENDS_WITH",
        "is_null": "IS_NULL",
        "is_not_null": "IS_NOT_NULL",
    },
    lists=frozenset({"URL_CATEGORIES", "IP_CATEGORIES", "SECURITY_ENGINE_TYPE"}),
    codes={
        "SEVERITY": _wire_codes(SEVERITY_CODES),
        "URL_CATF_ACTION": _FILTERING_CODES,
        "URL_REPF_ACTION": _FILTERING_CODES,
        "MALICIOUS_IP_ACTION": _FILTERING_CODES,
        "SECURITY_ENGINE_TYPE": _wire_codes(ENGINE_CODES),
    },
    ranges={
        "URL_REPUTATION": {
            str(band): scores for band, scores in REPUTATION_SCORES.items()
        }
    },
)

_DECLARED: Final[tuple[tuple[str, str, ValueType, _Kind], ...]] = (
    ("action_taken", "ACTION_TAKEN", EnumOf(FirewallAction), "action"),
    ("rule_id", "RULE_ID", Text, "id"),
    ("segment_logical_id", "SEGMENT_LOGICAL_ID", Text, "id"),
    ("edge_logical_id", "EDGE_LOGICAL_ID", Text, "id"),
    ("edge_name", "EDGE_NAME", Text, "free"),
    ("input_interface", "INPUT_INTERFACE", Text, "free"),
    ("firewall_policy_name", "FIREWALL_POLICY_NAME", Text, "free"),
    ("segment_name", "SEGMENT_NAME", Text, "free"),
    ("source_ip", "SOURCE_IP", Text, "caseless"),
    ("destination_ip", "DESTINATION_IP", Text, "caseless"),
    ("destination", "DESTINATION", Text, "free"),
    ("domain_name", "DOMAIN", Text, "free"),
    ("url", "URL", Text, "free"),
    ("extension_header", "EXTENSION_HEADER", Text, "free"),
    ("application", "APPLICATION", Text, "free"),
    ("close_reason", "CLOSE_REASON", Text, "free"),
    ("verdict", "VERDICT", Text, "free"),
    ("signature", "SIGNATURE", Text, "free"),
    ("category", "CATEGORY", Text, "free"),
    ("attack_source", "ATTACK_SOURCE", Text, "free"),
    ("attack_target", "ATTACK_TARGET", Text, "free"),
    ("session_id", "SESSION_ID", Integer, "integer"),
    ("source_port", "SOURCE_PORT", Integer, "integer"),
    ("destination_port", "DESTINATION_PORT", Integer, "integer"),
    ("session_duration_secs", "SESSION_DURATION_SECS", Integer, "integer"),
    ("bytes_sent", "BYTES_SENT", Integer, "integer"),
    ("bytes_received", "BYTES_RECEIVED", Integer, "integer"),
    ("signature_id", "SIGNATURE_ID", Integer, "integer"),
    ("protocol", "PROTOCOL", Integer, "integer"),
    ("ids_alert", "IDS_ALERT", Integer, "integer"),
    ("ips_alert", "IPS_ALERT", Integer, "integer"),
    ("severity", "SEVERITY", EnumOf(FirewallSeverity), "coded"),
    ("url_category_action", "URL_CATF_ACTION", EnumOf(FilteringAction), "coded"),
    ("url_reputation_action", "URL_REPF_ACTION", EnumOf(FilteringAction), "coded"),
    ("malicious_ip_action", "MALICIOUS_IP_ACTION", EnumOf(FilteringAction), "coded"),
    ("url_reputation", "URL_REPUTATION", EnumOf(UrlReputationBand), "coded"),
    ("engine_types", "SECURITY_ENGINE_TYPE", EnumOf(SecurityEngine), "list"),
    ("url_categories", "URL_CATEGORIES", Integer, "list"),
    ("ip_categories", "IP_CATEGORIES", Integer, "list"),
)
_KINDS: Final[dict[str, _Kind]] = {name: kind for name, _, _, kind in _DECLARED}

_FIELDS: Final[tuple[Field, ...]] = tuple(
    Field(name, type_, server(parameter), ops=frozenset({"in"}), vco_only=True)
    if kind == "list"
    else Field(name, type_, server(parameter))
    for name, parameter, type_, kind in _DECLARED
)

_EQUALS: Final[frozenset[Op]] = frozenset({"=="})
_HIT_TEXT: Final[frozenset[Op]] = frozenset({"==", "contains"})
_ROW_ID: Final[frozenset[Op]] = frozenset[Op]({"==", "!="}) | NULL_OPS
_SERVER_OPS: Final[dict[ReplyForm, dict[_Kind, frozenset[Op] | None]]] = {
    "hit": {
        "id": _HIT_TEXT,
        "caseless": _HIT_TEXT,
        "free": _HIT_TEXT,
        "action": _EQUALS,
        "coded": _EQUALS,
        "integer": _EQUALS,
    },
    "row": {
        "id": _ROW_ID,
        "caseless": _ROW_ID | PATTERN_OPS,
        "free": None,
        "action": frozenset({"==", "!="}),
        "coded": _EQUALS,
        "integer": _EQUALS,
    },
}


def _for_form(field_: Field, form: ReplyForm) -> Field:
    kind = _KINDS[field_.name]
    if kind == "list":
        return field_
    ops = _SERVER_OPS[form][kind]
    if ops is None:
        return replace(field_, where=client(field_.name))
    return replace(field_, server_ops=ops)


def _spec(form: ReplyForm) -> FilterSpec[dict[str, str]]:
    return FilterSpec(
        tuple(_for_form(field_, form) for field_ in _FIELDS),
        _WIRE,
        item_type=FirewallLogEntry,
        text_equality_ignores_case=True,
        text_retested=form == "hit",
    )


HIT_REPLY_SPEC: Final = _spec("hit")
ROW_REPLY_SPEC: Final = _spec("row")


def firewall_log_spec(form: ReplyForm) -> FilterSpec[dict[str, str]]:
    """The filter spec for the reply form the search API answers with."""
    return HIT_REPLY_SPEC if form == "hit" else ROW_REPLY_SPEC
