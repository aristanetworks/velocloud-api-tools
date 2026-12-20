# The firewall log read resolves its enterprise through ``pyvelo.resolvers``, which
# import the client protocol that owns this group.
# pyright: reportImportCycles=false
"""The client's ``firewall/`` methods: the firewall rules, categories and logs."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping

# ruff: noqa: TC001, TC003  # The catalog resolves helper annotations at runtime.
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import TYPE_CHECKING, Final, cast, final

from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import Call, Group, SearchCall
from pyvelo.client.exceptions import VcoHttpError, VcoOperationError
from pyvelo.client.filters.translate import split
from pyvelo.client.paged import Paged, ReadRecord
from pyvelo.client.schemas.firewall import (
    GetEnterpriseFirewallRules,
    GetEnterpriseFirewallRulesResult,
    GetMaliciousIpCategories,
    GetMaliciousIpCategoriesResult,
    GetUrlFilteringCategories,
    GetUrlFilteringCategoriesResult,
)
from pyvelo.client.schemas.firewall_log import (
    FIREWALL_LOG_METHOD,
    FIREWALL_LOG_RESOURCE,
    REPLY_FORM_NOTES,
    FirewallLogEntry,
    GetFirewallLogs,
)
from pyvelo.client.schemas.firewall_log_filter_spec import (
    HIT_REPLY_SPEC,
    ROW_REPLY_SPEC,
    firewall_log_spec,
)
from pyvelo.client.tags import SECURITY
from pyvelo.core import (
    EPOCH,
    ApiInterval,
    PaginatedResult,
    PaginatedVcoModel,
    PaginationMetadata,
    missing_or,
)
from pyvelo.core.filters import Filter

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.search import ReplyForm, SearchReply

_PRIVILEGE: Final = "needs the READ_FIREWALL_LOGS_SEARCH_SERVICE privilege: "
_SEARCH_WINDOW: Final = 10_000
_ARRIVAL: Final[Mapping[ReplyForm, str]] = {
    "hit": "rows arrive newest first",
    "row": "rows arrive oldest first",
}
_RETENTION: Final = "the VCO keeps about 7 to 14 days of firewall logs"

type _Span = tuple[int, int]


def _ms(moment: datetime) -> int:
    return (moment - EPOCH) // timedelta(milliseconds=1)


def _iso(ms: int) -> str:
    moment = EPOCH + timedelta(milliseconds=ms)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _span(interval: ApiInterval) -> _Span:
    return _ms(interval.start), _ms(missing_or(interval.end, datetime.now(UTC)))


def _params(
    span: _Span, offset: int, size: int, server: dict[str, str]
) -> dict[str, str]:
    start, end = span
    times = {"startTime": _iso(start), "endTime": _iso(end)}
    return {**times, "from": str(offset), "size": str(size), **server}


def _page_limit(
    request: GetFirewallLogs, sized: PaginatedVcoModel, *, tested_here: bool
) -> int:
    asked = sized if isinstance(sized, GetFirewallLogs) and not tested_here else request
    largest = GetFirewallLogs.max_page_size
    return min(missing_or(asked.limit, largest), largest)


def _size(limit: int, reply: SearchReply, offset: int) -> int:
    size = min(limit, reply.meta_data.max_limit or limit)
    return min(size, _SEARCH_WINDOW - offset) if reply.form == "hit" else size


def _entries(
    reply: SearchReply, offset: int, record: ReadRecord
) -> list[FirewallLogEntry]:
    if not reply.data and reply.form == "row" and offset < reply.count:
        record.missing += reply.count - offset
    elif not reply.data and offset < reply.count:
        raise VcoOperationError(
            FIREWALL_LOG_METHOD,
            f"the page at offset {offset} is empty though the reply counts "
            f"{reply.count} entries",
        )
    return [FirewallLogEntry.of(row, reply.form) for row in reply.data]


async def _privilege_named(search: Awaitable[SearchReply]) -> SearchReply:
    try:
        return await search
    except VcoHttpError as error:
        if error.status_code != HTTPStatus.FORBIDDEN:
            raise
        raise VcoHttpError(error.status_code, _PRIVILEGE + error.text) from None


def _halves(span: _Span, count: int) -> list[_Span]:
    start, end = span
    if start == end:
        raise VcoOperationError(
            FIREWALL_LOG_METHOD,
            f"{count} firewall log entries share the timestamp {_iso(start)}, more "
            f"than the {_SEARCH_WINDOW} the search API reads at once: use a narrower "
            f"filter",
        )
    middle = (start + end) // 2
    return [(start, middle), (middle + 1, end)]


def _fresh(
    rows: list[FirewallLogEntry], seen: set[str], read: set[str]
) -> list[FirewallLogEntry]:
    """The *rows* not yet yielded, each once; their IDs join *seen* and *read*."""
    fresh: list[FirewallLogEntry] = []
    for entry in rows:
        if entry.search_id is None:
            fresh.append(entry)
        elif entry.search_id not in seen:
            seen.add(entry.search_id)
            fresh.append(entry)
    read.update(e.search_id for e in rows if e.search_id is not None)
    return fresh


def _reread(
    window: _Span, reply: SearchReply, offset: int, read: set[str], record: ReadRecord
) -> list[_Span]:
    """The halves of a hit *window* read to its end with fewer rows than it counts."""
    short = reply.count - len(read)
    if reply.form != "hit" or offset < reply.count or short <= 0:
        return []
    if window[0] == window[1]:
        record.missing += short
        return []
    return _halves(window, reply.count)


def _check_filters(filters: Filter | None) -> None:
    _ = split(filters, HIT_REPLY_SPEC, None)
    _ = split(filters, ROW_REPLY_SPEC, None)


_LOGS: Final = OperationAttributes(
    entity="firewall_log_entry",
    kind="events",
    effect="read",
    topics=frozenset({"security"}),
    anchor="enterprise",
    time="interval",
)


@final
class FirewallGroup(Group):
    """The firewall operations."""

    get_enterprise_firewall_rules = Call(
        method="firewall/getEnterpriseFirewallRules",
        request=GetEnterpriseFirewallRules,
        attributes=OperationAttributes(
            entity="firewall_rule",
            kind="configuration",
            effect="read",
            topics=frozenset({"security"}),
        ),
        tags=frozenset({SECURITY}),
        result=GetEnterpriseFirewallRulesResult,
    )
    """Get the configured firewall rules for an enterprise.

    Retrieves the complete set of firewall rules defined for the specified
    enterprise in the VeloCloud Orchestrator. Firewall rules control traffic flow
    through SD-WAN Edges and can be of type INBOUND (traffic entering the Edge from
    the WAN), OUTBOUND (traffic leaving the Edge toward the WAN), or SERVICE
    (traffic destined for Edge-hosted services). Each rule specifies match criteria
    (source/destination IP, port, protocol, application) and an action (allow, deny,
    drop). Rules are evaluated in priority order. Use this to audit the current
    security posture or to understand why certain traffic is being blocked or
    allowed by the SD-WAN firewall.

    Returns:
        Object containing a "rules" array of firewall rule objects, each with fields
        including name, type (INBOUND/OUTBOUND/SERVICE), match criteria, action, and
        rule ordering/priority information"""

    get_malicious_ip_categories = Call(
        method="firewall/getMaliciousIpCategories",
        request=GetMaliciousIpCategories,
        attributes=OperationAttributes(
            entity="firewall_malicious_ip",
            kind="catalog",
            effect="read",
            topics=frozenset({"security"}),
        ),
        tags=frozenset({SECURITY}),
        result=GetMaliciousIpCategoriesResult,
    )
    """Get the industry-standard malicious IP categories for threat classification.

    Retrieves the mapping of category IDs to category names and groups used for
    classifying malicious IP addresses in the VeloCloud Enhanced Firewall's IP
    reputation feature. These categories represent well-known threat types (e.g.,
    botnets, malware distribution, phishing, spam sources, scanners, tor exit nodes)
    and are used by the firewall to identify and block traffic to/from known
    malicious IP addresses. Use this to understand the available threat categories
    when configuring IP reputation-based firewall policies or when interpreting
    firewall log entries that reference malicious IP detections.

    Returns:
        Array or object mapping category IDs to their display names and group
        classifications for malicious IP threat categories"""

    get_url_filtering_categories = Call(
        method="firewall/getUrlFilteringCategories",
        request=GetUrlFilteringCategories,
        attributes=OperationAttributes(
            entity="firewall_url_category",
            kind="catalog",
            effect="read",
            topics=frozenset({"security"}),
        ),
        tags=frozenset({SECURITY}),
        result=GetUrlFilteringCategoriesResult,
    )
    """Get the industry-standard URL filtering categories.

    They are used for web content classification.

    Retrieves the mapping of category IDs to category names and groups used for URL
    reputation and web content filtering in the VeloCloud Enhanced Firewall. URL
    filtering categories classify websites by content type (e.g., social media,
    gambling, adult content, streaming media, business applications) and are used to
    enforce acceptable use policies. These categories enable administrators to allow
    or block access to specific types of web content across the SD-WAN network. Use
    this to understand the available URL categories when configuring web filtering
    policies or interpreting firewall logs related to URL-based filtering decisions.

    Returns:
        Array or object mapping category IDs to their display names and group
        classifications for URL reputation categories"""

    _search = SearchCall(resource=FIREWALL_LOG_RESOURCE, attributes=_LOGS)

    @helper(_LOGS, tags=frozenset({SECURITY}))
    def get_firewall_logs(
        self,
        request: GetFirewallLogs,
        *,
        filters: Filter | None = None,
    ) -> Paged[FirewallLogEntry]:
        """Read an enterprise's firewall log entries over the request's interval.

        The reply form decides the filter's split, so ``filter_report`` is None until
        the first page is read and keeps the report recorded then. A hit reply's time
        window whose unique rows come up short of its count is read again in halves, so
        its late rows can arrive out of order. Rows a single millisecond still lacks,
        and rows a row reply counts past its last page, are counted in ``missing`` and
        set ``truncated`` with reason ``short_of_count``.
        """
        request = self.scoped(request)
        _check_filters(filters)
        record = ReadRecord()
        keep: Callable[[FirewallLogEntry], bool] | None = None

        def keeps(entry: FirewallLogEntry) -> bool:
            return keep is None or keep(entry)

        async def fetch(
            paged_request: PaginatedVcoModel,
        ) -> AsyncGenerator[PaginatedResult[FirewallLogEntry]]:
            from pyvelo.resolvers.enterprise import enterprise_logical_id  # noqa: PLC0415 (the resolvers import the composed client)

            nonlocal keep
            record.missing = 0
            logical_id = await enterprise_logical_id(
                # Resolution needs enterprise reads beyond the transport.
                cast("VcoClientProtocol", self.client),
                missing_or(request.enterprise_id, None),
            )
            limit = _page_limit(request, paged_request, tested_here=False)
            span = _span(request.interval)
            reply = await _privilege_named(
                self._search.send(
                    self.client,
                    logical_id,
                    _params(span, 0, 1 if filters is not None else limit, {}),
                )
            )
            unread = filters is None
            plan = split(filters, firewall_log_spec(reply.form), None)
            keep = plan.client
            tested_here = bool(plan.report.local_only)
            limit = _page_limit(request, paged_request, tested_here=tested_here)
            if record.filter_report is None:
                notes = (REPLY_FORM_NOTES[reply.form], _ARRIVAL[reply.form], _RETENTION)
                record.filter_report = plan.report._replace(notes=notes)
            if reply.count == 0:
                meta = PaginationMetadata(more=False)
                yield PaginatedResult.model_construct(metadata=meta, data=[])
                return
            server = plan.server or {}
            seen: set[str] = set()
            windows = [span]
            while windows:
                window = windows.pop()
                offset = 0
                read: set[str] = set()
                while True:
                    if not unread:
                        size = _size(limit, reply, offset)
                        params = _params(window, offset, size, server)
                        reply = await _privilege_named(
                            self._search.send(self.client, logical_id, params)
                        )
                    unread = False
                    if reply.form == "hit" and reply.count > _SEARCH_WINDOW:
                        windows.extend(_halves(window, reply.count))
                        break
                    rows = _entries(reply, offset, record)
                    fresh = _fresh(rows, seen, read)
                    offset += len(rows)
                    done = not rows or offset >= reply.count
                    windows.extend(_reread(window, reply, offset, read, record))
                    meta = PaginationMetadata(more=not done or bool(windows))
                    yield PaginatedResult.model_construct(metadata=meta, data=fresh)
                    if done:
                        break

        return Paged(fetch, request).recorded(record).filter(keeps, budgeted=False)
