"""Positioned edits to stored profile rules."""

from dataclasses import dataclass, replace
from typing import Literal
from uuid import UUID

from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.firewall_put import stamp_rule
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.bindings.rules_get import (
    ANY_HOST,
    PROTOCOL_KEY,
    SIDE_KEYS,
    GroupKind,
)
from pyvelo.config.compiler.features.firewall import rule_member
from pyvelo.config.compiler.features.groups import logical_id
from pyvelo.config.compiler.keys import Entity, Member
from pyvelo.config.compiler.publish import Hold, VerifiedBindings
from pyvelo.config.compiler.publish.associations import (
    ModuleBase,
    Postimage,
    associations,
)
from pyvelo.config.model.common import ANY_NUMBER
from pyvelo.config.model.profile import FirewallMatch, FirewallRule
from pyvelo.config.model.rule_match import GroupRef
from pyvelo.core.identity import AddressGroupIdentity, ResolutionError, SegmentLogicalId
from pyvelo.core.json import Json, copy_json, dig, is_dict, is_list, whole


@dataclass(frozen=True, slots=True, repr=False)
class RuleEdit:
    """An authored subset of an existing rule or a complete insertion."""

    key: Member
    name: str | None = None
    action: Literal["allow", "drop"] | None = None
    family: Literal["ipv4"] | None = None
    destination: Entity | None = None


@dataclass(frozen=True, slots=True)
class OutboundEdit:
    """The reviewed placement among matched keys in one segment."""

    segment: Member
    order: tuple[Member, ...] | None
    rules: tuple[RuleEdit, ...]
    removed: frozenset[Member] = frozenset()


def _rule(
    edit: RuleEdit, row: dict[str, Json] | None, bindings: VerifiedBindings
) -> dict[str, Json]:
    target = bindings.address(edit.destination) if edit.destination else None
    if edit.destination and target is None:
        raise PutError("Missing group binding")
    if row is None:
        action = "deny" if edit.action == "drop" else "allow"
        if edit.name is None or edit.action is None or edit.family != "ipv4":
            raise PutError("Incomplete rule")

        def lookup(kind: GroupKind, name: str) -> str:
            if target is None or kind.kind != "AddressGroup" or name != target.name:
                raise PutError("Unverified group")
            return str(target.logical_id)

        dest = GroupRef(address_group=target.name) if target else None
        rule = FirewallRule(
            name=edit.name, match=FirewallMatch(destination=dest), action=action
        )
        return stamp_rule(rule, lookup, ipv4=True)
    return _patch(edit, row, target)


def _patch(
    edit: RuleEdit, row: dict[str, Json], target: AddressGroupIdentity | None
) -> dict[str, Json]:
    if edit.name is not None:
        row["name"] = edit.name
    if edit.action is not None:
        verdict = row.get("action")
        if not is_dict(verdict) or verdict.get("allow_or_deny") not in (
            "allow",
            "deny",
        ):
            raise PutError("Opaque action")
        verdict["allow_or_deny"] = "deny" if edit.action == "drop" else "allow"
    if target or edit.family:
        match = row.get("match")
        if not is_dict(match) or match.get("ipVersion") != "IPv4":
            raise PutError("Unsupported match")
        if target:
            side = SIDE_KEYS["destination"]
            key = side.address_group
            if (
                not logical_id(match.get(key))
                or match.get(side.ip) != "any"
                or match.get(side.mask) not in ("any", ANY_HOST)
                or any(
                    whole(match.get(key)) != ANY_NUMBER
                    for key in (side.port_low, side.port_high, PROTOCOL_KEY)
                )
            ):
                raise PutError("Unverified destination change")
            match[key] = str(target.logical_id)
    return row


def _apply(
    data: dict[str, Json], edit: OutboundEdit, bindings: VerifiedBindings
) -> None:
    segment = bindings.view.segments.lookup_key(
        SegmentLogicalId(UUID(edit.segment.key))
    )
    (entry,) = (
        s
        for s in rows_at(data, "segments")
        if whole(dig(s, "segment", "segmentId")) == segment.segment_id
    )
    rows = entry.get("outbound")
    if not is_list(rows):
        raise PutError("Incomplete list")
    by_key: dict[Member, dict[str, Json]] = {}
    for row in rows:
        if not is_dict(row) or not isinstance(row.get("name"), str):
            raise PutError("Unreadable rule")
        key = rule_member(row)
        if key is None or key in by_key:
            raise PutError("Ambiguous rule")
        by_key[key] = row
    if not edit.removed <= by_key.keys() or any(
        e.key in edit.removed for e in edit.rules
    ):
        raise PutError("Unverified removal")
    for key in edit.removed:
        del by_key[key]
    old = tuple(by_key)
    if len({e.key for e in edit.rules}) != len(edit.rules):
        raise PutError("Conflicting edits")
    for e in edit.rules:
        by_key[e.key] = _rule(e, by_key.get(e.key), bindings)
    order = edit.order if edit.order is not None else old
    if (
        len(order) != len(by_key)
        or set(order) != by_key.keys()
        or len({str(r["name"]) for r in by_key.values()}) != len(order)
    ):
        raise PutError("Invalid placement")
    entry["outbound"] = [by_key[k] for k in order]


def edit_firewall(
    base: ModuleBase,
    edit: OutboundEdit | tuple[OutboundEdit, ...],
    bindings: VerifiedBindings,
) -> Postimage | Hold:
    """Edit a deep copy and reconcile all surviving uses exactly once."""
    data = base.module.row.get("data")
    if not base.complete or not is_dict(data):
        return Hold("coverage")
    proposed = Postimage(copy_json(data))
    try:
        edits = (edit,) if isinstance(edit, OutboundEdit) else edit
        if not edits or len({e.segment for e in edits}) != len(edits):
            return Hold("invalid")
        for segment in edits:
            _apply(proposed.data, segment, bindings)
    except (PutError, ValueError, ResolutionError):
        return Hold("invalid")
    refs = associations(base, proposed, bindings)
    return refs if isinstance(refs, Hold) else replace(proposed, refs=refs)
