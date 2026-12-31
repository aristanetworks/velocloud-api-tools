"""Which rules could apply to the source or destination asked for, or name it."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
from ipaddress import IPv4Network, IPv6Network
from typing import Final, NamedTuple

from pyvelo.manage.model.common import VLAN_IDS
from pyvelo.manage.model.rule_match import Side
from pyvelo.view.reach import NOT_UNDERSTOOD, Network, Reach, Span
from pyvelo.view.rule_table import RuleItem
from pyvelo.view.vlans import EdgeVlan

_V4: Final = 4
_VERSIONS: Final = frozenset({_V4, 6})


@dataclass(frozen=True)
class VlanNumber:
    """A VLAN as the source or the destination of traffic, by its number."""

    number: int

    def __post_init__(self) -> None:
        """Refuse a number no VLAN has."""
        if self.number not in VLAN_IDS:
            raise ValueError(
                f"VLAN number is {self.number}; give {VLAN_IDS[0]} to {VLAN_IDS[-1]}"
            )


type RuleSide = VlanNumber | IPv4Network | IPv6Network


def side_text(wanted: RuleSide) -> str:
    """*wanted* as an answer names it: a single address without its length."""
    if isinstance(wanted, VlanNumber):
        return f"VLAN {wanted.number}"
    if wanted.prefixlen < wanted.max_prefixlen:
        return str(wanted)
    return str(wanted.network_address)


class Could(IntEnum):
    """Whether a rule can apply to what was asked."""

    NO = 0
    MIGHT = 1
    YES = 2


class Names(IntEnum):
    """Whether a rule names what was asked."""

    NO = 0
    UNDECIDED = 1
    """A field that is not understood may name it."""
    PART = 2
    """It names only part of the network asked for."""
    YES = 3


class Judged(NamedTuple):
    """How a rule stands to what was asked."""

    could: Could
    names: Names


def _fit(reach: Reach, version: int, asked: Sequence[Network] | None) -> Could:
    """Whether *asked*, None for networks not known, can be in *reach*."""
    spans = [span for span in reach.spans if span.address.version == version]
    if any(span.is_any for span in spans):
        return Could.YES
    outside = Could.NO if reach.is_closed else Could.MIGHT
    if asked is None:
        return Could.MIGHT if spans else outside
    if all(any(span.holds(network) for span in spans) for network in asked):
        return Could.YES
    if any(span.overlaps(network) for span in spans for network in asked):
        return Could.MIGHT
    return outside


def _named(reach: Reach, asked: Network) -> Names:
    if any(
        span.is_any for span in reach.spans if span.address.version == asked.version
    ):
        return Names.NO
    if any(span.holds(asked) for span in reach.spans):
        return Names.YES
    if any(span.overlaps(asked) for span in reach.spans):
        return Names.PART
    return Names.NO if reach.is_understood else Names.UNDECIDED


@dataclass(frozen=True)
class Known:
    """What a rule is compared by: groups by logical ID, and VLANs."""

    groups: Mapping[str, Reach]
    vlans: Mapping[int, EdgeVlan]
    """The edge's VLANs by number; what IPv6 subnets they have is never known.

    Networks can be routed behind a VLAN, so its subnets never rule a rule out.
    """

    def judged(self, rule: RuleItem, side: Side, wanted: RuleSide) -> Judged:
        """How *side* of *rule* stands to *wanted*."""
        if isinstance(wanted, VlanNumber) and self._is_elsewhere(rule, wanted.number):
            return Judged(Could.NO, Names.NO)
        could = min(
            self._vlan_fit(rule, side, wanted), self._address_fit(rule, side, wanted)
        )
        if could is Could.NO:
            return Judged(could, Names.NO)
        is_unclear = side in rule.unclear
        if is_unclear or side in rule.limited:
            could = Could.MIGHT
        names = self._names(rule, side, wanted)
        if names is Names.NO and is_unclear:
            names = Names.UNDECIDED
        return Judged(could, names)

    def _is_elsewhere(self, rule: RuleItem, vlan: int) -> bool:
        """Whether VLAN *vlan* is in another segment than *rule*."""
        found = self.vlans.get(vlan)
        ids = (rule.segment_id, None if found is None else found.segment_id)
        return None not in ids and ids[0] != ids[1]

    def _subnets(self, vlan: int) -> Sequence[Network] | None:
        found = self.vlans.get(vlan)
        return None if found is None else found.subnets

    def _group(self, rule: RuleItem, side: Side) -> Reach | None:
        group = rule.sides[side].group_id
        return None if group is None else self.groups.get(group, NOT_UNDERSTOOD)

    def _vlan_fit(self, rule: RuleItem, side: Side, wanted: RuleSide) -> Could:
        vlan = rule.sides[side].vlan
        if vlan is None:
            return Could.YES
        if isinstance(wanted, VlanNumber):
            found = Could.YES if vlan == wanted.number else Could.NO
        elif (
            wanted.version != _V4
            or (subnets := self._subnets(vlan)) is None
            or self._is_elsewhere(rule, vlan)
        ):
            found = Could.MIGHT
        else:
            found = _fit(Reach(tuple(map(Span.of, subnets))), _V4, [wanted])
        return self._beside_group(rule, side, found)

    @staticmethod
    def _before_nat(rule: RuleItem, side: Side, found: Could) -> Could:
        """*found*, but never a certain no where another address can be meant."""
        return max(found, Could.MIGHT) if rule.sides[side].is_before_nat else found

    def _beside_group(self, rule: RuleItem, side: Side, found: Could) -> Could:
        """*found*, but never a certain no: a group can win over the rest of a side."""
        return found if self._group(rule, side) is None else max(found, Could.MIGHT)

    def _address_fit(self, rule: RuleItem, side: Side, wanted: RuleSide) -> Could:
        versions = rule.versions or _VERSIONS
        if not isinstance(wanted, VlanNumber):
            if wanted.version not in versions:
                return Could.NO
            return self._version_fit(rule, side, wanted.version, [wanted])
        subnets = {_V4: self._subnets(wanted.number)}
        fits = {
            max(
                self._version_fit(rule, side, v, None),
                self._version_fit(rule, side, v, subnets.get(v)),
            )
            for v in versions
        }
        return fits.pop() if len(fits) == 1 else Could.MIGHT

    def _version_fit(
        self,
        rule: RuleItem,
        side: Side,
        version: int,
        asked: Sequence[Network] | None,
    ) -> Could:
        own = rule.sides[side].reaches.get(version)
        found = Could.YES if own is None else _fit(own, version, asked)
        group = self._group(rule, side)
        if group is not None:
            found = min(
                self._beside_group(rule, side, found), _fit(group, version, asked)
            )
        return self._before_nat(rule, side, found)

    def _names(self, rule: RuleItem, side: Side, wanted: RuleSide) -> Names:
        held = rule.sides[side]
        if isinstance(wanted, VlanNumber):
            return Names.YES if held.vlan == wanted.number else Names.NO
        reaches = (held.reaches.get(wanted.version), self._group(rule, side))
        return max(
            (_named(reach, wanted) for reach in reaches if reach is not None),
            default=Names.NO,
        )


@dataclass(frozen=True)
class AskedSides:
    """What was asked for: a source, a destination or both, or one for either side."""

    source: RuleSide | None = None
    destination: RuleSide | None = None
    either_side: RuleSide | None = None

    def __post_init__(self) -> None:
        """Refuse what cannot be asked about together."""
        others = {"source": self.source, "destination": self.destination}
        for name, wanted in others.items():
            if self.either_side is not None and wanted is not None:
                raise ValueError(
                    f"either_side cannot be given with {name}; give either_side alone,"
                    " or source and destination"
                )
        versions = {
            wanted.version
            for wanted in others.values()
            if wanted is not None and not isinstance(wanted, VlanNumber)
        }
        if len(versions) > 1:
            raise ValueError(
                "source and destination are of different IP versions; give both as"
                " IPv4 or both as IPv6"
            )

    def __bool__(self) -> bool:
        """Whether any side is asked about."""
        return any(
            wanted is not None
            for wanted in (self.source, self.destination, self.either_side)
        )

    def judged(self, rule: RuleItem, known: Known) -> Judged:
        """How *rule* stands to all that was asked."""
        if self.either_side is not None:
            both = [known.judged(rule, side, self.either_side) for side in rule.sides]
            return Judged(max(j.could for j in both), max(j.names for j in both))
        asked: dict[Side, RuleSide | None] = {
            "source": self.source,
            "destination": self.destination,
        }
        found = [
            known.judged(rule, side, wanted)
            for side, wanted in asked.items()
            if wanted is not None
        ]
        could = min(one.could for one in found)
        names = min(one.names for one in found)
        return Judged(could, names if could else Names.NO)

    @property
    def path(self) -> str:
        """What was asked, as traffic goes: from one to the other."""
        if self.either_side is not None:
            return f"to or from {side_text(self.either_side)}"
        named = {"from": self.source, "to": self.destination}
        return " ".join(f"{word} {side_text(e)}" for word, e in named.items() if e)

    @property
    def roles(self) -> str:
        """What was asked, each with its side."""
        if self.either_side is not None:
            return f"{side_text(self.either_side)} on either side"
        named = {"source": self.source, "destination": self.destination}
        return " and ".join(
            f"{side_text(e)} as {word}" for word, e in named.items() if e
        )
