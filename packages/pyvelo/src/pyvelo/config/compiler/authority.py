"""Expand pinned resource authority and exact order without filling child fields."""

from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import replace
from itertools import pairwise

from pyvelo.config.compiler.claims import Claim, Equals, ExactMembers, Precedes
from pyvelo.config.compiler.compose import Intent, Scope, merge_claims, origins
from pyvelo.config.compiler.features.inputs import complete_contract
from pyvelo.config.compiler.issues import Issue
from pyvelo.config.compiler.keys import Address, Facet, Field, Key, Member


def _ordering(claim: Claim) -> Iterator[Claim]:
    if isinstance(claim.predicate, ExactMembers):
        for left, right in pairwise(claim.predicate.members):
            if isinstance(left, Member) and isinstance(right, Member):
                yield Claim(
                    replace(claim.address, facet=Facet.ORDER),
                    Precedes(left, right),
                    claim.origins,
                )


def _complete(
    scope: Scope, claims: Sequence[Claim], revision: int
) -> list[Claim] | Issue:
    contract = complete_contract(scope.key.kind, revision)
    if contract is None:
        return Issue("incomplete_authority", (), (), scope.origins)
    slots: dict[Address, list[Claim]] = defaultdict(list)
    for claim in claims:
        slots[claim.address].append(claim)

    pending: list[Claim] = []
    missing: list[Address] = []
    for name in contract.required:
        address = Address(scope.key, (Field(name),), Facet.VALUE)
        if not any(isinstance(c.predicate, Equals) for c in slots[address]):
            missing.append(address)

    has_entries = False
    for name in contract.empty_sets:
        address = Address(scope.key, (Field(name),), Facet.MEMBER)
        exact = [
            c.predicate for c in slots[address] if isinstance(c.predicate, ExactMembers)
        ]
        if exact:
            has_entries |= bool(exact[0].members)
        elif slots[address]:
            missing.append(address)
        else:
            pending.append(Claim(address, ExactMembers(()), scope.origins))

    if missing or (contract.require_entries and not has_entries):
        locations = origins((*scope.origins, *(o for c in claims for o in c.origins)))
        return Issue("incomplete_authority", tuple(missing), (), locations)
    return pending


def expand_authority(intent: Intent, schema_revision: int) -> Intent:
    """Add only the defaults and order constraints authorized by this revision."""
    if any(issue.blocking for issue in intent.issues):
        return intent
    claims: dict[Key, list[Claim]] = defaultdict(list)
    additional: list[Claim] = []
    for claim in intent.claims:
        claims[claim.address.owner].append(claim)
        additional.extend(_ordering(claim))
    issues = list(intent.issues)
    for scope in intent.authorities:
        if scope.authority == "complete":
            result = _complete(scope, claims[scope.key], schema_revision)
            if isinstance(result, Issue):
                issues.append(result)
            else:
                additional.extend(result)
    return replace(
        intent, claims=merge_claims((*intent.claims, *additional)), issues=tuple(issues)
    )
