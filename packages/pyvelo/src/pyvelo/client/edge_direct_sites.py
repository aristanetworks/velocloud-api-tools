"""Verify the site rows written with edge device settings."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Literal

from pyvelo.client.models.configuration.device_settings.segment import (
    EdgeDirectSiteData,
)
from pyvelo.engine.diff import Edit, diff, differs
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json, whole
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, root_place
from pyvelo.engine.schema import schema_of
from pyvelo.engine.secrets import SecretRun, confirmed_held, masked, reference_keys
from pyvelo.engine.segments import segment_id

type GroupKey = tuple[int, str]
type _Operation = Literal["add", "update", "delete", "retain"]

_SCOPE = Scope("edge", "deviceSettings")
_DATA = schema_of(EdgeDirectSiteData)
_ROOT = root_place(_DATA)
_SEGMENTS = FieldStep("segments")
_SECTION = FieldStep("edgeDirect")
_PROVIDERS = FieldStep("providers")
_SITES = FieldStep("sites")
_SITE_LIST_DEPTH = 6


def _rows(value: Json) -> Iterator[tuple[int, dict[str, Json]]]:
    if is_list(value):
        for index, row in enumerate(value):
            if is_dict(row):
                yield index, row


@dataclass(frozen=True, repr=False)
class _Provider:
    path: Path
    row: dict[str, Json]

    @property
    def sites(self) -> list[dict[str, Json]]:
        return [site for _, site in _rows(self.row.get(_SITES.wire))]


def _providers(value: Json) -> dict[GroupKey, _Provider]:
    found: dict[GroupKey, _Provider] = {}
    segments = value.get(_SEGMENTS.wire) if is_dict(value) else None
    for index, segment in _rows(segments):
        direct, number = segment.get(_SECTION.wire), whole(segment_id(segment))
        if not is_dict(direct) or number is None:
            continue
        for _, provider in _rows(direct.get(_PROVIDERS.wire)):
            logical_id = provider.get("logicalId")
            if isinstance(logical_id, str):
                path = Path(
                    (
                        _SEGMENTS,
                        AtStep(index),
                        _SECTION,
                        _PROVIDERS,
                        ItemStep(logical_id),
                        _SITES,
                    )
                )
                found[number, logical_id] = _Provider(path, provider)
    return found


def _sites(provider: _Provider | None) -> list[dict[str, Json]]:
    return [] if provider is None else provider.sites


def _overlay_sites(data: Json, submitted: dict[GroupKey, _Provider]) -> Json:
    if not _providers(data):
        return data
    out = copy_json(data)
    for key, provider in _providers(out).items():
        expected = submitted.get(key)
        if expected is not None and _SITES.wire in expected.row:
            provider.row[_SITES.wire] = copy_json(expected.row[_SITES.wire])
        else:
            _ = provider.row.pop(_SITES.wire, None)
    return out


def module_without_sites(data: Json) -> Json:
    """Leave site secrets to the resolved stack check."""
    return _overlay_sites(data, {})


def _keyed(sites: Sequence[dict[str, Json]]) -> dict[str, Json]:
    return {
        logical_id: row.get("data")
        for row in sites
        if isinstance(logical_id := row.get("logicalId"), str)
    }


def _same(a: Json, b: Json) -> bool:
    return not differs(_ROOT, a, b, _SCOPE)


def _added(sites: Sequence[dict[str, Json]]) -> Iterator[tuple[int, Json]]:
    for index, site in enumerate(sites):
        if not isinstance(site.get("logicalId"), str):
            yield index, site.get("data")


def _changed(old: Sequence[dict[str, Json]], new: Sequence[dict[str, Json]]) -> bool:
    a, b = _keyed(old), _keyed(new)
    return (
        a.keys() != b.keys()
        or any(not _same(a[key], b[key]) for key in a)
        or list(_added(old)) != list(_added(new))
    )


@dataclass(frozen=True)
class AssignedSite:
    """An ID returned for a submitted site in this save."""

    provider: GroupKey
    logical_id: str
    submitted: Json = field(repr=False)


def carry_site_ids(
    data: Json, assigned: Sequence[AssignedSite]
) -> tuple[Json, tuple[Path, ...]]:
    """Carry confirmed IDs forward and identify ambiguous keyless rows."""
    if not assigned:
        return data, ()
    out = copy_json(data)
    ambiguous: list[Path] = []
    for key, provider in _providers(out).items():
        sites = provider.sites
        known = _keyed(sites)
        available = [
            site
            for site in assigned
            if site.provider == key and site.logical_id not in known
        ]
        unmatched: list[Path] = []
        for index, submitted in _added(sites):
            paired = next(
                (
                    i
                    for i, site in enumerate(available)
                    if same_json(site.submitted, submitted)
                ),
                None,
            )
            if paired is not None:
                sites[index]["logicalId"] = available.pop(paired).logical_id
            else:
                unmatched.append(provider.path.child(AtStep(index)))
        if available:
            ambiguous.extend(unmatched)
    return out, tuple(ambiguous)


def retained_assignments(
    data: Json, assigned: Sequence[AssignedSite]
) -> tuple[AssignedSite, ...]:
    """Retire confirmed IDs once a subsequent verified write removes their rows."""
    if not assigned:
        return ()
    present = {
        (key, logical_id)
        for key, provider in _providers(data).items()
        for logical_id in _keyed(provider.sites)
    }
    return tuple(
        site for site in assigned if (site.provider, site.logical_id) in present
    )


def is_site_edit(edit: Edit) -> bool:
    """Whether an edit concerns only the independently stored site rows."""
    steps = edit.path.steps
    return len(steps) >= _SITE_LIST_DEPTH and (
        steps[0],
        steps[2],
        steps[3],
        steps[5],
    ) == (
        _SEGMENTS,
        _SECTION,
        _PROVIDERS,
        _SITES,
    )


def verification_unavailable(unit: Path, reason: str) -> Finding:
    """Report that a sent write could not be checked against its site rows."""
    return Finding(
        unit,
        Path((_SEGMENTS,)),
        "edge_direct_site_verification_unavailable",
        "warning",
        {"reason": reason},
    )


def _finding(
    unit: Path, path: Path, operation: _Operation, reason: str | None
) -> Finding:
    if reason is None:
        return Finding(
            unit,
            path,
            "edge_direct_site_unapplied",
            "warning",
            {"operation": operation},
        )
    return Finding(
        unit,
        path,
        "edge_direct_site_verification_unavailable",
        "warning",
        {"operation": operation, "reason": reason},
    )


def _fields(data: Json, keys: set[str]) -> Json:
    return (
        {key: value for key, value in data.items() if key in keys}
        if is_dict(data)
        else data
    )


async def _matches(
    wanted: Json, returned: Json, secrets: SecretRun | None
) -> bool | None:
    if secrets is not None:
        if not _same(masked(_DATA, wanted, _SCOPE), masked(_DATA, returned, _SCOPE)):
            return False
        returned = await confirmed_held(_DATA, returned, wanted, _SCOPE, secrets)
    if _same(wanted, returned):
        return True
    return None if reference_keys(wanted) else False


async def _applied(
    wanted: Json, before: Json, returned: Json, secrets: SecretRun | None
) -> bool | None:
    edits = diff(_DATA, before, wanted, _SCOPE)
    if not edits:
        return True
    if any(not edit.path.steps for edit in edits):
        return await _matches(wanted, returned, secrets)
    keys = {
        step.wire for edit in edits if isinstance(step := edit.path.steps[0], FieldStep)
    }
    return await _matches(_fields(wanted, keys), _fields(returned, keys), secrets)


def _observed(provider: _Provider | None) -> tuple[dict[str, Json], str | None]:
    if provider is None:
        return {}, "provider_not_visible"
    rows = provider.row.get(_SITES.wire)
    if not is_list(rows):
        return {}, "site_list_not_returned"
    keyed = _keyed(provider.sites)
    if len(keyed) != len(rows) or any(not is_dict(data) for data in keyed.values()):
        return {}, "malformed_site_list"
    return keyed, None


@dataclass(frozen=True, repr=False)
class SiteWrite:
    """The known site rows and those submitted in a module write."""

    old: dict[GroupKey, _Provider]
    new: dict[GroupKey, _Provider]

    @classmethod
    def of(cls, before: Json, wanted: Json) -> "SiteWrite":
        """Read site rows from the two module payloads."""
        return cls(_providers(before), _providers(wanted))

    def changes_sites(self) -> bool:
        """Whether the submission changes site membership or data."""
        return any(
            _changed(_sites(self.old.get(key)), _sites(self.new.get(key)))
            for key in self.old.keys() | self.new.keys()
        )

    def module_answer(self, data: Json) -> Json:
        """Use the submitted sites when checking the ordinary module answer."""
        return _overlay_sites(data, self.new)

    async def verify(
        self, unit: Path, stored: Json, secrets: SecretRun | None
    ) -> tuple[tuple[Finding, ...], tuple[AssignedSite, ...]]:
        """Report unconfirmed site changes and collect IDs for confirmed adds."""
        held = _providers(stored)
        findings: list[Finding] = []
        assigned: list[AssignedSite] = []
        for key, provider in sorted((self.old | self.new).items()):
            old, new = _sites(self.old.get(key)), _sites(self.new.get(key))
            if not _changed(old, new):
                continue
            before, wanted = _keyed(old), _keyed(new)
            observed, unavailable = _observed(held.get(key))
            findings.extend(
                _finding(
                    unit,
                    provider.path.child(ItemStep(logical_id)),
                    "delete",
                    unavailable,
                )
                for logical_id in sorted(before.keys() - wanted.keys())
                if unavailable is not None or logical_id in observed
            )
            for logical_id, data in wanted.items():
                previous = before.get(logical_id)
                operation: _Operation = "retain" if _same(previous, data) else "update"
                matched = logical_id in observed and await _applied(
                    data, previous, observed[logical_id], secrets
                )
                if matched is not True:
                    findings.append(
                        _finding(
                            unit,
                            provider.path.child(ItemStep(logical_id)),
                            operation,
                            "secret_unconfirmed" if matched is None else unavailable,
                        )
                    )
            candidates = {
                k: data
                for k, data in observed.items()
                if k not in before and k not in wanted
            }
            for index, data in _added(new):
                logical_id, uncertain = await _new_id(candidates, data, secrets)
                if logical_id is None:
                    findings.append(
                        _finding(
                            unit,
                            provider.path.child(AtStep(index)),
                            "add",
                            "secret_unconfirmed" if uncertain else unavailable,
                        )
                    )
                else:
                    assigned.append(AssignedSite(key, logical_id, data))
        return tuple(findings), tuple(assigned)


async def _new_id(
    candidates: dict[str, Json], wanted: Json, secrets: SecretRun | None
) -> tuple[str | None, bool]:
    uncertain = False
    for logical_id, body in candidates.items():
        submitted = _fields(body, set(wanted)) if is_dict(wanted) else body
        matched = await _matches(wanted, submitted, secrets)
        if matched is True:
            del candidates[logical_id]
            return logical_id, False
        uncertain |= matched is None
    return None, uncertain
