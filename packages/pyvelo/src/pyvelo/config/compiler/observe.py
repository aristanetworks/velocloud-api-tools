"""Read the full owner population, hydrate stored layers and recheck membership."""

from collections import defaultdict
from contextlib import aclosing
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Final
from uuid import uuid4

import httpx2

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.enums.enterprise import (
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
)
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.exceptions import VcoError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetConfiguration
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.client.schemas.enterprise import (
    GetEnterprise,
    GetEnterpriseEdgeList,
    GetEnterpriseNetworkSegments,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.client.schemas.system import GetVersionInfo
from pyvelo.config.compiler.coverage import Coverage, Need, Unit, covers
from pyvelo.config.compiler.envelopes import (
    Capabilities,
    Module,
    PageBatch,
    Reading,
    fingerprint,
    limitation,
    module_witness,
)
from pyvelo.config.compiler.issues import Issue
from pyvelo.config.compiler.keys import Tenant
from pyvelo.config.compiler.queries import (
    Reader,
    inventory_needs,
    module_need,
    operation_need,
)
from pyvelo.config.compiler.resolver_view import (
    Inventory,
    Listing,
    ResolverView,
    check_tenant,
    resolver_view,
)
from pyvelo.config.snapshot import EDGE_MODULES, OBJECT_GROUP_TYPES, PROFILE_MODULES
from pyvelo.core.identity import EdgeId, ProfileId, ResolutionError, SegmentObjectId
from pyvelo.core.json import Json, dig, is_dict, is_list, whole
from pyvelo.resolvers._listing import entries

type _Row = dict[str, Json]
_FAILED: Final = (VcoError, httpx2.HTTPError, ValueError, TypeError, TimeoutError)


@dataclass(slots=True)
class ReadBudget:
    """Finite page allowance shared across the entire closure and its retries."""

    remaining: int = 10000

    def admit(self) -> None:
        """Stop before issuing a request beyond the allowance."""
        if self.remaining <= 0:
            raise ValueError("Read allowance exhausted")
        self.remaining -= 1


@dataclass(slots=True)
class ClientReader:
    """Read-only branch operations with explicitly supplied visibility evidence."""

    client: VcoClientProtocol
    tenant: Tenant
    enterprise: str = field(repr=False)
    capabilities: Capabilities
    budget: ReadBudget = field(default_factory=ReadBudget)
    _verified: bool = field(default=False, init=False)

    async def establish(self, tenant: Tenant) -> Capabilities:
        """Verify the selected tenant before querying its release."""
        self._verified = False
        if self.tenant != tenant or not self.client.read_only:
            raise ValueError("Expected a read-only client for the selected tenant")
        self.budget.admit()
        own = await self.client.get_enterprise(GetEnterprise())
        if (
            own.id_ != tenant.enterprise_id
            or own.logical_id != tenant.logical_id
            or own.name != self.enterprise
        ):
            raise ValueError("Wrong tenant")
        self.budget.admit()
        version = await self.client.get_version_info(GetVersionInfo())
        if (
            not self.capabilities.release
            or version.version != self.capabilities.release
        ):
            raise ValueError("Unsupported release")
        self._verified = True
        return self.capabilities

    async def _rows(self, need: Need) -> list[_Row]:
        enterprise = self.tenant.enterprise_id
        match need.population, need.parent:
            case "profiles", None:
                return await self.client.get_enterprise_configuration_rows(
                    GetEnterpriseConfigurations(enterprise_id=enterprise)
                )
            case "segments", None:
                return await self.client.get_enterprise_network_segment_rows(
                    GetEnterpriseNetworkSegments(enterprise_id=enterprise)
                )
            case "address_groups" | "service_groups", None:
                kind = OBJECT_GROUP_TYPES[
                    "AddressGroup"
                    if need.population == "address_groups"
                    else "ServiceGroup"
                ]
                return await self.client.get_object_group_rows(
                    GetObjectGroups(enterprise_id=enterprise, type_=kind)
                )
            case "services", EnterpriseServiceType() as service:
                return await self.client.get_enterprise_service_rows(
                    GetEnterpriseServices(
                        enterprise_id=enterprise,
                        type_=service,
                        with_=[
                            EnterpriseServicesParamsWith.CONFIGURATION,
                            EnterpriseServicesParamsWith.EDGE_QOS_USAGE,
                        ],
                    )
                )
            case "modules", ProfileId(value=number):
                return await self.client.get_configuration_rows(
                    GetConfiguration(
                        id_=number,
                        enterprise_id=enterprise,
                        with_=[GetConfigurationWith.MODULES],
                    )
                )
            case "stacks", EdgeId(value=number):
                return await self.client.get_edge_configuration_stack_rows(
                    GetEdgeConfigurationStack(edge_id=number, enterprise_id=enterprise)
                )
            case _:
                raise ValueError("Unsupported read")

    async def fetch(self, need: Need) -> PageBatch:
        """Exhaust edge pages and retain limitations even on a later page failure."""
        if not self._verified or need.tenant != self.tenant:
            raise ValueError("Unverified tenant")
        need = operation_need(need)
        start = datetime.now(UTC)
        rows: list[_Row] = []
        sizes: list[int] = []
        issues: tuple[Issue, ...] = ()
        try:
            self.budget.admit()
            if need.population == "edges":
                pages = self.client.get_enterprise_edge_list_rows(
                    GetEnterpriseEdgeList(
                        enterprise_id=need.tenant.enterprise_id,
                        with_=[GetEnterpriseEdgeListWith.CONFIGURATION],
                    )
                )
                async with aclosing(pages.pages()) as stream:
                    async for page in stream:
                        rows.extend(page)
                        sizes.append(len(page))
                        if pages.has_more:
                            self.budget.admit()
                exhausted = not (pages.truncated or pages.has_more or pages.missing)
            else:
                rows = await self._rows(need)
                sizes.append(len(rows))
                exhausted = True
        except _FAILED:
            exhausted = False
            issues = (limitation("read_failed"),)
        coverage = Coverage(
            need,
            start,
            datetime.now(UTC),
            fingerprint(*rows),
            "full" if need.population in self.capabilities.visible else "unknown",
            exhausted=exhausted,
            failed=bool(issues),
        )
        return PageBatch(tuple(rows), coverage, issues, tuple(sizes))


def _objects(value: Json) -> tuple[_Row, ...]:
    if is_list(value):
        rows = tuple(row for row in value if is_dict(row))
        if len(rows) == len(value):
            return rows
    raise ValueError("Missing expansion")


def _id(row: _Row, key: str = "id") -> int:
    number = whole(row.get(key))
    if number is None or number <= 0:
        raise ValueError("Invalid native ID")
    return number


def _refs_known(row: _Row, capabilities: Capabilities) -> bool:
    if "refs" not in row:
        return capabilities.omitted_refs_empty
    return is_dict(row["refs"]) or (
        row["refs"] is None
        and row.get("name") == "firewall"
        and capabilities.null_firewall_refs_empty
    )


def _modules(
    rows: tuple[_Row, ...],
    owner: ProfileId | EdgeId,
    configuration: int,
    batch: PageBatch,
    capabilities: Capabilities,
) -> list[Module]:
    tenant = batch.coverage.need.tenant
    names: set[str] = set()
    result: list[Module] = []
    for row in rows:
        check_tenant(tenant, row)
        name = row.get("name")
        if (
            not isinstance(name, str)
            or name in names
            or _id(row, "configurationId") != configuration
        ):
            raise ValueError("Invalid module owner")
        names.add(name)
        if name in PROFILE_MODULES and (
            not is_dict(row.get("data")) or not _refs_known(row, capabilities)
        ):
            raise ValueError("Incomplete module")
        result.append(
            Module(owner, Unit(tenant, configuration, _id(row)), row, batch.coverage)
        )
    required = (
        EDGE_MODULES
        if isinstance(owner, EdgeId) and capabilities.optional_edge_qos
        else PROFILE_MODULES
    )
    if not required <= names:
        raise ValueError("Required module absent")
    return result


def _membership(batch: PageBatch) -> str:
    if batch.coverage.need.population in ("modules", "stacks"):
        return fingerprint(
            *(
                {k: r[k] for k in ("id", "logicalId", "configurationId") if k in r}
                for r in batch.rows
            )
        )
    if batch.coverage.need.population != "edges":
        return fingerprint(*batch.rows)
    keys = (
        "id",
        "logicalId",
        "enterpriseId",
        "enterpriseLogicalId",
        "name",
        "configuration",
        "modelNumber",
        "deviceFamily",
    )
    return fingerprint(*({k: row[k] for k in keys if k in row} for row in batch.rows))


@dataclass(frozen=True, slots=True)
class _ProfileWitness:
    logical_id: str | None
    content: str


class _MovedError(ValueError):
    pass


def _stack(
    batch: PageBatch,
    edge: EdgeId,
    record: _Row,
    profiles: dict[ProfileId, _ProfileWitness],
    capabilities: Capabilities,
) -> list[Module]:
    own, parent = batch.rows
    for row in batch.rows:
        check_tenant(batch.coverage.need.tenant, row)
    expected = whole(dig(record, "configuration", "enterprise", "id"))
    profile = ProfileId(_id(parent))
    if not expected or expected != profile.value or profile not in profiles:
        raise _MovedError
    witness = profiles[profile]
    if witness.logical_id is not None and parent.get("logicalId") != witness.logical_id:
        raise _MovedError
    if fingerprint(*_objects(parent.get("modules"))) != witness.content:
        raise _MovedError
    return _modules(_objects(own.get("modules")), edge, _id(own), batch, capabilities)


def _validate_services(
    batch: PageBatch, modules: list[Module], view: ResolverView
) -> None:
    need = batch.coverage.need
    units = {m.unit for m in modules if m.row.get("name") in ("deviceSettings", "QOS")}
    qos = {
        (m.unit.configuration_id, m.owner)
        for m in modules
        if m.row.get("name") == "QOS"
    }
    for row in batch.rows:
        check_tenant(need.tenant, row)
        number = _id(row)
        if row.get("type") != need.parent:
            raise ValueError("Invalid service")
        if need.parent == EnterpriseServiceType.EDGE_HUB:
            for usage in _objects(row.get("edgeQOSUsage")):
                _ = view.segments.lookup_key(
                    SegmentObjectId(_id(usage, "segmentObjectId"))
                )
                if (
                    _id(usage, "profileId"),
                    EdgeId(_id(usage, "edgeId")),
                ) not in qos or _id(usage, "enterpriseObjectId") != number:
                    raise ValueError("Invalid edge usage")
        for usage in _objects(row.get("configuration")):
            _ = view.segments.lookup_key(SegmentObjectId(_id(usage, "segmentObjectId")))
            unit = Unit(need.tenant, _id(usage), _id(usage, "moduleId"))
            if unit not in units or _id(usage, "enterpriseObjectId") != number:
                raise ValueError("Unidentified service user")


@dataclass(slots=True)
class _Round:
    reader: Reader
    capabilities: Capabilities
    batches: list[PageBatch] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    modules: list[Module] = field(default_factory=list)

    async def fetch(self, need: Need) -> PageBatch:
        batch = await self.reader.fetch(need)
        self.batches.append(batch)
        self.issues.extend(batch.issues)
        if not batch.issues and not covers(batch.coverage, need):
            self.issues.append(limitation("incomplete_coverage"))
        return batch

    def certificates(self) -> tuple[Coverage, ...]:
        units: dict[Need, set[Unit]] = defaultdict(set)
        for module in self.modules:
            units[module.coverage.need].add(module.unit)
        return tuple(
            replace(
                b.coverage,
                revision=_membership(b)
                if b.coverage.need.population in ("edges", "modules", "stacks")
                else b.coverage.revision,
                invalidators=b.coverage.invalidators | units[b.coverage.need],
            )
            for b in self.batches
        )

    async def recheck(
        self, needs: tuple[Need, ...], listings: tuple[PageBatch, ...]
    ) -> None:
        for need, first in zip(needs, listings, strict=True):
            last = await self.fetch(need)
            if not last.issues and _membership(first) != _membership(last):
                raise _MovedError

    async def hydrate(self, inventory: Inventory) -> None:
        profiles: dict[ProfileId, _ProfileWitness] = {}
        tenant = inventory.tenant
        for row in inventory.rows("profiles"):
            profile = ProfileId(_id(row))
            batch = await self.fetch(module_need(tenant, profile))
            if not batch.issues:
                self.modules.extend(
                    _modules(
                        batch.rows, profile, profile.value, batch, self.capabilities
                    )
                )
                logical = row.get("logicalId")
                profiles[profile] = _ProfileWitness(
                    logical if isinstance(logical, str) else None,
                    fingerprint(*batch.rows),
                )
        configs = {p.value for p in profiles}
        for row in inventory.rows("edges"):
            edge = EdgeId(_id(row))
            batch = await self.fetch(module_need(tenant, edge))
            if batch.issues:
                continue
            local = _stack(batch, edge, row, profiles, self.capabilities)
            config = local[0].unit.configuration_id
            if config in configs:
                raise ValueError("Duplicate configuration")
            configs.add(config)
            self.modules.extend(local)
        if len({m.unit for m in self.modules}) != len(self.modules):
            raise ValueError("Duplicate module")


async def _read(reader: Reader, needs: tuple[Need, ...], attempt: int) -> Reading:
    tenant = needs[0].tenant
    capabilities = await reader.establish(tenant)
    current = _Round(reader, capabilities)
    required = inventory_needs(tenant)
    requested = {n.membership for n in needs}
    queue = tuple(n for n in required if n in required[:2] or n.membership in requested)
    listings = tuple([await current.fetch(n) for n in queue])
    inventory = Inventory(tenant, tuple(Listing(b.coverage, b.rows) for b in listings))
    view = None
    try:
        view = resolver_view(tenant, inventory, reader.client)
        if any(edge.device_family is None for edge in view.edges.identities()):
            current.issues.append(limitation("incomplete_coverage"))
        for entry in entries(inventory.rows("services")):
            _ = entry.logical_id()
        for row in (
            *inventory.rows("address_groups"),
            *inventory.rows("service_groups"),
        ):
            _ = _objects(row.get("data"))
        await current.hydrate(inventory)
        for batch in listings:
            if batch.coverage.need.population == "services":
                _validate_services(batch, current.modules, view)
        await current.recheck(queue, listings)
    except _MovedError:
        current.issues.insert(0, limitation("unstable_population"))
    except (ValueError, TypeError, ResolutionError):
        current.issues.append(limitation("invalid_observation"))
    witnesses = tuple(module_witness(m) for m in current.modules)
    coverage = current.certificates()
    if not current.issues and not all(
        any(covers(c, need) for c in coverage) for need in needs
    ):
        current.issues.append(limitation("incomplete_coverage"))
    if current.issues:
        coverage = ()
    return Reading(
        uuid4().int,
        capabilities,
        inventory,
        tuple(current.batches),
        tuple(current.modules),
        coverage,
        witnesses,
        tuple(current.issues),
        attempt,
        view,
    )


async def observe(
    reader: Reader, needs: tuple[Need, ...], *, attempts: int = 2
) -> Reading:
    """Discard an unstable interval and retry the whole closure at most once."""
    if not needs or attempts not in (1, 2):
        raise ValueError("Expected a nonempty query and one or two attempts")
    tenant = needs[0].tenant
    if any(n.tenant != tenant for n in needs):
        raise ValueError("Mixed tenant query")
    queue = tuple(dict.fromkeys(needs))
    reading = await _read(reader, queue, 1)
    if (
        attempts > 1
        and reading.issues
        and reading.issues[0].code == "unstable_population"
    ):
        return await _read(reader, queue, 2)
    return reading
