"""Opt-in review, execution and recovery with metered Orchestrator clients."""

from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager, closing
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import ClassVar, Final, Literal
from uuid import UUID

import httpx2
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    field_validator,
)

from pyvelo.client import VcoClient
from pyvelo.client.credentials import get_vco_credentials
from pyvelo.config.compiler.actions import Blocked, Limits
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.budget import Budget, Dispatch
from pyvelo.config.compiler.compose import Intent, compose
from pyvelo.config.compiler.coverage import Need, ReadScope
from pyvelo.config.compiler.envelopes import Capabilities, Reading, assigned, limitation
from pyvelo.config.compiler.execute import (
    Receipt,
    RefusalError,
    execute,
    fresh,
    review_scope,
)
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.journal import RecoveryEvidence, Resolution, RunId
from pyvelo.config.compiler.keys import External, Tenant
from pyvelo.config.compiler.ledger import CallWindow, Ledger
from pyvelo.config.compiler.observe import ClientReader, observe
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.compiler.publish.materialize import Prepared
from pyvelo.config.compiler.recover import resume
from pyvelo.config.compiler.registry import parse_part
from pyvelo.config.compiler.review import (
    EvidenceSet,
    ExclusiveWindow,
    Grant,
    PublicationPolicy,
    Review,
    plan_review,
)
from pyvelo.config.compiler.source import read_manifest, read_metadata, read_workspace
from pyvelo.config.compiler.storage import connect_calls
from pyvelo.config.compiler.transport import send_once
from pyvelo.core.identity import EdgeId, ProfileId, ProfileIdentity

_RUNTIME: Final = Path("/dev/shm")  # noqa: S108 (connect_calls checks the private subdirectory)


class GroupLimit(BaseModel):
    """An independently verified group capacity for one edge."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        frozen=True, strict=True, extra="forbid"
    )
    edge_id: PositiveInt
    logical_id: UUID
    limit: NonNegativeInt


class Settings(BaseModel):
    """Trusted installation evidence, separate from the authored configuration."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        frozen=True, strict=True, extra="forbid"
    )
    tenant: Tenant
    capabilities: Capabilities
    permissions: Literal["writer", "read"]
    policy: str = Field(pattern=r"\S")
    group_limits: tuple[GroupLimit, ...] = ()
    exclusive_window: ExclusiveWindow | None = None

    @field_validator("group_limits")
    @classmethod
    def distinct_edges(cls, limits: tuple[GroupLimit, ...]) -> tuple[GroupLimit, ...]:
        """Reject conflicting or repeated capacity records."""
        if len({item.edge_id for item in limits}) != len(limits) or len(
            {item.logical_id for item in limits}
        ) != len(limits):
            raise ValueError("Duplicate capacity record")
        return limits

    @classmethod
    def load(cls, path: Path) -> "Settings":
        """Load a bounded installation contract from a regular file."""
        return cls.model_validate_json(read_metadata(path), extra="forbid")

    def evidence(self, graph: Graph, *, read_only: bool = False) -> EvidenceSet:
        """Bind the verified capability and coordination contract to this graph."""
        return EvidenceSet.capture(
            graph,
            self.capabilities,
            Limits(),
            permissions="read" if read_only else self.permissions,
            policy=PublicationPolicy(self.policy, self.exclusive_window),
        )

    def with_limits(self, reading: Reading) -> Reading:
        """Attach only capacity evidence matching the observed edge identities."""
        scope = reading.scope
        if not reading.identities or (scope and not scope.profiles):
            return reading
        edges = reading.identities.edges
        selected = assigned(reading.inventory.rows("edges"), scope) if scope else None
        limits: list[tuple[External, int]] = []
        for item in self.group_limits:
            key = EdgeId(item.edge_id)
            if selected is not None and key not in selected:
                continue
            edge = edges.lookup_key(key)
            if edge.logical_id != item.logical_id:
                raise RefusalError("replaced")
            limits.append((External(self.tenant, edge), item.limit))
        return replace(reading, group_limits=tuple(limits))


def load_intent(
    directory: Path, *, expected: Mapping[PurePosixPath, str] | None = None
) -> Intent:
    """Bind the full local YAML revision to the intent used for review."""
    manifest = (
        read_workspace(directory)
        if expected is None
        else read_manifest(directory, expected)
    )
    return compose(tuple(parse_part(doc) for doc in manifest.documents), manifest)


def _new_transport() -> httpx2.AsyncBaseTransport:
    """Disable transport retries so each request has a single admission."""
    return httpx2.AsyncHTTPTransport(retries=0)


@asynccontextmanager
async def inspection_client(settings: Settings) -> AsyncGenerator[VcoClient]:
    """Open a metered reader without acquiring a configuration ledger."""
    host, token = get_vco_credentials(None)
    with closing(connect_calls(_RUNTIME)) as calls:
        budget = Budget(CallWindow(calls))
        transport = budget.wrap(settings.tenant.connection_key, _new_transport())
        with budget.dispatch(Dispatch("read")):
            async with VcoClient(
                host, token, read_only=True, max_retries=0, transport=transport
            ) as client:
                yield client


@dataclass(frozen=True, slots=True, repr=False)
class _ClientPort:
    budget: Budget
    reader: ClientReader
    writer: VcoClient
    settings: Settings
    recovery: RecoveryEvidence

    async def read(
        self, needs: tuple[Need, ...], *, scope: ReadScope | None = None
    ) -> Reading:
        reading = await observe(self.reader, needs, scope=scope)
        return self.settings.with_limits(reading)

    def contract(self, graph: Graph) -> EvidenceSet:
        return self.settings.evidence(graph)

    async def send(self, prepared: Prepared) -> Answer:
        if self.settings.permissions != "writer":
            raise RefusalError("review_required")
        return await send_once(self.writer, prepared, self.budget)


def _scope(intent: Intent, base: Baseline) -> ReadScope | None:
    """Plan from proven profile assignments and the complete group listing."""
    if not intent.target or base.obligations:
        return None
    keys = {
        *(item.key for item in intent.lifecycle),
        *(c.address.owner for c in intent.claims),
        *(a.key for a in intent.authorities),
        *(item.key for item in intent.target.inventory),
        *(b.entity.key for b in base.bindings),
    }
    profiles = {
        b.entity.key: ProfileId(b.external.resolver_identity.id)
        for b in base.bindings
        if isinstance(b.external.resolver_identity, ProfileIdentity)
    }
    if any(
        k.kind == "Edge" or (k.kind == "Profile" and k not in profiles) for k in keys
    ):
        return None
    if not profiles and any(k.kind != "AddressGroup" for k in keys):
        return None
    return ReadScope(frozenset(profiles.values()))


@dataclass(frozen=True, slots=True, repr=False)
class Session:
    """One workspace and tenant with a shared dispatch budget."""

    intent: Intent
    _port: _ClientPort

    async def _preview(
        self, base: Baseline, scope: ReadScope | None
    ) -> Review | Blocked:
        _, graph = await fresh(self._port, base.tenant, verification=False, scope=scope)
        return plan_review(self.intent, base, graph, self._port.contract(graph))

    async def plan(self) -> Review | Blocked:
        """Propose bindings and effects without modifying the tenant."""
        ledger = self._port.budget.ledger
        tenant = self._port.settings.tenant
        if ledger.pending(tenant):
            return Blocked(
                "need_observation", (), issues=(limitation("pending_effect"),)
            )
        base = ledger.snapshot(tenant)
        if scope := _scope(self.intent, base):
            preview = await self._preview(base, scope)
            if (
                isinstance(preview, Blocked)
                and preview.reason != "need_observation"
                and not preview.missing
            ):
                return preview
            if (
                isinstance(preview, Review)
                and (required := review_scope(preview))
                and required.profiles <= scope.profiles
            ):
                return preview
        return await self._preview(base, None)

    async def execute(self, plan: Review, grant: Grant) -> Receipt:
        """Publish only the approved effects for this exact workspace."""
        if (
            self.intent != plan.intent
            or plan.baseline.tenant != self._port.settings.tenant
        ):
            raise RefusalError("tenant_mismatch")
        if self._port.settings.permissions != "writer":
            raise RefusalError("review_required")
        return await execute(plan, grant, self._port.budget.ledger, self._port)

    async def resume(
        self, run: RunId, *, approval: Resolution | None = None
    ) -> Review | Blocked:
        """Reconcile persisted attempts and return a fresh review without sending."""
        if run.tenant != self._port.settings.tenant:
            raise RefusalError("tenant_mismatch")
        return await resume(
            run, self._port.budget.ledger, self._port, self.intent, approval=approval
        )


@asynccontextmanager
async def connect(
    intent: Intent,
    ledger: Ledger,
    settings: Settings,
    *,
    env_file: Path | None = None,
    recovery: RecoveryEvidence | None = None,
) -> AsyncGenerator[Session]:
    """Open two single-attempt clients under the same installation ledger."""
    target = intent.target
    connection = settings.tenant.connection_key
    if not target or target.key != ledger.workspace or target.connection != connection:
        raise RefusalError("tenant_mismatch")
    host, token = get_vco_credentials(env_file)
    with closing(connect_calls(_RUNTIME)) as calls:
        budget = Budget(CallWindow(calls), journal=ledger)

        def client(*, read_only: bool) -> VcoClient:
            return VcoClient(
                host,
                token,
                read_only=read_only,
                max_retries=0,
                transport=budget.wrap(connection, _new_transport()),
            )

        async with (
            client(read_only=True) as reader,
            client(read_only=settings.permissions != "writer") as writer,
        ):
            source = ClientReader(
                reader, settings.tenant, target.enterprise, settings.capabilities
            )
            yield Session(
                intent,
                _ClientPort(
                    budget, source, writer, settings, recovery or RecoveryEvidence()
                ),
            )
