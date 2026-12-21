"""Typed execution boundary for an injected, metered client."""

from typing import Protocol

import httpx2

from pyvelo.client import VcoClient
from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoError,
    VcoOperationError,
    VcoRateLimitError,
)
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.compiler.budget import Budget, BudgetError, InvalidTransportError
from pyvelo.config.compiler.coverage import Need, ReadScope, Unit
from pyvelo.config.compiler.envelopes import (
    Capabilities,
    Reading,
    association_ids,
    entry_witnesses,
    fingerprint,
)
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.journal import RecoveryEvidence
from pyvelo.config.compiler.observe import membership
from pyvelo.config.compiler.publish.contract import Answer, GroupImage, Postimage
from pyvelo.config.compiler.publish.materialize import Prepared
from pyvelo.config.compiler.review import EvidenceSet, digest_of
from pyvelo.core.identity import AddressGroupId


class ExecutionPort(Protocol):
    """A trusted read source and a single-attempt mutation transport."""

    @property
    def budget(self) -> Budget:
        """The same dispatch owner for every client on this connection."""
        ...

    async def read(
        self, needs: tuple[Need, ...], *, scope: ReadScope | None = None
    ) -> Reading:
        """Collect a new, independently decoded closure."""
        ...

    def contract(self, graph: Graph) -> EvidenceSet:
        """Capture current permissions, limits and release evidence."""
        ...

    @property
    def recovery(self) -> RecoveryEvidence:
        """Authenticated decisions and processing evidence supplied by the caller."""
        ...

    async def send(self, prepared: Prepared) -> Answer:
        """Dispatch one request through the guarded transport."""
        ...


async def send_once(client: VcoClient, prepared: Prepared, budget: Budget) -> Answer:
    """Translate typed client results without retaining a wire body or an error."""
    if not budget.owns(
        client.single_attempt_transport, prepared.expected.before.tenant.connection_key
    ):
        raise InvalidTransportError(
            "Missing single-attempt transport for the approved connection"
        )
    request = prepared.request
    try:
        if isinstance(request, InsertObjectGroup):
            created = await client.insert_object_group(request)
            return Answer("confirmed", created_id=created.id_)
        if isinstance(request, UpdateObjectGroup):
            updated = await client.update_object_group(request)
            return (
                Answer("refused")
                if updated.error
                else Answer("confirmed", updated.rows)
            )
        return Answer.module(await client.update_configuration_module(request))
    except BudgetError:
        raise
    except ConfigConflictError:
        return Answer("conflict")
    except (VcoOperationError, VcoRateLimitError):
        return Answer("refused")
    except (VcoError, httpx2.HTTPError, TimeoutError):
        return Answer("lost")


def image_digest(image: GroupImage | Postimage, contracts: Capabilities) -> str:
    """Fingerprint an exact proposed group or complete module without retaining it."""
    if isinstance(image, GroupImage):
        entries = entry_witnesses(image.data)
        if entries is None:
            raise ValueError("Missing membership evidence")
        return digest_of(
            (
                image.name,
                tuple(
                    e.digest(network="network" in contracts.transforms) for e in entries
                ),
            )
        )
    return digest_of(
        (
            fingerprint(image.data),
            association_ids(image.refs, churn="ref_id" in contracts.transforms),
        )
    )


def preimage(graph: Graph, reading: Reading) -> str:
    """Include preservation evidence for fields outside the semantic graph."""
    return digest_of((graph, protected_digest(reading, None, None)))


def protected_digest(
    reading: Reading,
    unit: Unit | None,
    group: AddressGroupId | None,
    *,
    created: bool = False,
) -> str:
    """Exclude only the approved write from the surrounding observation."""
    return digest_of(
        (
            frozenset((m.owner, m.unit, m.row.get("name")) for m in reading.modules)
            if unit
            else frozenset(reading.witnesses),
            frozenset(w for w in reading.group_witnesses if w.key != group),
            tuple(
                w.protected
                for w in reading.group_witnesses
                if w.key == group and not created
            ),
            frozenset(
                (batch.coverage.need, membership(batch, reading.scope))
                for batch in reading.envelopes
                if batch.coverage.need.population
                not in ("modules", "stacks", "address_groups")
                and (reading.scope is None or reading.scope.needs(batch.coverage.need))
            ),
            frozenset(reading.group_limits),
        )
    )
