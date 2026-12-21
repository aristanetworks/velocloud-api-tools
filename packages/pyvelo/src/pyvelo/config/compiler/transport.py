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
from pyvelo.config.compiler.budget import Budget
from pyvelo.config.compiler.coverage import Need, Unit
from pyvelo.config.compiler.envelopes import Reading, association_ids, fingerprint
from pyvelo.config.compiler.graph import Graph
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

    async def read(self, needs: tuple[Need, ...]) -> Reading:
        """Collect a new, independently decoded closure."""
        ...

    def contract(self, graph: Graph) -> EvidenceSet:
        """Capture current permissions, limits and release evidence."""
        ...

    async def send(self, prepared: Prepared) -> Answer:
        """Dispatch one request through the guarded transport."""
        ...


async def send_once(client: VcoClient, prepared: Prepared) -> Answer:
    """Translate typed client results without retaining a wire body or an error."""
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
    except ConfigConflictError:
        return Answer("conflict")
    except (VcoOperationError, VcoRateLimitError):
        return Answer("refused")
    except (VcoError, httpx2.HTTPError, TimeoutError):
        return Answer("lost")


def image_digest(image: GroupImage | Postimage, *, churn: bool = False) -> str:
    """Fingerprint an exact proposed group or complete module without retaining it."""
    if isinstance(image, GroupImage):
        return fingerprint({"name": image.name, "data": image.data})
    return digest_of(
        (fingerprint(image.data), association_ids(image.refs, churn=churn))
    )


def protected_digest(
    reading: Reading, unit: Unit | None, group: AddressGroupId | None
) -> str:
    """Exclude only the approved write from the surrounding observation."""
    return digest_of(
        (
            tuple(w for w in reading.witnesses if w.unit != unit),
            frozenset(w for w in reading.group_witnesses if w.key != group),
            tuple(
                (c.need, c.revision)
                for c in reading.coverage
                if c.need.population not in ("modules", "stacks", "address_groups")
            ),
            frozenset(reading.group_limits),
        )
    )
