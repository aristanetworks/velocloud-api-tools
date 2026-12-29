"""What a run observes and the context its steps run in."""

from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import replace
from typing import NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.manage.compliance import (
    Compliance,
    compliance,
    decisions,
    noncomplying,
    release_fill,
)
from pyvelo.manage.defaults import with_defaults
from pyvelo.manage.drift_report import guard_reason
from pyvelo.manage.execute_context import Context, PendingRename
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.guard import Guarded
from pyvelo.manage.identity import followed
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import observe
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import (
    Observation,
    Seen,
    holds_of,
    observed_flats,
    read_snapshot,
)
from pyvelo.manage.renames import rekeyed
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import State
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Step


def reader(  # noqa: PLR0913 (the observe's inputs and the run's renames)
    client: VcoClientProtocol,
    documents: Documents,
    store: Store,
    *,
    catalogue: GetApplicationsResult | None = None,
    release: str,
    renaming: Mapping[ResourceKey, PendingRename],
) -> Callable[[], Awaitable[Snapshot]]:
    """Observe the files' objects; follow renames, and *renaming*'s by the new key."""

    async def reread() -> Snapshot:
        lines = store.id_lines()
        ids = {key: number for key, number in lines.items() if number is not None}
        found = await observe(
            client,
            enterprise=documents.target.enterprise,
            names=documents.resource_names(
                key for key, number in lines.items() if number is None
            ),
            ids=ids,
            catalogue=catalogue,
            release=release,
        )
        moved = {pending.old: new for new, pending in renaming.items()}
        return followed(found, rekeyed(ids, moved))

    return reread


class Prepared(NamedTuple):
    """The context a run's steps run in, and what its plan lists as not complying."""

    context: Context
    compliance: Compliance | None


def context_of(  # noqa: PLR0913 (the parts of a run's context)
    *,
    client: VcoClientProtocol,
    reread: Callable[[], Awaitable[Snapshot]],
    snapshot: Snapshot,
    documents: Documents,
    state: State,
    planned: Plan,
    steps: Sequence[Step],
    version: Callable[[], str],
    renaming: dict[ResourceKey, PendingRename],
    released: Mapping[ResourceKey, frozenset[FieldPath]],
    observations: Seen | None = None,
    complete: bool = False,
) -> Prepared:
    """The context *steps* run in; it shares *renaming* with the run's reader."""
    seen = read_snapshot(snapshot) if observations is None else observations
    observed = observed_flats(seen)
    fill = release_fill(snapshot)
    lacking = noncomplying(snapshot, fill)
    holds = holds_of(seen)
    decided = decisions(
        snapshot,
        documents,
        state,
        steps,
        fill=fill,
        lacking=lacking,
        holds=holds,
        completing=complete,
    )
    context = Context(
        client=client,
        reread=reread,
        snapshot=snapshot,
        desired=dict(with_defaults(documents, observed).resources()),
        plan=planned,
        previous=dict(state.previous),
        stored=state.previous,
        version=version,
        holds=holds,
        scheduled=frozenset(s.resource for s in steps),
        decisions=decided,
        fill=fill,
        renaming=renaming,
        released=released,
    )
    return Prepared(
        context, compliance(snapshot.release, decided, lacking, holds, fill=fill)
    )


def narrowed(
    desired: Documents,
    observations: Seen,
    blocked: Sequence[Guarded],
    recorded: Collection[ResourceKey],
) -> tuple[Documents, dict[ResourceKey, Observation]]:
    """D and the observations with each *blocked* resource wholly held or left out."""
    seen = dict(observations)
    dropped: set[ResourceKey] = set()
    for guard in blocked:
        key, found = guard.key, seen.get(guard.key)
        if desired.get(key) is None:
            _ = seen.pop(key, None)
        elif found is not None:
            seen[key] = replace(found, held={(): guard_reason(guard)})
        elif key not in recorded:
            dropped.add(key)
    return desired.without(dropped), seen
