"""Serialize tenant ownership and bind custody to one verified generation."""

import sqlite3
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from time import time
from types import TracebackType
from typing import Self
from uuid import UUID

from pyvelo.config.compiler.baseline import Baseline, Binding, Previous
from pyvelo.config.compiler.compare import claim_unit, covers_slot, satisfies
from pyvelo.config.compiler.keys import Entity, External, Slot, Tenant
from pyvelo.config.compiler.read_registry import inventory_reader
from pyvelo.config.compiler.storage import connect, decode, encode, transaction
from pyvelo.config.compiler.values import Known, Value
from pyvelo.core.identity import SegmentIdentity


def _local(value: Value, tenant: Tenant) -> bool:
    if isinstance(value, (External, Entity)):
        return value.tenant == tenant
    if isinstance(value, (tuple, frozenset)):
        return all(_local(x, tenant) for x in value)
    return True


class Busy(Exception):  # noqa: N818 (a lease contention outcome)
    """A lease, authority boundary or generation prevents this transition."""


@dataclass(frozen=True, slots=True)
class Lease:
    """A fencing token at one tenant revision."""

    tenant: Tenant
    workspace: str
    owner: str
    token: int
    revision: int


@dataclass(slots=True)
class Ledger:
    """One synchronous owner of a connection to the installation ledger."""

    _db: sqlite3.Connection
    workspace: str
    clock: Callable[[], float]

    def __enter__(self) -> Self:
        """Keep the connection open for the caller's operations."""
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        """Release local resources without clearing an unexpired lease."""
        self.close()

    def close(self) -> None:
        """Disconnect from the shared store."""
        self._db.close()

    def snapshot(self, tenant: Tenant) -> Baseline:
        """Read a consistent view including competing authority."""
        key = encode(tenant)
        with transaction(self._db, write=False):
            row = self._db.execute(
                "SELECT revision FROM tenants WHERE tenant=?", (key,)
            ).fetchone()
            if not row:
                return Baseline(tenant, 0)
            pins = tuple(
                replace(decode(w, Binding), custody=holder == self.workspace)
                for w, holder in self._db.execute(
                    "SELECT witness,custodian FROM bindings WHERE tenant=?"
                    " AND state='live' ORDER BY rowid",
                    (key,),
                )
            )
            previous = tuple(
                decode(c, Previous)
                for (c,) in self._db.execute(
                    "SELECT DISTINCT claim FROM ownership WHERE tenant=?"
                    " AND workspace=? ORDER BY rowid",
                    (key, self.workspace),
                )
            )
            return Baseline(tenant, row[0], pins, previous, self._owners(key))

    def _owners(self, key: str) -> tuple[Slot, ...]:
        return tuple(
            decode(s, Slot)
            for (s,) in self._db.execute(
                "SELECT DISTINCT address FROM ownership WHERE tenant=?"
                " AND workspace<>?",
                (key, self.workspace),
            )
        )

    def can_retire(self, workspace: str, entity: Entity) -> bool:
        """Require an exact live generation and its recorded custodian."""
        return (
            self._db.execute(
                "SELECT 1 FROM bindings WHERE tenant=? AND entity=?"
                " AND state='live' AND custodian=?",
                (encode(entity.tenant), encode(entity), workspace),
            ).fetchone()
            is not None
        )

    def acquire(
        self, tenant: Tenant, revision: int, owner: str, expires_at: int
    ) -> Lease:
        """Fence stale readers even if a previous writer made no changes."""
        key = encode(tenant)
        with transaction(self._db):
            now = self.clock()
            if (
                not owner.strip()
                or type(revision) is not int
                or type(expires_at) is not int
                or expires_at <= now
            ):
                raise Busy
            self._db.execute("INSERT OR IGNORE INTO tenants(tenant) VALUES(?)", (key,))
            row = self._db.execute(
                """UPDATE tenants SET token=token+1,holder=?,deadline=?
                WHERE tenant=? AND revision=? AND deadline<=? RETURNING token""",
                (owner, expires_at, key, revision, now),
            ).fetchone()
            if not row:
                raise Busy
            return Lease(tenant, self.workspace, owner, row[0], revision)

    def _check(self, lease: Lease, *, exact: bool = True) -> str:
        key = encode(lease.tenant)
        row = self._db.execute(
            """SELECT revision FROM tenants WHERE tenant=? AND token=?
            AND holder=? AND deadline>?""",
            (key, lease.token, lease.owner, self.clock()),
        ).fetchone()
        if (
            not row
            or lease.workspace != self.workspace
            or (exact and row[0] != lease.revision)
        ):
            raise Busy
        return key

    def renew(self, lease: Lease, expires_at: int) -> None:
        """Extend only the unexpired holder's deadline."""
        with transaction(self._db):
            key = self._check(lease)
            self._db.execute(
                "UPDATE tenants SET deadline=max(deadline,?) WHERE tenant=?",
                (expires_at, key),
            )

    def release(self, lease: Lease) -> None:
        """Release the same token after any number of verified advances."""
        with transaction(self._db):
            key = self._check(lease, exact=False)
            self._db.execute(
                "UPDATE tenants SET holder=NULL,deadline=0 WHERE tenant=?", (key,)
            )

    @contextmanager
    def _write(self, lease: Lease) -> Generator[str]:
        try:
            with transaction(self._db):
                key = self._check(lease)
                yield key
                self._check(lease, exact=False)
        except sqlite3.IntegrityError as exc:
            raise Busy from exc

    def _pin(self, key: str, binding: Binding) -> None:
        entity = binding.entity
        identity = binding.external.resolver_identity
        if (
            encode(entity.tenant) != key
            or binding.external.tenant != entity.tenant
            or not isinstance(identity, inventory_reader(entity.key.kind).identity)
        ):
            raise Busy
        native = (
            identity.object_id if isinstance(identity, SegmentIdentity) else identity.id
        )
        logical = str(identity.logical_id) if identity.logical_id is not None else None
        self._db.execute(
            """INSERT INTO bindings(tenant,entity,kind,native,logical,
            segment,witness,custodian)
            VALUES(?,?,?,?,?,?,?,?)""",
            (
                key,
                encode(entity),
                entity.key.kind,
                native,
                logical,
                identity.segment_id if isinstance(identity, SegmentIdentity) else None,
                encode(binding),
                self.workspace if binding.custody else None,
            ),
        )

    def _claim(
        self, key: str, record: Previous, revision: int, owners: tuple[Slot, ...]
    ) -> None:
        slot = record.slot
        if (
            encode(slot.owner.tenant) != key
            or not isinstance(slot.owner, Entity)
            or not self._db.execute(
                "SELECT 1 FROM bindings WHERE tenant=? AND entity=? AND state='live'",
                (key, encode(slot.owner)),
            ).fetchone()
            or (
                isinstance(record.verified, Known)
                and not _local(record.verified.value, slot.owner.tenant)
            )
            or not satisfies(record.predicate, record.verified)
            or any(covers_slot(s, slot) or covers_slot(slot, s) for s in owners)
        ):
            raise Busy
        claim = encode(record)
        for part in {o.part for o in record.origins} or {""}:
            self._db.execute(
                "INSERT INTO ownership VALUES(?,?,?,?,?,?)",
                (
                    key,
                    self.workspace,
                    encode((part, claim_unit(record.predicate))),
                    encode(slot),
                    claim,
                    revision,
                ),
            )

    def adopt(
        self,
        lease: Lease,
        bindings: tuple[Binding, ...],
        previous: tuple[Previous, ...],
    ) -> int:
        """Import field-only pins and already verified ownership atomically."""
        with self._write(lease) as key:
            for pin in bindings:
                if pin.custody:
                    raise Busy
                self._pin(key, pin)
            owners = self._owners(key)
            for record in previous:
                self._claim(key, record, lease.revision + 1, owners)
            self._advance(lease)
        return lease.revision + 1

    def grant_custody(self, lease: Lease, pin: Binding, approval: UUID) -> int:
        """Record the caller-authenticated administrator grant for this exact pin."""
        with self._write(lease) as key:
            if any(s.owner == pin.entity for s in self._owners(key)):
                raise Busy
            changed = self._db.execute(
                """UPDATE bindings SET custodian=?,grant_id=?
                WHERE tenant=? AND entity=? AND witness=? AND state='live'
                AND custodian IS NULL""",
                (self.workspace, str(approval), key, encode(pin.entity), encode(pin)),
            )
            if not changed.rowcount:
                raise Busy
            self._advance(lease)
        return lease.revision + 1

    def _advance(self, lease: Lease) -> None:
        self._db.execute(
            "UPDATE tenants SET revision=revision+1 WHERE tenant=?",
            (self._check(lease),),
        )


def open_ledger(
    path: Path, *, workspace: str = "default", clock: Callable[[], float] = time
) -> Ledger:
    """Open one workspace's view of the shared installation."""
    if not workspace.strip():
        raise ValueError("Missing workspace")
    return Ledger(connect(path), workspace, clock)
