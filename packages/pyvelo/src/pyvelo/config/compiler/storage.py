"""Private SQLite storage and the closed vocabulary of durable semantic evidence."""

import json
import os
import sqlite3
import stat
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import fields, is_dataclass
from enum import Enum
from ipaddress import IPv4Interface, IPv4Network
from pathlib import Path, PurePosixPath
from typing import Final
from uuid import UUID

from pyvelo.config.compiler import claims, keys
from pyvelo.config.compiler.actions import Bind, Operation
from pyvelo.config.compiler.baseline import Binding, BoundClaim, ChildBinding, Previous
from pyvelo.config.compiler.coverage import ReadScope, Unit
from pyvelo.config.compiler.envelopes import Witness
from pyvelo.config.compiler.issues import Origin, ProofId
from pyvelo.config.compiler.journal import (
    AttemptKey,
    Expectation,
    Obligation,
    OutsideEdit,
    RunId,
    TerminalReceipt,
    Verified,
)
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.compiler.values import Absent, Known
from pyvelo.core.enums import ModelNumber, NetworkSegmentType
from pyvelo.core.identity import (
    AddressGroupIdentity,
    EdgeIdentity,
    ProfileId,
    ProfileIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
)
from pyvelo.core.json import Json

_VERSION: Final = 3
_TYPES: Final[Mapping[str, type]] = {
    t.__name__: t
    for t in (
        Expectation,
        Witness,
        OutsideEdit,
        TerminalReceipt,
        AttemptKey,
        RunId,
        Obligation,
        Verified,
        Answer,
        Bind,
        Operation,
        Unit,
        ReadScope,
        ProfileId,
        keys.Entity,
        keys.External,
        keys.Tenant,
        keys.Key,
        keys.Field,
        keys.Variant,
        keys.Member,
        keys.Slot,
        keys.Address,
        keys.Layer,
        keys.Facet,
        claims.Claim,
        claims.Contains,
        claims.Equals,
        claims.Excludes,
        claims.ExactMembers,
        claims.Missing,
        claims.Precedes,
        claims.First,
        claims.Last,
        Known,
        Absent,
        ProofId,
        Origin,
        Binding,
        BoundClaim,
        ChildBinding,
        Previous,
        UUID,
        IPv4Network,
        IPv4Interface,
        PurePosixPath,
        AddressGroupIdentity,
        EdgeIdentity,
        ProfileIdentity,
        SegmentIdentity,
        ServiceGroupIdentity,
        ModelNumber,
        NetworkSegmentType,
    )
}


def _json(value: Json) -> str:
    return json.dumps(value, separators=(",", ":"), allow_nan=False)


def _tag(value: object) -> Json:
    kind = type(value)
    if value is None or (
        isinstance(value, (int, str, float)) and not isinstance(value, Enum)
    ):
        return value
    if isinstance(value, (tuple, frozenset)):
        items = [_tag(v) for v in value]
        if isinstance(value, frozenset):
            items.sort(key=_json)
        return [kind.__name__, items]
    if _TYPES.get(kind.__name__) is not kind:
        raise ValueError("Unsupported ledger value")
    if isinstance(value, Enum):
        return [kind.__name__, value.value]
    if is_dataclass(value) and not isinstance(value, type):
        return [
            kind.__name__,
            [_tag(getattr(value, f.name)) for f in fields(value) if f.init],
        ]
    return [kind.__name__, str(value)]


def _untag(value: Json, types: Mapping[str, type]) -> object:
    if not isinstance(value, list):
        if isinstance(value, dict):
            raise TypeError("Invalid ledger value")
        return value
    tag, body = value
    if not isinstance(tag, str):
        raise TypeError("Missing ledger tag")
    if isinstance(body, list):
        items = tuple(_untag(v, types) for v in body)
        if tag == "tuple":
            return items
        if tag == "frozenset":
            return frozenset(items)
        return types[tag](*items)
    return types[tag](body)


def encode(value: object) -> str:
    """Preserve concrete predicate, value and identity types."""
    return _json([_VERSION, _tag(value)])


def decode[T](data: str, expected: type[T]) -> T:
    """Reject unknown tags, noncanonical encodings and unexpected root types."""
    version, body = json.loads(data)
    if version == _VERSION:
        value = _untag(body, _TYPES)
        if isinstance(value, expected) and encode(value) == data:
            return value
    raise ValueError("Invalid ledger record")


_CALLS: Final = """
CREATE TABLE IF NOT EXISTS calls(
 id INTEGER PRIMARY KEY AUTOINCREMENT, connection TEXT, sent REAL
);
CREATE INDEX IF NOT EXISTS dispatches ON calls(connection,sent);
"""
_SCHEMA: Final = (
    _CALLS
    + """
CREATE TABLE IF NOT EXISTS tenants (
 tenant TEXT PRIMARY KEY, revision INTEGER NOT NULL DEFAULT 0,
 token INTEGER NOT NULL DEFAULT 0, holder TEXT, workspace TEXT, recovery TEXT,
 deadline INTEGER NOT NULL DEFAULT 0,
 version INTEGER NOT NULL DEFAULT 3
);
CREATE TABLE IF NOT EXISTS bindings (
 tenant TEXT REFERENCES tenants, entity TEXT, kind TEXT, native INTEGER,
 logical TEXT, segment INTEGER, parent TEXT NOT NULL,
 witness TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'live', custodian TEXT, grant_id TEXT,
 PRIMARY KEY(tenant,entity)
);
CREATE UNIQUE INDEX IF NOT EXISTS native_id
 ON bindings(tenant,kind,parent,native) WHERE state='live';
CREATE UNIQUE INDEX IF NOT EXISTS logical_id
 ON bindings(tenant,kind,parent,logical) WHERE state='live';
CREATE UNIQUE INDEX IF NOT EXISTS segment_id
 ON bindings(tenant,segment) WHERE state='live';
CREATE TABLE IF NOT EXISTS ownership (
 tenant TEXT REFERENCES tenants, workspace TEXT, contribution TEXT, address TEXT,
 claim TEXT NOT NULL, proof_revision INTEGER NOT NULL,
 PRIMARY KEY(tenant,workspace,contribution,address)
);
CREATE TABLE IF NOT EXISTS children (
 tenant TEXT REFERENCES tenants, workspace TEXT, entity TEXT, path TEXT, binding TEXT,
 PRIMARY KEY(tenant,workspace,entity,path)
);
CREATE TABLE IF NOT EXISTS runs (
 tenant TEXT REFERENCES tenants, run TEXT, workspace TEXT, source TEXT, digest TEXT,
 start INTEGER, expected INTEGER, approval TEXT, status TEXT, token INTEGER,
 PRIMARY KEY(tenant,run)
);
CREATE TABLE IF NOT EXISTS attempts (
 tenant TEXT, run TEXT, occurrence INTEGER, number INTEGER,
 stage TEXT, token INTEGER, intent TEXT, answer TEXT, result TEXT, revision INTEGER,
 resolution TEXT UNIQUE, sending_at REAL, answered_at REAL, terminal TEXT,
 PRIMARY KEY(tenant,run,occurrence,number), FOREIGN KEY(tenant,run) REFERENCES runs
);
CREATE TABLE IF NOT EXISTS progress (
 tenant TEXT, run TEXT, occurrence INTEGER, slot TEXT, fact TEXT, superseded INTEGER,
 PRIMARY KEY(tenant,run,occurrence,slot), FOREIGN KEY(tenant,run) REFERENCES runs
);
CREATE TABLE IF NOT EXISTS obligations (
 tenant TEXT, run TEXT, obligation TEXT, effect TEXT, deadline INTEGER NOT NULL,
 restoration TEXT, resolution TEXT, PRIMARY KEY(tenant,run,obligation),
 FOREIGN KEY(tenant,run) REFERENCES runs
);
"""
)


@contextmanager
def transaction(db: sqlite3.Connection, *, write: bool = True) -> Generator[None]:
    """Keep checks and changes on the same committed revision."""
    db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    with db:
        yield


def _private(path: Path, *, read_only: bool) -> sqlite3.Connection:
    """Open only a private, user-owned local database."""
    if not read_only:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_RDONLY | os.O_NONBLOCK if read_only else os.O_CREAT | os.O_RDWR
    fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise PermissionError("Ledger requires a private file")
    finally:
        os.close(fd)
    location = path.absolute().as_uri() + "?mode=ro" if read_only else path.absolute()
    return sqlite3.connect(location, uri=read_only, isolation_level=None)


def connect_calls(runtime: Path) -> sqlite3.Connection:
    """Keep only dispatch times in private shared memory across live sessions."""
    directory = runtime / f"pyvelo-{os.getuid()}"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError("Request accounting requires a private directory")
    db = _private(directory / "requests.sqlite", read_only=False)
    try:
        db.executescript(_CALLS)
    except BaseException:
        db.close()
        raise
    return db


def connect(path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open one installation ledger without initializing read-only history."""
    db = _private(path, read_only=read_only)
    try:
        _initialize(db, read_only=read_only)
    except BaseException:
        db.close()
        raise
    return db


def _initialize(db: sqlite3.Connection, *, read_only: bool) -> None:
    if read_only:
        if db.execute("PRAGMA user_version").fetchone()[0] != _VERSION:
            raise ValueError("Unsupported ledger schema")
        return
    db.execute("PRAGMA foreign_keys=ON")
    with transaction(db):
        if db.execute("PRAGMA user_version").fetchone()[0] not in (0, _VERSION):
            raise ValueError("Unsupported ledger schema")
        for statement in _SCHEMA.split(";"):
            if statement.strip():
                db.execute(statement)
        db.execute("PRAGMA user_version=3")
