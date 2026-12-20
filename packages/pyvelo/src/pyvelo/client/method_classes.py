"""The VCO methods a read-only client sends, and those it refuses."""

from pyvelo.client.catalog import catalog


def _partition() -> tuple[frozenset[str], frozenset[str]]:
    reads = set[str]()
    writes = set[str]()
    for op in catalog().values():
        if op.transport == "portal" and op.method is not None:
            target = reads if op.attributes.effect == "read" else writes
            target.add(op.method)
    return frozenset(reads), frozenset(writes)


READ_METHODS, WRITE_METHODS = _partition()


def is_read(method: str) -> bool:
    """True when *method* is a listed read; an unknown method counts as a write."""
    return method in READ_METHODS
