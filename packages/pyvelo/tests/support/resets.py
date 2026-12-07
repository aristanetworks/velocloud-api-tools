from pyvelo.engine.owned import (
    OwnedPattern,
    _end_fields,  # pyright: ignore[reportPrivateUsage]
    _ends,  # pyright: ignore[reportPrivateUsage]
    _pattern,  # pyright: ignore[reportPrivateUsage]
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import List, Map, Object


def parse_reset(text: str, root: Object) -> OwnedPattern:
    """A pattern of fields to reset; items and lists need the record's applied state."""
    path, pattern = _pattern(text, root)
    ends = _ends(root, path)
    if (
        not _end_fields(root, path)
        or not ends
        or any(isinstance(end, List | Map) for end in ends)
    ):
        raise DocumentError(path, "reset_place", {"at": text})
    return pattern
