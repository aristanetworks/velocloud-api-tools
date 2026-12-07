from pyvelo.engine.owned import (
    OwnedPattern,
    _end_fields,  # pyright: ignore[reportPrivateUsage] (the parser walks owned's patterns)
    _ends,  # pyright: ignore[reportPrivateUsage] (the parser walks owned's patterns)
    _pattern,  # pyright: ignore[reportPrivateUsage] (the parser walks owned's patterns)
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import List, Map, Object


def parse_reset(text: str, root: Object) -> OwnedPattern:
    path, pattern = _pattern(text, root)
    ends = _ends(root, path)
    if (
        not _end_fields(root, path)
        or not ends
        or any(isinstance(end, List | Map) for end in ends)
    ):
        raise DocumentError(path, "reset_place", {"at": text})
    return pattern
