"""The file names of named resources: any name, one file each, inside its folder.

stem = a file name less its suffix; shortened stem = the beginning of one over the
longest, with a digest of the whole name, from which the name cannot be read back.
"""

import hashlib
import re
from typing import Final
from urllib.parse import unquote

_LEADING: Final = re.compile(r"^[ .]")
_UNSAFE: Final = re.compile(r"[^A-Za-z0-9 ._-]")
_LONGEST: Final = 200
_KEPT: Final = 180
_DIGEST: Final = 12
_SHORTENED: Final = "~"


def _escaped(found: re.Match[str]) -> str:
    return "".join(f"%{byte:02X}" for byte in found[0].encode())


def file_stem(name: str) -> str:
    """The stem of *name*'s file: `Branch A%2FB` for `Branch A/B`."""
    stem = _LEADING.sub(_escaped, _UNSAFE.sub(_escaped, name))
    if len(stem) <= _LONGEST:
        return stem
    head = stem[:_KEPT]
    if (cut := head.rfind("%", _KEPT - 2)) != -1:
        head = head[:cut]
    digest = hashlib.sha256(name.encode()).hexdigest()[:_DIGEST]
    return f"{head}{_SHORTENED}{digest}"


def name_of_stem(stem: str) -> str | None:
    """The name *stem* was made from, or None when it is shortened."""
    return None if _SHORTENED in stem else unquote(stem)
