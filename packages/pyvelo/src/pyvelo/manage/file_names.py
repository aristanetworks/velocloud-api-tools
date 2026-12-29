"""The file names of named resources, inside the folder of their kind.

stem = a file name less its suffix; document = a file a person writes, named for a
normalized form of its resource's name; state file = a file pyvelo writes, named for
the exact name; hashed stem = one that ends in a digest of the whole exact name, from
which the name cannot be read back.
"""

import hashlib
import re
import unicodedata
from typing import Final

_LEADING: Final = re.compile(r"^[ .]")
_UNSAFE: Final = re.compile(r"[^A-Za-z0-9 ._-]")
_LONGEST: Final = 200
_KEPT: Final = 180
_DIGEST: Final = 12
_SHORTENED: Final = "~"
_BETWEEN_WORDS: Final = re.compile(r"[^a-z0-9]+")
_LONGEST_DOCUMENT: Final = 80
_DOCUMENT_DIGEST: Final = 8


def _digest(name: str, length: int) -> str:
    return hashlib.sha256(name.encode()).hexdigest()[:length]


def document_stems(name: str) -> tuple[str, str]:
    """The stems a document of *name* may have: `branch-a-b`, `branch-a-b-b4eed5b1`.

    They are the same when the name is too long, or has no letter or digit to keep.
    """
    digest = _digest(name, _DOCUMENT_DIGEST)
    letters = unicodedata.normalize("NFKD", name.casefold())
    plain = "".join(c for c in letters if not unicodedata.combining(c))
    words = _BETWEEN_WORDS.sub("-", plain).strip("-")
    if not words:
        return digest, digest
    hashed = f"{words[:_LONGEST_DOCUMENT].rstrip('-')}-{digest}"
    return (words if len(words) <= _LONGEST_DOCUMENT else hashed), hashed


def _escaped(found: re.Match[str]) -> str:
    return "".join(f"%{byte:02X}" for byte in found[0].encode())


def state_stem(name: str) -> str:
    """The stem of *name*'s state files: `Branch A%2FB` for `Branch A/B`."""
    stem = _LEADING.sub(_escaped, _UNSAFE.sub(_escaped, name))
    if len(stem) <= _LONGEST:
        return stem
    head = stem[:_KEPT]
    if (cut := head.rfind("%", _KEPT - 2)) != -1:
        head = head[:cut]
    return f"{head}{_SHORTENED}{_digest(name, _DIGEST)}"
