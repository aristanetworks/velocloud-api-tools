"""Folders and files that survive a power loss."""

import os
import tempfile
from contextlib import suppress
from pathlib import Path


def sync_folder(path: Path) -> None:
    """Put the entries of *path* on disk."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def make_folder(path: Path) -> None:
    """Create *path* and what is missing above it, each synced into its parent.

    Each is synced before the next is made, so a stop leaves at most the last unsynced.
    """
    missing = [p for p in (*reversed(path.parents), path) if not p.exists()]
    if missing:
        # The last one a stop left; a folder that cannot be read is not of our making.
        with suppress(PermissionError):
            sync_folder(missing[0].parent.parent)
    for folder in missing:
        folder.mkdir(exist_ok=True)
        sync_folder(folder.parent)


def write_file(path: Path, text: str) -> None:
    """Put *text* in *path* whole or not at all, making the folders it needs."""
    make_folder(path.parent)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)  # noqa: PTH105  # atomic swap, patched in tests
        sync_folder(path.parent)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
