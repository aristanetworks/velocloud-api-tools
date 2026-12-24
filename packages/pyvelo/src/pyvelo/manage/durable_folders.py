"""Folders whose entries survive a power loss."""

import os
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
