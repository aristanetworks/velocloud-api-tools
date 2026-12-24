"""Folders whose entries survive a power loss."""

import os
from pathlib import Path


def sync_folder(path: Path) -> None:
    """Put the entries of *path* on disk."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def make_folder(path: Path) -> None:
    """Create *path* and what is missing above it, each synced into its parent."""
    created = [p for p in (*reversed(path.parents), path) if not p.exists()]
    path.mkdir(parents=True, exist_ok=True)
    for folder in created:
        sync_folder(folder.parent)
