import inspect
from typing import Final

from pyvelo.frames.reader import FrameReader

NOT_READS: Final = frozenset({"refresh_names"})
PUBLIC_READS: Final = sorted(
    name
    for name, _ in inspect.getmembers(FrameReader, inspect.isfunction)
    if not name.startswith("_") and name not in NOT_READS
)
