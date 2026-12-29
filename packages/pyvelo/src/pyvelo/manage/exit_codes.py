"""The exit statuses of `python -m pyvelo.manage` beside 0 and 1."""

from typing import Final

REFUSED: Final = 3
"""Refused before anything changed."""
HELD: Final = 4
"""Something the VCO holds cannot be read, and is left alone."""
NOT_DONE: Final = 5
"""Something was done, and something is left to do."""
INTERRUPTED: Final = 130
"""Stopped with Ctrl-C."""
