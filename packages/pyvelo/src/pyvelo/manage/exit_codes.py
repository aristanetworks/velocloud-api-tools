"""The exit statuses of `python -m pyvelo.manage` beside 0."""

from typing import Final

FAILED: Final = 1
"""An error ended the command, or it found problems."""
REFUSED: Final = 3
"""Refused before anything changed."""
HELD: Final = 4
"""Something the VCO holds cannot be read, and is left alone."""
NOT_DONE: Final = 5
"""Something was done, and something is left to do."""
STOPPED: Final = 128
"""Stopped by a signal, whose number is added: 130 for Ctrl-C."""
