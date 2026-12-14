"""What v1 cannot write yet, refused before any call.

Not supported yet: a value a file can state that the engine cannot write yet; refused
    by composed validation when the files alone decide it, or when a run is planned
    when it depends on what the VCO holds.
"""

from collections.abc import Iterator

from pyvelo.config.load import Documents
from pyvelo.config.model import Resource
from pyvelo.config.problems import Problem


def unsupported(documents: Documents) -> Iterator[Problem]:
    """What *documents* state that v1 cannot write yet."""
    del documents
    yield from ()


def unsupported_changes(
    desired: Resource, observed: Resource | None
) -> Iterator[Problem]:
    """The changes from *observed* to *desired* that v1 cannot write yet."""
    del desired, observed
    yield from ()
