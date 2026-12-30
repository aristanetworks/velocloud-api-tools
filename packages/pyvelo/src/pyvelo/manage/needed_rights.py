"""The rights that a run's reads and steps need of an API token."""

from collections.abc import Iterable
from typing import Final

from pyvelo.manage.operations import Operation, classes_of
from pyvelo.manage.rights import Right
from pyvelo.manage.steps import Call, Step

READ_RIGHTS: Final = frozenset(
    Right("READ", name)
    for name in (
        "ENTERPRISE",
        "ENTERPRISE_PROFILE",
        "EDGE",
        "OBJECT_GROUP",
        "NETWORK_SERVICE",
    )
)
"""What observing any enterprise needs, with the checks before a run."""
_WRITE_RIGHTS: Final = frozenset({Right("UPDATE", "ENTERPRISE_PROFILE")})
"""What a module write needs: the VCO asks the same for a profile and an edge."""
EVERY_RIGHT: Final[frozenset[Right]] = READ_RIGHTS.union(
    _WRITE_RIGHTS, *(operation.rights for operation in classes_of(Operation))
)
"""What a run with every kind of step needs."""


def rights_of(steps: Iterable[Step]) -> frozenset[Right]:
    """The rights that *steps* need, besides those of the reads."""
    return frozenset[Right]().union(
        *(
            step.operation.rights if isinstance(step, Call) else _WRITE_RIGHTS
            for step in steps
        )
    )
