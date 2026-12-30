"""The rights an API token has on a VCO, compared with those that calls need."""

from collections.abc import Collection, Iterable
from typing import Final, Literal, NamedTuple, TypeIs, get_args, override

from pyvelo.client.schemas.role import SessionPrivileges

type Action = Literal["READ", "CREATE", "UPDATE", "DELETE", "MANAGE"]

_ACTIONS: Final[frozenset[Action]] = frozenset(get_args(Action.__value__))
_APPLICATIONS: Final = ("ADMIN", "SDWAN")
"""The applications whose rights the VCO compares when a call is made."""


class Right(NamedTuple):
    """An action on one kind of object, by the VCO's names; MANAGE is every action."""

    action: Action
    object: str

    @override
    def __str__(self) -> str:
        """The right as a person reads it, such as UPDATE:EDGE."""
        return f"{self.action}:{self.object}"


def _is_action(text: str) -> TypeIs[Action]:
    return text in _ACTIONS


def _stands_for(right: Right) -> frozenset[Right]:
    if right.action != "MANAGE":
        return frozenset({right})
    return frozenset(Right(action, right.object) for action in _ACTIONS)


def held_rights(privileges: SessionPrivileges) -> frozenset[Right]:
    """The rights that *privileges* give and do not deny.

    A MANAGE with one of its actions denied is replaced by the actions that are left.
    """
    given, denied = set[Right](), set[Right]()
    for application in _APPLICATIONS:
        for row in privileges.root.get(application, ()):
            if _is_action(row.action):
                right = Right(row.action, row.object)
                if row.is_deny:
                    denied |= _stands_for(right)
                else:
                    given.add(right)
    held = set[Right]()
    for right in given:
        actions = _stands_for(right)
        if denied.isdisjoint(actions):
            held.add(right)
        else:
            held |= actions - denied - {right}
    return frozenset(held)


def lacking(held: Collection[Right], needed: Iterable[Right]) -> tuple[Right, ...]:
    """The rights of *needed* that *held* does not give, sorted."""
    return tuple(
        sorted(
            right
            for right in set(needed)
            if right not in held and Right("MANAGE", right.object) not in held
        )
    )
