"""One part of an edge's or a profile's configuration, ready to be put in an answer."""

from dataclasses import dataclass

from pyvelo.view.answer import Item, Unseen


@dataclass(frozen=True)
class Shown:
    """A section: what is never cut, what may be continued, and its one-line size."""

    summary: str
    noun: str
    head: tuple[str, ...] = ()
    items: tuple[Item, ...] = ()
    unseen: tuple[Unseen, ...] = ()
