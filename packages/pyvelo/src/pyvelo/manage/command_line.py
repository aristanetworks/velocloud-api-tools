"""The parser that every command of `python -m pyvelo.manage` uses."""

import argparse
import re
from collections.abc import Sequence
from typing import Final, NoReturn, override

PROGRAM: Final = "python -m pyvelo.manage"
"""How the command line is started, for its usage and for commands to copy."""


class CommandParser(argparse.ArgumentParser):
    """A parser that can be told not to repeat what was typed."""

    hides_typing: bool = False

    @override
    def parse_known_args(  # pyright: ignore[reportIncompatibleMethodOverride]  # typeshed overloads it by the type of the namespace
        self,
        args: Sequence[str] | None = None,
        namespace: argparse.Namespace | None = None,
    ) -> tuple[argparse.Namespace, list[str]]:
        """The arguments, and those it does not know, which can be an error at once."""
        into = argparse.Namespace() if namespace is None else namespace
        known, unknown = super().parse_known_args(args, into)
        if unknown and self.hides_typing:
            self.error("there is an argument that this command does not know")
        return known, unknown

    @override
    def error(self, message: str) -> NoReturn:
        """End with status 2 and *message*, up to where it quotes what was typed."""
        before, quote, _ = re.split(r"(['\"]|$)", message, maxsplit=1)
        super().error(f"{before}…" if quote and self.hides_typing else message)


class SecretiveParser(CommandParser):
    """A parser whose errors never repeat what was typed: it can be a password."""

    hides_typing: bool = True
