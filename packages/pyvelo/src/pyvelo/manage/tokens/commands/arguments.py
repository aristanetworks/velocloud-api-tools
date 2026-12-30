"""The commands `python -m pyvelo.manage token …`, for the user's VCO API tokens."""

import argparse
from typing import TYPE_CHECKING, NoReturn, get_args

from pyvelo.manage.command_line import CommandParser, SecretiveParser
from pyvelo.manage.tokens.commands.add import AddOrder, add_token
from pyvelo.manage.tokens.commands.create import CreateOrder, create_token
from pyvelo.manage.tokens.commands.list import list_tokens
from pyvelo.manage.tokens.commands.renew import (
    RenewOrder,
    renew_expiring,
    renew_printed,
    renew_token,
)
from pyvelo.manage.tokens.commands.revoke import revoke_token
from pyvelo.manage.tokens.saved.choice import SavedTokenOrder
from pyvelo.manage.tokens.saved.file import LONGEST_DAYS
from pyvelo.manage.tokens.vco.levels import LevelWord

if TYPE_CHECKING:
    from collections.abc import Callable


def _days(text: str) -> int:
    if text.isdecimal() and 1 <= int(text) <= LONGEST_DAYS:
        return int(text)
    raise argparse.ArgumentTypeError(f"takes a whole number from 1 to {LONGEST_DAYS}")


def _name(text: str) -> str:
    try:
        _ = text.encode()
    except UnicodeEncodeError:
        raise argparse.ArgumentTypeError("is not UTF-8 text") from None
    if not text.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return text


def add_token_commands(parser: CommandParser) -> None:
    """Give *parser*, of `token`, its commands."""
    parser.hides_typing = True
    commands = parser.add_subparsers(
        dest="token_command", required=True, parser_class=SecretiveParser
    )
    _create_arguments(
        commands.add_parser(
            "create",
            help="log in with a password, make an API token and save it",
            allow_abbrev=False,
        )
    )
    _add_arguments(
        commands.add_parser(
            "add",
            help="save an API token that was made in the VCO's web interface",
            allow_abbrev=False,
        )
    )
    _ = commands.add_parser("list", help="show which API tokens are saved")
    _renew_arguments(
        commands.add_parser(
            "renew",
            help="replace an API token by a new one, without a password",
            allow_abbrev=False,
        )
    )
    _revoke_arguments(
        commands.add_parser(
            "revoke",
            help="end a saved API token in the VCO and take it out of the file",
            allow_abbrev=False,
        )
    )


def _renew_arguments(renew: CommandParser) -> None:
    renew.add_argument(
        "host", metavar="HOST", nargs="?", help="the VCO's name, without https://"
    )
    _level_arguments(renew, optional=True)
    ways = renew.add_mutually_exclusive_group()
    ways.add_argument(
        "--expiring",
        action="store_true",
        help="renew every saved token that expires within 7 days",
    )
    ways.add_argument(
        "--print",
        dest="printed",
        action="store_true",
        help="renew the token in VCO_HOST and VCO_TOKEN, write the new one to standard"
        " output and do not save it",
    )
    renew.add_argument(
        "--days",
        type=_days,
        help="how long the new token works (default: as long as the old one did)",
    )
    _trust_option(renew)
    renew.set_defaults(argument_error=renew.error)


def _create_arguments(create: CommandParser) -> None:
    _host_argument(create)
    create.add_argument("--username", metavar="USER", required=True)
    create.add_argument(
        "--operator", action="store_true", help="the user is an operator's"
    )
    create.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from standard input instead of asking for it",
    )
    create.add_argument(
        "--days", type=_days, default=30, help="how long the token works (default 30)"
    )
    create.add_argument("--name", type=_name, help="the token's name in the VCO")
    ends = create.add_mutually_exclusive_group()
    _replace_option(ends)
    ends.add_argument(
        "--print",
        dest="printed",
        action="store_true",
        help="write the token to standard output and do not save it",
    )
    _trust_option(create)


def _add_arguments(add: CommandParser) -> None:
    _host_argument(add)
    add.add_argument(
        "--token-stdin",
        action="store_true",
        help="read the token from standard input instead of asking for it",
    )
    _replace_option(add)
    _trust_option(add)


def _revoke_arguments(revoke: CommandParser) -> None:
    _host_argument(revoke)
    _level_arguments(revoke)
    _trust_option(revoke)


def _level_arguments(parser: CommandParser, *, optional: bool = False) -> None:
    parser.add_argument(
        "level",
        choices=get_args(LevelWord.__value__),
        nargs="?" if optional else None,
        help="whose token it is",
    )
    parser.add_argument(
        "name",
        metavar="NAME",
        nargs="?",
        help="the MSP's or enterprise's name or ID, if more than one has a token",
    )


def _host_argument(parser: CommandParser) -> None:
    parser.add_argument("host", metavar="HOST", help="the VCO's name, without https://")


def _replace_option(options: argparse._ActionsContainer) -> None:  # pyright: ignore[reportPrivateUsage]  # the one type of a parser and of a group
    options.add_argument(
        "--replace",
        action="store_true",
        help="revoke the token saved for the same operator, MSP or enterprise",
    )


def _trust_option(parser: CommandParser) -> None:
    parser.add_argument(
        "--trust-certificate",
        metavar="FINGERPRINT",
        help="accept the certificate with this SHA-256 fingerprint, and no other",
    )


def run_token_command(args: argparse.Namespace) -> int:
    """Run the token command of *args*; the exit status."""
    match args.token_command:
        case "create":
            return create_token(
                CreateOrder(
                    host=args.host,
                    username=args.username,
                    operator=args.operator,
                    password_stdin=args.password_stdin,
                    days=args.days,
                    name=args.name,
                    replace=args.replace,
                    printed=args.printed,
                    trust=args.trust_certificate,
                )
            )
        case "add":
            return add_token(
                AddOrder(
                    host=args.host,
                    token_stdin=args.token_stdin,
                    replace=args.replace,
                    trust=args.trust_certificate,
                )
            )
        case "renew":
            return _run_renew(args)
        case "revoke":
            return revoke_token(
                SavedTokenOrder(
                    host=args.host,
                    level=args.level,
                    name=args.name,
                    trust=args.trust_certificate,
                )
            )
        case "list":
            return list_tokens()
        case unknown:
            raise ValueError(f"token {unknown} has no command to run")


def _run_renew(args: argparse.Namespace) -> int:
    refuse: Callable[[str], NoReturn] = args.argument_error
    if args.expiring:
        if any(
            one is not None for one in (args.host, args.days, args.trust_certificate)
        ):
            refuse("--expiring renews saved tokens as they are: give nothing beside it")
        return renew_expiring()
    if args.printed:
        if args.host is not None:
            refuse("--print renews the token in VCO_HOST and VCO_TOKEN: leave out HOST")
        return renew_printed(args.days, args.trust_certificate)
    if args.host is None:
        refuse(
            "say which token to renew: a saved one with HOST and its level, those that"
            " expire soon with --expiring, or the one in VCO_HOST and VCO_TOKEN with"
            " --print"
        )
    if args.level is None:
        refuse("the level is missing: operator, msp or enterprise")
    return renew_token(
        RenewOrder(
            host=args.host,
            level=args.level,
            name=args.name,
            days=args.days,
            trust=args.trust_certificate,
        )
    )
