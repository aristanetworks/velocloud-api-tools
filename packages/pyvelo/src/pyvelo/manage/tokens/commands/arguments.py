"""The commands `python -m pyvelo.manage token …`, for the user's VCO API tokens."""

import argparse
from typing import get_args

from pyvelo.manage.command_line import CommandParser, SecretiveParser
from pyvelo.manage.tokens.commands.add import AddOrder, add_token
from pyvelo.manage.tokens.commands.create import CreateOrder, create_token
from pyvelo.manage.tokens.commands.list import list_tokens
from pyvelo.manage.tokens.commands.revoke import RevokeOrder, revoke_token
from pyvelo.manage.tokens.saved.choice import LevelWord
from pyvelo.manage.tokens.saved.file import LONGEST_DAYS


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
    _revoke_arguments(
        commands.add_parser(
            "revoke",
            help="end a saved API token in the VCO and take it out of the file",
            allow_abbrev=False,
        )
    )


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
    revoke.add_argument(
        "level", choices=get_args(LevelWord.__value__), help="whose token it is"
    )
    revoke.add_argument(
        "name",
        metavar="NAME",
        nargs="?",
        help="the MSP's or enterprise's name or ID, if more than one has a token",
    )
    _trust_option(revoke)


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
        case "revoke":
            return revoke_token(
                RevokeOrder(
                    host=args.host,
                    level=args.level,
                    name=args.name,
                    trust=args.trust_certificate,
                )
            )
        case _:
            return list_tokens()
