"""The commands `python -m pyvelo.manage token …`, for the user's VCO API tokens."""

import argparse
from typing import Final

from pyvelo.manage.token_common import CommandParser, SecretiveParser
from pyvelo.manage.token_create import CreateOrder, create_token

_LONGEST_DAYS: Final = 365


def _days(text: str) -> int:
    if text.isdecimal() and 1 <= int(text) <= _LONGEST_DAYS:
        return int(text)
    raise argparse.ArgumentTypeError(f"takes a whole number from 1 to {_LONGEST_DAYS}")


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
    create = commands.add_parser(
        "create",
        help="log in with a password, make an API token and save it",
        allow_abbrev=False,
    )
    create.add_argument("host", metavar="HOST", help="the VCO's name, without https://")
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
    ends.add_argument(
        "--replace",
        action="store_true",
        help="revoke the token saved for the same operator, MSP or enterprise",
    )
    ends.add_argument(
        "--print",
        dest="printed",
        action="store_true",
        help="write the token to standard output and do not save it",
    )
    create.add_argument(
        "--trust-certificate",
        metavar="FINGERPRINT",
        help="accept the certificate with this SHA-256 fingerprint, and no other",
    )


def run_token_command(args: argparse.Namespace) -> int:
    """Run the token command of *args*; the exit status."""
    order = CreateOrder(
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
    return create_token(order)
