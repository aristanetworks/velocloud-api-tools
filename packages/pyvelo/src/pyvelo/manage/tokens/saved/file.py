"""The user's private file of VCO API tokens."""

import os
import shlex
import stat
import tempfile
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, ClassVar, Final, Literal, final

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    SecretStr,
    SerializationInfo,
    ValidationError,
)
from pydantic_core import PydanticCustomError

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.durable_folders import UnsyncedError, make_folder, write_file
from pyvelo.manage.file_lock import LocksUnsupportedError, locked
from pyvelo.manage.load import empty_values
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.yaml import dump_yaml, load_yaml

_LOCK: Final = "tokens.lock"
LONGEST_DAYS: Final = 365
"""The longest lifetime of an API token."""
_OTHERS_ANY: Final = stat.S_IRWXG | stat.S_IRWXO
_OTHERS_WRITE: Final = stat.S_IWGRP | stat.S_IWOTH
_FOR_THE_FILE: Final = object()
"""The serialization context that writes token values out; any other hides them."""


def _token_text(token: SecretStr, info: SerializationInfo) -> str:
    return token.get_secret_value() if info.context is _FOR_THE_FILE else str(token)


def _utc_second(moment: datetime) -> datetime:
    try:
        return moment.astimezone(UTC).replace(microsecond=0)
    except OverflowError as error:
        raise PydanticCustomError(
            "time_out_of_range", "The time in UTC is before year 1 or after year 9999"
        ) from error


type _Moment = Annotated[
    AwareDatetime,
    Field(strict=False),
    AfterValidator(_utc_second),
    PlainSerializer(datetime.isoformat),
]
type OwnedSection = Literal["msps", "enterprises"]
"""A part of the file that has its tokens by the ID of the MSP or enterprise."""


class _Entry(BaseModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        hide_input_in_errors=True,
        use_attribute_docstrings=True,
    )


class SavedToken(_Entry):
    """One API token and what is known about it without asking the VCO."""

    token: Annotated[SecretStr, PlainSerializer(_token_text)]
    """Its value; shown in the file only."""
    token_id: int
    """Its own ID in the VCO, for messages only: it can be out of date."""
    user: str
    """The name of the user it was made for."""
    user_id: int
    """The ID of that user."""
    expires: _Moment
    """When it stops working, in UTC to the second."""
    lifetime_days: int = Field(ge=1, le=LONGEST_DAYS)
    """How many days it was made for."""

    def owned_by(self, name: str) -> "OwnedToken":
        """This token as that of a user of the MSP or enterprise *name*."""
        return OwnedToken(**dict(self), name=name)


class OwnedToken(SavedToken):
    """A token of an MSP's or an enterprise's user."""

    name: str
    """The name of the MSP or enterprise."""


class VcoTokens(_Entry):
    """What is kept for one VCO."""

    certificate: str | None = None
    """The one certificate to accept, as PEM; None when normal checks accept it."""
    operator: SavedToken | None = None
    """The operator's token."""
    msps: dict[int, OwnedToken] = {}
    """The token of each MSP, by the MSP's ID."""
    enterprises: dict[int, OwnedToken] = {}
    """The token of each enterprise, by the enterprise's ID."""

    def owned(self, section: OwnedSection) -> Mapping[int, OwnedToken]:
        """The tokens in *section*, by the ID of their owner."""
        return {"msps": self.msps, "enterprises": self.enterprises}[section]

    def with_operator(self, token: SavedToken | None) -> "VcoTokens":
        """This VCO with *token* as the operator's, or with none."""
        return self.model_copy(update={"operator": token})

    def with_owned(
        self, section: OwnedSection, owner_id: int, token: OwnedToken | None
    ) -> "VcoTokens":
        """This VCO with *token* as the one of *owner_id* in *section*, or with none."""
        kept = self.owned(section)
        others = {key: value for key, value in kept.items() if key != owner_id}
        changed = others if token is None else {**kept, owner_id: token}
        return self.model_copy(update={section: changed})


class TokenFile(_Entry):
    """The whole file."""

    vcos: dict[str, VcoTokens] = {}
    """What is kept for each VCO, by its host name."""

    def kept_for(self, host: str) -> VcoTokens:
        """What is kept for *host*, which can be nothing."""
        return self.vcos.get(host, VcoTokens())

    def with_vco(self, host: str, vco: VcoTokens) -> "TokenFile":
        """This file with *vco* kept for *host*, or without *host* if it is empty."""
        vcos = {**self.vcos, host: vco}
        if vco == VcoTokens():
            del vcos[host]
        return self.model_copy(update={"vcos": vcos})


_FIELDS: Final = frozenset(
    name for model in (TokenFile, VcoTokens, OwnedToken) for name in model.model_fields
)


class TokenFileError(Exception):
    """The tokens file cannot be used; the message quotes nothing of its content."""


def tokens_path(environ: Mapping[str, str]) -> Path:
    """Where the user's tokens file is, whether or not it exists."""
    folder = Path(environ.get("XDG_CONFIG_HOME", ""))
    # The XDG specification has a relative path ignored.
    if not folder.is_absolute():
        try:
            folder = Path.home() / ".config"
        except RuntimeError as error:
            raise TokenFileError(
                "no home folder is known for the tokens file; set XDG_CONFIG_HOME"
                " to the absolute path of a folder"
            ) from error
    return folder / "pyvelo/tokens.yaml"


def read_tokens(path: Path) -> TokenFile:
    """The tokens in *path*, none when it is missing.

    Raises `TokenFileError` when others could read or replace it, or it has a mistake.
    """
    file = path.resolve()
    try:
        _refuse_shared_folders(path)
        with file.open("rb") as stream:
            if os.fstat(stream.fileno()).st_mode & _OTHERS_ANY:
                raise TokenFileError(
                    f"{file}: others have rights on this file of API tokens;"
                    f" run: chmod 600 {shlex.quote(str(file))}"
                )
            content = stream.read()
    except FileNotFoundError:
        return TokenFile()
    except OSError as error:
        raise _failed(file, "read", error) from error
    return _parsed(content, file)


@final
class OpenTokenFile:
    """The tokens file while no other command can change it."""

    path: Path
    tokens: TokenFile

    def __init__(self, path: Path, tokens: TokenFile) -> None:
        """Hold what *path*, which is no link, has now."""
        self.path = path
        self.tokens = tokens

    def read_again(self) -> None:
        """Take what the file has now: a save was interrupted, or time has passed."""
        self.tokens = read_tokens(self.path)

    def save(self, tokens: TokenFile) -> None:
        """Replace the file with *tokens*, whole or not at all.

        After a `TokenFileError`, `self.tokens` is what the file has: perhaps the new.
        """
        content = dump_yaml(
            tokens.model_dump(
                exclude_defaults=True, context=_FOR_THE_FILE, warnings=False
            )
        )
        # A copied entry was never validated, and a file that cannot be read back
        # would lose every token in it.
        saved = _parsed(content.encode(), self.path)
        try:
            write_file(self.path, content)
        except UnsyncedError as error:
            self.tokens = saved
            raise TokenFileError(
                f"{self.path}: was replaced, but may not survive a power loss:"
                f" {error.strerror}"
            ) from error
        except OSError as error:
            raise _failed(self.path, "saved", error) from error
        self.tokens = saved


def prove_changeable(path: Path) -> None:
    """Make the folder of *path* if it is missing, and a file in it that goes at once.

    Needs no lock. Raises `TokenFileError` when *path* could not be changed.
    """
    file = path.resolve()
    try:
        make_folder(file.parent, mode=0o700)
        _refuse_shared_folders(path)
        with tempfile.TemporaryFile(dir=file.parent):
            pass
    except OSError as error:
        raise _failed(file, "changed", error) from error


@contextmanager
def changing_tokens(
    path: Path, *, waiting: Callable[[], None] | None = None
) -> Generator[OpenTokenFile]:
    """Hold the tokens file for a change; another command waits until this one ends.

    Calls *waiting* before it waits. Raises `TokenFileError` if it cannot be changed.
    """
    file = path.resolve()

    def opened() -> int:
        prove_changeable(path)
        # Never deleted: a command could lock the deleted file while another locks a
        # new one.
        return os.open(file.with_name(_LOCK), os.O_RDONLY | os.O_CREAT, 0o600)

    with ExitStack() as held:
        # Only taking the lock is translated, not an error of the command that holds it.
        try:
            try:
                held.enter_context(locked(opened, shared=False, wait=False))
            except BlockingIOError:
                if waiting is not None:
                    waiting()
                held.enter_context(locked(opened, shared=False, wait=True))
        except LocksUnsupportedError as error:
            raise TokenFileError("saving tokens needs Linux or macOS") from error
        except OSError as error:
            raise _failed(file, "changed", error) from error
        yield OpenTokenFile(file, read_tokens(path))


def _failed(file: Path, what: str, error: OSError) -> TokenFileError:
    return TokenFileError(f"{file}: cannot be {what}: {error.strerror}")


def _refuse_shared_folders(path: Path) -> None:
    """Refuse *path* when others can write where it is, or where it links to."""
    for folder in (path.parent, path.resolve().parent):
        if folder.stat().st_mode & _OTHERS_WRITE:
            raise TokenFileError(
                f"{folder}: others can write in the folder of the API tokens;"
                f" run: chmod go-w {shlex.quote(str(folder))}"
            )


def _parsed(content: bytes, file: Path) -> TokenFile:
    read = _tokens_or_problems(content)
    # Raised here, outside any handler, so that no error quoting the file is attached.
    if isinstance(read, TokenFile):
        return read
    raise TokenFileError("\n".join(f"{file}: {problem}" for problem in read))


def _tokens_or_problems(content: bytes) -> TokenFile | list[str]:
    """The tokens in *content*, or what is wrong with it without quoting it."""
    try:
        document = load_yaml(content.decode(), PurePosixPath())
    except UnicodeDecodeError as error:
        line = content.count(b"\n", 0, error.start) + 1
        return [f"line {line}: not UTF-8 text"]
    except DocumentError as error:
        where = error.problems[0].location
        return [
            f"{where}: not readable as YAML, or a key that is there twice"
            if where
            else "the file is empty or holds more than one document"
        ]
    try:
        tokens = TokenFile.model_validate(document)
    except ValidationError as error:
        problems = [(item["loc"], item["msg"]) for item in error.errors()]
    else:
        problems = empty_values(document)
        if not problems:
            return tokens
    return [
        f"{where}: {message}" if (where := _shown(path, document)) else message
        for path, message in problems
    ]


def _shown(path: Sequence[int | str], document: Json) -> str:
    """*path* with only the names the models know; a typed key may be a token."""
    parts: list[str] = []
    here: object = document
    for part in path:
        entries: Mapping[object, object] = {**here} if is_dict(here) else {}
        if part in _FIELDS:
            parts.append(str(part))
        elif part in entries:
            parts.append(f"entry {[*entries].index(part) + 1}")
        else:
            parts.append("its key")
        here = entries.get(part)
    return ", ".join(parts)
