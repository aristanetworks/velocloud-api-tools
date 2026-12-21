"""Read a complete, digest-checked set of attributed YAML documents."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path, PurePosixPath

from pyvelo.config.compiler.issues import Origin
from pyvelo.config.problems import DocumentError, Problem
from pyvelo.config.yaml import Position, YamlPath, load_stream
from pyvelo.core.json import Json, copy_json, is_dict


@dataclass(frozen=True, slots=True)
class SourceDoc:
    """A mapping with its original stream retained for lossless editing."""

    file: PurePosixPath
    document: int
    text: str = field(repr=False)
    _data: dict[str, Json] = field(repr=False)
    positions: Mapping[YamlPath, Position] = field(repr=False)

    @property
    def data(self) -> dict[str, Json]:
        """Give validators an independent copy of the explicit input."""
        return copy_json(self._data)

    def origin(self, path: YamlPath) -> Origin:
        """Locate an explicitly supplied value."""
        pos = self.positions[path]
        part = self._data.get("part", "main")
        return Origin(
            self.file,
            self.document,
            pos.line,
            pos.column,
            path,
            part if isinstance(part, str) else "main",
        )


def parse_source(file: PurePosixPath, text: str) -> tuple[SourceDoc, ...]:
    """Require a nonempty stream of mapping documents."""
    docs: list[SourceDoc] = []
    for number, doc in enumerate(load_stream(text, file), 1):
        if not is_dict(doc.data):
            raise DocumentError(
                (Problem(file, f"document {number}", "expected a mapping"),)
            )
        docs.append(SourceDoc(file, number, text, doc.data, doc.positions))
    if not docs:
        raise DocumentError((Problem(file, "", "file is empty"),))
    return tuple(docs)


@dataclass(frozen=True, slots=True)
class SourceFile:
    """The exact byte revision of one stream."""

    path: PurePosixPath
    digest: str
    documents: tuple[SourceDoc, ...]


@dataclass(frozen=True, slots=True)
class Manifest:
    """The complete input revision in canonical file order."""

    files: tuple[SourceFile, ...]

    @property
    def documents(self) -> tuple[SourceDoc, ...]:
        """All contributions in source order."""
        return tuple(doc for entry in self.files for doc in entry.documents)

    @property
    def digest(self) -> str:
        """Bind each relative path and fixed-length file digest to the revision."""
        digest = sha256()
        for entry in self.files:
            digest.update(entry.path.as_posix().encode() + b"\0")
            digest.update(bytes.fromhex(entry.digest))
        return digest.hexdigest()


def read_metadata(path: Path) -> bytes:
    """Bound the size of manifest and installation contract inputs."""
    if not path.is_file():
        raise ValueError("Expected a regular file")
    maximum = 4 * 1024 * 1024
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("Oversized input")
    return data


def _unreadable(error: OSError) -> None:
    raise error


def _paths(root: Path) -> set[PurePosixPath]:
    if not root.is_dir() or any(p.is_symlink() for p in (root, *root.parents)):
        raise DocumentError((Problem(None, "", "invalid workspace root"),))
    paths: set[PurePosixPath] = set()
    for directory, _, names in root.walk(on_error=_unreadable):
        for name in names:
            path = directory / name
            relative = PurePosixPath(path.relative_to(root))
            if path.is_symlink():
                raise DocumentError((Problem(relative, "", "symlink in workspace"),))
            if name.lower().endswith((".yaml", ".yml")):
                if not path.is_file():
                    raise DocumentError(
                        (Problem(relative, "", "expected a regular file"),)
                    )
                paths.add(relative)
    return paths


def read_manifest(root: Path, expected: Mapping[PurePosixPath, str]) -> Manifest:
    """Verify the whole checkout before exposing any contribution."""
    return _manifest(root, expected)


def read_workspace(root: Path) -> Manifest:
    """Capture the complete local revision to bind to a new review."""
    return _manifest(root, None)


def _manifest(root: Path, expected: Mapping[PurePosixPath, str] | None) -> Manifest:
    files: list[SourceFile] = []
    try:
        paths = _paths(root)
        if expected is not None and paths != set(expected):
            raise DocumentError(
                (Problem(None, "", "workspace files differ from manifest"),)
            )
        for path in sorted(paths):
            raw = (root / path).read_bytes()
            digest = sha256(raw).hexdigest()
            if expected is not None and digest != expected[path]:
                raise DocumentError((Problem(path, "", "source digest mismatch"),))
            files.append(SourceFile(path, digest, parse_source(path, raw.decode())))
    except (OSError, UnicodeError):
        pass
    else:
        return Manifest(tuple(files))
    raise DocumentError((Problem(None, "", "cannot read workspace as UTF-8"),))
