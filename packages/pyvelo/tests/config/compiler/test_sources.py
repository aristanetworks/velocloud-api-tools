from hashlib import sha256
from pathlib import Path, PurePosixPath

import pytest
from pyvelo.config.__main__ import main
from pyvelo.config.compiler.source import parse_source, read_manifest
from pyvelo.config.problems import DocumentError
from pyvelo.config.yaml import load_yaml

_FILE = PurePosixPath("test.yaml")


def test_documents_keep_explicit_values_and_independent_coordinates() -> None:
    text = "x: false\n---\nx: 0\npart: other\nitems:\n  - x: [] # keep\n"
    first, second = parse_source(_FILE, text)
    assert first.data["x"] is False
    assert type(second.data["x"]) is int
    assert first.origin(("x",)).document == 1
    assert second.origin(("x",)).line == 3
    at = second.origin(("items", 0, "x"))
    assert (at.file, at.document, at.line, at.column, at.part) == (
        _FILE,
        2,
        6,
        5,
        "other",
    )
    assert at.source_path == ("items", 0, "x")
    assert second.text == text
    with pytest.raises(KeyError):
        first.origin(("items",))
    with pytest.raises(DocumentError, match="more than one"):
        load_yaml(text, _FILE)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "---",
        "x: 1\n---\n",
        "x: 1\nx: 2",
        "x: &item [*item]",
        "x: &v a\ny: *v",
        "<<: {x: 1}",
        "x: 2026-01-01",
        "x: .nan",
        "x: -.inf",
        "x: 1e999",
        "x: !!bool no",
        "x: !!binary YQ==",
        "true: value",
        "[x]",
        "x: [",
    ],
)
def test_unattributable_or_ambiguous_documents_are_rejected(text: str) -> None:
    with pytest.raises(DocumentError):
        parse_source(_FILE, text)


def test_quoted_date_is_a_string() -> None:
    assert parse_source(_FILE, 'x: "2026-01-01"')[0].data["x"] == "2026-01-01"


def test_manifest_binds_paths_to_the_exact_bytes(tmp_path: Path) -> None:
    raw = b"x: false\r\n---\r\nx: 0\r\n"
    other = PurePosixPath("sub/a.yml")
    (tmp_path / "sub").mkdir()
    (tmp_path / _FILE).write_bytes(raw)
    (tmp_path / other).write_bytes(raw)
    digest = sha256(raw).hexdigest()
    manifest = read_manifest(tmp_path, {_FILE: digest, other: digest})
    assert [(entry.path, entry.digest) for entry in manifest.files] == [
        (other, digest),
        (_FILE, digest),
    ]
    assert len(manifest.documents) == 4
    assert manifest.documents[0].text == raw.decode()
    with pytest.raises(DocumentError):
        read_manifest(tmp_path, {_FILE: digest})
    with pytest.raises(DocumentError):
        read_manifest(
            tmp_path,
            {_FILE: digest, other: sha256(raw.replace(b"\r", b"")).hexdigest()},
        )


@pytest.mark.parametrize("path", ["missing.yaml", "../outside.yaml", "/absolute.yaml"])
def test_manifest_requires_an_exact_local_file_set(tmp_path: Path, path: str) -> None:
    with pytest.raises(DocumentError):
        read_manifest(tmp_path, {PurePosixPath(path): "0" * 64})


@pytest.mark.parametrize("link", ["file", "directory", "root"])
def test_manifest_never_follows_symlinks(tmp_path: Path, link: str) -> None:
    root = tmp_path / "root"
    root.mkdir()
    raw = b"x: 0"
    (root / _FILE).write_bytes(raw)
    if link == "root":
        (tmp_path / "alias").symlink_to(root)
        root = tmp_path / "alias"
    else:
        (root / "alias.yaml").symlink_to(root if link == "directory" else root / _FILE)
    with pytest.raises(DocumentError):
        read_manifest(root, {_FILE: sha256(raw).hexdigest()})


def test_legacy_cli_rejects_v2_before_planning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "profiles"
    folder.mkdir()
    (folder / _FILE).write_text("version: 2\nkind: Profile\nkey: test\nspec: {}\n")
    assert main(["plan", str(tmp_path)]) == 1
    assert "version" in capsys.readouterr().err


def test_hidden_yaml_without_a_stem_is_still_an_extra_file(tmp_path: Path) -> None:
    (tmp_path / ".yaml").write_text("x: false")
    with pytest.raises(DocumentError):
        read_manifest(tmp_path, {})


def test_a_plain_label_starting_with_a_date_is_text() -> None:
    assert (
        parse_source(_FILE, "x: 2026-01-01 change")[0].data["x"] == "2026-01-01 change"
    )
