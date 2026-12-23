import hashlib
import shutil
from pathlib import Path
from typing import TypeAliasType

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st
from pydantic import TypeAdapter, ValidationError
from pyvelo.manage.file_names import file_stem
from pyvelo.manage.flatten import Flat
from pyvelo.manage.load import folder_of, load_documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.common import EdgeName, Name, ObjectName
from pyvelo.manage.model.target import Target
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.state import Building, Sending, StateError
from pyvelo.manage.state_folder import FolderStore
from schedule_helpers import copy_hub_and_spokes

NAMES = st.text(
    st.characters(exclude_categories=["Cs", "Cc"], exclude_characters="<>"),
    min_size=1,
    max_size=120,
)
LONG = "é" * 100


def stems_clash(one: str, other: str) -> bool:
    return file_stem(one).casefold() == file_stem(other).casefold()


@pytest.mark.parametrize(
    ("name", "stem"),
    [
        ("ut1-spoke", "ut1-spoke"),
        ("Global Segment 2.0_b", "Global Segment 2.0_b"),
        ("a. ", "a. "),
        ("Branch A/B", "Branch A%2FB"),
        ("../x", "%2E.%2Fx"),
        (" x", "%20x"),
        ("100%", "100%25"),
        ("a~b", "a%7Eb"),
        ("é", "%C3%A9"),
        ("a" * 200, "a" * 200),
    ],
)
def test_a_file_stem_percent_encodes_what_is_unsafe(name: str, stem: str) -> None:
    assert file_stem(name) == stem


@pytest.mark.parametrize(
    ("name", "head"),
    [
        ("a" * 201, "a" * 180),
        ("a" * 179 + "/" * 10, "a" * 179),
        ("a" * 178 + "/" * 10, "a" * 178),
        ("a" * 177 + "/" * 10, "a" * 177 + "%2F"),
    ],
)
def test_a_long_stem_is_cut_between_escapes_and_ends_in_a_digest(
    name: str, head: str
) -> None:
    digest = hashlib.sha256(name.encode()).hexdigest()[:12]
    assert file_stem(name) == f"{head}~{digest}"


@given(NAMES, NAMES)
def test_names_that_differ_by_more_than_case_never_share_a_file(
    one: str, other: str
) -> None:
    assume(one.casefold() != other.casefold())
    assert not stems_clash(one, other)


@given(NAMES, NAMES, NAMES)
def test_long_names_with_one_beginning_never_share_a_file(
    start: str, one: str, other: str
) -> None:
    start *= 200
    assume((start + one).casefold() != (start + other).casefold())
    assert not stems_clash(start + one, start + other)


@given(NAMES)
def test_a_file_name_fits_and_stays_in_its_folder(name: str) -> None:
    file = Path(f"{file_stem(name)}.yaml")
    assert len(file.parts) == 1
    assert len(file.name.encode()) <= 205
    assert not file.name.startswith((".", " "))


@pytest.mark.parametrize("kind", [Name, ObjectName, EdgeName])
@pytest.mark.parametrize("name", ["a<b", "a>b", "a\nb", "a\x00", "a\x7f", "a\x85b", ""])
def test_a_name_with_a_refused_character_is_refused(
    kind: TypeAliasType, name: str
) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter[str](kind.__value__).validate_python(name)


@pytest.mark.parametrize(("kind", "longest"), [(EdgeName, 50), (ObjectName, 255)])
def test_a_name_over_its_longest_is_refused(kind: TypeAliasType, longest: int) -> None:
    adapter = TypeAdapter[str](kind.__value__)
    assert adapter.validate_python("x" * longest) == "x" * longest
    with pytest.raises(ValidationError):
        adapter.validate_python("x" * (longest + 1))


def test_an_edge_of_51_characters_is_refused() -> None:
    with pytest.raises(ValidationError, match="at most 50 characters"):
        Edge(kind="Edge", name="e" * 51, profile="p", model="edge6X0", interfaces={})


def test_a_target_name_stays_a_plain_folder_name() -> None:
    with pytest.raises(ValidationError):
        Target(kind="Target", name="../x", vco="vco.example.net", enterprise="e")


@pytest.mark.parametrize("name", ["Branch A/B", "../x", " x ", "a\ufffe", LONG])
def test_a_profile_saves_and_loads_under_its_name(tmp_path: Path, name: str) -> None:
    root = tmp_path / "state"
    key = ResourceKey("Profile", name)
    flat = Flat({("name",): name, ("version",): 1}, frozenset())
    building = Building({("name",): name}, Sending(frozenset(), {}))
    store = FolderStore(root, "lab")
    store.set_id(key, 7)
    store.write_resource(key, flat)
    store.write_building(key, building)
    state = FolderStore(root, "lab").load()
    assert state.ids == {key: 7}
    assert state.previous == {key: flat}
    assert state.building == {key: building}
    assert {
        p.parent.relative_to(root / "lab").as_posix() for p in root.rglob("*.*")
    } == {
        ".",
        "resources/profiles",
        "building/profiles",
        "sending/profiles",
    }
    assert list(tmp_path.iterdir()) == [root]


@given(name=NAMES)
def test_any_name_saves_and_loads(
    tmp_path_factory: pytest.TempPathFactory, name: str
) -> None:
    root = tmp_path_factory.mktemp("state")
    key = ResourceKey("Edge", name)
    flat = Flat({("name",): name}, frozenset())
    store = FolderStore(root, "lab")
    store.set_id(key, 7)
    store.write_resource(key, flat)
    state = FolderStore(root, "lab").load()
    assert (state.ids, state.previous) == ({key: 7}, {key: flat})
    shutil.rmtree(root)


def test_a_long_name_the_engine_did_not_create_loads_by_its_name_line(
    tmp_path: Path,
) -> None:
    key = ResourceKey("Profile", LONG)
    flat = Flat({("name",): LONG}, frozenset())
    FolderStore(tmp_path, "lab").write_resource(key, flat)
    assert FolderStore(tmp_path, "lab").load().previous == {key: flat}


def test_a_renamed_long_name_loads_under_its_new_name(tmp_path: Path) -> None:
    old, new = (ResourceKey("Profile", LONG + end) for end in "ab")
    store = FolderStore(tmp_path, "lab")
    store.set_id(old, 7)
    store.write_resource(old, Flat({("name",): old.name}, frozenset()))
    store.rename(old, new)
    assert FolderStore(tmp_path, "lab").load().previous.keys() == {new}


def test_a_shortened_file_no_line_names_is_refused(tmp_path: Path) -> None:
    key = ResourceKey("Profile", LONG)
    FolderStore(tmp_path, "lab").write_resource(key, Flat({("a",): 1}, frozenset()))
    with pytest.raises(StateError, match="no line names the profile"):
        FolderStore(tmp_path, "lab").load()


def test_a_document_is_filed_under_its_encoded_name(tmp_path: Path) -> None:
    root = copy_hub_and_spokes(tmp_path)
    edges = root / folder_of("Edge")
    old = edges / "ut1-spoke-1.yaml"
    text = old.read_text().replace("name: ut1-spoke-1", "name: Branch A/B")
    old.unlink()
    plain = edges / "Branch.yaml"
    plain.write_text(text)
    with pytest.raises(DocumentError, match=r"Branch A%2FB\.yaml"):
        load_documents(root)
    plain.rename(edges / "Branch A%2FB.yaml")
    assert "Branch A/B" in load_documents(root).edges
