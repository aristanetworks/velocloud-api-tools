import hashlib
import re
import shutil
from pathlib import Path
from typing import TypeAliasType

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st
from pydantic import TypeAdapter, ValidationError
from pyvelo.manage.file_names import document_stems, state_stem
from pyvelo.manage.load import folder_of, load_documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.common import EdgeName, Name, ObjectName
from pyvelo.manage.model.target import Target
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.state import Building, Sending, StateError
from pyvelo.manage.state_files import opened_store
from schedule_helpers import copy_hub_and_spokes
from state_helpers import assigned, flat, stored

NAMES = st.text(
    st.characters(exclude_categories=["Cs", "Cc"], exclude_characters="<>"),
    min_size=1,
    max_size=120,
)
LONG = "é" * 100


def stems_clash(one: str, other: str) -> bool:
    return state_stem(one).casefold() == state_stem(other).casefold()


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
def test_a_state_stem_percent_encodes_what_is_unsafe(name: str, stem: str) -> None:
    assert state_stem(name) == stem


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
    assert state_stem(name) == f"{head}~{digest}"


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
    file = Path(f"{state_stem(name)}.yaml")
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
    values = flat({("name",): name, ("version",): 1})
    building = Building({("name",): name}, Sending(frozenset(), {}))
    with opened_store(root, "lab") as store:
        assigned(store).set_id(key, 7)
        store.record(key, values)
        store.write_building(key, building)
    state = stored(root)
    assert state.ids == {key: 7}
    assert state.previous == {key: values}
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
    values = flat({("name",): name})
    with opened_store(root, "lab") as store:
        assigned(store).set_id(key, 7)
        store.record(key, values)
    state = stored(root)
    assert (state.ids, state.previous) == ({key: 7}, {key: values})
    shutil.rmtree(root)


def test_a_renamed_long_name_loads_under_its_new_name(tmp_path: Path) -> None:
    old, new = (ResourceKey("Profile", LONG + end) for end in "ab")
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(old, 7)
        store.record(old, flat({("name",): old.name}))
        store.rename(old, new, {})
    assert stored(tmp_path).previous.keys() == {new}


@pytest.mark.parametrize("name", ["ut1-spoke", LONG])
def test_a_file_no_ids_line_names_is_refused(tmp_path: Path, name: str) -> None:
    key = ResourceKey("Profile", name)
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(key, 7)
        store.record(key, flat({("name",): name}))
    (tmp_path / "lab/ids.yaml").unlink()
    with pytest.raises(
        StateError,
        match=rf"lab/resources/profiles/{state_stem(name)}\.yaml: no ID line",
    ):
        _ = stored(tmp_path)


@pytest.mark.parametrize(
    ("name", "plain"),
    [
        ("ut1-spoke", "ut1-spoke"),
        ("Branch A/B", "branch-a-b"),
        ("Café Zürich #2", "cafe-zurich-2"),
        ("Cafe\u0301", "cafe"),
        ("Straße 5", "strasse-5"),
        ("Site № 5", "site-no-5"),
        ("Acme™", "acmetm"),
        ("\U0001d400cme", "acme"),
        ("København", "kobenhavn"),
        ("ŁÓDŹ", "lodz"),
        ("Ærø", "aero"),
        ("Global_Segment 2.0", "global-segment-2-0"),
        ("../x", "x"),
        ("a" * 80, "a" * 80),
        ("a" * 81, "a" * 80 + "-8c48280d"),
        ("東京", "130016b2"),
    ],
)
def test_a_document_is_named_in_lowercase_with_dashes(name: str, plain: str) -> None:
    assert document_stems(name).plain == plain


@given(NAMES, NAMES)
def test_two_names_never_share_a_hashed_file(one: str, other: str) -> None:
    assume(one != other)
    assert document_stems(one).hashed != document_stems(other).hashed


@given(NAMES)
def test_a_document_file_name_is_lowercase_words_and_dashes(name: str) -> None:
    for stem in document_stems(name):
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", stem)
        assert len(stem) <= 89


def file_spoke_1_as(root: Path, *files: tuple[str, str]) -> None:
    source = root / folder_of("Edge") / "ut1-spoke-1.yaml"
    text = source.read_text()
    source.unlink()
    for name, stem in files:
        named = text.replace("name: ut1-spoke-1", f"name: {name}")
        source.with_name(f"{stem}.yaml").write_text(named)


@pytest.mark.parametrize(
    ("one", "other"), [("Branch A", "Branch-A"), ("東京 2", "大阪 2")]
)
def test_two_objects_whose_names_give_one_file_name_both_load(
    tmp_path: Path, one: str, other: str
) -> None:
    plain, hashed = document_stems(one).plain, document_stems(other).hashed
    assert document_stems(other).plain == plain
    root = copy_hub_and_spokes(tmp_path)
    file_spoke_1_as(root, (one, plain), (other, hashed))
    assert {one, other} <= load_documents(root).edges.keys()


def test_a_document_under_another_file_name_is_refused_with_the_right_ones(
    tmp_path: Path,
) -> None:
    root = copy_hub_and_spokes(tmp_path)
    file_spoke_1_as(root, ("Branch A/B", "Branch A%2FB"))
    with pytest.raises(DocumentError) as caught:
        load_documents(root)
    [problem] = caught.value.problems
    assert problem.message == (
        "'Branch A/B' belongs in branch-a-b.yaml, or in branch-a-b-b4eed5b1.yaml if"
        " another object has that file; found in Branch A%2FB.yaml; rename the file or"
        " change the name"
    )


def test_a_document_with_only_one_file_name_is_refused_with_that_one(
    tmp_path: Path,
) -> None:
    root = copy_hub_and_spokes(tmp_path)
    file_spoke_1_as(root, ("東京", "tokyo"))
    with pytest.raises(DocumentError) as caught:
        load_documents(root)
    [problem] = caught.value.problems
    assert problem.message == (
        "'東京' belongs in 130016b2.yaml; found in tokyo.yaml; rename the file or"
        " change the name"
    )


@pytest.mark.parametrize("stem", ["branch-a-b", "branch-a-b-b4eed5b1"])
def test_a_document_loads_from_either_of_its_file_names(
    tmp_path: Path, stem: str
) -> None:
    root = copy_hub_and_spokes(tmp_path)
    file_spoke_1_as(root, ("Branch A/B", stem))
    assert "Branch A/B" in load_documents(root).edges


def test_a_state_file_keeps_the_exact_name(tmp_path: Path) -> None:
    key = ResourceKey("Profile", "Branch A/B")
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(key, 7)
        store.record(key, flat({("name",): key.name}))
    assert (tmp_path / "lab/resources/profiles/Branch A%2FB.yaml").is_file()
