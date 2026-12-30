import functools
import operator
import shutil
from pathlib import Path, PurePosixPath
from typing import NamedTuple

import pytest
import yaml
from pydantic import BaseModel
from pyvelo.manage.file_names import document_stems
from pyvelo.manage.flatten import flatten, under, within
from pyvelo.manage.load import load_documents
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import FirewallMatch
from pyvelo.manage.model_path import without_tags
from pyvelo.manage.problems import DocumentError, Problem
from pyvelo.manage.yaml import load_yaml
from schedule_documents import DOCS
from schedule_helpers import copy_hub_and_spokes, edit

SPOKE = PurePosixPath("profiles/ut1-spoke.yaml")
SPOKE_1 = PurePosixPath("edges/ut1-spoke-1.yaml")


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return copy_hub_and_spokes(tmp_path)


def problems_of(root: Path) -> tuple[Problem, ...]:
    with pytest.raises(DocumentError) as caught:
        load_documents(root)
    return caught.value.problems


def test_hub_and_spokes_loads(root: Path) -> None:
    docs = load_documents(root)
    assert docs.target.name == "lab"
    assert sorted(docs.profiles) == ["ut1-hub", "ut1-spoke"]
    assert sorted(docs.edges) == ["ut1-hub-1", "ut1-spoke-1", "ut1-spoke-2"]
    assert sorted(docs.address_groups) == ["ut1-dc-servers"]
    assert len(list(docs.resources())) == 6
    key = ResourceKey("Profile", "ut1-spoke")
    assert docs.get(key) is docs.profiles["ut1-spoke"]
    assert docs.get(ResourceKey("Edge", "nope")) is None
    assert docs.files[key] == SPOKE


def test_resource_names_are_the_files_names_by_kind_plus_extra() -> None:
    assert DOCS.resource_names([ResourceKey("Edge", "x")]) == {
        "AddressGroup": frozenset({"ut1-dc-servers"}),
        "Profile": frozenset({"ut1-hub", "ut1-spoke"}),
        "Edge": frozenset({"ut1-hub-1", "ut1-spoke-1", "ut1-spoke-2", "x"}),
    }


def test_dot_folders_are_skipped(root: Path) -> None:
    (root / ".git").mkdir()
    (root / ".git" / "stray.yaml").write_text("not: [valid")
    load_documents(root)


TAKEN_OVER = """\
overrides:
  interfaces:
    GE3: {mode: wan, addressing: dhcp, advertise: false}
  vlans:
    guest: {address: 10.1.20.1/24, advertise: true}
local_vlans:
  cams: {vlan_id: 40, address: 10.1.40.1/24, advertise: true}
"""


@pytest.mark.parametrize(
    ("file", "path"),
    [
        (SPOKE, "models.edge6X0.interfaces.GE3"),
        (SPOKE, "models.edge6X0.interfaces.SFP1"),
        (SPOKE, "vlans.corp"),
        (SPOKE_1, "overrides.interfaces.GE3"),
        (SPOKE_1, "overrides.vlans.guest"),
        (SPOKE_1, "local_vlans.cams"),
    ],
)
def test_a_port_or_vlan_that_does_not_state_advertise_is_refused(
    root: Path, file: PurePosixPath, path: str
) -> None:
    edit(root, SPOKE_1, "  GE3: {}\n", "")
    edit(root, SPOKE_1, "  guest: {address: 10.1.20.1/24}\n", "")
    with (root / SPOKE_1).open("a") as edge:
        edge.write(TAKEN_OVER)
    load_documents(root)
    document = yaml.safe_load((root / file).read_text())
    del functools.reduce(operator.getitem, path.split("."), document)["advertise"]
    (root / file).write_text(yaml.safe_dump(document))
    told = "not stated; write advertise: true or advertise: false"
    assert problems_of(root) == (Problem(file, f"{path}.advertise", told),)


def test_another_field_that_is_missing_is_said_to_be_required(root: Path) -> None:
    edit(
        root,
        str(SPOKE),
        "GE3: {mode: wan, addressing: dhcp,",
        "GE3: {mode: wan,",
    )
    location = "models.edge6X0.interfaces.GE3.addressing"
    assert problems_of(root)[0] == Problem(SPOKE, location, "Field required")


@pytest.mark.parametrize(
    ("model", "loc", "path"),
    [
        (Edge, "lags.LAG1.lan.address", "lags.LAG1.address"),
        (Edge, "overrides.interfaces.GE3.wan.rpf", "overrides.interfaces.GE3.rpf"),
        (Edge, "wan_links.a.bandwidth.manual.up_mbps", "wan_links.a.bandwidth.up_mbps"),
        (
            Edge,
            "wan_links.a.bandwidth.measured.measured",
            "wan_links.a.bandwidth.measured",
        ),
        (Profile, "vlans.v.addressing.shared.address", "vlans.v.addressing.address"),
        (Profile, "vlans.shared.addressing", "vlans.shared.addressing"),
    ],
)
def test_a_problem_path_names_no_union_member(
    model: type[BaseModel], loc: str, path: str
) -> None:
    assert without_tags(model, tuple(loc.split("."))) == tuple(path.split("."))


def test_untagged_off_is_a_string_not_a_boolean() -> None:
    assert load_yaml("untagged: off\n", SPOKE) == {"untagged": "off"}


def test_untagged_off_fails_as_unknown_vlan(root: Path) -> None:
    edit(root, str(SPOKE), "untagged: drop", "untagged: off")
    [problem] = problems_of(root)
    assert problem.file == SPOKE
    assert "off" in problem.message
    assert "boolean" not in problem.message.lower()


def test_vlan_named_no_is_a_string(root: Path) -> None:
    edit(
        root,
        str(SPOKE),
        "  voice:\n",
        "  no:\n    vlan_id: 40\n    addressing: {mode: per_edge}\n"
        "    advertise: true\n  voice:\n",
    )
    assert "no" in load_documents(root).profiles["ut1-spoke"].vlans


def test_yaml_one_point_one_scalars_stay_strings_or_fail() -> None:
    data = load_yaml("a: yes\nb: 0o17\nc: 0777\nd: 1:30\ne: 2001-01-01\n", SPOKE)
    assert data == {"a": "yes", "b": 15, "c": 777, "d": "1:30", "e": "2001-01-01"}


def test_sexagesimal_lease_is_refused(root: Path) -> None:
    edit(root, str(SPOKE), "lease: 4h", "lease: 1:30")
    [problem] = problems_of(root)
    assert problem.file == SPOKE
    assert problem.location == "vlans.guest.dhcp.lease"


def test_duplicate_key_names_its_line(root: Path) -> None:
    path = root / SPOKE
    path.write_text(path.read_text() + "vlans: {}\n")
    line = len(path.read_text().splitlines())
    [problem] = problems_of(root)
    assert problem.file == SPOKE
    assert problem.location == f"line {line}"
    assert "duplicate key 'vlans'" in problem.message


@pytest.mark.parametrize("text", ["", "# only a comment\n", "---\n"])
def test_empty_documents_are_refused(text: str) -> None:
    with pytest.raises(DocumentError) as caught:
        load_yaml(text, SPOKE)
    assert caught.value.problems == (Problem(SPOKE, "", "file is empty"),)


def test_two_documents_are_refused() -> None:
    with pytest.raises(DocumentError) as caught:
        load_yaml("a: 1\n---\nb: 2\n", SPOKE)
    assert "more than one document" in caught.value.problems[0].message


def test_syntax_error_names_its_line() -> None:
    with pytest.raises(DocumentError) as caught:
        load_yaml("a: 1\nb: [\n", SPOKE)
    [problem] = caught.value.problems
    assert problem.file == SPOKE
    assert problem.location.startswith("line ")


@pytest.mark.parametrize(
    "line",
    [
        'x: "\x00"',
        "x: !!timestamp 2001-01-01",
        "x: !!int one",
        "x: !!float one",
        "x: !!set {a}",
        f"x: {'1' * 5000}",
        f"x: {'[' * 3000}",
        r'x: "\UFFFFFFFF"',
    ],
    ids=["control", "timestamp", "int", "float", "set", "digits", "depth", "escape"],
)
def test_a_value_yaml_cannot_give_names_its_line(root: Path, line: str) -> None:
    path = root / SPOKE
    path.write_text(f"{path.read_text()}{line}\n")
    [problem] = problems_of(root)
    assert problem.file == SPOKE
    assert problem.location == f"line {len(path.read_text().splitlines())}"


def test_tags_that_state_a_json_type_are_read() -> None:
    text = "a: !!str 5\nb: !!int '5'\nc: !!float 5\nd: !!seq [!!null x]\ne: !!map {}\n"
    data = load_yaml(text, SPOKE)
    assert data == {"a": "5", "b": 5, "c": 5.0, "d": [None], "e": {}}


def test_names_differing_only_in_case_collide(root: Path) -> None:
    text = (root / SPOKE).read_text().replace("name: ut1-spoke", "name: UT1-Spoke")
    file = f"profiles/{document_stems('UT1-Spoke').hashed}.yaml"
    (root / file).write_text(text)
    [problem] = problems_of(root)
    assert problem.file == PurePosixPath("profiles/ut1-spoke.yaml")
    assert "differs only in case" in problem.message
    assert file in problem.message


def test_one_name_in_both_of_its_files_collides(root: Path) -> None:
    file = f"profiles/{document_stems('ut1-spoke').hashed}.yaml"
    shutil.copy(root / SPOKE, root / file)
    [problem] = problems_of(root)
    assert problem == Problem(SPOKE, "name", f"'ut1-spoke' is in {file} already")


def test_yml_extension_is_refused(root: Path) -> None:
    shutil.copy(root / SPOKE, root / "profiles" / "ut1-spoke.yml")
    [problem] = problems_of(root)
    assert problem == Problem(
        PurePosixPath("profiles/ut1-spoke.yml"), "", "use the .yaml extension"
    )


def test_yaml_in_the_wrong_place_is_refused(root: Path) -> None:
    shutil.copy(root / SPOKE, root / "notes.yaml")
    [problem] = problems_of(root)
    assert problem.file == PurePosixPath("notes.yaml")


def test_a_file_must_be_named_for_its_resource(root: Path) -> None:
    edit(root, str(SPOKE), "name: ut1-spoke", "name: other")
    [problem] = problems_of(root)
    assert problem.file == SPOKE
    assert problem.location == "name"
    assert "ut1-spoke" in problem.message
    assert "other" in problem.message


def test_a_name_that_is_no_text_is_a_problem_naming_its_file(root: Path) -> None:
    edit(root, str(SPOKE), "name: ut1-spoke", 'name: "a\\ud800"')
    [problem] = problems_of(root)
    assert (problem.file, problem.location) == (SPOKE, "name")


def test_kind_must_match_folder(root: Path) -> None:
    edit(root, str(SPOKE), "kind: Profile", "kind: Edge")
    [problem] = problems_of(root)
    assert problem.file == SPOKE
    assert problem.location == "kind"
    assert "'Profile'" in problem.message


def test_missing_target_is_a_problem(root: Path) -> None:
    (root / "target.yaml").unlink()
    assert problems_of(root) == (
        Problem(PurePosixPath("target.yaml"), "", "file is missing"),
    )


def test_a_lease_the_vco_refuses_is_refused(root: Path) -> None:
    edit(root, str(SPOKE), "lease: 4h", "lease: 2h")
    [problem] = problems_of(root)
    assert (problem.location, problem.message) == (
        "vlans.guest.dhcp.lease",
        "a lease of 2h is refused by the VCO; write one of 15m, 1h, 4h, 12h, 24h, 168h",
    )


def test_every_broken_file_is_reported(root: Path) -> None:
    edit(root, str(SPOKE), "lease: 4h", "lease: 1:30")
    edit(root, "edges/ut1-hub-1.yaml", "model: edge6X0", "model: nope")
    files = {problem.file for problem in problems_of(root)}
    assert files == {SPOKE, PurePosixPath("edges/ut1-hub-1.yaml")}


def test_document_error_is_one_line_per_problem() -> None:
    error = DocumentError(
        (
            Problem(SPOKE, "name", "bad"),
            Problem(None, "", "worse"),
        )
    )
    assert str(error) == "profiles/ut1-spoke.yaml:name: bad\nworse"


@pytest.mark.parametrize("text", ["a: 1\n? [1, 2]\n: x\n", "a: 1\nb: {? {x: 1}: y}\n"])
def test_unhashable_key_is_a_problem_at_its_line(text: str) -> None:
    with pytest.raises(DocumentError) as caught:
        load_yaml(text, SPOKE)
    [problem] = caught.value.problems
    assert problem.location == "line 2"
    assert "unhashable" in problem.message


def test_unhashable_key_does_not_hide_other_files(root: Path) -> None:
    (root / SPOKE).write_text("kind: Profile\nname: ut1-spoke\n? [1, 2]\n: x\n")
    edit(root, "edges/ut1-hub-1.yaml", "model: edge6X0", "model: nope")
    files = {problem.file for problem in problems_of(root)}
    assert files == {SPOKE, PurePosixPath("edges/ut1-hub-1.yaml")}


def test_each_in_file_problem_is_its_own_problem(root: Path) -> None:
    edit(root, str(SPOKE), "vlan_id: 20", "vlan_id: 10")
    edit(
        root,
        str(SPOKE),
        "GE1: {mode: access, vlan: corp}",
        "GE1: {mode: access, vlan: nope}",
    )
    with pytest.raises(DocumentError) as caught:
        load_documents(root)
    assert caught.value.problems == (
        Problem(
            SPOKE,
            "vlans",
            "VLAN ID 10 is used by corp, guest; give each VLAN its own ID",
        ),
        Problem(
            SPOKE,
            "models.edge6X0.interfaces.GE1.vlan",
            "unknown VLAN nope; name one of the profile's vlans: corp, guest, voice",
        ),
    )
    assert len(str(caught.value).splitlines()) == 2


EMPTY = "the key is empty; give a value or leave the key out"
FIREWALL_RULE = "destination: {address_group: ut1-dc-servers}"


class EmptyKey(NamedTuple):
    file: str
    old: str
    new: str
    location: str


@pytest.mark.parametrize("empty", ["", " null", " ~"])
@pytest.mark.parametrize(
    "case",
    [
        EmptyKey("target.yaml", "name: lab\n", "name: lab\nretire:{}\n", "retire"),
        EmptyKey(
            "objects/address-groups/ut1-dc-servers.yaml",
            "prefixes:",
            "domains:{}\nprefixes:",
            "domains",
        ),
        EmptyKey("edges/ut1-spoke-1.yaml", "  GE1: {}", "  GE1:{}", "interfaces.GE1"),
        EmptyKey(
            str(SPOKE),
            "dhcp: {mode: server, lease: 24h}\n  guest:",
            "dhcp:{}\n  guest:",
            "vlans.corp.dhcp",
        ),
        EmptyKey(
            str(SPOKE),
            FIREWALL_RULE,
            "destination:{}",
            'segments["Global Segment"].firewall["0"].match.destination',
        ),
    ],
)
def test_a_key_stated_empty_is_refused_at_its_path(
    root: Path, empty: str, case: EmptyKey
) -> None:
    edit(root, case.file, case.old, case.new.format(empty))
    expected = Problem(PurePosixPath(case.file), case.location, EMPTY)
    assert problems_of(root) == (expected,)


def test_an_absent_ordinary_field_is_its_none_value_and_owned(root: Path) -> None:
    edit(root, str(SPOKE), FIREWALL_RULE, "{}")
    segment = load_documents(root).profiles["ut1-spoke"].segments[GLOBAL_SEGMENT]
    assert segment.firewall[0].match.destination is None
    flat = flatten(segment)
    assert flat.leaves[("firewall", "block-x")] == {
        "name": "block-x",
        "match": dict.fromkeys(FirewallMatch.model_fields),
        "action": "deny",
    }
    assert flat.left == {("default_rules",)}


def test_an_absent_owned_when_stated_field_is_left_to_the_vco(root: Path) -> None:
    profile = load_documents(root).profiles["ut1-spoke"]
    assert profile.segments[GLOBAL_SEGMENT].default_rules is None
    assert ("segments", GLOBAL_SEGMENT, "default_rules") in flatten(profile).left


def test_an_empty_collection_is_stated_empty_and_owned(root: Path) -> None:
    edit(
        root,
        str(SPOKE),
        "    business_policy:\n      - name: critical-app\n        match:\n"
        "          application: Salesforce\n        action:\n          priority: high\n"
        "          routes: {edges: auto, nsds: auto}\n",
        "    business_policy: []\n",
    )
    profile = load_documents(root).profiles["ut1-spoke"]
    assert profile.segments[GLOBAL_SEGMENT].business_policy == ()
    rules = ("segments", GLOBAL_SEGMENT, "business_policy")
    flat = flatten(profile)
    assert not within(rules, flat.left)
    assert not under(flat.leaves, [rules])


EMPTY_ITEM = "the list item is empty; give a value or remove the item"


@pytest.mark.parametrize(
    "case",
    [
        EmptyKey(
            "objects/address-groups/ut1-dc-servers.yaml",
            "prefixes: [10.99.0.0/16]",
            "prefixes:\n  - 10.99.0.0/16\n  -\n",
            'prefixes["1"]',
        ),
        EmptyKey(
            str(SPOKE),
            "vlans: [corp, guest, voice]",
            "vlans: [corp, ~, voice]",
            'models.edge6X0.interfaces.GE2.vlans["1"]',
        ),
    ],
)
def test_a_list_item_stated_empty_is_refused_at_its_path(
    root: Path, case: EmptyKey
) -> None:
    edit(root, case.file, case.old, case.new)
    expected = Problem(PurePosixPath(case.file), case.location, EMPTY_ITEM)
    assert problems_of(root) == (expected,)
