import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.manage.flatten import FieldPath, parse_path, render_path
from pyvelo.manage.model import RESOURCES
from pyvelo.manage.model_path import setting_text
from pyvelo.manage.ownership import Kind


def test_render_path_examples() -> None:
    assert (
        render_path(("segments", "Global Segment", "vpn", "hubs"))
        == 'segments["Global Segment"].vpn.hubs'
    )
    assert (
        render_path(("bgp", "neighbors", "192.0.2.1", "remote_as"))
        == 'bgp.neighbors["192.0.2.1"].remote_as'
    )
    assert render_path(("1st", "a-b", "", 'q"')) == '["1st"].a-b[""]["q\\""]'


@given(st.lists(st.text(min_size=1), min_size=1))
def test_parse_path_inverts_render_path(segments: list[str]) -> None:
    path = tuple(segments)
    assert parse_path(render_path(path)) == path


@pytest.mark.parametrize("text", ["a.", ".a", "a..b", '["a"', "[1]", "a b", 'a["b"]c'])
def test_parse_path_rejects_malformed_text(text: str) -> None:
    with pytest.raises(ValueError, match="field path"):
        _ = parse_path(text)


def test_root_path_is_empty_text() -> None:
    assert render_path(()) == ""
    assert parse_path("") == ()


@pytest.mark.parametrize(
    ("kind", "path", "text"),
    [
        (
            "Profile",
            ("models", "edge6X0", "interfaces", "GE1", "mode"),
            'models["edge6X0"].interfaces["GE1"].mode',
        ),
        ("Edge", ("overrides", "interfaces", "GE1"), 'overrides.interfaces["GE1"]'),
        ("Edge", ("wan_links", "isp-a", "mode"), 'wan_links["isp-a"].mode'),
        ("AddressGroup", ("prefixes", "10.9.0.0/16"), 'prefixes["10.9.0.0/16"]'),
        ("Profile", ("segments", "S", "firewall", "a"), 'segments["S"].firewall["a"]'),
    ],
)
def test_an_entry_is_written_in_brackets_and_reads_back(
    kind: Kind, path: FieldPath, text: str
) -> None:
    assert setting_text(RESOURCES[kind], path) == text
    assert parse_path(text) == path
