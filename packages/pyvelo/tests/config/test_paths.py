import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.config.flatten import parse_path, render_path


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
