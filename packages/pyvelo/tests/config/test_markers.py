from pyvelo.config.markers import keys_of_sites, marker_sites
from pyvelo.config.model import Edge
from pyvelo.config.ownership import KeysOf, Ref


def test_keys_of_sites() -> None:
    assert keys_of_sites() == (
        ("Edge", ("vlans",), KeysOf("profile", ("vlans",), cascade=True), "Profile"),
    )


def test_marker_sites_walk_a_value_missing_a_field() -> None:
    sites = list(marker_sites(Edge.model_construct(name="e", profile="p")))
    assert [(s.marker, s.value, s.path) for s in sites if s.path == ("profile",)] == [
        (Ref("Profile"), "p", ("profile",))
    ]
