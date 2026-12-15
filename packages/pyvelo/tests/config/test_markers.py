from pyvelo.config.markers import KeysOfSite, keys_of_sites, map_keys, marker_sites
from pyvelo.config.model import Edge, ResourceKey
from pyvelo.config.ownership import KeysOf, Ref


def test_keys_of_sites() -> None:
    assert keys_of_sites() == (
        KeysOfSite(
            "Edge", ("vlans",), KeysOf("profile", ("vlans",), cascade=True), "Profile"
        ),
    )


def test_marker_sites_walk_a_value_missing_a_field() -> None:
    sites = list(marker_sites(Edge.model_construct(name="e", profile="p")))
    assert [(s.marker, s.value, s.path) for s in sites if s.path == ("profile",)] == [
        (Ref("Profile"), "p", ("profile",))
    ]


def test_a_ref_site_targets_the_resource_it_names() -> None:
    sites = list(marker_sites(Edge.model_construct(name="e", profile="p")))
    (ref,) = (s for s in sites if s.path == ("profile",))
    keys_of = [s for s in sites if isinstance(s.marker, KeysOf)]
    assert ref.target == ResourceKey("Profile", "p")
    assert keys_of
    assert all(s.target is None for s in keys_of)


def test_map_keys_keep_the_map_order() -> None:
    assert map_keys({"b": 1, "a": 2}) == ("b", "a")
    assert map_keys(None, ("vlans",)) == ()
