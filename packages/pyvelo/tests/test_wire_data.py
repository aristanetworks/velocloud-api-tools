from pyvelo.wire.families import family_of


def test_family_of_a_known_model() -> None:
    assert family_of("edge6X0") == family_of("edge6x0")
