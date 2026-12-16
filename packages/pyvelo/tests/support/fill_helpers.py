from pyvelo.wire.fills import Fill, fill_for


def fill() -> Fill:
    found = fill_for("7.0.1.2")
    assert found is not None
    return found
