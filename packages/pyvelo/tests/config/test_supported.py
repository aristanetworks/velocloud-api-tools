from pathlib import Path
from typing import Final

from lab_stages import snapshot
from pyvelo.config.load import load_documents
from pyvelo.config.read import read_snapshot
from pyvelo.config.supported import unsupported, unsupported_changes

DATA: Final = Path(__file__).parent / "hub_and_spokes"


def test_nothing_is_refused_yet() -> None:
    documents = load_documents(DATA)
    observed = read_snapshot(snapshot("38-transport-groups"))
    assert list(unsupported(documents)) == []
    assert [
        problem
        for key, resource in documents.resources()
        for problem in unsupported_changes(
            resource, observed[key].value if key in observed else None
        )
    ] == []
