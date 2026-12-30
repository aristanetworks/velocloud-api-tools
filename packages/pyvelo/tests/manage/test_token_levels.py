from typing import Final

import pytest
from pydantic import SecretStr
from pyvelo.manage.tokens.saved.file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.tokens.vco.levels import (
    ENTERPRISE,
    MSP,
    Entry,
    OperatorEntry,
    OperatorLevel,
    OwnedEntry,
    OwnedLevel,
    saved_token,
    with_entry,
    without_token,
)
from token_vco import CREATED

OPERATORS: Final = SavedToken(
    token=SecretStr("invented"),
    token_id=5,
    user="kim@example.invalid",
    user_id=6,
    expires=CREATED,
    lifetime_days=30,
)
OWNED: Final = OwnedToken(**dict(OPERATORS), name="Northwind")
NORTHWIND: Final = OwnedLevel(kind=MSP, owner_id=7, name="Northwind", user_id=6)
BAKERY: Final = OwnedLevel(kind=ENTERPRISE, owner_id=8, name="Northwind", user_id=6)


@pytest.mark.parametrize(
    ("entry", "kept"),
    [
        (OperatorEntry(OperatorLevel(), OPERATORS), VcoTokens(operator=OPERATORS)),
        (OwnedEntry(NORTHWIND, OWNED), VcoTokens(msps={7: OWNED})),
        (OwnedEntry(BAKERY, OWNED), VcoTokens(enterprises={8: OWNED})),
    ],
)
def test_a_token_is_kept_at_its_level(entry: Entry, kept: VcoTokens) -> None:
    assert with_entry(VcoTokens(), entry) == kept
    assert saved_token(kept, entry.level) == entry.token
    assert without_token(kept, entry.level) == VcoTokens()
