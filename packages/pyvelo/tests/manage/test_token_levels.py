from typing import Final

import pytest
from pydantic import SecretStr
from pyvelo.manage.tokens.saved.file import OwnedToken, SavedToken, VcoTokens
from pyvelo.manage.tokens.vco.levels import (
    EnterpriseLevel,
    Level,
    MspLevel,
    OperatorLevel,
    with_token,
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
MSP: Final = MspLevel(owner_id=7, name="Northwind", user_id=6)
ENTERPRISE: Final = EnterpriseLevel(owner_id=8, name="Northwind", user_id=6)


@pytest.mark.parametrize(
    ("level", "token", "kept"),
    [
        (OperatorLevel(), OPERATORS, VcoTokens(operator=OPERATORS)),
        (MSP, OWNED, VcoTokens(msps={7: OWNED})),
        (ENTERPRISE, OWNED, VcoTokens(enterprises={8: OWNED})),
    ],
)
def test_a_token_is_kept_at_its_level(
    level: Level, token: SavedToken, kept: VcoTokens
) -> None:
    assert with_token(VcoTokens(), level, token) == kept


@pytest.mark.parametrize(
    ("level", "token"),
    [(OperatorLevel(), OWNED), (MSP, OPERATORS), (ENTERPRISE, OPERATORS)],
)
def test_a_token_of_another_level_is_not_kept(level: Level, token: SavedToken) -> None:
    with pytest.raises(TypeError, match=type(level).__name__):
        _ = with_token(VcoTokens(), level, token)
