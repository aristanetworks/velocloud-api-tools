import httpx2
import pytest
from pyvelo.client.exceptions import (
    VcoHiddenSecretError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
    VcoReadOnlyError,
    VcoUnconfirmedError,
)
from pyvelo.manage.bindings.calls.ids import CallRefusedError, OperationError
from pyvelo.manage.execute_failure import Fate, fate_of

CASES: list[tuple[Exception, Fate]] = [
    (OperationError("no profile"), Fate.UNSENT),
    (VcoReadOnlyError("edge/deleteEdge"), Fate.UNSENT),
    (VcoHiddenSecretError("edge/deleteEdge", "params.key"), Fate.UNSENT),
    (httpx2.ConnectError("refused"), Fate.UNSENT),
    (httpx2.ConnectTimeout("slow"), Fate.UNSENT),
    (httpx2.PoolTimeout("busy"), Fate.UNSENT),
    (CallRefusedError("in use"), Fate.REFUSED),
    (VcoOperationError("delete edge", "no", code=-32603), Fate.REFUSED),
    (VcoHttpError(403, "no"), Fate.REFUSED),
    (VcoRateLimitError(1), Fate.REFUSED),
    (httpx2.ReadTimeout("slow"), Fate.ANSWER_LOST),
    (httpx2.DecodingError("odd"), Fate.ANSWER_LOST),
    (VcoHttpError(500, "odd"), Fate.UNCLEAR),
    (VcoHttpError(502, "bad gateway"), Fate.UNCLEAR),
    (VcoUnconfirmedError("delete edge", "busy"), Fate.UNCLEAR),
]


@pytest.mark.parametrize(("error", "fate"), CASES, ids=[repr(e) for e, _ in CASES])
def test_a_call_that_raised_has_one_fate(error: Exception, fate: Fate) -> None:
    assert fate_of(error) is fate
