"""Tests for SDK-side convenience re-exports."""

import pytest
import pyvelo
import pyvelo.client
from pyvelo.client import exceptions


class TestErrorReexports:
    @pytest.mark.parametrize(
        "name",
        ["ConfigConflictError", "VcoNothingChangedError", "VcoUnconfirmedError"],
    )
    def test_the_errors_are_importable_from_client_and_top_level(
        self, name: str
    ) -> None:
        error = vars(exceptions)[name]
        assert vars(pyvelo.client)[name] is error
        assert vars(pyvelo)[name] is error
        assert name in pyvelo.client.__all__
        assert name in pyvelo.__all__
