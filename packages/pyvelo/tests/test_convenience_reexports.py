"""Tests for SDK-side convenience re-exports."""

import pyvelo
import pyvelo.client
from pyvelo.client import exceptions


class TestErrorReexports:
    def test_the_errors_are_importable_from_client_and_top_level(self) -> None:
        name = "ConfigConflictError"
        assert pyvelo.client.ConfigConflictError is exceptions.ConfigConflictError
        assert pyvelo.ConfigConflictError is exceptions.ConfigConflictError
        assert name in pyvelo.client.__all__
        assert name in pyvelo.__all__
