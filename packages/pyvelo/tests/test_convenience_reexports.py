"""Tests for SDK-side convenience re-exports."""

import pyvelo
import pyvelo.client
from pyvelo.client import exceptions


class TestSaveErrorReexports:
    def test_save_errors_are_importable_from_client_and_top_level(self) -> None:
        for name in (
            "ConfigConflictError",
            "HubListError",
            "LayerUnknownError",
            "UnboundError",
        ):
            error = getattr(exceptions, name)
            assert getattr(pyvelo.client, name) is error
            assert getattr(pyvelo, name) is error
            assert name in pyvelo.client.__all__
            assert name in pyvelo.__all__
