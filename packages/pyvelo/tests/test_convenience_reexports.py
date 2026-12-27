"""Tests for SDK-side convenience re-exports."""

import pyvelo
import pyvelo.client
import pyvelo.core
from pyvelo.client import exceptions
from pyvelo.core import path


class TestErrorReexports:
    def test_the_errors_are_importable_from_client_and_top_level(self) -> None:
        name = "ConfigConflictError"
        assert pyvelo.client.ConfigConflictError is exceptions.ConfigConflictError
        assert pyvelo.ConfigConflictError is exceptions.ConfigConflictError
        assert name in pyvelo.client.__all__
        assert name in pyvelo.__all__


class TestCoreReexports:
    def test_the_names_that_read_a_path_come_from_pyvelo_core(self) -> None:
        for name in ("Path", "Key", "key_text"):
            assert getattr(pyvelo.core, name) is getattr(path, name), name
            assert name in pyvelo.core.__all__, name
