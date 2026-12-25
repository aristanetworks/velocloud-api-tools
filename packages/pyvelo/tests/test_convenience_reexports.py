"""Tests for SDK-side convenience re-exports."""

import pyvelo
import pyvelo.client
import pyvelo.core
from pyvelo.client import exceptions
from pyvelo.core import base, fields, path


class TestErrorReexports:
    def test_the_errors_are_importable_from_client_and_top_level(self) -> None:
        name = "ConfigConflictError"
        assert pyvelo.client.ConfigConflictError is exceptions.ConfigConflictError
        assert pyvelo.ConfigConflictError is exceptions.ConfigConflictError
        assert name in pyvelo.client.__all__
        assert name in pyvelo.__all__


class TestCoreReexports:
    def test_the_names_that_read_a_path_and_a_list_come_from_pyvelo_core(self) -> None:
        homes = {
            "list_kind": base,
            "ListKind": base,
            "Path": path,
            "Key": path,
            "key_text": path,
            "is_positional": fields,
            "get_name_of": fields,
        }
        for name, home in homes.items():
            assert getattr(pyvelo.core, name) is getattr(home, name), name
            assert name in pyvelo.core.__all__, name
