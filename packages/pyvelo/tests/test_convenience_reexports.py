"""Tests for SDK-side convenience re-exports."""

import pyvelo
import pyvelo.client
import pyvelo.core
from pyvelo.client import exceptions
from pyvelo.core import base, errors, fields, mending, merge, patch, path, rebase


class TestSaveErrorReexports:
    def test_save_errors_are_importable_from_client_and_top_level(self) -> None:
        for module, names in (
            (
                exceptions,
                (
                    "ComposedModuleError",
                    "ConfigConflictError",
                    "DanglingReferenceError",
                    "FixedListError",
                    "HubListError",
                    "LayerUnknownError",
                    "LossyFieldError",
                    "ModuleWriteError",
                    "RefsDroppedError",
                    "RefsNotLoadedError",
                    "SegmentSetError",
                    "WriteNotAppliedError",
                    "WriteOutcomeUnknownError",
                ),
            ),
            (errors, ("GroupOwnershipError", "UnboundError")),
        ):
            for name in names:
                error = getattr(module, name)
                assert getattr(pyvelo.client, name) is error
                assert getattr(pyvelo, name) is error
                assert name in pyvelo.client.__all__
                assert name in pyvelo.__all__


class TestPatchToolReexports:
    def test_the_names_a_tool_over_patches_uses_come_from_pyvelo_core(self) -> None:
        homes = {
            "list_kind": base,
            "ListKind": base,
            "select_items": merge,
            "nest_patch": merge,
            "address_path": merge,
            "position_of": patch,
            "patch_key": patch,
            "Path": path,
            "Key": path,
            "key_text": path,
            "item_key_text": rebase,
            "is_positional": fields,
            "get_name_of": fields,
        }
        for name, home in homes.items():
            assert getattr(pyvelo.core, name) is getattr(home, name), name
            assert name in pyvelo.core.__all__, name

    def test_the_kind_of_a_patch_error_comes_from_pyvelo_core(self) -> None:
        assert pyvelo.core.PatchErrorKind is patch.PatchErrorKind
        assert "PatchErrorKind" in pyvelo.core.__all__


class TestMendingReexports:
    def test_the_mending_names_come_from_pyvelo_core(self) -> None:
        for name in ("MendingKind", "MendingPatch", "backhaul_hub_mending"):
            assert getattr(pyvelo.core, name) is getattr(mending, name), name
            assert name in pyvelo.core.__all__, name
