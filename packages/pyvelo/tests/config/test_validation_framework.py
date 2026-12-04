# ruff: noqa: E402 (skipped before it imports what the switch removed)
import pytest

pytest.skip(reason="ported in the switch", allow_module_level=True)

"""Tests for the validation framework.

Types, registry, decorator, and pipeline integration.
"""

from datetime import UTC, datetime
from typing import TypedDict

import pytest
from pyvelo.client.enums.configuration import (
    ConfigurationModuleName,
    ConfigurationModuleType,
)
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.schemas.configuration import (
    AnyConfigurationModule,
    EnterpriseConfigurationProfile,
    FirewallConfigurationModule,
)
from pyvelo.config.errors import SaveValidationError
from pyvelo.config.pipeline import ConfigPipeline, build_default_pipeline
from pyvelo.config.resolver import ResolverContext
from pyvelo.config.resolvers.edge import EdgeResolver
from pyvelo.config.state import ConfigState
from pyvelo.config.validation import (
    ConfigStateLike,
    ValidationError,
    ValidationResult,
    ValidatorRegistry,
    validator,
)
from pyvelo.core.layers import Profile
from pyvelo.core.rebase import Path
from pyvelo.testing import MockVcoClient

_TS = datetime(2024, 1, 1, tzinfo=UTC)


class _ModuleKwargs(TypedDict):
    created: datetime
    modified: datetime
    type_: ConfigurationModuleType
    description: str | None
    configuration_id: int
    enterprise_logical_id: None
    schema_version: None
    version: str
    metadata: None


def _mod_kwargs() -> _ModuleKwargs:
    return _ModuleKwargs(
        created=_TS,
        modified=_TS,
        type_=ConfigurationModuleType.ENTERPRISE,
        description=None,
        configuration_id=100,
        enterprise_logical_id=None,
        schema_version=None,
        version="0",
        metadata=None,
    )


def _make_state(modules: list[AnyConfigurationModule[Profile]]) -> ConfigState:
    return ConfigState(
        edge_config=None,
        profile_config=EnterpriseConfigurationProfile(
            name="Test Profile", id_=1, modules=modules
        ),
        target_type="profile",
        resolver_context=ResolverContext(),
    )


# --- ValidationResult tests ---


class TestValidationResult:
    def test_empty_is_valid(self) -> None:
        r = ValidationResult()
        assert r.is_valid is True

    def test_with_errors_is_invalid(self) -> None:
        r = ValidationResult(
            errors=[ValidationError(path=Path(("x",)), message="bad", code="err")]
        )
        assert r.is_valid is False

    def test_with_only_warnings_is_valid(self) -> None:
        r = ValidationResult(
            warnings=[
                ValidationError(
                    path=Path(("x",)), message="warn", code="w", severity="warning"
                )
            ]
        )
        assert r.is_valid is True

    def test_merge(self) -> None:
        r1 = ValidationResult(
            errors=[ValidationError(path=Path(("a",)), message="a", code="a")]
        )
        r2 = ValidationResult(
            errors=[ValidationError(path=Path(("b",)), message="b", code="b")],
            warnings=[
                ValidationError(
                    path=Path(("c",)), message="c", code="c", severity="warning"
                )
            ],
        )
        r1.merge(r2)
        assert len(r1.errors) == 2
        assert len(r1.warnings) == 1


# --- ValidatorRegistry tests ---


class TestValidatorRegistry:
    def test_register_and_run(self) -> None:
        registry = ValidatorRegistry()

        @validator(
            module=ConfigurationModuleName.FIREWALL, phases=["write"], registry=registry
        )
        def my_validator(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(path=Path(("test",)), message="fail", code="test")
                ]
            )

        assert my_validator.modules == [ConfigurationModuleName.FIREWALL]
        state = _make_state([])
        result = registry.run(state, phase="write")
        assert len(result.errors) == 1

    def test_phase_filtering(self) -> None:
        registry = ValidatorRegistry()

        @validator(
            module=ConfigurationModuleName.FIREWALL, phases=["write"], registry=registry
        )
        def write_only(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[ValidationError(path=Path(("w",)), message="w", code="w")]
            )

        @validator(
            module=ConfigurationModuleName.FIREWALL, phases=["read"], registry=registry
        )
        def read_only(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[ValidationError(path=Path(("r",)), message="r", code="r")]
            )

        assert write_only.phases == ["write"]
        assert read_only.phases == ["read"]
        state = _make_state([])

        # Only write-phase validator should run
        result = registry.run(state, phase="write")
        assert len(result.errors) == 1
        assert result.errors[0].path == "w"

        # Only read-phase validator should run
        result = registry.run(state, phase="read")
        assert len(result.errors) == 1
        assert result.errors[0].path == "r"

    def test_module_filtering(self) -> None:
        registry = ValidatorRegistry()

        @validator(
            module=ConfigurationModuleName.FIREWALL, phases=["write"], registry=registry
        )
        def fw_validator(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[ValidationError(path=Path(("fw",)), message="fw", code="fw")]
            )

        @validator(
            module=ConfigurationModuleName.QOS, phases=["write"], registry=registry
        )
        def qos_validator(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[ValidationError(path=Path(("qos",)), message="qos", code="qos")]
            )

        assert fw_validator.modules == [ConfigurationModuleName.FIREWALL]
        assert qos_validator.modules == [ConfigurationModuleName.QOS]
        state = _make_state([])

        # Only firewall validator
        result = registry.run(
            state, phase="write", modules=[ConfigurationModuleName.FIREWALL]
        )
        assert len(result.errors) == 1
        assert result.errors[0].path == "fw"

        # Only QOS validator
        result = registry.run(
            state, phase="write", modules=[ConfigurationModuleName.QOS]
        )
        assert len(result.errors) == 1
        assert result.errors[0].path == "qos"

    def test_multi_module_validator(self) -> None:
        registry = ValidatorRegistry()

        @validator(
            modules=[ConfigurationModuleName.FIREWALL, ConfigurationModuleName.QOS],
            phases=["write"],
            registry=registry,
        )
        def cross_validator(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(
                        path=Path(("cross",)), message="cross", code="cross"
                    )
                ]
            )

        assert cross_validator.modules == [
            ConfigurationModuleName.FIREWALL,
            ConfigurationModuleName.QOS,
        ]
        state = _make_state([])

        # Should match when any listed module is requested
        result = registry.run(
            state, phase="write", modules=[ConfigurationModuleName.FIREWALL]
        )
        assert len(result.errors) == 1

        result = registry.run(
            state, phase="write", modules=[ConfigurationModuleName.QOS]
        )
        assert len(result.errors) == 1

        # Should not match when a different module is requested
        result = registry.run(
            state, phase="write", modules=[ConfigurationModuleName.WAN]
        )
        assert len(result.errors) == 0

    def test_no_module_filter_runs_all(self) -> None:
        registry = ValidatorRegistry()

        @validator(
            module=ConfigurationModuleName.FIREWALL, phases=["write"], registry=registry
        )
        def v1(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[ValidationError(path=Path(("v1",)), message="v1", code="v1")]
            )

        @validator(
            module=ConfigurationModuleName.QOS, phases=["write"], registry=registry
        )
        def v2(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[ValidationError(path=Path(("v2",)), message="v2", code="v2")]
            )

        assert v1.modules == [ConfigurationModuleName.FIREWALL]
        assert v2.modules == [ConfigurationModuleName.QOS]
        state = _make_state([])
        result = registry.run(state, phase="write", modules=None)
        assert len(result.errors) == 2


# --- Pipeline validation integration tests ---


class TestPipelineValidation:
    def test_validate_standalone(self) -> None:
        registry = ValidatorRegistry()

        @validator(
            module=ConfigurationModuleName.FIREWALL, phases=["write"], registry=registry
        )
        def always_fail(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(path=Path(("test",)), message="fail", code="test")
                ]
            )

        assert always_fail.phases == ["write"]
        pipeline = ConfigPipeline(client=None, validator_registry=registry)
        state = _make_state([])
        result = pipeline.validate(state)
        assert not result.is_valid
        assert len(result.errors) == 1

    def test_build_default_pipeline_takes_validators(self) -> None:
        registry = ValidatorRegistry()

        @validator(modules=[], phases=["write"], registry=registry)
        def always_fail(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(path=Path(("test",)), message="fail", code="test")
                ]
            )

        assert always_fail.phases == ["write"]
        pipeline = build_default_pipeline(MockVcoClient(), validator_registry=registry)
        assert pipeline.validators is registry
        assert [e.code for e in pipeline.validate(_make_state([])).errors] == ["test"]
        # The name resolvers are still registered.
        assert isinstance(pipeline.resolvers.get_resolver(EdgeResolver), EdgeResolver)

    def test_validators_are_registered_on_a_pipeline_after_it_is_built(self) -> None:
        pipeline = build_default_pipeline(MockVcoClient())
        assert pipeline.validate(_make_state([])).is_valid

        @validator(modules=[], phases=["write"], registry=pipeline.validators)
        def always_fail(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(path=Path(("test",)), message="fail", code="test")
                ]
            )

        assert always_fail.phases == ["write"]
        assert [e.code for e in pipeline.validate(_make_state([])).errors] == ["test"]

    @pytest.mark.anyio
    async def test_a_default_pipeline_save_is_blocked_by_its_validators(self) -> None:
        pipeline = build_default_pipeline(MockVcoClient())

        @validator(modules=[], phases=["write"], registry=pipeline.validators)
        def always_fail(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(
                        path=Path(("test",)), message="blocked", code="test"
                    )
                ]
            )

        assert always_fail.phases == ["write"]
        fw_mod = FirewallConfigurationModule[Profile](
            name="firewall",
            data=FirewallData[Profile](segments=[]),
            id_=1,
            **_mod_kwargs(),
        )
        state = _make_state([fw_mod])
        state.take_snapshot()
        state.profile_config.firewall.data.firewall_enabled = False

        with pytest.raises(SaveValidationError) as exc:
            _ = await pipeline.save(state)
        assert [e.code for e in exc.value.errors] == ["test"]
        dry = await pipeline.save(state, dry_run=True)
        assert [e.code for e in dry.validation_errors] == ["test"]

    @pytest.mark.anyio
    async def test_save_blocked_by_validation_errors(self) -> None:
        registry = ValidatorRegistry()

        @validator(modules=[], phases=["write"], registry=registry)
        def always_fail(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(
                        path=Path(("test",)), message="blocked", code="test"
                    )
                ]
            )

        assert always_fail.phases == ["write"]
        pipeline = ConfigPipeline(client=None, validator_registry=registry)

        fw_mod = FirewallConfigurationModule[Profile](
            name="firewall",
            data=FirewallData[Profile](segments=[]),
            id_=1,
            **_mod_kwargs(),
        )
        state = _make_state([fw_mod])
        state.take_snapshot()

        # Modify the data to trigger a change
        state.profile_config.firewall.data.firewall_enabled = False

        with pytest.raises(SaveValidationError) as exc:
            _ = await pipeline.save(state)
        assert [e.message for e in exc.value.errors] == ["blocked"]

        result = await pipeline.save(state, dry_run=True)
        assert not result.is_valid
        assert len(result.validation_errors) == 1
        assert result.modules_updated == ["firewall"]

    @pytest.mark.anyio
    async def test_save_with_validation_disabled(self) -> None:
        registry = ValidatorRegistry()

        @validator(modules=[], phases=["write"], registry=registry)
        def always_fail(_state: ConfigStateLike) -> ValidationResult:
            return ValidationResult(
                errors=[
                    ValidationError(
                        path=Path(("test",)), message="blocked", code="test"
                    )
                ]
            )

        assert always_fail.phases == ["write"]
        pipeline = ConfigPipeline(client=None, validator_registry=registry)

        fw_mod = FirewallConfigurationModule[Profile](
            name="firewall",
            data=FirewallData[Profile](segments=[]),
            id_=1,
            **_mod_kwargs(),
        )
        state = _make_state([fw_mod])
        state.take_snapshot()

        state.profile_config.firewall.data.firewall_enabled = False

        # With validate=False, save proceeds (dry_run to avoid needing a real client)
        result = await pipeline.save(state, validate=False, dry_run=True)
        assert result.is_valid
        assert result.modules_updated == ["firewall"]


def test_a_save_validation_error_says_what_to_do() -> None:
    error = SaveValidationError(
        [ValidationError(Path(("a", "b")), "too long", "too_long")]
    )
    message = str(error)
    assert message.startswith("save blocked by 1 validator error(s): a.b: too long")
    assert "Fix them and save again" in message
    assert "dry_run" in message
