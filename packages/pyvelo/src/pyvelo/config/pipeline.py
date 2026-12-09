"""Load a configuration, apply documents and drafts to it, plan it and save it."""

import contextlib
from collections.abc import AsyncGenerator, Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import replace
from typing import Literal, cast, final

from pydantic import MISSING

from pyvelo.client.engine_save import (
    ConfigurationDraft,
    Loaded,
    load_configuration,
    names_for,
    plan_loaded,
    secret_run,
    with_documents,
)
from pyvelo.client.enums.configuration import ConfigurationModuleName
from pyvelo.client.enums.edge import GetEdgeWith
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    SaveResult,
    send_plan,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge import GetEdge, GetEdgeConfigurationModules, Site
from pyvelo.config.resolver import ResolverContext, ResolverRegistry
from pyvelo.config.resolvers.edge import EdgeResolver
from pyvelo.config.resolvers.profile import ProfileResolver
from pyvelo.config.state import ConfigState
from pyvelo.core.identity import EdgeName, ProfileName
from pyvelo.engine.compose import compose_held
from pyvelo.engine.configuration import edge_profile
from pyvelo.engine.diff import Edit
from pyvelo.engine.draft import Draft, edit
from pyvelo.engine.effective import compare_effective
from pyvelo.engine.findings import PlanRefused, of_error, refusals
from pyvelo.engine.inventory import block_view
from pyvelo.engine.json import ABSENT, Json, Value, is_dict
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.secrets import (
    ChainProvider,
    SecretProvider,
    SecretRun,
    as_provider,
)

type InUse = Literal["refuse", "warn"]


@final
class StateDraft(ConfigurationDraft):
    """A draft over a state's units; ``state`` is the state applied when it ends."""

    __slots__: tuple[str, ...] = ("state",)

    def __init__(
        self, draft: Draft, state: ConfigState, ends: Mapping[str, Json], ctx: Context
    ) -> None:
        """A draft over *state*'s units, each applied module at its planned end."""
        own = {
            module: replace(unit, raw=ends[module])
            if module in state.documents and module in ends
            else unit
            for module, unit in state.units.items()
        }
        model = state.facts.models.get(state.configuration_id)
        super().__init__(draft, own, state.profile_units, ctx, model)
        self.state: ConfigState | None = None


def _unit(module: str) -> Path:
    return Path((FieldStep(module),))


class ConfigPipeline:
    """Loads a configuration, applies documents to it, plans it and saves it."""

    def __init__(
        self,
        client: VcoClientProtocol,
        *,
        resolvers: ResolverRegistry | None = None,
        secrets: SecretProvider | None = None,
    ) -> None:
        """A pipeline over *client*; *secrets* answers a reference's key."""
        self._secrets: SecretProvider | None = secrets
        self._client: VcoClientProtocol = client
        self._resolvers: ResolverRegistry = resolvers or ResolverRegistry()

    @property
    def client(self) -> VcoClientProtocol:
        """The VCO client the pipeline reads and writes through."""
        return self._client

    @property
    def resolvers(self) -> ResolverRegistry:
        """The resolvers that turn an edge or a profile name into its ID."""
        return self._resolvers

    async def _id_of(
        self,
        name: str,
        kind: type[EdgeResolver | ProfileResolver],
        enterprise: int | None,
    ) -> int:
        resolvers = self._resolvers.unloaded()
        try:
            resolver = resolvers.get_resolver(kind)
        except LookupError:
            raise LookupError(
                f"{name!r} is a name, and this pipeline has no {kind.__name__} to turn"
                " it into an ID: build it with build_default_pipeline(client), or"
                " give the ID"
            ) from None
        await resolver.load(ResolverContext(enterprise_id=enterprise))
        named = EdgeName(name) if kind is EdgeResolver else ProfileName(name)
        return (await resolvers.resolve(named)).id

    async def load(
        self, edge: int | str, *, enterprise_id: int | None = None
    ) -> ConfigState:
        """Read an edge's configuration and its profile's units."""
        edge_id = (
            await self._id_of(edge, EdgeResolver, enterprise_id)
            if isinstance(edge, str)
            else edge
        )
        target = ModuleTarget(edge_id=edge_id, enterprise_id=enterprise_id)
        return ConfigState.of(await load_configuration(self._client, target))

    async def compare_effective(
        self, edge: int | str, *, enterprise_id: int | None = None
    ) -> tuple[Edit, ...]:
        """The edits that turn an edge's effective settings into the VCO's composed."""
        state = await self.load(edge, enterprise_id=enterprise_id)
        loaded = state.loaded
        request = GetEdgeConfigurationModules(
            edge_id=cast("int", loaded.target.edge_id),
            modules=[ConfigurationModuleName.DEVICE_SETTINGS],
            enterprise_id=MISSING if enterprise_id is None else enterprise_id,
        )
        modules = await self._client.get_edge_configuration_modules(request)
        read = modules.device_settings
        raw = None if read is None or read is MISSING else read.raw_data
        if raw is None or raw is MISSING:
            raise LookupError(
                f"the VCO returned no composed device settings for edge {edge!r}, so"
                " nothing was compared: check the edge is activated and has a"
                " configuration, then compare again"
            )
        held = loaded.units.get("deviceSettings")
        inherited = (loaded.profile_units or {}).get("deviceSettings")
        model = loaded.facts.models.get(loaded.configuration_id)
        edge_data = {} if held is None else held.raw
        profile_data = None if inherited is None else inherited.raw
        country = None
        if held is None:
            edge_data, profile_data = profile_data, None
        elif model is not None and model.lower() == "edge620":
            block = block_view(profile_data, model)
            if (
                is_dict(edge_data)
                and "radioSettings" not in edge_data
                and is_dict(block)
                and "radioSettings" in block
            ):
                with contextlib.suppress(VcoOperationError):
                    found = await self._client.get_edge(
                        GetEdge(
                            id_=request.edge_id,
                            enterprise_id=request.enterprise_id,
                            with_=[GetEdgeWith.SITE],
                        )
                    )
                    if isinstance(found.site, Site) and isinstance(
                        found.site.country, str
                    ):
                        country = found.site.country
        return compare_effective(
            schema_of(MODULE_ROOTS["deviceSettings"]),
            edge_data,
            profile_data,
            cast("Json", raw),
            model,
            country=country,
            edge_refs=None if held is None else held.refs,
            profile_refs=None if inherited is None else inherited.refs,
        )

    async def load_profile(
        self, profile: int | str, *, enterprise_id: int | None = None
    ) -> ConfigState:
        """Read a profile's configuration."""
        profile_id = (
            await self._id_of(profile, ProfileResolver, enterprise_id)
            if isinstance(profile, str)
            else profile
        )
        target = ModuleTarget(profile_id=profile_id, enterprise_id=enterprise_id)
        return ConfigState.of(await load_configuration(self._client, target))

    def _run(self, state: ConfigState) -> SecretRun:
        held = as_provider(state.secrets)
        provider = held if self._secrets is None else ChainProvider(held, self._secrets)
        return secret_run(self._client, state.target.enterprise_id, provider)

    async def _read(
        self,
        loaded: Loaded,
        documents: dict[str, Json],
        *,
        in_use: InUse,
        run: SecretRun,
    ) -> tuple[Loaded, ConfigurationPlan]:
        loaded = await with_documents(self._client, loaded, documents)
        while True:
            planned = plan_loaded(loaded, documents, in_use=in_use, secrets=run)
            if await names_for(loaded, planned) or await run.resolve():
                continue
            return loaded, planned

    async def apply(
        self, state: ConfigState, document: Json, *, at: str
    ) -> ConfigState:
        """Compose *document* onto module *at*'s document; a refusal raises here."""
        if at not in MODULE_ROOTS:
            raise ValueError(f"{at!r} is not a module a document is applied to")
        applied = (await self._with_profile(state)).with_document(at, document)
        try:
            documents = _composed(applied)
        except DocumentError as error:
            raise PlanRefused([of_error(_unit(at), error)]) from None
        loaded, planned = await self._read(
            applied.loaded, documents, in_use="warn", run=self._run(applied)
        )
        refused = [f for f in refusals(planned.plan.findings) if f.unit == _unit(at)]
        if refused:
            raise PlanRefused(refused)
        return applied.with_loaded(loaded)

    async def _with_profile(self, state: ConfigState) -> ConfigState:
        owner = state.facts.edge_profiles.get(state.configuration_id)
        if state.layer != "edge" or state.profile_units is not None or owner is None:
            return state
        target = ModuleTarget(
            profile_id=owner, enterprise_id=state.target.enterprise_id
        )
        profile = await load_configuration(self._client, target)
        return replace(state, profile_units=profile.units)

    def edit(self, state: ConfigState) -> AbstractAsyncContextManager[StateDraft]:
        """A draft over *state*; at its end each changed module is applied."""
        return self._edited(state)

    @contextlib.asynccontextmanager
    async def _edited(self, state: ConfigState) -> AsyncGenerator[StateDraft]:
        state = await self._with_profile(state)
        ctx = Context(names=state.names, route_services=state.facts)
        ends = (
            (await self.plan(state, in_use="warn")).plan.ends if state.documents else {}
        )
        with edit(ctx, secrets=state.secrets) as draft:
            made = StateDraft(draft, state, ends, ctx)
            yield made
        applied = state
        for module, document in made.documents().items():
            applied = await self.apply(applied, document, at=module)
        made.state = applied

    async def plan(
        self, state: ConfigState, *, in_use: InUse = "refuse"
    ) -> ConfigurationPlan:
        """The rounds from the state's units to its documents; reads what save reads."""
        state = await self._with_profile(state)
        _, planned = await self._read(
            state.loaded, _composed(state), in_use=in_use, run=self._run(state)
        )
        return planned

    async def save(
        self,
        state: ConfigState,
        *,
        expect: ConfigurationPlan | None = None,
        in_use: InUse = "refuse",
    ) -> SaveResult:
        """Plan the state's documents, reading what they need, and send the rounds."""
        state = await self._with_profile(state)

        async def replan() -> ConfigurationPlan:
            fresh = await load_configuration(self._client, state.target)
            _, planned = await self._read(
                fresh, _composed(state), in_use=in_use, run=run
            )
            return planned

        run = self._run(state)
        _, planned = await self._read(
            state.loaded, _composed(state), in_use=in_use, run=run
        )
        return await send_plan(
            self._client,
            state.target,
            planned,
            expect=expect,
            replan=replan,
            secrets=run,
        )

    @staticmethod
    def revert(state: ConfigState, *, module: str) -> ConfigState:
        """The state with *module*'s document dropped; nothing is sent."""
        return state.without_document(module)


def build_default_pipeline(client: VcoClientProtocol) -> ConfigPipeline:
    """A pipeline that resolves edges and profiles by name."""
    resolvers = ResolverRegistry()
    resolvers.register(EdgeResolver(client))
    resolvers.register(ProfileResolver(client))
    return ConfigPipeline(client, resolvers=resolvers)


def _reading_ctx(state: ConfigState, at: str) -> Context:
    held = state.profile_units.get(at) if state.profile_units is not None else None
    model = state.facts.models.get(state.configuration_id)
    if state.layer != "edge" or state.profile_units is None:
        profile: Value = ABSENT
    else:
        profile = {} if held is None else edge_profile(at, held.raw, model)
    return Context(
        Scope(state.layer, at),
        profile=profile,
        names=state.names,
        route_services=state.facts,
    )


def _composed(state: ConfigState) -> dict[str, Json]:
    return {
        module: levels[0]
        if len(levels) == 1
        else compose_held(
            schema_of(MODULE_ROOTS[module]),
            levels,
            ctx=_reading_ctx(state, module),
            stored=state.units[module].raw if module in state.units else None,
        ).document
        for module, levels in state.documents.items()
    }
