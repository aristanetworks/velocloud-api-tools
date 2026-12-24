"""Which profile modules lack the blocks a UI save adds, decided and listed.

complying = a read profile module holds every key of the release's fill.
"""

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final, NamedTuple

from pyvelo.core.json import Json, same_json
from pyvelo.manage.bindings.base import Source
from pyvelo.manage.bindings.business_policy_put import rule_keys_added
from pyvelo.manage.bindings.helpers import edge_profile_data, module_data
from pyvelo.manage.bindings.module_writes import module_payload
from pyvelo.manage.completion import Decision, FillAction, Inputs, WriteKind, decide
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import resource_order
from pyvelo.manage.read import Holds
from pyvelo.manage.snapshot import MODULE_NAMES, Snapshot
from pyvelo.manage.state import EMPTY, Completion, ModuleKey, State
from pyvelo.manage.steps import Step, Write, count_of_defaults, holding
from pyvelo.wire.fills import (
    FILLED_MODULES,
    Fill,
    FilledModule,
    LackedBlock,
    block_name,
    blocks_added,
    blocks_added_after_put,
    contract_of,
    edge_blocks_added,
    fill_for,
    is_edge_module,
    is_filled_module,
    lacking_blocks,
    newest_fill,
)

type Lacking = Mapping[ResourceKey, Mapping[FilledModule, tuple[LackedBlock, ...]]]
"""Per read profile, each module that does not comply and the fill's blocks it lacks."""


def release_fill(snapshot: Snapshot) -> Fill | None:
    """The fill of *snapshot*'s release, if known; the newest fill if none was read."""
    return newest_fill() if snapshot.release is None else fill_for(snapshot.release)


def noncomplying(snapshot: Snapshot, fill: Fill | None) -> Lacking:
    """The read profile modules that do not comply with *fill*; none with no fill."""
    if fill is None:
        return {}
    found: dict[ResourceKey, dict[FilledModule, tuple[LackedBlock, ...]]] = {}
    for name, wire in snapshot.profiles.items():
        for module in fill.modules:
            if blocks := lacking_blocks(module, module_data(wire, module), fill):
                found.setdefault(ResourceKey("Profile", name), {})[module] = blocks
    return found


def _write_kind(
    module: FilledModule, writes: Sequence[Write], *, read: bool
) -> WriteKind:
    if not any(w.source == module for w in writes):
        return WriteKind.NONE
    return WriteKind.ORDINARY if read else WriteKind.CREATION


def _of_fill(completion: Completion | None, fill: Fill) -> bool:
    """*completion* records *fill*: its contract and its capture day."""
    return (
        completion is not None
        and completion.fill_captured == fill.captured
        and contract_of(completion.release) == contract_of(fill.release)
    )


def _hold_reason(holds: Holds, key: ModuleKey) -> str | None:
    """Why the read holds *key*'s module, or None when it does not."""
    held = holds.get(key.resource, {})
    path = holding("Profile", held, key.module)
    return None if path is None else held[path]


def decisions(  # noqa: PLR0913 (the table's inputs, each from its own part of the run)
    snapshot: Snapshot,
    documents: Documents,
    state: State,
    steps: Sequence[Step],
    *,
    fill: Fill | None,
    lacking: Lacking,
    holds: Holds,
    completing: bool,
) -> dict[ModuleKey, Decision]:
    """The completion table's decision for each profile module the run reads or writes.

    A profile not yet read is created this run: it neither complies nor is recorded.
    A completing run does not complete a module the read holds, as no write of it
    may be sent.
    """
    if fill is None:
        return {}
    by_profile: dict[ResourceKey, list[Write]] = {
        ResourceKey("Profile", name): [] for name in snapshot.profiles
    }
    for step in steps:
        if isinstance(step, Write) and step.resource.kind == "Profile":
            by_profile.setdefault(step.resource, []).append(step)
    found: dict[ModuleKey, Decision] = {}
    for key, written in by_profile.items():
        read = key.name in snapshot.profiles
        in_files = documents.get(key) is not None
        for module in fill.modules:
            at = ModuleKey(key, module)
            inputs = Inputs(
                in_files=in_files,
                write=_write_kind(module, written, read=read),
                recorded=read and _of_fill(state.completed.get(at), fill),
                complies=in_files and read and module not in lacking.get(key, {}),
                completing=completing and _hold_reason(holds, at) is None,
            )
            found[at] = decide(inputs)
    return found


def _order(key: ModuleKey) -> tuple[tuple[int, str], int]:
    return resource_order(key.resource), FILLED_MODULES.index(key.module)


def no_op_writes(
    steps: Sequence[Step], decided: Mapping[ModuleKey, Decision]
) -> tuple[Step, ...]:
    """*steps* with a write per module the table completes with a no-op write.

    The writes go at the end of the build phase.
    """
    added = [
        Write(key.resource, key.module, (), "build")
        for key in sorted(decided, key=_order)
        if decided[key].fill is FillAction.NO_OP_WRITE
    ]
    split = next((n for n, s in enumerate(steps) if s.phase == "remove"), len(steps))
    return (*steps[:split], *added, *steps[split:])


class Filling(NamedTuple):
    """A filled module and the fill its write carries."""

    module: FilledModule
    fill: Fill


def filling_of(
    decided: Mapping[ModuleKey, Decision],
    fill: Fill | None,
    key: ResourceKey,
    source: Source,
) -> Filling | None:
    """The module and fill a write of *key*'s *source* carries; None for none."""
    if fill is None or not is_filled_module(source):
        return None
    decision = decided.get(ModuleKey(key, source))
    if decision is None or decision.fill is FillAction.NONE:
        return None
    return Filling(source, fill)


class PutModule(NamedTuple):
    """The data and refs a write's put leaves in its module, before any fill."""

    data: dict[str, Json]
    refs: dict[str, Json]


type PutData = Callable[[Write], PutModule | None]
"""What a write's put leaves in its module, before any fill; None if unknown."""


def _edge_completing(step: Write, fill: Fill, read: Snapshot, put: PutData) -> Write:
    wire = read.edges.get(step.resource.name)
    module = step.source
    if wire is None or not is_edge_module(module) or (found := put(step)) is None:
        return step
    _, held, held_refs = module_payload(wire, module)
    if same_json(found.data, held) and same_json(found.refs, held_refs):
        return replace(step, completes=())
    profile = edge_profile_data(wire, module)
    blocks = edge_blocks_added(module, found.data, held, profile, fill)
    return replace(step, completes=blocks)


def _completing(
    step: Step,
    decided: Mapping[ModuleKey, Decision],
    fill: Fill | None,
    read: Snapshot,
    put: PutData,
) -> Step:
    if isinstance(step, Write) and step.resource.kind == "Edge" and fill is not None:
        return _edge_completing(step, fill, read, put)
    if (
        not isinstance(step, Write)
        or fill is None
        or not is_filled_module(step.source)
        or ModuleKey(step.resource, step.source) not in decided
    ):
        return step
    module = step.source
    wire = read.profiles.get(step.resource.name)
    filling = filling_of(decided, fill, step.resource, module)
    if wire is None:
        return step if filling is None else replace(step, completes=None)
    held = module_data(wire, module)
    built = put(step)
    if filling is not None:
        blocks = blocks_added(module, held if built is None else built.data, fill)
    elif built is None:
        return step
    else:
        blocks = blocks_added_after_put(module, built.data, held, fill)
    if module == "QOS" and built is not None:
        blocks += rule_keys_added(held, built.data)
    return replace(step, completes=blocks)


def completing_steps(
    steps: Sequence[Step],
    decided: Mapping[ModuleKey, Decision],
    fill: Fill | None,
    read: Snapshot,
    *,
    put: PutData,
) -> tuple[Step, ...]:
    """*steps* with *decided*'s no-op writes, each write naming the blocks it adds.

    The blocks are those the module lacks after the write's put, as *put* gives it;
    the module as read when *put* cannot build it. An edge write its put changes
    names the blocks it adds to rows the put leaves as read. The second write of a hub
    swap adds none: the first did.
    """
    return tuple(
        step
        if isinstance(step, Write)
        and step.swap is not None
        and step.swap.stage == "removes"
        else _completing(step, decided, fill, read, put)
        for step in no_op_writes(steps, decided)
    )


class Listed(NamedTuple):
    """A module listed as not complying."""

    blocks: tuple[LackedBlock, ...]
    """The fill's blocks it lacks."""
    held: str | None
    """Why the read holds it, when it does: a completing run leaves it as it is."""


@dataclass(frozen=True)
class Compliance:
    """What a read release and its fill say about the profile modules a run lists."""

    release: str
    known: bool
    """The release has a fill."""
    listed: Mapping[ModuleKey, Listed]


def compliance(
    release: str | None,
    decided: Mapping[ModuleKey, Decision],
    lacking: Lacking,
    holds: Holds,
    *,
    fill: Fill | None,
) -> Compliance | None:
    """The modules *decided* lists and what each lacks; None for an unread VCO."""
    if release is None:
        return None
    listed = sorted((k for k, d in decided.items() if d.listed), key=_order)
    return Compliance(
        release,
        known=fill is not None,
        listed={
            k: Listed(
                lacking.get(k.resource, {}).get(k.module, ()), _hold_reason(holds, k)
            )
            for k in listed
        },
    )


def stateless_decisions(
    snapshot: Snapshot,
    documents: Documents,
    steps: Sequence[Step],
    *,
    fill: Fill | None,
    lacking: Lacking,
) -> dict[ModuleKey, Decision]:
    """`decisions` for a run with no state, hold or completion."""
    return decisions(
        snapshot,
        documents,
        EMPTY,
        steps,
        fill=fill,
        lacking=lacking,
        holds={},
        completing=False,
    )


def observed_compliance(snapshot: Snapshot, documents: Documents) -> Compliance | None:
    """What a plan would list for *snapshot* with no state, write, hold or completion.

    A run may list fewer: its writes complete modules, and it can hold a module.
    """
    fill = release_fill(snapshot)
    lacking = noncomplying(snapshot, fill)
    decided = stateless_decisions(snapshot, documents, (), fill=fill, lacking=lacking)
    return compliance(snapshot.release, decided, lacking, {}, fill=fill)


_COMPLETING: Final[Mapping[tuple[bool, bool], str]] = {
    (False, False): "a completing run adds them",
    (True, False): "a completing run adds those not held",
    (True, True): "a completing run leaves held modules as they are",
}
"""What a completing run does, by (any listed module held, every one held)."""


def _block_text(lacked: LackedBlock) -> str:
    name = block_name(lacked.block)
    match lacked.rows:
        case None:
            return name
        case 1:
            return f"{name} (1 row)"
        case rows:
            return f"{name} ({rows} rows)"


def _lines(found: Compliance, *, show_defaults: bool) -> Iterator[str]:
    if not found.known:
        yield (
            f"no fill known for VCO release {found.release}: profile modules are"
            " neither checked nor completed"
        )
        return
    for key, (blocks, held) in found.listed.items():
        reason = "" if held is None else f" (held: {held})"
        label = f"{key.resource.label} {MODULE_NAMES[key.module]}"
        what = "defaults" if show_defaults else count_of_defaults(len(blocks))
        names = f": {', '.join(map(_block_text, blocks))}" if show_defaults else ""
        yield f"{label} lacks {what} a save in the VCO adds{names}{reason}"
    if count := len(found.listed):
        modules = (
            "1 profile module lacks" if count == 1 else f"{count} profile modules lack"
        )
        held = [v.held is not None for v in found.listed.values()]
        does = _COMPLETING[any(held), all(held)]
        yield f"{modules} defaults a save in the VCO adds; {does}"


def render_compliance(found: Compliance | None, *, show_defaults: bool = False) -> str:
    """A line per listed module and their count, or that the release has no fill.

    *show_defaults* names the defaults each module lacks instead of counting them.
    """
    if found is None:
        return ""
    lines = _lines(found, show_defaults=show_defaults)
    return "".join(f"{line}\n" for line in lines)
