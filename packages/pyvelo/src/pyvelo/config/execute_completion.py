"""The completions a run records for the profile modules it writes or fills."""

from pyvelo.config.completion import FillAction, Record
from pyvelo.config.execute_context import Context
from pyvelo.config.lifecycle import LifecycleError
from pyvelo.config.state import Completion, ModuleKey, StateStore
from pyvelo.config.steps import Step, Write
from pyvelo.wire.fills import Fill, is_filled_module


def _recording(context: Context) -> tuple[str, Fill]:
    """The release and fill a completion is recorded under; LifecycleError if none."""
    release, fill = context.snapshot.release, context.fill
    if release is None or fill is None:
        message = "completion decisions need the VCO's release and its fill"
        raise LifecycleError(message)
    return release, fill


def _record_completion(key: ModuleKey, context: Context, store: StateStore) -> None:
    if context.decisions[key].record is Record.NONE:
        return
    release, fill = _recording(context)
    store.set_completed(key, Completion(release, context.today, fill.captured))


def record_written_completions(
    step: Step, *, last: bool, context: Context, store: StateStore
) -> None:
    """Note a verified profile module write; record completions at *key*'s last step."""
    key = step.resource
    if (
        isinstance(step, Write)
        and key.kind == "Profile"
        and is_filled_module(step.source)
    ):
        context.written.add(ModuleKey(key, step.source))
    if last:
        for module in context.decisions:
            if module.resource == key and module in context.written:
                _record_completion(module, context, store)


def check_completions(context: Context) -> None:
    """Refuse completion decisions with no release or fill to record them under."""
    if context.decisions:
        _recording(context)


def unwritten_fill(context: Context) -> ModuleKey | None:
    """A module the table fills in a write that this run did not verify."""
    return next(
        (
            key
            for key, decision in context.decisions.items()
            if decision.fill is not FillAction.NONE and key not in context.written
        ),
        None,
    )


def record_unwritten_completions(context: Context, store: StateStore) -> None:
    """Record each module completed with no write, after a run that did every step."""
    for key in context.decisions:
        if key not in context.written:
            _record_completion(key, context, store)
