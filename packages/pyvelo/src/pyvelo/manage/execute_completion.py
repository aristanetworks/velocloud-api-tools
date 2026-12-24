"""The completions a run records for the profile modules it writes or fills."""

from typing import Final, NamedTuple

from pyvelo.manage.completion import FillAction, Record
from pyvelo.manage.execute_context import Context
from pyvelo.manage.lifecycle import LifecycleError
from pyvelo.manage.state import Completion, ModuleKey
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Step, Write
from pyvelo.wire.fills import Fill, is_filled_module


class _Recording(NamedTuple):
    """The release and fill a completion is recorded under."""

    release: str
    fill: Fill


_NO_RECORDING: Final = "completion decisions need the VCO's release and its fill"


def _recording(context: Context) -> _Recording | None:
    release, fill = context.snapshot.release, context.fill
    return None if release is None or fill is None else _Recording(release, fill)


def _record_completion(key: ModuleKey, context: Context, store: Store) -> None:
    if context.decisions[key].record is Record.NONE:
        return
    recording = _recording(context)
    if recording is None:
        raise LifecycleError(_NO_RECORDING)
    completion = Completion(recording.release, context.today, recording.fill.captured)
    store.set_completed(key, completion)


def record_written_completions(
    step: Step, *, last: bool, context: Context, store: Store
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
    if context.decisions and _recording(context) is None:
        raise LifecycleError(f"{_NO_RECORDING}; nothing sent")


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


def record_unwritten_completions(context: Context, store: Store) -> None:
    """Record each module completed with no write, after a run that did every step."""
    for key in context.decisions:
        if key not in context.written:
            _record_completion(key, context, store)
