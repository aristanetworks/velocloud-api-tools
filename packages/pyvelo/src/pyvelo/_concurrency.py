"""Exception handling for concurrent reads."""

from collections.abc import Awaitable

from anyio import TaskCancelled, get_cancelled_exc_class


async def unwrap_task_errors[T](
    operation: Awaitable[T], *, preserve_multiple: bool = False
) -> T:
    """Raise the first task error directly, keeping the group as its context.

    Event slices historically expose multiple failures as a group. Frame
    lookups and series reads expose the first error even when siblings fail.
    """
    try:
        return await operation
    except ExceptionGroup as failed:
        first, *others = failed.exceptions
        if preserve_multiple and others:
            raise
        raise first from None
    except TaskCancelled as cancelled:
        # A child cancelled independently has no return value for gather/amap.
        if isinstance(cancelled.__cause__, get_cancelled_exc_class()):
            raise cancelled.__cause__ from None
        raise
