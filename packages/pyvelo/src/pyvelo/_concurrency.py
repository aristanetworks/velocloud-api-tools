"""Exception handling for concurrent reads."""

from collections.abc import Awaitable

from anyio import TaskCancelled, get_cancelled_exc_class


async def unwrap_single_task_error[T](operation: Awaitable[T]) -> T:
    """Raise a single task error directly and preserve groups of multiple errors."""
    try:
        return await operation
    except ExceptionGroup as failed:
        if len(failed.exceptions) != 1:
            raise
        raise failed.exceptions[0] from None
    except TaskCancelled as cancelled:
        # A child cancelled independently has no return value for gather/amap.
        if isinstance(cancelled.__cause__, get_cancelled_exc_class()):
            raise cancelled.__cause__ from None
        raise
