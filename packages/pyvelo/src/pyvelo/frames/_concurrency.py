"""Error presentation for concurrent frame reads."""

from collections.abc import Awaitable

from anyio import TaskCancelled, get_cancelled_exc_class


async def frame_results[T](operation: Awaitable[T]) -> T:
    """Expose the first read error and keep its task group as context."""
    try:
        return await operation
    except ExceptionGroup as failed:
        raise failed.exceptions[0]  # noqa: B904 (the group stays as context)
    except TaskCancelled as cancelled:
        # A child cancelled independently has no return value for gather/amap.
        if isinstance(cancelled.__cause__, get_cancelled_exc_class()):
            raise cancelled.__cause__ from None
        raise
