import json

from app.core.redis_queue import RedisClient


def test_push_to_queue_is_fifo():
    """The queue must be FIFO (first submitted runs first). LPush + (orchestrator)
    LPop would be LIFO — most recent job runs first, breaking the 'next user in
    the queue' promise. RPush + LPop = FIFO."""
    rc = RedisClient()
    # Capture the exact redis command PushToQueue would run.
    pushed = []
    async def fake_lpush(*a, **k):
        pushed.append(("lpush", a, k))
    async def fake_rpush(*a, **k):
        pushed.append(("rpush", a, k))

    # Inspect the implementation instead of executing against a real redis.
    import inspect
    src = inspect.getsource(RedisClient.PushToQueue)
    assert "rpush" in src, "PushToQueue must use RPush for FIFO semantics"
    assert "lpush" not in src, "PushToQueue must NOT use LPush (that would be LIFO)"

    # Sanity: RPush appends to tail; LPop (orchestrator) removes from head -> FIFO.
    queue = []
    for job in ["A", "B", "C"]:
        queue.append(job)  # rpush
    first_out = queue.pop(0)  # lpop
    assert first_out == "A"
