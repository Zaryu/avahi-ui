"""Asyncio fan-out event bus for Server-Sent Events (SSE) live dashboard/rule feeds."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import suppress
from typing import Any


class EventBus:
    """In-memory pub/sub fan-out with bounded queues per client."""

    def __init__(self, max_queue_size: int = 200) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: set[asyncio.Queue[dict[str, Any] | None]] = set()

    def _enqueue(self, item: dict[str, Any] | None) -> None:
        for queue in list(self._subscribers):
            if queue.full():
                with suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            with suppress(asyncio.QueueFull):
                queue.put_nowait(item)

    async def publish(self, event: dict[str, Any]) -> None:
        self._enqueue(event)

    def close_all(self) -> None:
        """Signal all active SSE subscribers to exit cleanly."""
        self._enqueue(None)

    async def subscribe(self) -> AsyncIterator[str]:
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(
            maxsize=self._max_queue_size
        )
        self._subscribers.add(queue)
        try:
            yield f"event: connected\ndata: {json.dumps({'status': 'ok'})}\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    if event is None:
                        break
                    event_name = str(event.get("kind", "message"))
                    yield f"event: {event_name}\ndata: {json.dumps(event)}\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            self._subscribers.discard(queue)
