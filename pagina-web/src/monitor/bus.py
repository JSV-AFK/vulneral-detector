from __future__ import annotations

import asyncio

from .models import Event


class Bus:
    """Difunde eventos a los suscriptores de SSE. Un suscriptor lento pierde mensajes, no bloquea."""

    def __init__(self, maxsize: int = 1000) -> None:
        self._subs: set[asyncio.Queue] = set()
        self._maxsize = maxsize

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self._maxsize)
        self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subs.discard(q)

    def publish(self, rowid: int, e: Event, status: str = "new") -> None:
        for q in list(self._subs):
            try:
                q.put_nowait((rowid, e, status))
            except asyncio.QueueFull:
                pass
