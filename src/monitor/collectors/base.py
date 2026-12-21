from __future__ import annotations

import asyncio
import time
from typing import Protocol

import httpx

from ..models import Event

HEADERS = {"User-Agent": "vulneral-detector/0.1 (+monitor local)", "Accept": "*/*"}


class Collector(Protocol):
    name: str
    interval: int

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]: ...


async def get(client: httpx.AsyncClient, url: str, **kw) -> httpx.Response:
    headers = {**HEADERS, **kw.pop("headers", {})}
    r = await client.get(url, headers=headers, timeout=kw.pop("timeout", 30), **kw)
    r.raise_for_status()
    return r


async def get_json(client: httpx.AsyncClient, url: str, **kw):
    return (await get(client, url, **kw)).json()


async def get_text(client: httpx.AsyncClient, url: str, **kw) -> str:
    return (await get(client, url, **kw)).text


_gdelt_lock: asyncio.Lock | None = None
_gdelt_last = 0.0
_gdelt_blocked_until = 0.0
GDELT_COOLDOWN = 600.0


async def gdelt_get(client: httpx.AsyncClient, url: str, spacing: float, **kw) -> httpx.Response:
    """GET a GDELT con una sola petición a la vez y `spacing` segundos entre ellas, para todos los colectores.
    Si responde 429, espera y reintenta una vez."""
    global _gdelt_lock, _gdelt_last, _gdelt_blocked_until
    if _gdelt_lock is None:
        _gdelt_lock = asyncio.Lock()
    async with _gdelt_lock:
        if time.monotonic() < _gdelt_blocked_until:
            raise RuntimeError("GDELT en pausa tras un 429, se reintenta más tarde")
        for attempt in (0, 1):
            wait = _gdelt_last + spacing - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                return await get(client, url, **kw)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 429:
                    raise
                if attempt:
                    _gdelt_blocked_until = time.monotonic() + GDELT_COOLDOWN
                    raise
                await asyncio.sleep(max(spacing, 1.0) * 2)
            finally:
                _gdelt_last = time.monotonic()
        raise RuntimeError("inalcanzable")
