from __future__ import annotations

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
