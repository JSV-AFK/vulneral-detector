from __future__ import annotations

import asyncio
import json
import logging
from typing import Callable, Protocol

import httpx

from ..models import Event
from ..store import Store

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


MAX_RETRY_QUEUE = 500


async def fetch_records(client: httpx.AsyncClient, store: Store, key: str, urls: list[str], parse: Callable,
                        retry_limit: int) -> list[Event]:
    """Descarga un registro por URL. Los fallos pasajeros quedan en `key` y se reintentan en la siguiente
    vuelta, así el cursor puede avanzar sin perderlos."""
    queued = json.loads(store.get_state(key) or "[]")
    retry, waiting = queued[:retry_limit], queued[retry_limit:]
    sem = asyncio.Semaphore(8)
    failed: list[str] = []

    async def one(url: str):
        async with sem:
            try:
                return parse(await get_json(client, url))
            except httpx.HTTPStatusError as ex:
                if ex.response.status_code not in (404, 410):  # esos no van a aparecer
                    failed.append(url)
            except httpx.TransportError:
                failed.append(url)
            except Exception as ex:  # registro ilegible: reintentar no lo arregla
                logging.getLogger("monitor.collectors").warning("registro descartado %s: %s", url, ex)
            return None

    events = [e for e in await asyncio.gather(*(one(u) for u in dict.fromkeys(retry + urls))) if e]
    # shortcut: cola de 500; si una caída larga la llena, se descartan los más antiguos.
    store.set_state(key, json.dumps((waiting + failed)[-MAX_RETRY_QUEUE:]))
    return events
