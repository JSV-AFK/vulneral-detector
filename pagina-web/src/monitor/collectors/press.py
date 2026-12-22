"""Fuentes de diplomacia con clave propia: The Guardian."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import httpx

from .. import rules
from ..config import Config
from ..models import Event, norm_ts, now_iso, stable_id
from ..store import Store
from .base import HEADERS
from .diplomacy import COUNTRY_TERM, DIP_TERMS, corroborate

def _key(var: str) -> str:
    value = os.environ.get(var, "").strip()
    if not value:
        raise RuntimeError(f"Falta la variable {var}. El README explica cómo obtenerla.")
    return value


async def _json(client: httpx.AsyncClient, method: str, url: str, **kw):
    """Los errores de httpx incluyen la URL, con la clave dentro, y se ven en el panel: solo se deja el código."""
    try:
        r = await client.request(method, url, headers=HEADERS, timeout=40, **kw)
        r.raise_for_status()
        return r.json()
    except httpx.HTTPStatusError as ex:
        raise RuntimeError(f"la API respondió {ex.response.status_code}") from None
    except httpx.TransportError as ex:
        raise RuntimeError(f"sin conexión con la API ({type(ex).__name__})") from None


def _event(title: str, url: str, source: str, published: str, country: str) -> Event:
    return Event(id=stable_id("dip", url), kind="diplomacy", source=source, title=title, url=url,
                 published_at=norm_ts(published), detected_at=now_iso(), tags=[source.lower()],
                 data={"domain": source, "country": [country]})


class GuardianCollector:
    name = "guardian"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        key = _key("GUARDIAN_API_KEY")
        since = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
        found: dict[str, Event] = {}
        for country in self.cfg.watch_countries:
            body = await _json(client, "GET", self.cfg.urls["guardian"], params={
                "q": f"{COUNTRY_TERM.get(country, country)} AND {DIP_TERMS}", "section": "world|us-news",
                "from-date": since, "order-by": "newest", "page-size": 15, "api-key": key})
            for a in body.get("response", {}).get("results", []):
                if not a.get("webUrl") or not a.get("webTitle") or rules.is_noise(a["webTitle"]):
                    continue
                e = _event(a["webTitle"], a["webUrl"], "The Guardian", a.get("webPublicationDate", ""), country)
                if e.id in found and country not in found[e.id].data["country"]:
                    found[e.id].data["country"].append(country)
                found.setdefault(e.id, e)
        events = list(found.values())
        return events + corroborate(self.store, self.cfg, events)
