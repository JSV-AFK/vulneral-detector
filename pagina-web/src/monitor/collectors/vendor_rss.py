from __future__ import annotations

import httpx

from ..config import Config
from ..models import Event, now_iso, stable_id
from .feeds import newer_than, read_feed


class VendorRssCollector:
    """Boletines de seguridad de proveedores. Captura lo que aún no tiene CVE."""
    name = "vendor-rss"

    def __init__(self, cfg: Config, feeds: list[dict] | None = None) -> None:
        self.cfg = cfg
        self.feeds = feeds if feeds is not None else cfg.vendor_feeds
        self.interval = cfg.intervals.get(self.name, 300)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out, errors = [], []
        for f in self.feeds:
            try:
                items = await read_feed(client, f["url"])
            except Exception as ex:
                errors.append(f"{f['name']}: {ex}")
                continue
            for it in items:
                if not newer_than(it["published"], days=7):
                    continue
                out.append(Event(
                    id=stable_id("rss", it["id"] or it["link"]), kind="vuln", source=f["name"].capitalize(),
                    title=it["title"], published_at=it["published"], detected_at=now_iso(), url=it["link"],
                    tags=[f["name"].lower(), "boletin"],
                    data={"products": [f["name"]], "patch_status": "desconocido", "summary": it["summary"]}))
        if errors and not out:
            raise RuntimeError("; ".join(errors))
        return out
