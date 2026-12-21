from __future__ import annotations

import httpx

from ..config import Config
from ..models import Event, now_iso
from ..store import Store
from .base import get_json


class EpssCollector:
    """Agrega la probabilidad de explotación (EPSS, FIRST) a los CVE recientes."""
    name = "epss"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        ids = self.store.recent_ids("vuln", days=7, limit=100)
        if not ids:
            return []
        data = await get_json(client, self.cfg.urls["epss"], params={"cve": ",".join(ids)})
        out = []
        for row in data.get("data", []):
            try:
                score = float(row["epss"])
            except (KeyError, ValueError, TypeError):
                continue
            out.append(Event(id=row["cve"], kind="vuln", title="", source="EPSS", detected_at=now_iso(),
                             data={"epss": round(score, 5)}))
        return out
