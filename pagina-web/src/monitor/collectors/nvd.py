from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..models import Event, norm_ts, now_iso
from ..store import Store
from .base import get_json


def _score(metrics: dict) -> float | None:
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []) or []:
            s = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(s, (int, float)):
                return float(s)
    return None


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


class NvdCollector:
    """Enriquece con puntaje CVSS y referencias de parche. Solo emite CVE que ya están en el almacén."""
    name = "nvd"
    KEY = "cursor:nvd"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 600)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        end = datetime.now(timezone.utc)
        start = datetime.fromisoformat(self.store.get_state(self.KEY)) if self.store.get_state(self.KEY) \
            else end - timedelta(hours=2)
        params = {"lastModStartDate": _fmt(start), "lastModEndDate": _fmt(end)}
        data = await get_json(client, self.cfg.urls["nvd"], params=params, timeout=60)
        out = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = cve.get("id")
            if not cid or not self.store.exists(cid):
                continue
            patch = any("Patch" in (r.get("tags") or []) for r in cve.get("references", []) or [])
            d = {"cvss": _score(cve.get("metrics", {}))}
            if patch:
                d["patch_status"] = "parche_disponible"
            out.append(Event(id=cid, kind="vuln", title="", source="NVD", detected_at=now_iso(),
                             published_at=norm_ts(cve.get("published")), data=d))
        self.store.set_state(self.KEY, end.replace(tzinfo=None).isoformat() if False else end.isoformat())
        return out
