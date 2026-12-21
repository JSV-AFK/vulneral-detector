from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..models import Event, norm_ts, now_iso, to_iso
from .base import get_json


class KevCollector:
    name = "kev"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 900)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        data = await get_json(client, self.cfg.urls["kev"], timeout=60)
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.cfg.kev_backfill_days)).strftime("%Y-%m-%d")
        out = []
        for v in data.get("vulnerabilities", []):
            if v.get("dateAdded", "") < cutoff:
                continue
            cve = v["cveID"]
            ransomware = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
            products = [x for x in (v.get("vendorProject"), v.get("product")) if x]
            out.append(Event(
                id=cve, kind="vuln", source="CISA KEV", severity="high", detected_at=now_iso(),
                title=f"{cve}: {v.get('vulnerabilityName', '')} (explotada activamente)",
                published_at=norm_ts(v.get("dateAdded")),
                url=f"https://nvd.nist.gov/vuln/detail/{cve}", tags=["kev"] + [p.lower() for p in products],
                data={"exploited": True, "ransomware": ransomware, "products": products,
                      "required_action": v.get("requiredAction"), "due_date": v.get("dueDate"),
                      "summary": (v.get("shortDescription") or "")[:400]}))
        return out
