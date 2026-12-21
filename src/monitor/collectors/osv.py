from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..models import Event, norm_ts, now_iso, to_iso
from ..store import Store
from .base import get_json, get_text

PER_CYCLE = 50


def parse_osv(v: dict) -> Event | None:
    if v.get("withdrawn"):
        return None
    aliases = v.get("aliases") or []
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    eid = cve or v["id"]
    ecos, pkgs, fixed = [], [], []
    for aff in v.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") and pkg["ecosystem"].lower() not in ecos:
            ecos.append(pkg["ecosystem"].lower())
        if pkg.get("name") and pkg["name"] not in pkgs:
            pkgs.append(pkg["name"])
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if ev.get("fixed"):
                    fixed.append(str(ev["fixed"]))
    sev = str((v.get("database_specific") or {}).get("severity", "")).lower()
    sev = {"moderate": "medium"}.get(sev, sev)
    sev = sev if sev in ("low", "medium", "high", "critical") else "info"
    return Event(
        id=eid, kind="vuln", source="OSV", severity=sev, detected_at=now_iso(),
        title=f"{eid}: {v.get('summary') or (v.get('details') or '')[:140]}",
        published_at=norm_ts(v.get("published")), url=f"https://osv.dev/vulnerability/{v['id']}",
        tags=ecos + [p.lower() for p in pkgs],
        data={"products": pkgs, "ecosystems": ecos, "patch_status": "parche_disponible" if fixed else "desconocido",
              "fixed_versions": list(dict.fromkeys(fixed)), "osv_id": v["id"]})


class OsvCollector:
    name = "osv"
    KEY = "cursor:osv"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 300)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        text = await get_text(client, self.cfg.urls["osv_index"], timeout=60)
        cursor = self.store.get_state(self.KEY) or to_iso(
            datetime.now(timezone.utc) - timedelta(hours=self.cfg.backfill_hours))
        rows = []
        for line in text.splitlines():
            ts, _, ident = line.partition(",")
            ts = norm_ts(ts)
            if ts and ts > cursor and ident:
                rows.append((ts, ident.split("/", 1)[-1]))
            elif ts and ts <= cursor:
                break  # el índice viene ordenado de más reciente a más antiguo
        rows.sort()
        rows = rows[:PER_CYCLE]
        sem = asyncio.Semaphore(8)

        async def one(ident: str):
            async with sem:
                try:
                    return parse_osv(await get_json(client, self.cfg.urls["osv_vuln"].format(id=ident)))
                except Exception:
                    return None

        events = [e for e in await asyncio.gather(*(one(i) for _, i in rows)) if e]
        if rows:
            self.store.set_state(self.KEY, rows[-1][0])
        return events
