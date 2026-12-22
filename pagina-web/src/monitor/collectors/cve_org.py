from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..affected import from_cve
from ..models import Event, norm_ts, now_iso, to_iso
from ..store import Store
from .base import fetch_records, get_json

NO_FIX = re.compile(r"\b(no (known )?(patch|fix)|not be (fixed|patched)|unpatched|won'?t (be )?fix|end[- ]of[- ]life|unsupported)\b", re.I)
SKIP = {"n/a", "unspecified", "unknown", "-", ""}
CVSS_KEYS = ["cvssV3_1", "cvssV4_0", "cvssV3_0", "cvssV2_0"]


def _first_cvss(containers: dict) -> float | None:
    blocks = [containers.get("cna", {})] + list(containers.get("adp", []) or [])
    for key in CVSS_KEYS:
        for b in blocks:
            for m in b.get("metrics", []) or []:
                score = (m.get(key) or {}).get("baseScore")
                if isinstance(score, (int, float)):
                    return float(score)
    return None


def _patch_info(cna: dict, description: str) -> tuple[str, list[str]]:
    fixed: list[str] = []
    for aff in cna.get("affected", []) or []:
        for ver in aff.get("versions", []) or []:
            if ver.get("status") == "unaffected" and ver.get("version") not in (None, "", "0"):
                fixed.append(str(ver["version"]))
            for ch in ver.get("changes", []) or []:
                if ch.get("status") == "unaffected" and ch.get("at"):
                    fixed.append(str(ch["at"]))
    patch_ref = any("patch" in [t.lower() for t in (r.get("tags") or [])] for r in cna.get("references", []) or [])
    if fixed or patch_ref or cna.get("solutions"):
        return "parche_disponible", list(dict.fromkeys(fixed))
    if NO_FIX.search(description or ""):
        return "sin_parche", []
    return "desconocido", []


def parse_cve_record(rec: dict) -> Event | None:
    meta = rec.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    cve = meta.get("cveId")
    containers = rec.get("containers", {})
    cna = containers.get("cna", {})
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if str(d.get("lang", "")).startswith("en")),
                (cna.get("descriptions") or [{}])[0].get("value", ""))
    desc = " ".join(desc.split())
    title_text = (cna.get("title") or desc)[:160]
    products, tags = [], []
    for aff in cna.get("affected", []) or []:
        for field in (aff.get("vendor"), aff.get("product")):
            if field and str(field).strip().lower() not in SKIP:
                low = str(field).strip().lower()
                if low not in tags:
                    tags.append(low)
                if str(field).strip() not in products:
                    products.append(str(field).strip())
    status, fixed = _patch_info(cna, desc)
    data = {"cvss": _first_cvss(containers), "products": products, "patch_status": status,
            "fixed_versions": fixed, "affected": from_cve(cna), "summary": desc[:400]}
    return Event(id=cve, kind="vuln", title=f"{cve}: {title_text}", source="CVE.org",
                 published_at=norm_ts(meta.get("datePublished")), detected_at=now_iso(),
                 url=f"https://www.cve.org/CVERecord?id={cve}", tags=tags, data=data)


class CveOrgCollector:
    name = "cve.org"
    KEY = "cursor:cve.org"
    BACKFILL_RECORDS = 400

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 120)

    async def _entries(self, client: httpx.AsyncClient, cursor: str | None, delta: dict) -> list[dict]:
        ft = delta.get("fetchTime", "")
        urls = self.cfg.urls
        if cursor is None:
            log = await get_json(client, urls["cve_delta_log"], timeout=180)
            cutoff = to_iso(datetime.now(timezone.utc) - timedelta(hours=self.cfg.backfill_hours))
            return [dict(x, updated=[]) for x in log if x.get("fetchTime", "") >= cutoff]
        if ft <= cursor:
            return []
        gap = datetime.fromisoformat(ft.replace("Z", "+00:00")) - datetime.fromisoformat(cursor.replace("Z", "+00:00"))
        if gap > timedelta(minutes=12):
            log = await get_json(client, urls["cve_delta_log"], timeout=180)
            return [x for x in log if x.get("fetchTime", "") > cursor]
        return [delta]

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        cursor = self.store.get_state(self.KEY)
        delta = await get_json(client, self.cfg.urls["cve_delta"])
        entries = sorted(await self._entries(client, cursor, delta), key=lambda x: x.get("fetchTime", ""))
        budget = self.BACKFILL_RECORDS if cursor is None else self.cfg.max_records_per_cycle
        links: list[str] = []
        last_done = cursor
        processed_any = False
        for ent in entries:
            items = list(ent.get("new", []) or []) + list(ent.get("updated", []) or [])
            if processed_any and len(items) > budget:
                break
            budget -= len(items)
            links.extend(i["githubLink"] for i in items if i.get("githubLink"))
            last_done = ent.get("fetchTime", last_done)
            processed_any = True
        # La cola de reintentos se guarda antes que el cursor.
        events = await fetch_records(client, self.store, "retry:cve.org", links, parse_cve_record,
                                     self.cfg.max_records_per_cycle)
        if last_done and last_done != cursor:
            self.store.set_state(self.KEY, last_done)
        elif cursor is None:
            self.store.set_state(self.KEY, delta.get("fetchTime", now_iso()))
        return events
