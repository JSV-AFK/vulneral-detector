from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..models import Event, norm_ts, now_iso, to_iso
from ..store import Store
from .base import get_json


def parse_advisory(a: dict) -> Event | None:
    if a.get("withdrawn_at"):
        return None
    eid = a.get("cve_id") or a.get("ghsa_id")
    vulns = a.get("vulnerabilities") or []
    ecos, pkgs, fixed = [], [], []
    for v in vulns:
        pkg = v.get("package") or {}
        if pkg.get("ecosystem") and pkg["ecosystem"].lower() not in ecos:
            ecos.append(pkg["ecosystem"].lower())
        if pkg.get("name") and pkg["name"] not in pkgs:
            pkgs.append(pkg["name"])
        if v.get("first_patched_version"):
            fixed.append(str(v["first_patched_version"]))
    sev = (a.get("severity") or "info").lower()
    sev = sev if sev in ("low", "medium", "high", "critical") else "info"
    cv = a.get("cvss_severities") or {}
    cvss = None
    for key in ("cvss_v3", "cvss_v4"):
        score = (cv.get(key) or {}).get("score")
        if score:
            cvss = float(score)
            break
    if cvss is None and (a.get("cvss") or {}).get("score"):
        cvss = float(a["cvss"]["score"])
    return Event(
        id=eid, kind="vuln", source="GitHub Advisories", severity=sev, detected_at=now_iso(),
        title=f"{eid}: {a.get('summary', '')}", published_at=norm_ts(a.get("published_at")),
        url=a.get("html_url", ""), tags=ecos + [p.lower() for p in pkgs],
        data={"cvss": cvss, "products": pkgs, "ecosystems": ecos, "ghsa_id": a.get("ghsa_id"),
              "patch_status": "parche_disponible" if fixed else "desconocido", "fixed_versions": fixed,
              "summary": " ".join((a.get("description") or "").split())[:400]})


class AdvisoriesCollector:
    name = "ghsa"
    KEY = "cursor:ghsa"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 300)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        headers = {"Accept": "application/vnd.github+json"}
        if os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
        items = await get_json(client, self.cfg.urls["ghsa"], headers=headers)
        cursor = self.store.get_state(self.KEY) or to_iso(
            datetime.now(timezone.utc) - timedelta(hours=self.cfg.backfill_hours))
        out, newest = [], cursor
        for a in items:
            upd = norm_ts(a.get("updated_at"))
            if upd <= cursor:
                continue
            newest = max(newest, upd)
            e = parse_advisory(a)
            if e:
                out.append(e)
        self.store.set_state(self.KEY, newest)
        return out
