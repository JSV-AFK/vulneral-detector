"""Frentes adicionales: ciberataques, caídas de nube, desastres y brotes de salud."""
from __future__ import annotations

import json
import html
import re
from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..models import Event, norm_ts, now_iso, stable_id, to_iso
from ..store import Store
from .base import get_json, get_text

CLOUD_DAYS = 90  # AWS y Google publican pocos incidentes: con 30 días salían en cero
IMPACT = {"critical": "high", "major": "high", "SERVICE_OUTAGE": "high",
          "minor": "medium", "SERVICE_DISRUPTION": "medium"}


def parse_incidents(body, f: dict) -> list[Event]:
    """Incidentes de la API de estado (Statuspage o Google Cloud), con su hora de reporte."""
    google = f["format"] == "google"
    out = []
    for i in body if google else body.get("incidents", []):
        start = norm_ts(i.get("begin") if google else i.get("started_at") or i.get("created_at"))
        if not start or not newer_than(start, days=CLOUD_DAYS):
            continue
        end = norm_ts(i.get("end") if google else i.get("resolved_at"))
        name = " ".join(str(i.get("external_desc" if google else "name") or "").split())[:200]
        url = f"https://status.cloud.google.com/{i.get('uri', '')}" if google else i.get("shortlink", "")
        out.append(Event(
            id=stable_id("cloud", f"{f['name']}|{i['id']}"), kind="infra", source=f["name"],
            severity=IMPACT.get(i.get("status_impact" if google else "impact"), "low"), title=f"{f['name']}: {name}",
            published_at=start, detected_at=now_iso(), url=url, tags=[f["name"].lower(), "caida-nube"],
            data={"status": "resuelto" if end else "activo", "reported_at": start, "resolved_at": end}))
    return out
from .feeds import newer_than, read_feed

TAG_RE = re.compile(r"<[^>]+>")
CRITICAL_SECTORS = ("health", "government", "energy", "financ", "telecom", "utilit", "defen")


# ---------- ciberataques ----------
def _pwn_severity(n: int) -> str:
    return "critical" if n >= 100_000_000 else "high" if n >= 10_000_000 else "medium" if n >= 1_000_000 else "low"


class HibpCollector:
    name = "hibp"
    KEY = "cursor:hibp"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        items = await get_json(client, self.cfg.urls["hibp"], timeout=60)
        cursor = self.store.get_state(self.KEY) or to_iso(datetime.now(timezone.utc) - timedelta(days=14))
        out, newest = [], cursor
        for b in items:
            added = norm_ts(b.get("AddedDate"))
            if not added or added <= cursor:
                continue
            newest = max(newest, added)
            n = int(b.get("PwnCount") or 0)
            out.append(Event(
                id=f"hibp:{b['Name']}", kind="cyber", source="Have I Been Pwned", severity=_pwn_severity(n),
                title=f"Filtración en {b.get('Title', b['Name'])}: {n:,} cuentas", published_at=added,
                detected_at=now_iso(), url=f"https://haveibeenpwned.com/PwnedWebsites#{b['Name']}",
                tags=["filtracion", (b.get("Domain") or "").lower()],
                data={"pwn_count": n, "data_classes": b.get("DataClasses", []), "verified": b.get("IsVerified"),
                      "summary": TAG_RE.sub("", b.get("Description", ""))[:400]}))
        self.store.set_state(self.KEY, newest)
        return out


# Víctimas de relleno ("Company #405") que algunos grupos publican sin decir a quién atacaron.
PLACEHOLDER_VICTIM = re.compile(r"company\s*#\s*\d+", re.I)


class RansomwareCollector:
    name = "ransomware"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 900)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        items = await get_json(client, self.cfg.urls["ransomware"], timeout=60)
        out = []
        for v in items:
            victim = v.get("victim") or v.get("post_title") or ""
            group = v.get("group") or v.get("group_name") or "desconocido"
            when = norm_ts(v.get("discovered") or v.get("published") or v.get("attackdate"))
            if not victim or PLACEHOLDER_VICTIM.fullmatch(victim.strip()) or (when and not newer_than(when, hours=self.cfg.backfill_hours)):
                continue
            activity = str(v.get("activity") or "").lower()
            high = any(s in activity for s in CRITICAL_SECTORS)
            country = v.get("country") or ""
            out.append(Event(
                id=stable_id("rw", f"{group}|{victim}"), kind="cyber", source="ransomware.live",
                severity="high" if high else "medium", published_at=when, detected_at=now_iso(),
                title=f"Ransomware {group} reclama a {victim}" + (f" ({country})" if country else ""),
                url=v.get("url") or v.get("post_url") or "https://www.ransomware.live",
                tags=["ransomware", str(group).lower()],
                data={"group": group, "sector": v.get("activity"), "victim_country": country}))
        return out


# ---------- caídas de nube e internet ----------
HIGH_WORDS = re.compile(r"\b(outage|major|unavailable|disruption|down|degradation of service)\b", re.I)
MED_WORDS = re.compile(r"\b(degraded|elevated|increased|delay|issue|investigating|errors?)\b", re.I)


def _cloud_event(f: dict, key: str, name: str, url: str, start: str, end: str, resolved: bool, **extra) -> Event:
    name = " ".join(name.split())[:200]
    severity = "high" if HIGH_WORDS.search(name) else "medium" if MED_WORDS.search(name) else "low"
    return Event(id=stable_id("cloud", f"{f['name']}|{key}"), kind="infra", source=f["name"],
                 severity="medium" if resolved and severity == "high" else severity, title=f"{f['name']}: {name}",
                 published_at=start, detected_at=now_iso(), url=url, tags=[f["name"].lower(), "caida-nube"],
                 data={"status": "resuelto" if resolved else "activo", "reported_at": start, "resolved_at": end, **extra})


def parse_aws(body: dict, f: dict) -> list[Event]:
    """Historial público de AWS Health: {servicio: [incidentes]} con horas en segundos."""
    out = []
    for i in (i for items in body.values() for i in items):
        start = norm_ts(int(i.get("date") or 0) or None)
        if not start or not newer_than(start, days=CLOUD_DAYS):
            continue
        summary = str(i.get("summary", ""))
        resolved = summary.upper().startswith("[RESOLVED]")
        stamps = [int(x["timestamp"]) for x in i.get("event_log", []) if x.get("timestamp")]
        out.append(_cloud_event(f, i["arn"], re.sub(r"^\[RESOLVED\]\s*", "", summary, flags=re.I),
                                "https://health.aws.amazon.com/health/status", start,
                                norm_ts(max(stamps)) if resolved and stamps else "", resolved))
    return out


# shortcut: la página de historial de Azure no tiene API; si cambia el HTML, la fuente saldrá en rojo.
AZURE_RE = re.compile(r'data-target="#incident-history-collapse-([\w-]+)".*?<span class="hide-text">\s*(\d\d/\d\d/\d{4})\s*</span>'
                      r'.*?incident-history-title">\s*(.*?)\s*</div>', re.S)


def parse_azure(page: str, f: dict) -> list[Event]:
    """Página de historial de Azure: solo publica el día de cada incidente."""
    found = AZURE_RE.findall(page)
    if not found and "history-results-container" not in page and "incident-history" not in page:
        raise ValueError("no se reconoce la página de historial de Azure")
    out = []
    for key, day, title in found:
        month, dom, year = day.split("/")
        start = norm_ts(f"{year}-{month}-{dom}T12:00:00Z")  # mediodía: así no cambia de día según la zona horaria
        if not newer_than(start, days=CLOUD_DAYS):
            continue
        title = html.unescape(TAG_RE.sub("", title)).strip()
        clean = re.sub(r"^(?:Mitigated|Resolved)\s*[-–:]\s*", "", title, flags=re.I)
        out.append(_cloud_event(f, key, clean, "https://azure.status.microsoft/en-us/status/history/", start, "",
                                clean != title, date_only=True))
    return out


class StatusFeedCollector:
    name = "cloud-status"

    def __init__(self, cfg: Config, feeds: list[dict] | None = None) -> None:
        self.cfg = cfg
        self.feeds = feeds if feeds is not None else cfg.status_feeds
        self.interval = cfg.intervals.get(self.name, 300)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out, errors = [], []
        for f in self.feeds:
            try:
                if f.get("format") == "aws":
                    out += parse_aws(await get_json(client, f["url"]), f)
                    continue
                if f.get("format") == "azure":
                    out += parse_azure(await get_text(client, f["url"]), f)
                    continue
                if f.get("format"):
                    out += parse_incidents(await get_json(client, f["url"]), f)
                    continue
                items = await read_feed(client, f["url"])
            except Exception as ex:
                errors.append(f"{f['name']}: {ex}")
                continue
            for it in items:
                if not newer_than(it["published"], days=CLOUD_DAYS):
                    continue
                text = it["title"] + " " + it["summary"]
                resolved = bool(re.search(r"\bresolved\b", text, re.I))
                sev = "high" if HIGH_WORDS.search(text) else "medium" if MED_WORDS.search(text) else "low"
                if resolved:
                    sev = "low" if sev == "low" else "medium"
                out.append(Event(
                    id=stable_id("status", f"{f['name']}|{it['id'] or it['link']}"), kind="infra",
                    source=f["name"], severity=sev, title=f"{f['name']}: {it['title']}",
                    published_at=it["published"], detected_at=now_iso(), url=it["link"],
                    tags=[f["name"].lower(), "caida-nube"],
                    data={"status": "resuelto" if resolved else "activo", "summary": it["summary"],
                          "reported_at": it["published"], "resolved_at": ""}))
        if errors and len(errors) == len(self.feeds):
            raise RuntimeError("; ".join(errors))
        return out


# ---------- desastres ----------
def _quake_sev(m: float) -> str:
    return "critical" if m >= 7 else "high" if m >= 6 else "medium" if m >= 5 else "low"


class UsgsCollector:
    name = "usgs"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 120)

    def _watch_country(self, lat: float, lon: float) -> str | None:
        for key, (la0, la1, lo0, lo1) in self.cfg.quake_watch_boxes.items():
            if la0 <= lat <= la1 and lo0 <= lon <= lo1:
                return key
        return None

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        js = await get_json(client, self.cfg.urls["usgs"])
        out = []
        for f in js.get("features", []):
            p, g = f.get("properties", {}), f.get("geometry", {})
            mag = p.get("mag")
            if mag is None:
                continue
            lon, lat, depth = (list(g.get("coordinates", [0, 0, 0])) + [0, 0, 0])[:3]
            watch = self._watch_country(lat, lon)
            if not (mag >= self.cfg.quake_min_mag_global or (watch and mag >= self.cfg.quake_min_mag_watch)):
                continue
            out.append(Event(
                id=f"usgs:{f['id']}", kind="disaster", source="USGS", severity=_quake_sev(mag),
                title=f"Sismo M{mag:.1f}: {p.get('place', '')}", published_at=norm_ts(p.get("time")),
                detected_at=now_iso(), url=p.get("url", ""), tags=["sismo"] + (["tsunami"] if p.get("tsunami") else []),
                data={"magnitude": mag, "depth_km": depth, "lat": lat, "lon": lon, "tsunami": bool(p.get("tsunami")),
                      "country": [watch] if watch else []}))
        return out


class GdacsCollector:
    name = "gdacs"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 900)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out = []
        for it in await read_feed(client, self.cfg.urls["gdacs"]):
            raw = it["raw"]
            level = str(raw.get("gdacs_alertlevel", "")).lower()
            if level not in ("orange", "red"):
                continue
            etype = str(raw.get("gdacs_eventtype", "")).lower()
            out.append(Event(
                id=stable_id("gdacs", it["id"] or it["link"]), kind="disaster", source="GDACS",
                severity="critical" if level == "red" else "high", title=f"GDACS alerta {level}: {it['title']}",
                published_at=it["published"], detected_at=now_iso(), url=it["link"],
                tags=["desastre", etype] if etype else ["desastre"],
                data={"alert_level": level, "event_type": etype, "summary": it["summary"]}))
        return out


# ---------- salud ----------
class WhoCollector:
    name = "who"

    def __init__(self, cfg: Config, feeds: list[dict] | None = None) -> None:
        self.cfg = cfg
        self.feeds = feeds if feeds is not None else cfg.outbreak_feeds
        self.interval = cfg.intervals.get(self.name, 3600)

    OUTBREAK_RE = re.compile(r"outbreak|epidemic|pandemic|virus|ebola|marburg|cholera|measles|mpox|avian|h5n1|"
                             r"dengue|polio|plague|nipah|disease outbreak|brote", re.I)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out, failures, last = [], 0, None
        for f in self.feeds:
            try:
                items = await read_feed(client, f["url"])
            except Exception as exc:  # una fuente caída no debe tapar a las demás
                failures += 1
                last = exc
                continue
            for it in items:
                if not newer_than(it["published"], days=30):
                    continue
                if f.get("only_outbreaks") and not self.OUTBREAK_RE.search(f"{it['title']} {it['summary']}"):
                    continue
                out.append(Event(
                    id=stable_id("who", it["id"] or it["link"]), kind="health", source=f["name"], severity="high",
                    title=it["title"], published_at=it["published"], detected_at=now_iso(), url=it["link"],
                    tags=["brote"], data={"summary": it["summary"]}))
        if self.feeds and failures == len(self.feeds):
            raise last
        return out
