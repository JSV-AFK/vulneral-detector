"""Seguridad informática: actores, IOC, avisos, reglas de detección, certificados e investigación."""
from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import re
from urllib.parse import quote_plus
from datetime import datetime, timedelta, timezone

import httpx

from ..config import Config
from ..models import Event, norm_ts, now_iso, stable_id, to_iso
from ..store import Store
from .base import gdelt_get, get, get_json, get_text
from .feeds import newer_than, read_feed

ORIGIN_RE = [
    ("rusia", re.compile(r"\b(russia|russian)\b", re.I)),
    ("china", re.compile(r"\b(china|chinese|prc)\b", re.I)),
    ("iran", re.compile(r"\b(iran|iranian)\b", re.I)),
    ("corea-del-norte", re.compile(r"\b(north korea|north korean|dprk)\b", re.I)),
    ("israel", re.compile(r"\b(israel|israeli)\b", re.I)),
    ("vietnam", re.compile(r"\b(vietnam|vietnamese)\b", re.I)),
    ("india", re.compile(r"\b(india|indian)\b", re.I)),
    ("pakistan", re.compile(r"\b(pakistan|pakistani)\b", re.I)),
    ("turquia", re.compile(r"\b(turkey|turkish)\b", re.I)),
    ("belarus", re.compile(r"\b(belarus|belarusian)\b", re.I)),
    ("ucrania", re.compile(r"\b(ukraine|ukrainian)\b", re.I)),
    ("estados-unidos", re.compile(r"\b(united states|u\.s\.|american)\b", re.I)),
]
CITE_RE = re.compile(r"\(Citation:[^)]*\)")
MDLINK_RE = re.compile(r"\[([^\]]+)\]\((?:https?://)[^)]*\)")
HTML_RE = re.compile(r"</?[a-z][^>]*>", re.I)


def guess_origin(text: str) -> str:
    """Primer país citado junto con palabras de atribución. Es una pista, no una atribución oficial."""
    head = text[:600]
    for key, rx in ORIGIN_RE:
        if rx.search(head):
            return key
    return ""


def _ext_id(obj: dict, source: str = "mitre-attack") -> str:
    for r in obj.get("external_references", []) or []:
        if r.get("source_name") == source and r.get("external_id"):
            return r["external_id"]
    return ""


def parse_attack(bundle: dict) -> list[dict]:
    """Convierte un paquete STIX de ATT&CK en fichas de grupos de amenazas."""
    objs = bundle.get("objects", [])
    live = [o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in live if "id" in o}
    groups = {o["id"]: o for o in live if o.get("type") == "intrusion-set"}
    tech: dict[str, list] = {gid: [] for gid in groups}
    soft: dict[str, list] = {gid: [] for gid in groups}
    for r in live:
        if r.get("type") != "relationship" or r.get("relationship_type") != "uses" or r.get("source_ref") not in groups:
            continue
        tgt = by_id.get(r.get("target_ref"))
        if not tgt:
            continue
        gid = r["source_ref"]
        if tgt["type"] == "attack-pattern":
            tech[gid].append({"id": _ext_id(tgt), "name": tgt.get("name", ""),
                              "tactics": [p["phase_name"] for p in tgt.get("kill_chain_phases", []) or []]})
        elif tgt["type"] in ("malware", "tool"):
            soft[gid].append({"id": _ext_id(tgt), "name": tgt.get("name", ""), "kind": tgt["type"]})
    out = []
    for gid, g in groups.items():
        desc = HTML_RE.sub("", MDLINK_RE.sub(r"\1", CITE_RE.sub("", g.get("description", "") or ""))).strip()
        refs = [{"name": r.get("source_name", ""), "url": r["url"]} for r in g.get("external_references", []) or []
                if r.get("url")][:8]
        names = [g["name"]] + [a for a in g.get("aliases", []) or [] if a != g["name"]]
        tactics = sorted({t for x in tech[gid] for t in x["tactics"]})
        out.append({"id": _ext_id(g) or g["name"], "name": g["name"], "aliases": names[1:], "type": "apt",
                    "description": desc[:1200], "origin": guess_origin(desc),
                    "first_seen": norm_ts(g.get("created")), "modified": norm_ts(g.get("modified")),
                    "techniques": sorted(tech[gid], key=lambda x: x["id"]), "tactics": tactics,
                    "software": sorted(soft[gid], key=lambda x: x["name"]), "references": refs,
                    "source": "MITRE ATT&CK", "search": " ".join(names)})
    return out


class AttackCollector:
    """Fichas de grupos desde MITRE ATT&CK. Una vez al día."""
    name = "attack"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 86400)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        r = await get(client, self.cfg.urls["attack"], timeout=180)
        actors = await asyncio.to_thread(lambda: parse_attack(json.loads(r.content)))
        for a in actors:
            self.store.put_catalog("actor", f"attack:{a['id']}", a["name"], {k: v for k, v in a.items() if k != "search"},
                                   a["search"])
        return []


class RansomGroupsCollector:
    """Grupos de ransomware desde ransomware.live como fichas de actor."""
    name = "ransom-groups"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 21600)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        groups = await get_json(client, self.cfg.urls["ransom_groups"], timeout=60)
        for g in groups:
            name = g.get("name") or g.get("group")
            if not name:
                continue
            locs = [x.get("fqdn") or x.get("title") for x in g.get("locations", []) or [] if isinstance(x, dict)]
            self.store.put_catalog("actor", f"rw:{str(name).lower()}", name, {
                "name": name, "aliases": [], "type": "ransomware",
                "description": (g.get("description") or "Grupo de ransomware seguido por ransomware.live.")[:1200],
                "origin": "", "first_seen": norm_ts(g.get("first_seen") or g.get("discovered")),
                "victims_total": g.get("victims") or g.get("victim_count"), "sites": [x for x in locs if x][:5],
                "techniques": [], "tactics": [], "software": [], "references": [
                    {"name": "ransomware.live", "url": f"https://www.ransomware.live/group/{name}"}],
                "source": "ransomware.live"}, str(name))
        return []


class AtlasCollector:
    """Técnicas de ataque contra sistemas de IA (MITRE ATLAS)."""
    name = "atlas"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 86400)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        import yaml
        text = await get_text(client, self.cfg.urls["atlas"], timeout=90)
        doc = await asyncio.to_thread(yaml.safe_load, text)
        tactics = {t["id"]: t.get("name", "") for t in doc.get("matrices", [{}])[0].get("tactics", [])} \
            if doc.get("matrices") else {}
        for t in (doc.get("matrices", [{}])[0].get("techniques", []) if doc.get("matrices") else []):
            self.store.put_catalog("atlas", t["id"], t.get("name", t["id"]), {
                "name": t.get("name", ""), "description": " ".join(str(t.get("description", "")).split())[:900],
                "tactics": [tactics.get(x, x) for x in t.get("tactics", []) or []],
                "url": f"https://atlas.mitre.org/techniques/{t['id']}", "source": "MITRE ATLAS"}, t.get("name", ""))
        return []


# ---------- IOC ----------
def _ioc_event(ioc_type: str, value: str, source: str, severity: str, when: str, url: str, family: str,
               tags: list[str], extra: dict | None = None) -> Event:
    label = {"url": "URL", "ip": "IP", "hash": "Hash", "paquete": "Paquete", "dominio": "Dominio"}[ioc_type]
    title = f"{label} reportado: {value}" + (f" ({family})" if family else "")
    return Event(id=stable_id("ioc", f"{ioc_type}|{value}"), kind="ioc", source=source, severity=severity,
                 title=title, published_at=when, detected_at=now_iso(), url=url,
                 tags=[ioc_type] + [t for t in tags if t],
                 data={"ioc_type": ioc_type, "value": value, "family": family, **(extra or {})})


def parse_urlhaus(text: str, limit: int = 150) -> list[Event]:
    rows = [r for r in csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))))]
    out = []
    for r in rows:
        if len(r) < 8 or r[3] != "online":
            continue
        tags = [t for t in r[6].split(",") if t]
        out.append(_ioc_event("url", r[2], "URLhaus", "medium", norm_ts(r[1].replace(" ", "T") + "Z"),
                              r[7], r[5], tags, {"status": r[3]}))
        if len(out) >= limit:
            break
    return out


def parse_feodo(items: list[dict], limit: int = 150) -> list[Event]:
    out = []
    for i in items:
        if str(i.get("status", "")).lower() != "online" or not i.get("ip_address"):
            continue
        out.append(_ioc_event("ip", i["ip_address"], "Feodo Tracker", "high",
                              norm_ts((i.get("first_seen") or "").replace(" ", "T") + "Z"),
                              f"https://feodotracker.abuse.ch/browse/host/{i['ip_address']}/", i.get("malware") or "",
                              ["c2", i.get("country") or ""], {"port": i.get("port"), "as": i.get("as_name")}))
        if len(out) >= limit:
            break
    return out


def parse_bazaar(text: str, limit: int = 100) -> list[Event]:
    rows = csv.reader(io.StringIO("\n".join(l for l in text.splitlines() if l and not l.startswith("#"))),
                      skipinitialspace=True)
    out = []
    for r in rows:
        if len(r) < 9 or len(r[1].strip('"')) != 64:
            continue
        sha = r[1].strip('"')
        out.append(_ioc_event("hash", sha, "MalwareBazaar", "medium", norm_ts(r[0].replace(" ", "T") + "Z"),
                              f"https://bazaar.abuse.ch/sample/{sha}/", r[8] if r[8] != "n/a" else "",
                              [r[6]], {"file_name": r[5], "file_type": r[6]}))
        if len(out) >= limit:
            break
    return out


class AbuseChCollector:
    """Indicadores recientes de abuse.ch: URL, IP de C2 y hashes."""
    name = "abusech"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 900)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out, errors = [], []
        for key, parser, is_json in (("urlhaus", parse_urlhaus, False), ("feodo", parse_feodo, True),
                                      ("bazaar", parse_bazaar, False)):
            try:
                body = await (get_json if is_json else get_text)(client, self.cfg.urls[key], timeout=60)
                out += parser(body)
            except Exception as ex:
                errors.append(f"{key}: {ex}")
        if errors and not out:
            raise RuntimeError("; ".join(errors))
        return out


def parse_malpkg(v: dict, eco: str) -> Event:
    pkg = ""
    versions: list[str] = []
    for aff in v.get("affected", []) or []:
        p = aff.get("package") or {}
        pkg = pkg or p.get("name", "")
        versions += aff.get("versions", []) or []
    return _ioc_event("paquete", pkg or v["id"], "OpenSSF Malicious Packages", "medium", norm_ts(v.get("published")),
                      f"https://osv.dev/vulnerability/{v['id']}", "", ["paquete-malicioso", eco.lower()],
                      {"ecosystem": eco, "versions": versions[:10], "osv_id": v["id"],
                       "summary": (v.get("summary") or v.get("details") or "")[:300]})


class MalPackagesCollector:
    """Paquetes maliciosos (npm, PyPI...) del índice OSV, ids MAL-*."""
    name = "malpkg"
    PER_CYCLE = 40

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 600)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out: list[Event] = []
        for eco in self.cfg.malpkg_ecosystems:
            key = f"cursor:malpkg:{eco}"
            cursor = self.store.get_state(key) or to_iso(
                datetime.now(timezone.utc) - timedelta(hours=self.cfg.backfill_hours))
            text = await get_text(client, self.cfg.urls["osv_eco_index"].format(eco=eco), timeout=60)
            rows = []
            for line in text.splitlines():
                ts, _, ident = line.partition(",")
                ts = norm_ts(ts)
                if ident.startswith("MAL-") and ts and ts > cursor:
                    rows.append((ts, ident.strip()))
            rows.sort()
            newest = cursor
            for ts, ident in rows[: self.PER_CYCLE]:
                try:
                    v = await get_json(client, self.cfg.urls["osv_vuln"].format(id=ident), timeout=30)
                except Exception:
                    break
                out.append(parse_malpkg(v, eco))
                newest = ts
            self.store.set_state(key, newest)
        return out


# ---------- avisos, investigación y regulación por RSS ----------
class SecFeedCollector:
    name = "sec-feeds"

    def __init__(self, cfg: Config, feeds: list[dict] | None = None) -> None:
        self.cfg = cfg
        self.feeds = feeds if feeds is not None else cfg.sec_feeds
        self.interval = cfg.intervals.get(self.name, 900)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out, errors, ok = [], [], 0
        for f in self.feeds:
            try:
                items = await read_feed(client, f["url"])
                ok += 1
            except Exception as ex:
                errors.append(f"{f['name']}: {type(ex).__name__}")
                continue
            for it in items:
                if not newer_than(it["published"], days=f.get("days", 7)):
                    continue
                out.append(Event(
                    id=stable_id(f["kind"], it["id"] or it["link"]), kind=f["kind"], source=f["name"],
                    severity=f.get("severity", "info"), title=it["title"], published_at=it["published"],
                    detected_at=now_iso(), url=it["link"], tags=list(f.get("tags", [])),
                    data={"summary": it["summary"], "feed": f["name"]}))
        if ok == 0 and errors:
            raise RuntimeError("; ".join(errors))
        return out


# ---------- SEC EDGAR: incidentes de ciberseguridad (8-K, punto 1.05) ----------
def parse_edgar(body: dict) -> list[Event]:
    out = []
    for h in (body.get("hits") or {}).get("hits", []):
        src = h.get("_source", {})
        items = src.get("items") or []
        if "1.05" not in items:
            continue
        name = (src.get("display_names") or ["Empresa"])[0].split("  (")[0].strip()
        cik = (src.get("ciks") or [""])[0].lstrip("0")
        adsh = src.get("adsh") or h.get("_id", "")
        out.append(Event(
            id=f"sec:{adsh}", kind="cyber", source="SEC EDGAR", severity="high", detected_at=now_iso(),
            published_at=norm_ts(src.get("file_date")), tags=["sec-8k", "incidente"],
            title=f"{name} reporta ante la SEC un incidente de ciberseguridad (8-K, punto 1.05)",
            url=f"https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}&type=8-K",
            data={"company": name, "cik": cik, "form": src.get("form"), "items": items}))
    return out


class SecEdgarCollector:
    name = "sec-8k"

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        end = datetime.now(timezone.utc).date()
        params = {"q": '"cybersecurity incident"', "forms": "8-K", "dateRange": "custom",
                  "startdt": str(end - timedelta(days=3)), "enddt": str(end)}
        body = await get_json(client, self.cfg.urls["sec_efts"], params=params, timeout=40,
                              headers={"User-Agent": self.cfg.sec_user_agent})
        return parse_edgar(body)


# ---------- ingeniería de detección ----------
def parse_commit(c: dict, repo: dict) -> Event | None:
    msg = ((c.get("commit") or {}).get("message") or "").splitlines()[0].strip()
    if not msg or msg.lower().startswith(("merge", "chore", "ci:")):
        return None
    change = msg.split(":", 1)[0].lower() if ":" in msg[:12] else "otro"
    return Event(
        id=f"det:{c['sha'][:12]}", kind="detection", source=repo["name"], severity="info", detected_at=now_iso(),
        published_at=norm_ts(((c.get("commit") or {}).get("author") or {}).get("date")), title=msg,
        url=c.get("html_url", ""), tags=[repo["engine"], change],
        data={"engine": repo["engine"], "repo": repo["repo"], "change": change, "sha": c["sha"],
              "author": ((c.get("commit") or {}).get("author") or {}).get("name", "")})


class DetectionCollector:
    name = "detection"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        headers = {"Accept": "application/vnd.github+json"}
        if os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
        out, errors = [], 0
        for repo in self.cfg.detection_repos:
            key = f"cursor:det:{repo['repo']}"
            since = self.store.get_state(key) or to_iso(datetime.now(timezone.utc) - timedelta(days=3))
            try:
                commits = await get_json(
                    client, f"{self.cfg.urls['github_api']}/repos/{repo['repo']}/commits",
                    params={"path": repo["path"], "since": since, "per_page": 50}, headers=headers, timeout=30)
            except Exception:
                errors += 1
                continue
            newest = since
            for c in commits:
                ev = parse_commit(c, repo)
                if ev:
                    out.append(ev)
                    newest = max(newest, ev.published_at or newest)
            if newest != since:
                self.store.set_state(key, newest)
        if errors == len(self.cfg.detection_repos) and errors:
            raise RuntimeError("GitHub no respondió para ningún repositorio de reglas")
        return out


# ---------- certificados TLS ----------
class CertWatchCollector:
    """Certificados nuevos de dominios vigilados (Certificate Transparency vía crt.sh)."""
    name = "certs"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 3600)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out: list[Event] = []
        for domain in self.cfg.cert_domains:
            certs = await get_json(client, self.cfg.urls["crtsh"], params={"q": domain, "output": "json",
                                                                          "deduplicate": "Y"}, timeout=60)
            ikey, ckey = f"issuers:{domain}", f"cursor:cert:{domain}"
            known = set(json.loads(self.store.get_state(ikey) or "[]"))
            first = self.store.get_state(ikey) is None
            cursor = self.store.get_state(ckey) or ""
            newest = cursor
            for c in sorted(certs, key=lambda x: x.get("entry_timestamp", "")):
                ts = norm_ts(c.get("entry_timestamp"))
                issuer = c.get("issuer_name", "")
                if not ts or ts <= cursor:
                    continue
                newest = max(newest, ts)
                odd = bool(known) and issuer not in known
                known.add(issuer)
                if first:
                    continue
                names = (c.get("name_value") or "").replace("\n", ", ")
                out.append(Event(
                    id=f"cert:{c.get('id')}", kind="cert", source="crt.sh", detected_at=now_iso(), published_at=ts,
                    severity="high" if odd else "info", url=f"https://crt.sh/?id={c.get('id')}",
                    title=(f"Certificado de emisor nuevo para {domain}" if odd else f"Certificado nuevo para {domain}"),
                    tags=["certificado", domain] + (["emisor-nuevo"] if odd else []),
                    data={"domain": domain, "issuer": issuer, "names": names[:300], "anomaly": odd}))
            self.store.set_state(ikey, json.dumps(sorted(known)))
            self.store.set_state(ckey, newest or cursor)
        return out


# ---------- guerra cibernética y regulación vía GDELT ----------
class GdeltTopicCollector:
    def __init__(self, name: str, kind: str, query: str, tags: list[str], cfg: Config, timespan: str = "6h") -> None:
        self.name, self.kind, self.query, self.tags, self.cfg, self.timespan = name, kind, query, tags, cfg, timespan
        self.interval = cfg.intervals.get(name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        params = {"query": self.query, "mode": "artlist", "maxrecords": 50, "format": "json",
                  "timespan": self.timespan, "sort": "datedesc"}
        body = (await gdelt_get(client, self.cfg.urls["gdelt"], self.cfg.gdelt_delay, params=params, timeout=45)).text.strip()
        articles = [] if not body else json.loads(body).get("articles", [])
        out = []
        for a in articles:
            if not a.get("url"):
                continue
            out.append(Event(
                id=stable_id(self.kind, a["url"]), kind=self.kind, source=a.get("domain") or "GDELT",
                title=(a.get("title") or "").strip(), url=a["url"], published_at=norm_ts(a.get("seendate")),
                detected_at=now_iso(), tags=list(self.tags), data={"domain": a.get("domain"), "country": []}))
        return out


class NewsTopicCollector:
    """Noticias por tema desde la búsqueda RSS de Google News. Sustituye a GDELT, que limita las peticiones."""

    def __init__(self, name: str, kind: str, query: str, tags: list[str], cfg: Config, window: str = "1d") -> None:
        self.name, self.kind, self.tags, self.cfg = name, kind, tags, cfg
        self.query = re.sub(r"\s*sourcelang:\w+", "", query).strip() + f" when:{window}"
        self.interval = cfg.intervals.get(name, 1800)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        url = self.cfg.urls["gnews"].format(q=quote_plus(self.query))
        out = []
        for it in await read_feed(client, url):
            src = (it["raw"].get("source") or {}).get("title") or "Google News"
            title = it["title"]
            if title.endswith(f" - {src}"):
                title = title[: -len(src) - 3]
            if not title or not it["link"]:
                continue
            out.append(Event(
                id=stable_id(self.kind, it["link"]), kind=self.kind, source=src, title=title, url=it["link"],
                published_at=it["published"], detected_at=now_iso(), tags=list(self.tags),
                data={"domain": src, "country": []}))
        return out
