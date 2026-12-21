from __future__ import annotations

import asyncio
import re

import httpx

from .. import rules
from ..config import Config
from ..models import Event, norm_ts, now_iso, stable_id
from ..store import Store
from .base import get
from .feeds import newer_than, read_feed

STOP = set("about after against their there which would could should these those where while being "
           "between during under before other first second says said will have from with that this over into "
           "news world latest update amid".split())
COUNTRY_TERM = {"china": "China", "usa": "\"United States\"", "espana": "Spain", "japon": "Japan",
                "colombia": "Colombia", "israel": "Israel"}


def _words(title: str) -> set[str]:
    return {w for w in re.findall(r"[a-záéíóúñ]{5,}", title.lower()) if w not in STOP}


def corroborate(store: Store, cfg: Config, events: list[Event]) -> list[Event]:
    """Marca como corroborados los eventos del mismo país y tema reportados por fuentes distintas en 6 horas."""
    pool = [(e, rules.detect_countries(e.title, cfg), e.data.get("domain") or e.source)
            for e in store.recent_by_kind("diplomacy", hours=6)]
    stubs: list[Event] = []
    batch: list[tuple[Event, list[str], str]] = []
    for ev in events:
        countries = rules.detect_countries(ev.title, cfg) or list(ev.data.get("country", []))
        domain = ev.data.get("domain") or ev.source
        words = _words(ev.title)
        for other, ocountries, odomain in pool + batch:
            if other.id == ev.id or odomain == domain or not (set(countries) & set(ocountries)):
                continue
            if len(words & _words(other.title)) >= 3:
                if "corroborado" not in ev.tags:
                    ev.tags.append("corroborado")
                if other in [b[0] for b in batch]:
                    if "corroborado" not in other.tags:
                        other.tags.append("corroborado")
                else:
                    stubs.append(Event(id=other.id, kind="diplomacy", title="", source=ev.source,
                                       tags=["corroborado"], detected_at=now_iso()))
        batch.append((ev, countries, domain))
    return stubs


class GdeltCollector:
    name = "gdelt"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 900)

    def _queries(self) -> list[tuple[str | None, str]]:
        terms = "(" + " OR ".join(self.cfg.gdelt_terms) + ")"
        out = [(None, f"{terms} sourcelang:english")]
        for key in self.cfg.watch_countries:
            out.append((key, f"{terms} {COUNTRY_TERM.get(key, key)} sourcelang:english"))
        return out

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        found: dict[str, Event] = {}
        errors = 0
        queries = self._queries()
        for i, (country, query) in enumerate(queries):
            if i and self.cfg.gdelt_delay:
                await asyncio.sleep(self.cfg.gdelt_delay)
            params = {"query": query, "mode": "artlist", "maxrecords": 50, "format": "json",
                      "timespan": "30min", "sort": "datedesc"}
            try:
                body = (await get(client, self.cfg.urls["gdelt"], params=params, timeout=45)).text.strip()
                articles = [] if not body else __import__("json").loads(body).get("articles", [])
            except Exception:
                errors += 1
                continue
            for a in articles:
                url = a.get("url")
                if not url:
                    continue
                eid = stable_id("dip", url)
                ev = found.get(eid) or Event(
                    id=eid, kind="diplomacy", source="GDELT", title=(a.get("title") or "").strip(), url=url,
                    published_at=norm_ts(a.get("seendate")), detected_at=now_iso(),
                    tags=[a.get("domain", "")] if a.get("domain") else [],
                    data={"domain": a.get("domain"), "country": [], "lang": a.get("language")})
                if country and country not in ev.data["country"]:
                    ev.data["country"].append(country)
                found[eid] = ev
        if errors == len(queries):
            raise RuntimeError("GDELT no respondió a ninguna consulta")
        events = list(found.values())
        return events + corroborate(self.store, self.cfg, events)


class DiplomacyRssCollector:
    name = "diplomacy-rss"

    def __init__(self, store: Store, cfg: Config, feeds: list[dict] | None = None) -> None:
        self.store, self.cfg = store, cfg
        self.feeds = feeds if feeds is not None else cfg.diplomacy_feeds
        self.interval = cfg.intervals.get(self.name, 900)

    def _relevant(self, text: str) -> bool:
        return any(rules.has_word(text, k) for k in self.cfg.diplomacy_keywords + self.cfg.diplomacy_high_keywords)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        out, errors = [], []
        for f in self.feeds:
            try:
                items = await read_feed(client, f["url"])
            except Exception as ex:
                errors.append(f"{f['name']}: {ex}")
                continue
            for it in items:
                text = it["title"] + " " + it["summary"]
                if not newer_than(it["published"], hours=48) or not (f.get("always") or self._relevant(text)):
                    continue
                out.append(Event(
                    id=stable_id("dip", it["link"] or it["id"]), kind="diplomacy", source=f["name"],
                    title=it["title"], url=it["link"], published_at=it["published"], detected_at=now_iso(),
                    tags=list(f.get("tags", [])) + [f["name"].lower()],
                    data={"domain": f["name"], "summary": it["summary"],
                          "country": [f["country"]] if f.get("country") else []}))
        if errors and not out and len(errors) == len(self.feeds):
            raise RuntimeError("; ".join(errors))
        return out + corroborate(self.store, self.cfg, out)
