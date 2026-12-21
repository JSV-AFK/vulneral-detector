import json
from datetime import datetime, timezone
from email.utils import format_datetime

import httpx
import respx

from monitor.collectors.diplomacy import DiplomacyRssCollector, GdeltCollector, corroborate
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store

CFG = Config()
CFG.gdelt_delay = 0
G = CFG.urls["gdelt"]


def article(url="https://news.example/a1", title="China sanctions Japan firms", domain="news.example"):
    return {"url": url, "title": title, "seendate": "20261221T181500Z", "domain": domain, "language": "English"}


def rss(items):
    now = format_datetime(datetime.now(timezone.utc))
    body = "".join(f"<item><title>{t}</title><link>{l}</link><guid>{l}</guid><pubDate>{now}</pubDate>"
                   f"<description>{d}</description></item>" for t, l, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{body}</channel></rss>'


@respx.mock
async def test_gdelt_article_becomes_event_with_hashed_id():
    respx.get(G).respond(json={"articles": [article()]})
    async with httpx.AsyncClient() as c:
        ev = await GdeltCollector(Store(":memory:"), CFG).fetch(c)
    assert len(ev) == 1  # siete consultas devuelven el mismo artículo: un solo evento
    assert ev[0].id.startswith("dip:") and ev[0].published_at == "2026-12-21T18:15:00Z"
    assert ev[0].kind == "diplomacy"


@respx.mock
async def test_gdelt_runs_one_query_per_watched_country():
    seen = []

    def handler(request):
        seen.append(request.url.params["query"])
        return httpx.Response(200, json={"articles": []})
    respx.get(G).mock(side_effect=handler)
    async with httpx.AsyncClient() as c:
        await GdeltCollector(Store(":memory:"), CFG).fetch(c)
    assert len(seen) == 1 + len(CFG.watch_countries)
    assert any("Colombia" in q for q in seen) and any("Israel" in q for q in seen)


@respx.mock
async def test_item_tagged_with_watched_country_from_query():
    def handler(request):
        arts = [article()] if "Israel" in request.url.params["query"] else []
        return httpx.Response(200, json={"articles": arts})
    respx.get(G).mock(side_effect=handler)
    async with httpx.AsyncClient() as c:
        ev = await GdeltCollector(Store(":memory:"), CFG).fetch(c)
    assert ev[0].data["country"] == ["israel"]


@respx.mock
async def test_gdelt_empty_response_returns_empty_list_and_all_failing_raises():
    respx.get(G).respond(text="")
    async with httpx.AsyncClient() as c:
        assert await GdeltCollector(Store(":memory:"), CFG).fetch(c) == []
    respx.get(G).respond(text="Please limit requests to one every 5 seconds")
    async with httpx.AsyncClient() as c:
        try:
            await GdeltCollector(Store(":memory:"), CFG).fetch(c)
            assert False
        except RuntimeError:
            pass


@respx.mock
async def test_rss_item_with_keyword_becomes_event_and_without_is_dropped():
    respx.get("https://x.test/feed").respond(text=rss([
        ("Spain recalls ambassador from Caracas", "https://x.test/1", "Madrid acts."),
        ("Local bakery wins award", "https://x.test/2", "Nice bread.")]))
    async with httpx.AsyncClient() as c:
        ev = await DiplomacyRssCollector(Store(":memory:"), CFG, [{"name": "BBC", "url": "https://x.test/feed"}]).fetch(c)
    assert [e.title for e in ev] == ["Spain recalls ambassador from Caracas"]


@respx.mock
async def test_always_feed_keeps_everything_with_declared_country_and_tag():
    respx.get("https://x.test/ofac").respond(text=rss([("Counter Terrorism Designations", "https://x.test/9", "")]))
    feeds = [{"name": "OFAC", "url": "https://x.test/ofac", "always": True, "tags": ["sanciones"], "country": "usa"}]
    async with httpx.AsyncClient() as c:
        ev = await DiplomacyRssCollector(Store(":memory:"), CFG, feeds).fetch(c)
    assert ev[0].tags[0] == "sanciones" and ev[0].data["country"] == ["usa"]


def test_two_sources_same_story_marks_corroborado():
    s = Store(":memory:")
    old = Event(id="dip:old", kind="diplomacy", source="BBC", title="Japan summons Chinese ambassador over maritime incident",
                data={"domain": "BBC"})
    s.upsert(old)
    new = Event(id="dip:new", kind="diplomacy", source="Al Jazeera",
                title="Tokyo summons Chinese ambassador after maritime incident", data={"domain": "Al Jazeera"})
    stubs = corroborate(s, CFG, [new])
    assert "corroborado" in new.tags
    assert [x.id for x in stubs] == ["dip:old"] and stubs[0].tags == ["corroborado"]


def test_same_source_or_other_country_is_not_corroborated():
    s = Store(":memory:")
    s.upsert(Event(id="dip:old", kind="diplomacy", source="BBC", title="Japan summons Chinese ambassador over maritime incident",
                   data={"domain": "BBC"}))
    same = Event(id="dip:n1", kind="diplomacy", source="BBC", title="Japan summons Chinese ambassador over maritime incident again",
                 data={"domain": "BBC"})
    other = Event(id="dip:n2", kind="diplomacy", source="CNN", title="Colombia summons Venezuelan ambassador over maritime incident",
                  data={"domain": "CNN"})
    assert corroborate(s, CFG, [same, other]) == []
    assert "corroborado" not in same.tags and "corroborado" not in other.tags
