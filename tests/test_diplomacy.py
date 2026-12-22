import json
from datetime import datetime, timezone
from email.utils import format_datetime

import httpx
import respx

from monitor.collectors.diplomacy import DiplomacyRssCollector, corroborate
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store

CFG = Config()


def article(url="https://news.example/a1", title="China sanctions Japan firms", domain="news.example"):
    return {"url": url, "title": title, "seendate": "20261221T181500Z", "domain": domain, "language": "English"}


def rss(items):
    now = format_datetime(datetime.now(timezone.utc))
    body = "".join(f"<item><title>{t}</title><link>{l}</link><guid>{l}</guid><pubDate>{now}</pubDate>"
                   f"<description>{d}</description></item>" for t, l, d in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{body}</channel></rss>'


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
