from datetime import datetime, timezone
from email.utils import format_datetime

import httpx
import respx

from monitor.collectors.extra import (GdacsCollector, HibpCollector, RansomwareCollector, StatusFeedCollector,
                                      UsgsCollector, WhoCollector)
from monitor.config import Config
from monitor.store import Store

CFG = Config()
U = CFG.urls


def rss(items, ns=""):
    now = format_datetime(datetime.now(timezone.utc))
    body = "".join(f"<item><title>{t}</title><link>https://x.test/{i}</link><guid>g{i}</guid><pubDate>{now}</pubDate>"
                   f"<description>{d}</description>{extra}</item>" for i, (t, d, extra) in enumerate(items))
    return f'<?xml version="1.0"?><rss version="2.0" {ns}><channel><title>x</title>{body}</channel></rss>'


async def fetch(c):
    async with httpx.AsyncClient() as client:
        return await c.fetch(client)


@respx.mock
async def test_hibp_breach_severity_by_size_and_cursor():
    s = Store(":memory:")
    respx.get(U["hibp"]).respond(json=[
        {"Name": "Big", "Title": "BigCorp", "Domain": "big.com", "AddedDate": "2999-01-01T00:00:00Z",
         "PwnCount": 150_000_000, "Description": "<b>Data</b> leak", "DataClasses": ["Emails"], "IsVerified": True},
        {"Name": "Old", "Title": "Old", "AddedDate": "2001-01-01T00:00:00Z", "PwnCount": 5}])
    c = HibpCollector(s, CFG)
    ev = await fetch(c)
    assert [e.id for e in ev] == ["hibp:Big"] and ev[0].severity == "critical" and ev[0].kind == "cyber"
    assert "<b>" not in ev[0].data["summary"]


@respx.mock
async def test_ransomware_victim_in_critical_sector_is_high():
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    respx.get(U["ransomware"]).respond(json=[
        {"victim": "Hospital Norte", "group": "lockbit", "discovered": now, "country": "CO", "activity": "Healthcare"},
        {"victim": "Tienda X", "group": "play", "discovered": now, "country": "ES", "activity": "Retail"},
        {"victim": "Viejo", "group": "x", "discovered": "2020-01-01T00:00:00Z", "activity": "Retail"}])
    ev = await fetch(RansomwareCollector(CFG))
    assert [(e.severity) for e in ev] == ["high", "medium"] and "Hospital Norte" in ev[0].title


@respx.mock
async def test_status_feed_outage_is_high_and_failing_feeds_raise():
    respx.get("https://s.test/aws").respond(text=rss([("Service disruption in us-east-1", "Increased error rates", ""),
                                                      ("Informational notice", "", "")]))
    feeds = [{"name": "AWS", "url": "https://s.test/aws"}]
    ev = await fetch(StatusFeedCollector(CFG, feeds))
    assert [e.severity for e in ev] == ["high", "low"] and ev[0].kind == "infra" and ev[0].title.startswith("AWS:")
    respx.get("https://s.test/aws").respond(status_code=500)
    try:
        await fetch(StatusFeedCollector(CFG, feeds))
        assert False
    except RuntimeError:
        pass


def quake(id, mag, lon, lat, place):
    return {"id": id, "properties": {"mag": mag, "place": place, "time": 1766340000000, "url": "https://u.test", "tsunami": 0},
            "geometry": {"coordinates": [lon, lat, 10.0]}}


@respx.mock
async def test_usgs_filters_by_magnitude_and_colombia_box():
    respx.get(U["usgs"]).respond(json={"features": [
        quake("a", 7.2, 142.0, 38.0, "off the coast of Japan"),
        quake("b", 4.6, -75.0, 4.5, "10km N of Bogota, Colombia"),
        quake("c", 4.6, 10.0, 40.0, "Italy"),
        quake("d", 6.1, -120.0, 35.0, "California")]})
    ev = await fetch(UsgsCollector(CFG))
    got = {e.id: e for e in ev}
    assert set(got) == {"usgs:a", "usgs:b", "usgs:d"}
    assert got["usgs:a"].severity == "critical" and got["usgs:d"].severity == "high"
    assert got["usgs:b"].data["country"] == ["colombia"]


@respx.mock
async def test_gdacs_keeps_orange_and_red_only():
    ns = 'xmlns:gdacs="http://www.gdacs.org"'
    respx.get(U["gdacs"]).respond(text=rss([
        ("Red alert flood in X", "d", "<gdacs:alertlevel>Red</gdacs:alertlevel><gdacs:eventtype>FL</gdacs:eventtype>"),
        ("Orange cyclone", "d", "<gdacs:alertlevel>Orange</gdacs:alertlevel><gdacs:eventtype>TC</gdacs:eventtype>"),
        ("Green quake", "d", "<gdacs:alertlevel>Green</gdacs:alertlevel>")], ns))
    ev = await fetch(GdacsCollector(CFG))
    assert [e.severity for e in ev] == ["critical", "high"] and ev[0].kind == "disaster"


@respx.mock
async def test_who_outbreak_items_are_health_high():
    respx.get("https://w.test/don").respond(text=rss([("Cholera outbreak - Country Y", "s", "")]))
    ev = await fetch(WhoCollector(CFG, [{"name": "OMS", "url": "https://w.test/don"}]))
    assert ev[0].kind == "health" and ev[0].severity == "high"
