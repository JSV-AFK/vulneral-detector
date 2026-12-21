import asyncio

import httpx
from fastapi.testclient import TestClient

from monitor.app import create_app, event_stream
from monitor.bus import Bus
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store


def setup(token=None):
    store, bus, cfg = Store(":memory:"), Bus(), Config()
    store.upsert(Event(id="CVE-1", kind="vuln", title="PHP bug", source="CVE.org", alert=True, score=80,
                       data={"patch_status": "sin_parche"}, tags=["php"]))
    store.upsert(Event(id="d1", kind="diplomacy", title="China sanctions", source="BBC", tags=["pais:china"], score=40))
    store.upsert(Event(id="CVE-2", kind="vuln", title="otro", source="CVE.org", data={"patch_status": "parche_disponible"}))
    health = {"cve.org": {"ok": True}, "kev": {"ok": False}}
    app = create_app(store, bus, health, cfg, token=token, web_dir="/nonexistent")
    return store, bus, TestClient(app)


def test_events_endpoint_filters_by_kind_and_alerts():
    _, _, c = setup()
    assert [e["id"] for e in c.get("/api/events?kind=diplomacy").json()["events"]] == ["d1"]
    assert [e["id"] for e in c.get("/api/events?only_alerts=true").json()["events"]] == ["CVE-1"]


def test_events_filter_by_patch_status_and_country():
    _, _, c = setup()
    assert [e["id"] for e in c.get("/api/events?patch_status=parche_disponible").json()["events"]] == ["CVE-2"]
    assert [e["id"] for e in c.get("/api/events?country=china").json()["events"]] == ["d1"]


def test_directory_returns_only_events_over_threshold():
    _, _, c = setup()
    body = c.get("/api/directory").json()
    assert [e["id"] for e in body["events"]] == ["CVE-1"] and body["min_score"] == 70


def test_stats_counts_and_health():
    _, _, c = setup()
    st = c.get("/api/stats").json()
    assert st["totals"] == {"vuln": 2, "diplomacy": 1} and st["alerts_24h"] == 1
    h = c.get("/api/health").json()
    assert h["ok"] == 1 and h["total"] == 2


def test_ranking_endpoint_returns_sorted_list_and_countries():
    _, _, c = setup()
    assert c.get("/api/markets/ranking").json()["ranking"][0]["currency"] in ("BTC", "EUR", "JPY", "COP", "USD")
    countries = {x["key"]: x["count"] for x in c.get("/api/countries").json()["countries"]}
    assert countries["china"] == 1 and countries["japon"] == 0


def test_token_protects_api_but_not_static():
    _, _, c = setup(token="s3cret")
    assert c.get("/api/events").status_code == 401
    assert c.get("/api/events?token=s3cret").status_code == 200
    assert c.get("/api/events", headers={"Authorization": "Bearer s3cret"}).status_code == 200


async def test_stream_replays_missed_events_after_last_event_id_including_old_rows():
    store, bus, _ = setup()
    last = store.last_seq()
    store.upsert(Event(id="CVE-2", kind="vuln", title="otro", source="KEV", tags=["kev"], alert=True))
    gen = event_stream(store, bus, last)
    assert (await gen.__anext__()).startswith("retry:")
    chunk = await gen.__anext__()
    assert '"status": "replay"' in chunk and '"CVE-2"' in chunk and chunk.startswith(f"id: {last + 1}")
    await gen.aclose()


async def test_stream_emits_new_bus_events():
    store, bus, _ = setup()
    gen = event_stream(store, bus, None)
    await gen.__anext__()
    nxt = asyncio.create_task(gen.__anext__())
    await asyncio.sleep(0.01)
    bus.publish(99, Event(id="X", kind="vuln", title="nuevo", source="s"), "new")
    chunk = await asyncio.wait_for(nxt, 1)
    assert "id: 99" in chunk and '"status": "new"' in chunk
    await gen.aclose()


async def test_stream_sends_heartbeat_when_idle():
    store, bus, _ = setup()
    gen = event_stream(store, bus, None, heartbeat=0.05)
    await gen.__anext__()
    assert await asyncio.wait_for(gen.__anext__(), 1) == ": ping\n\n"
    await gen.aclose()
