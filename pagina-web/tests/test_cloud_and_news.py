from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import httpx
import respx
from fastapi.testclient import TestClient

from monitor.app import create_app
from monitor.bus import Bus
from monitor.collectors.extra import StatusFeedCollector
from monitor.config import Config
from monitor.models import Event, to_iso
from monitor.store import Store

CFG = Config()
NOW = datetime.now(timezone.utc)


async def fetch(c):
    async with httpx.AsyncClient() as client:
        return await c.fetch(client)


@respx.mock
async def test_statuspage_and_google_incidents_keep_report_time():
    start, end = to_iso(NOW - timedelta(hours=5)), to_iso(NOW - timedelta(hours=3))
    respx.get("https://s.test/sp").respond(json={"incidents": [
        {"id": "a", "name": "API errors", "impact": "major", "started_at": start, "resolved_at": end, "shortlink": "https://s.test/a"},
        {"id": "old", "name": "old", "impact": "minor", "started_at": "2001-01-01T00:00:00Z"}]})
    respx.get("https://s.test/g").respond(json=[
        {"id": "b", "external_desc": "Vertex down", "begin": start, "status_impact": "SERVICE_OUTAGE", "uri": "incidents/b"}])
    ev = await fetch(StatusFeedCollector(CFG, [{"name": "GitHub", "url": "https://s.test/sp", "format": "statuspage"},
                                               {"name": "Google Cloud", "url": "https://s.test/g", "format": "google"}]))
    a, b = ev
    assert (a.data["reported_at"], a.data["resolved_at"], a.severity, a.data["status"]) == (start, end, "high", "resuelto")
    assert (b.data["reported_at"], b.data["resolved_at"], b.data["status"]) == (start, "", "activo")
    assert b.url == "https://status.cloud.google.com/incidents/b"


def test_cloud_endpoint_counts_per_provider_and_skips_old():
    s = Store(":memory:")
    for i, (src, ago) in enumerate([("GitHub", 1), ("GitHub", 2), ("AWS", 120)]):
        s.upsert(Event(id=f"s{i}", kind="infra", title="t", source=src, data={"reported_at": to_iso(NOW - timedelta(days=ago))}))
    body = TestClient(create_app(s, Bus(), {}, CFG, web_dir="/nonexistent")).get("/api/cloud").json()
    counts = {p["name"]: p["count"] for p in body["providers"]}
    assert counts["GitHub"] == 2 and counts["AWS"] == 0
    assert [e["id"] for e in body["incidents"]] == ["s0", "s1"]
