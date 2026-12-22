import httpx
import respx
from fastapi.testclient import TestClient

from monitor.app import create_app
from monitor.bus import Bus
from monitor.collectors.extra import RansomwareCollector
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store

CFG = Config()


@respx.mock
async def test_ransomware_skips_placeholder_victims():
    respx.get(url__startswith=CFG.urls["ransomware"]).respond(json=[
        {"victim": "Company #405", "group": "N0n"}, {"victim": "Company Nurse", "group": "x"}])
    async with httpx.AsyncClient() as client:
        ev = await RansomwareCollector(CFG).fetch(client)
    assert [e.title for e in ev] == ["Ransomware x reclama a Company Nurse"]


def test_patch_now_returns_only_exploited_with_patch():
    s = Store(":memory:")
    for i, (exploited, patch) in enumerate([(True, "parche_disponible"), (True, "sin_parche"), (False, "parche_disponible")]):
        s.upsert(Event(id=f"v{i}", kind="vuln", title="t", source="s", data={"exploited": exploited, "patch_status": patch}))
    client = TestClient(create_app(s, Bus(), {}, CFG, web_dir="/nonexistent"))
    body = client.get("/api/events?kind=vuln&exploited=true&patch_status=parche_disponible").json()
    assert [e["id"] for e in body["events"]] == ["v0"]
