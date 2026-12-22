from datetime import datetime, timezone
from email.utils import format_datetime

import httpx
import respx

from helpers import load
from monitor.collectors.advisories import AdvisoriesCollector
from monitor.collectors.epss import EpssCollector
from monitor.collectors.kev import KevCollector
from monitor.collectors.nvd import NvdCollector
from monitor.collectors.osv import OsvCollector
from monitor.collectors.vendor_rss import VendorRssCollector
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store

CFG = Config()
U = CFG.urls


async def fetch(c):
    async with httpx.AsyncClient() as client:
        return await c.fetch(client)


@respx.mock
async def test_kev_entry_becomes_event_tagged_kev():
    respx.get(U["kev"]).respond(json=load("kev.json"))
    ev = await fetch(KevCollector(CFG))
    assert [e.id for e in ev] == ["CVE-2026-90001"]  # la entrada de 2010 queda fuera de la ventana
    assert "kev" in ev[0].tags and ev[0].data["exploited"] and ev[0].data["ransomware"]
    assert ev[0].data["required_action"].startswith("Apply updates")


@respx.mock
async def test_advisory_with_cve_uses_cve_id_and_patch_info():
    s = Store(":memory:"); s.set_state(AdvisoriesCollector.KEY, "2026-12-01T00:00:00Z")
    respx.get(U["ghsa"]).respond(json=load("ghsa.json"))
    ev = await fetch(AdvisoriesCollector(s, CFG))
    e = next(x for x in ev if x.id == "CVE-2026-59182")
    assert e.data["patch_status"] == "parche_disponible" and e.data["fixed_versions"] == ["0.26.0-rc.1"]
    assert e.data["cvss"] == 5.3 and "go" in e.tags and e.severity == "medium"


@respx.mock
async def test_advisory_without_cve_uses_ghsa_id_and_skips_withdrawn():
    s = Store(":memory:"); s.set_state(AdvisoriesCollector.KEY, "2026-12-01T00:00:00Z")
    respx.get(U["ghsa"]).respond(json=load("ghsa.json"))
    ev = await fetch(AdvisoriesCollector(s, CFG))
    ids = [e.id for e in ev]
    assert "GHSA-aaaa-bbbb-cccc" in ids and "CVE-2026-0000" not in ids
    e = next(x for x in ev if x.id == "GHSA-aaaa-bbbb-cccc")
    assert e.data["patch_status"] == "desconocido" and e.data["cvss"] == 7.5


@respx.mock
async def test_advisories_cursor_skips_already_seen():
    s = Store(":memory:"); s.set_state(AdvisoriesCollector.KEY, "2026-12-01T00:00:00Z")
    respx.get(U["ghsa"]).respond(json=load("ghsa.json"))
    c = AdvisoriesCollector(s, CFG)
    assert len(await fetch(c)) == 2
    assert await fetch(c) == []


@respx.mock
async def test_osv_fixed_event_gives_parche_disponible_and_uses_cve_alias():
    s = Store(":memory:")
    respx.get(U["osv_index"]).respond(text=load("osv_index.csv"))
    respx.get(U["osv_vuln"].format(id="PYSEC-2026-1")).respond(json=load("osv_vuln.json"))
    respx.get(U["osv_vuln"].format(id="PYSEC-2026-2")).respond(status_code=404)
    ev = await fetch(OsvCollector(s, CFG))
    assert [e.id for e in ev] == ["CVE-2026-70001"]
    assert ev[0].data["patch_status"] == "parche_disponible" and ev[0].data["fixed_versions"] == ["3.2.1"]
    assert ev[0].severity == "high"


@respx.mock
async def test_osv_caps_at_50_per_cycle():
    s = Store(":memory:")
    lines = "\n".join(f"2999-01-01T00:{i // 60:02d}:{i % 60:02d}Z,PyPI/ID-{i}" for i in range(120, 0, -1))
    respx.get(U["osv_index"]).respond(text=lines)
    respx.get(url__regex=r"https://api\.osv\.dev/v1/vulns/.*").respond(status_code=404)
    calls = []
    respx.get(url__regex=r"https://api\.osv\.dev/v1/vulns/.*").mock(side_effect=lambda r: (calls.append(1), httpx.Response(404))[1])
    await fetch(OsvCollector(s, CFG))
    assert len(calls) == 50


@respx.mock
async def test_nvd_record_produces_event_with_cvss_for_same_id():
    s = Store(":memory:")
    s.upsert(Event(id="CVE-2026-90001", kind="vuln", title="t", source="CVE.org"))
    respx.get(U["nvd"]).respond(json=load("nvd.json"))
    ev = await fetch(NvdCollector(s, CFG))
    assert [e.id for e in ev] == ["CVE-2026-90001"]  # CVE-2026-55555 no está en el almacén
    assert ev[0].data == {"cvss": 9.8, "patch_status": "parche_disponible"}


@respx.mock
async def test_nvd_http_429_raises_and_keeps_cursor():
    s = Store(":memory:")
    respx.get(U["nvd"]).respond(status_code=429)
    try:
        await fetch(NvdCollector(s, CFG))
        assert False, "debía fallar"
    except httpx.HTTPStatusError:
        pass
    assert s.get_state(NvdCollector.KEY) is None


@respx.mock
async def test_epss_score_attached_to_existing_cve():
    s = Store(":memory:")
    s.upsert(Event(id="CVE-2026-90001", kind="vuln", title="t", source="CVE.org"))
    respx.get(U["epss"]).respond(json=load("epss.json"))
    ev = await fetch(EpssCollector(s, CFG))
    assert [(e.id, e.data["epss"]) for e in ev] == [("CVE-2026-90001", 0.91234)]


async def test_epss_skips_when_no_recent_cves():
    assert await fetch(EpssCollector(Store(":memory:"), CFG)) == []


@respx.mock
async def test_rss_item_becomes_vuln_event_tagged_with_vendor():
    now = format_datetime(datetime.now(timezone.utc))
    xml = load("vendor.xml").replace("Mon, 21 Dec 2026 12:00:00 GMT", now)
    respx.get("https://example.org/feed").respond(text=xml)
    ev = await fetch(VendorRssCollector(CFG, [{"name": "php", "url": "https://example.org/feed"}]))
    assert len(ev) == 1  # el aviso de 2024 queda fuera
    assert ev[0].tags[0] == "php" and ev[0].id.startswith("rss:") and ev[0].kind == "vuln"


@respx.mock
async def test_rss_all_feeds_failing_raises():
    respx.get("https://example.org/feed").respond(status_code=500)
    try:
        await fetch(VendorRssCollector(CFG, [{"name": "php", "url": "https://example.org/feed"}]))
        assert False
    except RuntimeError:
        pass


@respx.mock
async def test_osv_retries_record_that_failed_to_download():
    s = Store(":memory:")
    respx.get(U["osv_index"]).respond(text="2999-01-01T00:00:00Z,PyPI/PYSEC-2026-1\n")
    route = respx.get(U["osv_vuln"].format(id="PYSEC-2026-1")).respond(status_code=503)
    c = OsvCollector(s, CFG)
    assert await fetch(c) == []
    route.respond(json=load("osv_vuln.json"))
    assert [e.id for e in await fetch(c)] == ["CVE-2026-70001"]
    assert await fetch(c) == []  # recuperado: sale de la cola


@respx.mock
async def test_osv_does_not_retry_record_that_does_not_exist():
    s = Store(":memory:")
    respx.get(U["osv_index"]).respond(text="2999-01-01T00:00:00Z,PyPI/PYSEC-2026-2\n")
    route = respx.get(U["osv_vuln"].format(id="PYSEC-2026-2")).respond(status_code=404)
    c = OsvCollector(s, CFG)
    await fetch(c)
    await fetch(c)
    assert route.call_count == 1


@respx.mock
async def test_advisories_follows_pages_until_reaching_seen_ones():
    s = Store(":memory:"); s.set_state(AdvisoriesCollector.KEY, "2026-12-01T00:00:00Z")
    adv = lambda i, upd: {"ghsa_id": i, "updated_at": upd, "summary": i}  # noqa: E731
    nxt = U["ghsa"] + "&after=abc"
    second = respx.get(nxt).respond(json=[adv("GHSA-2", "2026-12-20T00:00:00Z"), adv("GHSA-old", "2026-11-01T00:00:00Z")],
                                    headers={"Link": f'<{U["ghsa"]}&after=def>; rel="next"'})
    respx.get(U["ghsa"]).respond(json=[adv("GHSA-1", "2026-12-21T00:00:00Z")], headers={"Link": f'<{nxt}>; rel="next"'})
    ev = await fetch(AdvisoriesCollector(s, CFG))
    assert [e.id for e in ev] == ["GHSA-1", "GHSA-2"] and second.call_count == 1
