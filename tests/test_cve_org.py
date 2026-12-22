import httpx
import respx

from helpers import load
from monitor.collectors.cve_org import CveOrgCollector, parse_cve_record
from monitor.config import Config
from monitor.models import now_iso, to_iso
from monitor.store import Store
from datetime import datetime, timedelta, timezone

CFG = Config()
DELTA = CFG.urls["cve_delta"]
LOG = CFG.urls["cve_delta_log"]
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/90xxx/{}.json"


def delta(ft, new=(), updated=()):
    mk = lambda c: {"cveId": c, "githubLink": RAW.format(c)}  # noqa: E731
    return {"fetchTime": ft, "new": [mk(c) for c in new], "updated": [mk(c) for c in updated], "error": []}


async def run(store, **routes):
    async with httpx.AsyncClient() as client:
        return await CveOrgCollector(store, CFG).fetch(client)


@respx.mock
async def test_new_php_cve_becomes_vuln_event_with_php_tag():
    s = Store(":memory:")
    s.set_state(CveOrgCollector.KEY, "2026-12-21T18:45:00.000Z")
    respx.get(DELTA).respond(json=delta("2026-12-21T18:49:15.980Z", new=["CVE-2026-90001"]))
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    events = await run(s)
    assert len(events) == 1
    e = events[0]
    assert e.id == "CVE-2026-90001" and "php" in e.tags and e.kind == "vuln"
    assert e.published_at == "2026-12-21T18:44:46Z"
    assert e.data["products"] == ["PHP Group", "PHP"]


@respx.mock
async def test_second_fetch_with_same_delta_returns_no_events():
    s = Store(":memory:")
    s.set_state(CveOrgCollector.KEY, "2026-12-21T18:45:00.000Z")
    respx.get(DELTA).respond(json=delta("2026-12-21T18:49:15.980Z", new=["CVE-2026-90001"]))
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    assert len(await run(s)) == 1
    assert await run(s) == []


def test_record_without_cvss_gives_none_score():
    assert parse_cve_record(load("cve_php.json")).data["cvss"] is None


def test_record_with_cvss_gives_score():
    rec = load("cve_record_scored.json")
    e = parse_cve_record(rec)
    assert e.data["cvss"] == 6.4 and e.tags


@respx.mock
async def test_malformed_record_is_skipped_and_others_processed():
    s = Store(":memory:")
    s.set_state(CveOrgCollector.KEY, "2026-12-21T18:45:00.000Z")
    respx.get(DELTA).respond(json=delta("2026-12-21T18:49:15.980Z", new=["CVE-2026-90001", "CVE-2026-90009"]))
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    respx.get(RAW.format("CVE-2026-90009")).respond(text="no es json")
    assert [e.id for e in await run(s)] == ["CVE-2026-90001"]


def test_fixed_versions_give_parche_disponible():
    e = parse_cve_record(load("cve_php.json"))
    assert e.data["patch_status"] == "parche_disponible" and e.data["fixed_versions"] == ["8.3.14"]


def test_no_fix_info_gives_desconocido():
    rec = load("cve_php.json")
    rec["containers"]["cna"]["affected"][0]["versions"] = [{"status": "affected", "version": "8.3.0"}]
    rec["containers"]["cna"]["references"] = []
    assert parse_cve_record(rec).data["patch_status"] == "desconocido"


def test_description_saying_no_patch_gives_sin_parche():
    assert parse_cve_record(load("cve_nofix.json")).data["patch_status"] == "sin_parche"


def test_rejected_record_is_ignored():
    rec = load("cve_php.json")
    rec["cveMetadata"]["state"] = "REJECTED"
    assert parse_cve_record(rec) is None


@respx.mock
async def test_gap_larger_than_12_minutes_reads_delta_log():
    s = Store(":memory:")
    s.set_state(CveOrgCollector.KEY, "2026-12-21T18:00:00.000Z")
    respx.get(DELTA).respond(json=delta("2026-12-21T18:49:15.980Z"))
    respx.get(LOG).respond(json=[delta("2026-12-21T18:49:15.980Z"),
                                 delta("2026-12-21T18:30:00.000Z", new=["CVE-2026-90001"]),
                                 delta("2026-12-21T17:00:00.000Z", new=["CVE-2026-90002"])])
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    events = await run(s)
    assert [e.id for e in events] == ["CVE-2026-90001"]
    assert s.get_state(CveOrgCollector.KEY) == "2026-12-21T18:49:15.980Z"


@respx.mock
async def test_first_run_backfills_last_24_hours_new_only():
    s = Store(":memory:")
    now = datetime.now(timezone.utc)
    recent, old = to_iso(now - timedelta(hours=2)), to_iso(now - timedelta(hours=40))
    respx.get(DELTA).respond(json=delta(to_iso(now)))
    respx.get(LOG).respond(json=[delta(recent, new=["CVE-2026-90001"], updated=["CVE-2026-90002"]),
                                 delta(old, new=["CVE-2026-90003"])])
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    events = await run(s)
    assert [e.id for e in events] == ["CVE-2026-90001"]


@respx.mock
async def test_budget_stops_before_a_big_entry_and_keeps_cursor_behind():
    cfg = Config(); cfg.max_records_per_cycle = 1
    s = Store(":memory:")
    s.set_state(CveOrgCollector.KEY, "2026-12-21T18:00:00.000Z")
    respx.get(DELTA).respond(json=delta("2026-12-21T18:49:15.980Z"))
    respx.get(LOG).respond(json=[delta("2026-12-21T18:40:00.000Z", new=["CVE-2026-90002", "CVE-2026-90002"]),
                                 delta("2026-12-21T18:20:00.000Z", new=["CVE-2026-90001"])])
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    respx.get(RAW.format("CVE-2026-90002")).respond(json=load("cve_nofix.json"))
    async with httpx.AsyncClient() as client:
        ev = await CveOrgCollector(s, cfg).fetch(client)
    assert [e.id for e in ev] == ["CVE-2026-90001"]
    assert s.get_state(CveOrgCollector.KEY) == "2026-12-21T18:20:00.000Z"


@respx.mock
async def test_failed_record_download_is_retried_on_next_cycle():
    s = Store(":memory:")
    s.set_state(CveOrgCollector.KEY, "2026-12-21T18:45:00.000Z")
    respx.get(DELTA).respond(json=delta("2026-12-21T18:49:15.980Z", new=["CVE-2026-90001"]))
    route = respx.get(RAW.format("CVE-2026-90001")).respond(status_code=503)
    assert await run(s) == []
    route.respond(json=load("cve_php.json"))
    assert [e.id for e in await run(s)] == ["CVE-2026-90001"]  # el delta ya no lo trae: sale de la cola
    assert await run(s) == []
