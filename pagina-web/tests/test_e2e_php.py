"""Caso guía: un CVE de PHP aparece en CVE.org y el panel alerta en el siguiente ciclo."""
from datetime import datetime, timedelta, timezone

import httpx
import respx

from helpers import load
from monitor.bus import Bus
from monitor.collectors.cve_org import CveOrgCollector
from monitor.collectors.kev import KevCollector
from monitor.config import Config
from monitor.models import to_iso
from monitor.scheduler import Scheduler
from monitor.store import Store

CFG = Config()
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/90xxx/{}.json"


def delta(ft, new=()):
    return {"fetchTime": ft, "new": [{"cveId": c, "githubLink": RAW.format(c)} for c in new], "updated": [], "error": []}


def make(store):
    bus = Bus()
    sch = Scheduler([CveOrgCollector(store, CFG), KevCollector(CFG)], store, CFG, bus, httpx.AsyncClient())
    return sch, bus


@respx.mock
async def test_php_cve_triggers_exactly_one_alert_in_second_cycle():
    store = Store(":memory:")
    sch, bus = make(store)
    q = bus.subscribe()
    t0 = datetime.now(timezone.utc)
    ft1, ft2 = to_iso(t0 - timedelta(minutes=6)), to_iso(t0)
    respx.get(CFG.urls["cve_delta"]).respond(json=delta(ft1))
    respx.get(CFG.urls["cve_delta_log"]).respond(json=[delta(ft1)])
    respx.get(CFG.urls["kev"]).respond(json={"vulnerabilities": []})
    cve_c = sch.collectors[0]

    await sch.run_once(cve_c)                      # ciclo 1: línea base
    assert q.empty()

    respx.get(CFG.urls["cve_delta"]).respond(json=delta(ft2, new=["CVE-2026-90001"]))
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    await sch.run_once(cve_c)                      # ciclo 2: aparece el CVE de PHP

    seq, e, status = q.get_nowait()
    assert q.empty() and status == "new"
    assert e.id == "CVE-2026-90001" and e.alert is True and e.severity in ("info", "medium", "high", "critical")
    assert "php" in e.tags and e.data["patch_status"] == "parche_disponible"
    assert e.detected_at >= e.published_at
    assert sch.health["cve.org"]["ok"] is True


@respx.mock
async def test_kev_later_flags_the_same_cve_as_exploited_without_duplicating():
    store = Store(":memory:")
    sch, bus = make(store)
    t0 = datetime.now(timezone.utc)
    ft1, ft2 = to_iso(t0 - timedelta(minutes=6)), to_iso(t0)
    respx.get(CFG.urls["cve_delta"]).respond(json=delta(ft1))
    respx.get(CFG.urls["cve_delta_log"]).respond(json=[delta(ft1)])
    respx.get(CFG.urls["kev"]).respond(json={"vulnerabilities": []})
    await sch.run_once(sch.collectors[0]); await sch.run_once(sch.collectors[1])
    respx.get(CFG.urls["cve_delta"]).respond(json=delta(ft2, new=["CVE-2026-90001"]))
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    await sch.run_once(sch.collectors[0])
    respx.get(CFG.urls["kev"]).respond(json=load("kev.json"))
    await sch.run_once(sch.collectors[1])
    rows = store.list_events()
    assert len(rows) == 1
    e = rows[0]
    assert e.data["exploited"] is True and e.data["ransomware"] is True and e.score >= CFG.directory_min_score
    assert e.data["sources"] == ["CVE.org", "CISA KEV"] and e.data["updates"] >= 1


@respx.mock
async def test_restart_does_not_realert_existing_events():
    store = Store(":memory:")
    sch, bus = make(store)
    t0 = datetime.now(timezone.utc)
    ft1 = to_iso(t0)
    respx.get(CFG.urls["cve_delta"]).respond(json=delta(ft1, new=["CVE-2026-90001"]))
    respx.get(CFG.urls["cve_delta_log"]).respond(json=[delta(ft1, new=["CVE-2026-90001"])])
    respx.get(RAW.format("CVE-2026-90001")).respond(json=load("cve_php.json"))
    respx.get(CFG.urls["kev"]).respond(json={"vulnerabilities": []})
    await sch.run_once(sch.collectors[0])
    sch2, bus2 = make(store)                        # "reinicio": nuevo planificador sobre la misma base
    q = bus2.subscribe()
    await sch2.run_once(sch2.collectors[0])
    await sch2.run_once(sch2.collectors[1])
    assert q.empty()
