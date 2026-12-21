from datetime import datetime, timezone

import httpx
import respx
from fastapi.testclient import TestClient

from monitor import rules
from monitor.app import create_app
from monitor.bus import Bus
from monitor.collectors.security import (AbuseChCollector, AtlasCollector, AttackCollector, CertWatchCollector,
                                         DetectionCollector, GdeltTopicCollector, NewsTopicCollector, MalPackagesCollector,
                                         SecEdgarCollector, SecFeedCollector, parse_attack, parse_bazaar,
                                         parse_feodo, parse_urlhaus)
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from test_extra import rss

CFG = Config()
CFG.gdelt_delay = 0
U = CFG.urls


async def fetch(c):
    async with httpx.AsyncClient() as client:
        return await c.fetch(client)


STIX = {"objects": [
    {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT99", "aliases": ["APT99", "Bear Cub"],
     "description": "APT99 is a Russian state-sponsored threat group. (Citation: X)", "created": "2020-01-01T00:00:00Z",
     "modified": "2026-01-01T00:00:00Z", "external_references": [
         {"source_name": "mitre-attack", "external_id": "G9999", "url": "https://attack.mitre.org/groups/G9999"}]},
    {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Phishing",
     "kill_chain_phases": [{"phase_name": "initial-access"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1566"}]},
    {"type": "malware", "id": "malware--1", "name": "BadRat",
     "external_references": [{"source_name": "mitre-attack", "external_id": "S0001"}]},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "intrusion-set--1",
     "target_ref": "attack-pattern--1"},
    {"type": "relationship", "relationship_type": "uses", "source_ref": "intrusion-set--1", "target_ref": "malware--1"},
    {"type": "intrusion-set", "id": "intrusion-set--2", "name": "Old", "revoked": True},
]}


def test_parse_attack_builds_actor_profile():
    (a,) = parse_attack(STIX)
    assert a["id"] == "G9999" and a["name"] == "APT99" and a["aliases"] == ["Bear Cub"]
    assert a["origin"] == "rusia" and "Citation" not in a["description"]
    assert "](" not in parse_attack({"objects": [{"type": "intrusion-set", "id": "i", "name": "N", "description": "[N](https://x.test/g) is a group"}]})[0]["description"]
    assert a["techniques"][0]["id"] == "T1566" and a["tactics"] == ["initial-access"]
    assert a["software"][0]["name"] == "BadRat"


@respx.mock
async def test_attack_collector_stores_catalog_and_api_serves_actor_with_events():
    s = Store(":memory:")
    respx.get(U["attack"]).respond(json=STIX)
    assert await fetch(AttackCollector(s, CFG)) == []
    e = Event(id="x1", kind="research", title="APT99 targets embassies", source="blog")
    s.upsert(e, finalize=lambda m: rules.apply(m, CFG))
    c = TestClient(create_app(s, Bus(), {}, CFG))
    lst = c.get("/api/actors?q=bear").json()
    assert lst["total"] == 1 and lst["actors"][0]["techniques"] == 1
    assert lst["actors"][0]["id"] == "attack:G9999"
    det = c.get("/api/actors/attack:G9999").json()
    assert det["name"] == "APT99" and [x["id"] for x in det["recent_events"]] == ["x1"]
    assert c.get("/api/actors/nope").status_code == 404


@respx.mock
async def test_atlas_collector_stores_techniques():
    s = Store(":memory:")
    yml = ("matrices:\n- tactics:\n  - {id: AML.TA0001, name: Reconnaissance}\n  techniques:\n"
           "  - {id: AML.T0000, name: Search Open Sources, description: x, tactics: [AML.TA0001]}\n")
    respx.get(U["atlas"]).respond(text=yml)
    await fetch(AtlasCollector(s, CFG))
    t = s.list_catalog("atlas")[0]
    assert t["id"] == "AML.T0000" and t["tactics"] == ["Reconnaissance"]


def test_parse_abusech_formats():
    uh = '# comment\n"1","2026-12-21 10:00:00","http://bad.test/a.exe","online","","malware_download","elf,mirai","https://urlhaus.abuse.ch/url/1/","rep"\n"2","2026-12-21 10:00:00","http://off.test","offline","","x","","u","r"\n'
    (u,) = parse_urlhaus(uh)
    assert u.kind == "ioc" and u.data["ioc_type"] == "url" and u.data["value"] == "http://bad.test/a.exe"
    (f,) = parse_feodo([{"ip_address": "1.2.3.4", "port": 443, "status": "online", "malware": "Emotet",
                         "first_seen": "2026-12-21 09:00:00", "country": "US"},
                        {"ip_address": "5.6.7.8", "status": "offline"}])
    assert f.severity == "high" and f.data["family"] == "Emotet"
    sha = "a" * 64
    bz = f'# c\n"2026-12-21 08:00:00", "{sha}", "m", "s", "rep", "f.exe", "exe", "app/x", "AgentTesla", "c"\n'
    (h,) = parse_bazaar(bz)
    assert h.data["value"] == sha and h.data["family"] == "AgentTesla"


@respx.mock
async def test_abusech_tolerates_partial_failure():
    respx.get(U["urlhaus"]).respond(403)
    respx.get(U["feodo"]).respond(json=[{"ip_address": "1.2.3.4", "status": "online", "malware": "QakBot",
                                          "first_seen": "2026-12-21 09:00:00"}])
    respx.get(U["bazaar"]).respond(403)
    ev = await fetch(AbuseChCollector(CFG))
    assert [e.data["value"] for e in ev] == ["1.2.3.4"]


@respx.mock
async def test_malpkg_reads_only_mal_ids_after_cursor():
    s = Store(":memory:")
    cfg = Config(malpkg_ecosystems=["npm"])
    respx.get(cfg.urls["osv_eco_index"].format(eco="npm")).respond(
        text="2999-01-01T00:00:00Z,MAL-2026-1\n2999-01-01T00:00:00Z,GHSA-xxxx\n2001-01-01T00:00:00Z,MAL-OLD\n")
    respx.get(cfg.urls["osv_vuln"].format(id="MAL-2026-1")).respond(json={
        "id": "MAL-2026-1", "summary": "Malicious code in evil-pkg", "published": "2999-01-01T00:00:00Z",
        "affected": [{"package": {"name": "evil-pkg", "ecosystem": "npm"}, "versions": ["1.0.0"]}]})
    ev = await fetch(MalPackagesCollector(s, cfg))
    assert len(ev) == 1 and ev[0].data["ioc_type"] == "paquete" and ev[0].data["value"] == "evil-pkg"
    assert await fetch(MalPackagesCollector(s, cfg)) == []


@respx.mock
async def test_sec_feeds_assign_kind_and_urgent_advisory_alerts():
    feeds = [{"name": "CISA Advisories", "url": "https://f.test/a.xml", "kind": "advisory", "tags": ["cisa"],
              "severity": "medium"},
             {"name": "Blog", "url": "https://f.test/b.xml", "kind": "research", "tags": ["blog"]}]
    respx.get("https://f.test/a.xml").respond(text=rss([("CISA warns of actively exploited router flaw", "d", "")]))
    respx.get("https://f.test/b.xml").respond(text=rss([("New zero-day research paper", "d", "")]))
    ev = await fetch(SecFeedCollector(CFG, feeds))
    adv = next(e for e in ev if e.kind == "advisory")
    res = next(e for e in ev if e.kind == "research")
    assert rules.apply(adv, CFG).alert is True and rules.apply(adv, CFG).severity == "high"
    assert rules.apply(res, CFG).alert is False


@respx.mock
async def test_edgar_only_item_105():
    respx.get(U["sec_efts"]).respond(json={"hits": {"hits": [
        {"_id": "1:a", "_source": {"adsh": "0001-26-1", "display_names": ["ACME Corp  (ACME)  (CIK 0000123)"],
                                   "ciks": ["0000123"], "file_date": "2026-12-20", "items": ["1.05"], "form": "8-K"}},
        {"_id": "2:b", "_source": {"adsh": "0001-26-2", "display_names": ["Other"], "ciks": ["1"],
                                   "file_date": "2026-12-20", "items": ["8.01"], "form": "8-K"}}]}})
    ev = await fetch(SecEdgarCollector(CFG))
    assert [e.id for e in ev] == ["sec:0001-26-1"] and ev[0].kind == "cyber" and "ACME Corp" in ev[0].title


@respx.mock
async def test_detection_commits_parsed_and_cursor_saved():
    s = Store(":memory:")
    cfg = Config(detection_repos=[{"name": "Sigma", "repo": "SigmaHQ/sigma", "path": "rules", "engine": "sigma"}])
    respx.get(f"{cfg.urls['github_api']}/repos/SigmaHQ/sigma/commits").respond(json=[
        {"sha": "abcdef1234567890", "html_url": "https://g/c", "commit": {
            "message": "new: Suspicious PowerShell Download\n\nbody", "author": {"date": "2026-12-21T10:00:00Z", "name": "x"}}},
        {"sha": "1111111111111", "commit": {"message": "Merge pull request #1", "author": {}}}])
    ev = await fetch(DetectionCollector(s, cfg))
    assert len(ev) == 1 and ev[0].data["engine"] == "sigma" and ev[0].data["change"] == "new"
    assert s.get_state("cursor:det:SigmaHQ/sigma") == "2026-12-21T10:00:00Z"


@respx.mock
async def test_cert_watch_flags_new_issuer_after_baseline():
    s = Store(":memory:")
    cfg = Config(cert_domains=["example.com"])
    route = respx.get(cfg.urls["crtsh"])
    route.respond(json=[{"id": 1, "entry_timestamp": "2026-12-01T00:00:00", "issuer_name": "C=US, O=Let's Encrypt",
                         "name_value": "example.com"}])
    assert await fetch(CertWatchCollector(s, cfg)) == []
    route.respond(json=[
        {"id": 1, "entry_timestamp": "2026-12-01T00:00:00", "issuer_name": "C=US, O=Let's Encrypt", "name_value": "x"},
        {"id": 2, "entry_timestamp": "2026-12-20T00:00:00", "issuer_name": "C=US, O=Let's Encrypt", "name_value": "a"},
        {"id": 3, "entry_timestamp": "2026-12-21T00:00:00", "issuer_name": "O=Shady CA", "name_value": "www.example.com"}])
    ev = await fetch(CertWatchCollector(s, cfg))
    assert {e.id: e.severity for e in ev} == {"cert:2": "info", "cert:3": "high"}
    assert rules.apply(next(e for e in ev if e.id == "cert:3"), cfg).alert is True


@respx.mock
async def test_gdelt_topic_sets_kind():
    respx.get(U["gdelt"]).respond(json={"articles": [{"url": "https://n.test/1", "title": "Hackers hit grid",
                                                      "domain": "n.test", "seendate": "20261221T101500Z"}]})
    (e,) = await fetch(GdeltTopicCollector("cyberwar", "cyberwar", "q", ["guerra-cibernetica"], CFG))
    assert e.kind == "cyberwar" and e.published_at.startswith("2026-12-21")


def test_vuln_tags_zero_day_and_urgent_patch():
    z = rules.apply(Event(id="CVE-1", kind="vuln", title="CVE-1 zero-day exploited in Chrome", source="x",
                          data={"cvss": 8.8}), CFG)
    assert "zero-day" in z.tags
    k = rules.apply(Event(id="CVE-2", kind="vuln", title="x", source="x", tags=["kev"],
                          data={"patch_status": "parche_disponible"}), CFG)
    assert "parche-urgente" in k.tags and "zero-day" not in k.tags
    s = Store(":memory:")
    s.upsert(z, finalize=lambda m: rules.apply(m, CFG))
    assert [e.id for e in s.list_events(tag="zero-day")] == ["CVE-1"]


def test_ioc_export_plain_text():
    s = Store(":memory:")
    s.upsert(parse_feodo([{"ip_address": "1.2.3.4", "status": "online", "malware": "X",
                           "first_seen": "2026-12-21 09:00:00"}])[0], finalize=lambda m: rules.apply(m, CFG))
    c = TestClient(create_app(s, Bus(), {}, CFG))
    assert c.get("/api/iocs/export?type=ip").text == "1.2.3.4\n"


@respx.mock
async def test_news_topic_reads_google_news_rss():
    xml = ("<?xml version='1.0'?><rss version='2.0'><channel><item><title>Hackers hit grid - Reuters</title>"
           "<link>https://news.google.com/rss/articles/abc</link><guid>abc</guid>"
           "<pubDate>Sun, 21 Dec 2026 10:15:00 GMT</pubDate><source url='https://reuters.com'>Reuters</source>"
           "</item></channel></rss>")
    route = respx.get(url__regex=r"https://news\.google\.com/rss/search.*").respond(text=xml)
    (e,) = await fetch(NewsTopicCollector("cyberwar", "cyberwar", "hackers sourcelang:english", ["guerra-cibernetica"], CFG))
    assert e.kind == "cyberwar" and e.title == "Hackers hit grid" and e.source == "Reuters"
    assert "sourcelang" not in str(route.calls.last.request.url) and "when%3A1d" in str(route.calls.last.request.url)
