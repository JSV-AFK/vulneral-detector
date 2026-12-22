import hashlib
import json
import os
import sqlite3
import time

import pytest

from detector import scan


def cve(cid, *matches, platform=None, score=7.5, kev=False):
    nodes = [{"operator": "OR", "cpeMatch": [{"vulnerable": True, **m} for m in matches]}]
    conf = {"nodes": nodes}
    if platform:
        conf = {"operator": "AND", "nodes": nodes + [{"cpeMatch": [{"vulnerable": False, "criteria": f"cpe:2.3:o:{platform}:-:*:*:*:*:*:*:*"}]}]}
    out = {"id": cid, "descriptions": [{"lang": "en", "value": "bad \x1b[31mthing"}], "configurations": [conf],
           "weaknesses": [{"description": [{"value": "CWE-787"}]}],
           "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N"}}]}}
    if kev:
        out["cisaExploitAdd"] = "2026-01-01"
    return {"cve": out}


def rng(start=None, end=None, version="*", product="php:php"):
    m = {"criteria": f"cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*"}
    if start:
        m["versionStartIncluding"] = start
    if end:
        m["versionEndExcluding"] = end
    return m


def test_version_order():
    assert scan.vkey("1.10.0") > scan.vkey("1.9.9")
    assert scan.vkey("1.1.1w") > scan.vkey("1.1.1a") > scan.vkey("1.1.1")


def test_nvd_keeps_only_what_affects_this_version():
    data = [cve("CVE-A", rng("8.1.0", "8.1.29")), cve("CVE-B", rng("8.2.0", "8.2.5")), cve("CVE-C", rng(version="8.1.2")),
            cve("CVE-D", rng(end="9.0.0", product="other:thing")), cve("CVE-E", rng("8.0.0", "8.3.0"), platform="microsoft:windows", kev=True)]
    got = scan.from_nvd(data, ["php:php"], "8.1.2", "linux")
    assert {f["id"]: f["fix"] for f in got} == {"CVE-A": "8.1.29", "CVE-C": ""}
    assert "CVE-E" in [f["id"] for f in scan.from_nvd(data, ["php:php"], "8.1.2", "windows")]


def test_findings_are_plain_and_terminal_safe():
    f = scan.from_nvd([cve("CVE-A", rng("8.0", "8.1.29"), score=9.8, kev=True)], ["php:php"], "8.1.2", "linux")[0]
    assert f["severity"] == "Crítica" and f["kev"]
    assert "desde la red" in f["what"] and "memoria" in f["what"]
    assert "\x1b" not in f["detail"]


def test_recommend_prefers_the_same_branch():
    releases = ["8.1.34", "8.2.29", "8.6.1"]
    assert scan.recommend("8.1.2", [{"fix": "8.1.29"}], releases) == "8.1.34"
    assert scan.recommend("8.1.2", [{"fix": "8.2.5"}], releases) == "8.6.1"
    assert scan.recommend("8.6.1", [], releases) == ""


def test_distro_package_uses_distro_fixes():
    vulns = [{"id": "UBUNTU-CVE-1", "upstream": ["CVE-1"], "details": "x", "severity": [{"type": "Ubuntu", "score": "high"}],
              "affected": [{"package": {"name": "openssl", "ecosystem": "Ubuntu:26.04:LTS"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.5.5-1ubuntu3.9"}]}]}]},
             {"id": "UBUNTU-CVE-2", "details": "y", "affected": [{"package": {"name": "openssl", "ecosystem": "Ubuntu:26.04:LTS"}, "ranges": [{"events": [{"introduced": "0"}]}]}]}]
    got = scan.from_distro(vulns, "openssl", "Ubuntu:26.04")
    assert [(f["id"], f["fix"], f["severity"]) for f in got] == [("CVE-1", "3.5.5-1ubuntu3.9", "Alta"), ("UBUNTU-CVE-2", "", "Sin nivel")]


def test_reads_versions_from_command_output():
    assert scan.parse_version("php", "PHP 8.1.2 (cli) (built: x)") == "8.1.2"
    assert scan.parse_version("nginx", "nginx version: nginx/1.24.0 (Ubuntu)") == "1.24.0"
    assert scan.parse_version("openssl", "OpenSSL 1.1.1w  11 Sep 2023") == "1.1.1w"
    assert scan.parse_version("openssl", "LibreSSL 3.3.6") is None, "en macOS no es OpenSSL"
    assert scan.parse_version("nodejs", "v24.22.1") == "24.22.1"


def test_download_checks_host_and_checksum(tmp_path):
    body = b"installer"
    good = hashlib.sha256(body).hexdigest()
    fetch = lambda url, out: out.write(body)
    path = scan.download("https://nodejs.org/dist/v1/node.tar.xz", good, tmp_path, fetch)
    assert path.read_bytes() == body
    with pytest.raises(ValueError, match="suma"):
        scan.download("https://nodejs.org/dist/v1/other.tar.xz", "0" * 64, tmp_path, fetch)
    assert not (tmp_path / "other.tar.xz").exists() and len(list(tmp_path.iterdir())) == 1
    for bad in ("http://nodejs.org/x", "https://nodejs.org.evil.com/x", "https://evil.com/x"):
        with pytest.raises(ValueError, match="oficial"):
            scan.download(bad, good, tmp_path, fetch)


def test_reports_expire(tmp_path):
    old, new, other = tmp_path / "informe-1.json", tmp_path / "informe-2.json", tmp_path / "config.json"
    for p in (old, new, other):
        p.write_text("{}")
    os.utime(old, (time.time() - 40 * 86400,) * 2)
    scan.prune(tmp_path, 30)
    assert not old.exists() and new.exists()
    scan.prune(tmp_path, 0)
    assert not new.exists() and other.exists()


def test_local_database_adds_recent_flaws(tmp_path):
    db = str(tmp_path / "m.db")
    conn = sqlite3.connect(db)
    conn.execute("create table events (eid text, kind text, title text, data text)")
    conn.execute("insert into events values ('CVE-9', 'vuln', 't', ?)", (json.dumps({"affected": [{"n": "nginx", "lt": "1.30.9"}]}),))
    conn.commit()
    conn.close()
    assert [(f["id"], f["fix"]) for f in scan.from_local(db, "nginx", "1.24.0")] == [("CVE-9", "1.30.9")]
    assert scan.from_local(db, "nginx", "1.30.9") == [] and scan.from_local(str(tmp_path / "no.db"), "nginx", "1.0") == []


def test_banner_fits_a_terminal():
    from detector.cli import banner
    lines = banner().splitlines()
    assert len(lines) > 5 and max(map(len, lines)) <= 79 and banner().isascii()


def test_node_branch_is_the_major_version():
    releases = ["24.22.1", "24.24.0", "26.15.1"]
    assert scan.recommend("24.22.1", [{"fix": "24.24.0"}], releases, "nodejs") == "24.24.0"


def test_says_what_the_flaw_does_without_a_cwe():
    for text, expected in [("Node.js is vulnerable to HTTP/2 memory exhaustion", "tumbar"), ("TLS hostname verification bypass", "control de seguridad"),
                           ("The retransmitted message can be read past the message buffer", "memoria"), ("Path traversal allows writing", "archivos"),
                           ("allows remote code execution", "ejecutar código")]:
        assert expected in scan.explain([], "", text), text


def test_apt_command_updates_every_library_of_the_source():
    listing = "openssl\topenssl\tinstalled\nopenssl\tlibssl3t64\tinstalled\nopenssl\tlibssl-dev\tconfig-files\ngit\tgit\tinstalled"
    assert scan.installed_from("openssl", listing) == ["libssl3t64", "openssl"]


def test_a_second_source_fills_a_missing_fix(monkeypatch):
    from detector import cli
    monkeypatch.setattr(scan, "nvd_records", lambda cpes, v: [cve("CVE-A", rng("1.0", None, product="f5:nginx"))])
    monkeypatch.setattr(scan, "from_local", lambda *a: [scan.finding("CVE-A", "Media", None, [], "", "x", "1.30.9")])
    monkeypatch.setattr(scan, "releases", lambda *a: ["1.30.9"])
    monkeypatch.setattr(scan, "recent_records", lambda tool: [])
    monkeypatch.setenv("MONITOR_DB", __file__)
    r = cli.review({"tool": "nginx", "version": "1.24.0"}, ["nvd", "local"], None)
    assert [(f["id"], f["fix"]) for f in r["findings"]] == [("CVE-A", "1.30.9")] and r["target"] == "1.30.9"


def recent(cid, product, *versions):
    return {"cve": {"id": cid, "descriptions": [{"lang": "en", "value": "x"}], "affected": [{"affectedData": [{"product": product, "versions": list(versions)}]}]}}


def test_flaws_nvd_has_not_analyzed_yet_are_found():
    data = [recent("CVE-N", "node", {"status": "affected", "version": "23.0.0", "lessThan": "24.24.0"}),
            recent("CVE-P", "PHP", {"status": "affected", "version": "8.1.*", "lessThan": "8.1.29"}),
            recent("CVE-X", "node-opcua", {"status": "affected", "version": "0", "lessThan": "99"})]
    assert [(f["id"], f["fix"]) for f in scan.from_recent(data, "nodejs", "24.22.3")] == [("CVE-N", "24.24.0")]
    assert scan.from_recent(data, "nodejs", "24.24.0") == []
    assert [f["id"] for f in scan.from_recent(data, "php", "8.1.2")] == ["CVE-P"]


def test_summary_lists_every_tool_even_the_missing_ones():
    from detector import cli
    results = [{"tool": "nodejs", "version": "24.22.3", "findings": [{"severity": "Alta", "kev": False}], "errors": [], "asked": True, "target": "24.24.0"},
               {"tool": "git", "version": "2.56.1", "findings": [], "errors": [], "asked": True, "target": ""},
               {"tool": "docker", "version": "29.9.2", "findings": [], "errors": ["x"], "asked": False, "target": ""}]
    text = cli.summary(results, full=True)
    assert all(tool[0] in text for tool in scan.TOOLS.values()), "también las que faltan"
    assert "No encontré:" in text and "[1]" in text and "24.24.0" in text and "no se pudo consultar" in text


def test_an_accidental_enter_does_not_close_the_menu(monkeypatch, capsys):
    from detector import cli
    answers = iter(["", "7", "0"])
    monkeypatch.setattr("builtins.input", lambda *a: next(answers))
    cli.menu([{"tool": "git", "version": "1.0.0", "findings": [{"severity": "Alta", "kev": False}], "errors": [], "asked": True, "target": "2.0.0"}])
    assert next(answers, "fin") == "fin"


def test_says_how_many_flaws_remain_after_updating(monkeypatch):
    from detector import cli
    data = [recent("CVE-1", "cpython", {"status": "affected", "version": "0", "lessThan": "3.14.0"}),
            recent("CVE-2", "cpython", {"status": "affected", "version": "0", "lessThan": "3.16.0"})]
    monkeypatch.setattr(scan, "nvd_records", lambda cpes, v: [])
    monkeypatch.setattr(scan, "recent_records", lambda tool: data)
    monkeypatch.setattr(scan, "releases", lambda *a: ["3.13.18", "3.15.3"])
    r = cli.review({"tool": "python", "version": "3.13.17"}, ["nvd"], None)
    assert r["target"] == "3.15.3" and r["left"] == 1
    assert "quedaría 1" in cli.summary([r], full=False)
