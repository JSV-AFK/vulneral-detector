import re

from detector import catalog, cli, scan


def test_catalog_is_well_formed():
    ids = [t.id for t in catalog.TOOLS]
    assert len(ids) == len(set(ids)) >= 40 and not set(ids) & set(catalog.BASE)
    for t in catalog.TOOLS:
        assert t.command or t.winget or t.brew, t.id
        assert t.category in catalog.CATEGORIES and t.page.startswith("https://"), t.id
        if t.command and t.id != "vim":
            assert re.compile(t.pattern).groups >= 1, t.id
    assert set(ids) <= set(scan.TOOLS) and set(ids) <= set(scan.NAMES)


def test_reads_versions_of_catalog_tools():
    cases = [("go", "go version go1.24.3 windows/amd64", "1.24.3"), ("curl", "curl 8.19.0 (Windows) libcurl/8.19.0", "8.19.0"),
             ("openssh", "OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2", "9.5"), ("nmap", "Nmap version 7.95 ( https://nmap.org )", "7.95"),
             ("vim", "VIM - Vi IMproved 9.1 (2024)\nIncluded patches: 1-1230\n", "9.1.1230"),
             ("mysql", "mysql  Ver 15.1 Distrib 10.11.6-MariaDB, for Linux", None)]
    for tool, output, version in cases:
        assert scan.parse_version(tool, output) == version, tool


def test_finds_graphical_tools_in_winget_and_brew():
    listing = ("Nombre            Id                               Versión   Disponible Origen\n"
               "---------------------------------------------------------------------------\n"
               "Wireshark 4.4.1   WiresharkFoundation.Wireshark    4.4.1     4.6.0      winget\n"
               "IntelliJ          JetBrains.IntelliJIDEA.Community 2025.2.1             winget\n"
               "Lunar Client      Moonsworth.LunarClient           3.7.28               winget\n")
    assert [(f["tool"], f["version"], f["winget"]) for f in catalog.from_winget(listing)] == [
        ("intellij", "2025.2.1", "JetBrains.IntelliJIDEA.Community"), ("wireshark", "4.4.1", "WiresharkFoundation.Wireshark")]
    assert [(f["tool"], f["version"]) for f in catalog.from_brew("wireshark 4.4.1 4.4.2\nwget 1.24.5\nfoo 1\n")] == [("wget", "1.24.5"), ("wireshark", "4.4.2")]


def test_tools_without_release_list_get_a_minimum_version(monkeypatch):
    flaw = {"id": "CVE-1", "severity": "Alta", "score": 8, "kev": False, "fix": "4.6.0", "detail": "x", "what": "x", "url": "u"}
    monkeypatch.setattr(scan, "nvd_records", lambda *a: [])
    monkeypatch.setattr(scan, "recent_records", lambda tool: [])
    monkeypatch.setattr(scan, "from_nvd", lambda records, cpes, v, os_name: [dict(flaw)] if v == "4.4.1" else [])
    assert scan.releases("wireshark", "4.4.1", "windows") == []
    r = cli.review({"tool": "wireshark", "version": "4.4.1", "winget": "WiresharkFoundation.Wireshark"}, ["nvd"], None)
    assert (r["target"], r["minimum"]) == ("4.6.0", True)
    assert "4.6.0 o superior" in cli.summary([r], full=False)


def test_a_tool_without_a_database_is_never_called_safe():
    r = cli.review({"tool": "sqlmap", "version": "1.8"}, ["nvd"], None)
    assert not r["asked"] and "sin base para comprobarla" in cli.summary([r], full=False)


def test_another_vendors_product_with_the_same_name_is_ignored():
    def record(vendor):
        return {"cve": {"id": f"CVE-{vendor}", "descriptions": [], "affected": [{"affectedData": [{"vendor": vendor, "product": "cli",
                "versions": [{"status": "affected", "version": "1.0.0", "lessThan": "3.0.0"}]}]}]}}
    found = scan.from_recent([record("cli"), record("GitHub"), record("Acme")], "ghcli", "2.0.0")
    assert [f["id"] for f in found] == ["CVE-cli", "CVE-GitHub"]


def test_programs_shipped_with_the_system_are_only_possible_flaws():
    assert scan.bundled(r"C:\Windows\System32\curl.exe", "windows")
    assert scan.bundled(r"C:\WINDOWS\System32\OpenSSH\ssh.EXE", "windows")
    assert scan.bundled("/usr/bin/ssh", "mac")
    assert not scan.bundled(r"C:\Program Files\Git\cmd\git.exe", "windows") and not scan.bundled("/usr/bin/curl", "linux")
    r = {"tool": "curl", "version": "8.23.0", "findings": [{"severity": "Alta", "kev": False}], "errors": [], "asked": True, "target": "", "bundled": True}
    assert "1 por confirmar (viene con el sistema)" in cli.summary([r], full=False)
