import json

from detector import cli, inventory, project, scan, weekly


def test_reads_the_seven_new_tools():
    cases = [("java", 'openjdk version "25.0.5.1" 2026-11-17 LTS', "25.0.5.1"), ("npm", "11.19.1", "11.19.1"),
             ("pip", "pip 26.3 from C:\\x (python 3.13)", "26.3"), ("kubectl", '{"clientVersion": {"gitVersion": "v1.36.2"}}', "1.36.2"),
             ("awscli", "aws-cli/2.42.4 Python/3.14.10 Windows/11", "2.42.4"), ("vscode", "1.148.0\n66162\nx64", "1.148.0")]
    for tool, output, version in cases:
        assert scan.parse_versions(tool, output) == [version], tool
    runtimes = ("Microsoft.AspNetCore.App 8.0.21 [x]\nMicrosoft.NETCore.App 8.0.29 [x]\nMicrosoft.NETCore.App 8.0.5 [x]\n"
                "Microsoft.NETCore.App 10.0.11 [x]")
    assert scan.parse_versions("dotnet", runtimes) == ["8.0.29", "10.0.11"], "una por rama"


def test_kubectl_ignores_server_only_flaws():
    f = [{"detail": "kubectl cp allows path traversal"}, {"detail": "kube-apiserver allows escalation"}]
    assert scan.only_relevant("kubectl", f) == f[:1] and scan.only_relevant("git", f) == f


def test_dotnet_publisher_product_names():
    data = [{"cve": {"id": "CVE-D", "descriptions": [], "affected": [{"affectedData": [{"product": ".NET 8.0 runtime",
             "versions": [{"status": "affected", "version": "8.0.0", "lessThan": "8.0.34"}]}]}]}}]
    assert [f["fix"] for f in scan.from_recent(data, "dotnet", "8.0.29")] == ["8.0.34"]


def test_two_versions_of_one_tool_both_show():
    r = lambda v: {"tool": "dotnet", "version": v, "findings": [{"severity": "Alta", "kev": False}], "errors": [], "asked": True, "target": ""}
    text = cli.summary([r("8.0.29"), r("10.0.11")], full=False)
    assert "[1]" in text and "[2]" in text and "10.0.11" in text


def test_reads_exact_versions_from_project_files(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"": {"name": "yo"}, "node_modules/lodash": {"version": "4.17.15"},
                                                                         "node_modules/a/node_modules/@x/y": {"version": "1.0.0"}}}))
    (tmp_path / "requirements.txt").write_text("django==4.2.0  # web\nrequests>=2\nUvicorn[standard]==0.30.0 ; python_version>'3'\n-r otro.txt\n")
    deps, loose = project.read(tmp_path)
    assert deps == [("PyPI", "Uvicorn", "0.30.0"), ("PyPI", "django", "4.2.0"), ("npm", "@x/y", "1.0.0"), ("npm", "lodash", "4.17.15")]
    assert loose == ["requests>=2"]


def test_project_fix_is_the_one_above_the_installed_version():
    vuln = {"id": "GHSA-1", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"}, "summary": "x",
            "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.0"}, {"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}]}]}
    f = project.to_finding(vuln, "npm", "lodash", "4.17.15")
    assert (f["id"], f["severity"], f["fix"]) == ("CVE-1", "Alta", "4.17.21")


def test_groups_system_packages_and_marks_pending_updates():
    listing = "openssl\t3.5.5-1\topenssl\tinstalled\nopenssl\t3.5.5-1\tlibssl3t64\tinstalled\ngit\t2.53-1\tgit\tinstalled\nold\t1\told\tconfig-files\n"
    packages = inventory.sources(listing)
    assert set(packages) == {"openssl", "git"} and packages["openssl"]["binaries"] == ["libssl3t64", "openssl"]
    upgradable = inventory.upgradable("Listing...\nlibssl3t64/resolute-updates 3.5.5-1.2 amd64 [upgradable from: 3.5.5-1]\n")
    rows = inventory.rows(packages, {"openssl": 3, "git": 0}, upgradable)
    assert rows == [("openssl", 3, ["libssl3t64"])]


def test_weekly_reports_only_what_is_new():
    before = {"git 2.0": ["CVE-1"], "nodejs 24": ["CVE-9"]}
    results = [{"tool": "git", "version": "2.0", "findings": [{"id": "CVE-1"}, {"id": "CVE-2"}], "errors": [], "asked": True},
               {"tool": "nodejs", "version": "24", "findings": [], "errors": ["sin red"], "asked": False}]
    new, state = weekly.compare(before, results)
    assert new == [("git 2.0", "CVE-2")]
    assert state["nodejs 24"] == ["CVE-9"], "si no se pudo consultar, no se olvida lo visto"


def test_weekly_schedule_commands():
    args = weekly.windows_create(r"C:\Mis cosas\terminal\vulneral.cmd")
    assert args[:2] == ["schtasks", "/Create"] and '"C:\\Mis cosas\\terminal\\vulneral.cmd" semanal' in args
    table = "0 1 * * * otra\n0 10 * * 1 viejo # vulneral-detector\n"
    new = weekly.crontab(table, "/home/u/mis cosas/vulneral", "/usr/bin")
    assert new == "0 1 * * * otra\n0 10 * * 1 PATH=/usr/bin '/home/u/mis cosas/vulneral' semanal # vulneral-detector\n"
    assert weekly.crontab(new, None, "") == "0 1 * * * otra\n"


def test_kernel_headers_are_not_a_vulnerable_kernel():
    listing = "linux\t7.0\tlinux-libc-dev\tinstalled\n"
    assert "linux" not in inventory.sources(listing)
    assert "linux" in inventory.sources(listing + "linux\t7.0\tlinux-image-7.0-generic\tinstalled\n")


def test_the_same_flaw_from_two_databases_counts_once(monkeypatch):
    monkeypatch.setattr(scan, "get_json", lambda url, **kw: {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "PYSEC-1"}]}]} if "batch" in url
                        else {"id": url.rsplit("/", 1)[1], "aliases": ["CVE-1"], "summary": "x"})
    assert project.review([("PyPI", "django", "4.2.0")])[0]["total"] == 1


def match(version):
    return {"cve": {"id": "CVE-OLD", "descriptions": [], "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": f"cpe:2.3:a:microsoft:visual_studio_code:{version}:*:*:*:*:*:*:*"}]}]}]}}


def test_unspecified_version_does_not_mean_every_version():
    cpes = ["microsoft:visual_studio_code"]
    assert scan.from_nvd([match("-")], cpes, "1.148.0", "windows") == []
    assert len(scan.from_nvd([match("*")], cpes, "1.148.0", "windows")) == 1


def test_offers_staying_on_the_same_branch(monkeypatch):
    flaws = [{"cve": {"id": f"CVE-{fix}", "descriptions": [], "affected": [{"affectedData": [{"product": ".NET 9.0 runtime",
             "versions": [{"status": "affected", "version": "9.0.0", "lessThan": fix}]}]}]}} for fix in ("9.0.20", "9.0.24")]
    monkeypatch.setattr(scan, "nvd_records", lambda *a: [])
    monkeypatch.setattr(scan, "recent_records", lambda tool: flaws)
    monkeypatch.setattr(scan, "releases", lambda *a: ["9.0.23", "11.0.1"])
    r = cli.review({"tool": "dotnet", "version": "9.0.7"}, ["nvd"], None)
    assert (r["target"], r["left"], r["stay"], r["stay_left"]) == ("11.0.1", 0, "9.0.23", 1)
    assert "9.0.23 (quedaría 1) o 11.0.1" in cli.summary([r], full=False)
