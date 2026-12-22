"""Revisa las librerías de un proyecto. Solo lee package-lock.json y requirements*.txt; no ejecuta nada del proyecto."""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import scan

BATCH = "https://api.osv.dev/v1/querybatch"
MAX_DETAILS = 200  # fichas que se descargan como mucho en una revisión


def read(folder: Path) -> tuple[list[tuple[str, str, str]], list[str]]:
    """(ecosistema, paquete, versión exacta) y las líneas sin versión exacta, que no se pueden revisar."""
    deps, loose = set(), []
    lock = folder / "package-lock.json"
    if lock.is_file():
        data = json.loads(lock.read_text(encoding="utf-8-sig"))
        for path, info in data.get("packages", {}).items():
            if "node_modules/" in path and info.get("version"):
                deps.add(("npm", path.rsplit("node_modules/", 1)[1], info["version"]))
        if "packages" not in data:  # formato antiguo
            stack = [data.get("dependencies", {})]
            while stack:
                for name, info in stack.pop().items():
                    if info.get("version"):
                        deps.add(("npm", name, info["version"]))
                    stack.append(info.get("dependencies", {}))
    for req in sorted(folder.glob("requirements*.txt")):
        for line in req.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = line.split("#")[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"([A-Za-z0-9][\w.-]*)(\[[^\]]*\])?\s*==\s*([\w.+!-]+)\s*(;.*)?$", line)
            if m:
                deps.add(("PyPI", m[1], m[3]))
            else:
                loose.append(scan.clean(line))
    return sorted(deps), loose


def to_finding(vuln: dict, ecosystem: str, name: str, version: str) -> dict:
    cid = next((a for a in vuln.get("aliases", []) if a.startswith("CVE-")), vuln["id"])
    fixes = [e["fixed"] for a in vuln.get("affected", [])
             if a.get("package", {}).get("ecosystem") == ecosystem and a["package"].get("name", "").lower() == name.lower()
             for r in a.get("ranges", []) if r.get("type") != "GIT" for e in r.get("events", []) if e.get("fixed")]
    above = sorted((f for f in fixes if scan.vkey(f) > scan.vkey(version)), key=scan.vkey)
    level = str(vuln.get("database_specific", {}).get("severity", "")).lower()
    severity = {"critical": "Crítica", "high": "Alta", "moderate": "Media", "medium": "Media", "low": "Baja"}.get(level, "Sin nivel")
    vector = next((s["score"] for s in vuln.get("severity", []) if str(s.get("type", "")).startswith("CVSS")), "")
    return scan.finding(cid, severity, None, vuln.get("database_specific", {}).get("cwe_ids", []), vector,
                        vuln.get("summary") or vuln.get("details", ""), above[0] if above else "")


def review(deps: list[tuple[str, str, str]]) -> list[dict]:
    hits = []
    for i in range(0, len(deps), 500):
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in deps[i:i + 500]]
        answer = scan.get_json(BATCH, data=json.dumps({"queries": queries}).encode())["results"]
        hits += [(dep, [x["id"] for x in r["vulns"]]) for dep, r in zip(deps[i:i + 500], answer) if r.get("vulns")]
    details: dict[str, dict] = {}
    out = []
    for (ecosystem, name, version), ids in hits:
        findings = {}
        for vid in ids:
            if vid not in details and len(details) < MAX_DETAILS:
                details[vid] = scan.get_json(f"https://api.osv.dev/v1/vulns/{vid}")
            if vid in details and not details[vid].get("withdrawn"):
                f = to_finding(details[vid], ecosystem, name, version)
                findings.setdefault(f["id"], f)
        fixes = [f["fix"] for f in findings.values() if f["fix"]]
        total = len(findings) if all(i in details for i in ids) else len(ids)  # una falla puede venir de dos bases
        out.append({"ecosystem": ecosystem, "name": name, "version": version, "total": total,
                    "findings": scan.worst_first(list(findings.values())), "target": max(fixes, key=scan.vkey) if fixes else ""})
    return sorted(out, key=lambda r: (min((scan.ORDER[f["severity"]] for f in r["findings"]), default=9), -r["total"]))


def command(item: dict) -> str:
    name = item["name"] if re.fullmatch(r"[@\w./-]+", item["name"]) else ""
    if not name or not re.fullmatch(r"[\w.+-]+", item["target"]):
        return ""
    return f"npm install {name}@{item['target']}" if item["ecosystem"] == "npm" else f"pip install {name}=={item['target']}"
