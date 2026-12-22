"""Versiones afectadas según cada fuente: {n: producto, from?, lt?, lte?, eco?} o {n, partial}.

`partial` = la lista no se pudo leer entera, así que nunca sirve para decir "no te afecta".
"""
from __future__ import annotations

import re

VERSION = re.compile(r"v?\d+(\.\d+){0,3}")
ANY = {None, "", "0", "*", "n/a", "unspecified"}
MAX = 60  # shortcut: entradas por evento; los registros del kernel traen cientos.


def _entry(name: str, eco: str = "", **bounds) -> dict | None:
    out = {"n": name, **({"eco": eco} if eco else {})}
    for key, value in bounds.items():
        if value in ANY:
            continue
        if not VERSION.fullmatch(str(value)):
            return None
        out["from" if key == "since" else key] = str(value)
    return out


def _done(entries: list[dict]) -> list[dict]:
    out = []
    for e in entries:
        if e not in out:
            out.append(e)
    if len(out) > MAX:
        return out[:MAX] + [{"n": n, "partial": True} for n in {e["n"] for e in out[MAX:]}]
    return out


def from_cve(cna: dict) -> list[dict]:
    out = []
    for aff in cna.get("affected", []) or []:
        name = str(aff.get("product") or "").strip().lower()
        if not name or name == "n/a":
            continue
        partial = aff.get("defaultStatus") == "affected"
        for v in aff.get("versions", []) or []:
            if v.get("status", "affected") != "affected":
                continue
            since, lt, lte, changes = v.get("version"), v.get("lessThan"), v.get("lessThanOrEqual"), v.get("changes") or []
            if changes:
                if len(changes) == 1 and changes[0].get("status") == "unaffected" and not lt:
                    lt, lte = changes[0].get("at"), None
                else:
                    partial = True
                    continue
            if not lt and not lte:
                lte = since  # una sola versión
            e = None if v.get("versionType") == "git" else _entry(name, since=since, lt=lt, lte=lte)
            if e and len(e) > 1:
                out.append(e)
            else:
                partial = True
        if partial:
            out.append({"n": name, "partial": True})
    return _done(out)


def from_osv(v: dict) -> list[dict]:
    out = []
    for aff in v.get("affected", []) or []:
        pkg = aff.get("package") or {}
        name, eco = str(pkg.get("name") or "").lower(), str(pkg.get("ecosystem") or "").lower()
        if not name:
            continue
        found = False
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") == "GIT":
                continue
            since = None
            open_ = False
            for ev in rng.get("events", []) or []:
                if "introduced" in ev:
                    since, open_ = ev["introduced"], True
                    continue
                e = _entry(name, eco, since=since, lt=ev.get("fixed"), lte=ev.get("last_affected"))
                out.append(e or {"n": name, "partial": True})
                found, open_ = True, False
            if open_:  # introducida y sin corrección
                e = _entry(name, eco, since=since)
                out.append(e if e and "from" in e else {"n": name, "partial": True})
                found = True
        if not found:
            out.append({"n": name, "partial": True})
    return _done(out)


def from_github(a: dict) -> list[dict]:
    out = []
    keys = {">=": "since", "<": "lt", "<=": "lte", "=": "exact"}
    for v in a.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        name, eco = str(pkg.get("name") or "").lower(), str(pkg.get("ecosystem") or "").lower()
        if not name:
            continue
        bounds = {}
        for part in str(v.get("vulnerable_version_range") or "").split(","):
            m = re.fullmatch(r"\s*(>=|<=|<|=)\s*(\S+)\s*", part)
            if not m:
                bounds = {}
                break
            key = keys[m[1]]
            bounds.update({"since": m[2], "lte": m[2]} if key == "exact" else {key: m[2]})
        e = _entry(name, eco, **bounds) if bounds else None
        out.append(e or {"n": name, "partial": True})
    return _done(out)
