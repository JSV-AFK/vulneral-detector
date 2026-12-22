"""Vulneral Detector en la terminal: pregunta, revisa lo instalado y dice qué actualizar."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import textwrap
import time
import webbrowser
from pathlib import Path

from . import scan

HOME = Path(os.environ.get("VULNERAL_HOME") or Path.home() / ".vulneral")
SOURCES = [("nvd", "NVD (NIST): qué versiones están afectadas"),
           ("distro", "Ubuntu / Debian (vía OSV): paquetes de tu sistema"),
           ("kev", "CISA KEV: marca las que se están explotando"),
           ("local", "Base de la página web, si la usas: fallas recientes")]
FONT = {"V": ["#   #", "#   #", "#   #", " # # ", "  #  "], "U": ["#   #", "#   #", "#   #", "#   #", " ### "],
        "L": ["#    ", "#    ", "#    ", "#    ", "#####"], "N": ["#   #", "##  #", "# # #", "#  ##", "#   #"],
        "E": ["#####", "#    ", "#### ", "#    ", "#####"], "R": ["#### ", "#   #", "#### ", "#  # ", "#   #"],
        "A": [" ### ", "#   #", "#####", "#   #", "#   #"], "D": ["#### ", "#   #", "#   #", "#   #", "#### "],
        "T": ["#####", "  #  ", "  #  ", "  #  ", "  #  "], "C": [" ####", "#    ", "#    ", "#    ", " ####"],
        "O": [" ### ", "#   #", "#   #", "#   #", " ### "]}
COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def banner() -> str:
    rows = []
    for word in ("VULNERAL", "DETECTOR"):
        rows += ["  " + "  ".join(FONT[c][i] for c in word).rstrip() for i in range(5)] + [""]
    return "\n".join(rows + ["  Lo que tienes instalado, frente a las fallas conocidas."])


def ask(question: str, default: str = "") -> str:
    return input(paint(question, "1") + " ").strip() or default


def yes(question: str, default: bool = False) -> bool:
    answer = ask(f"{question} ({'S/n' if default else 's/N'})").lower()
    return default if not answer else answer.startswith(("s", "y"))


def choose() -> dict:
    """Las dos preguntas que se recuerdan de una vez a la siguiente."""
    path = HOME / "config.json"
    try:
        saved = json.loads(path.read_text(encoding="utf-8"))
        keep = [k for k, _ in SOURCES if k in saved["sources"]]
        days = int(saved["days"])
        if keep and yes(f"\nÚltima vez: fuentes {', '.join(keep)}; informes {days} días. ¿Igual?", True):
            return {"sources": keep, "days": days}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    print(paint("\n1. ¿Qué fuentes quieres consultar?", "1"))
    for i, (_, label) in enumerate(SOURCES, 1):
        print(f"   [{i}] {label}")
    while True:
        answer = ask("   Números separados por coma (Enter = todas):", "1,2,3,4")
        picked = [SOURCES[int(n) - 1][0] for n in answer.replace(" ", "").split(",") if n.isdigit() and 0 < int(n) <= len(SOURCES)]
        if any(s != "kev" for s in picked):
            break
        print("   Elige al menos una fuente con versiones (1, 2 o 4).")
    answer = ask("\n2. ¿Cuántos días guardo los informes? (Enter = 30, 0 = no guardar y borrar los anteriores):", "30")
    cfg = {"sources": picked, "days": int(answer) if answer.isdigit() else 30}
    HOME.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return cfg


def review(item: dict, sources: list[str], kev: set[str] | None) -> dict:
    """Consulta las fuentes de una herramienta. `errors` impide decir que está limpia sin haber preguntado."""
    tool, version = item["tool"], item["version"]
    findings: dict[str, dict] = {}
    errors, asked = [], False
    ecosystem = scan.distro_ecosystem() if item.get("package") else None

    def add(found: list[dict]) -> None:
        for f in found:
            first = findings.setdefault(f["id"], f)
            first["fix"] = first["fix"] or f["fix"]

    if ecosystem:  # paquete de la distribución: solo ella sabe qué parches lleva
        if "distro" in sources:
            try:
                add(scan.from_distro(scan.distro_records(item["source"], item["full"], ecosystem), item["source"], ecosystem))
                asked = True
            except (OSError, ValueError) as ex:
                errors.append(f"Ubuntu/Debian: {ex}")
    else:
        if "nvd" in sources:
            try:
                cpes = scan.TOOLS[tool][3]
                add(scan.from_nvd(scan.nvd_records(cpes, version), cpes, version, scan.system()))
                asked = True
            except (OSError, ValueError) as ex:
                errors.append(f"NVD: {ex}")
        if "local" in sources:
            db = os.environ.get("MONITOR_DB") or str(Path(__file__).resolve().parents[2] / "pagina-web" / "monitor.db")
            if os.path.exists(db):
                add(scan.from_local(db, tool, version))
                asked = asked or "nvd" not in sources
    for f in findings.values():
        if kev and f["id"] in kev:
            f["kev"] = True
    result = {**item, "findings": scan.worst_first(list(findings.values())), "errors": errors, "asked": asked, "target": ""}
    if result["findings"] and not ecosystem:
        try:
            result["target"] = scan.recommend(version, result["findings"], scan.releases(tool, version, scan.system()), tool)
        except (OSError, ValueError, KeyError) as ex:
            errors.append(f"Versiones oficiales: {ex}")
    return result


def show(r: dict) -> None:
    name = scan.TOOLS[r["tool"]][0]
    version = r.get("full") or r["version"]
    total = len(r["findings"])
    status = (paint(f"VULNERABLE: {total} falla{'s' * (total != 1)}", "1;31") if total
              else paint("No se pudo consultar", "1;33") if r["errors"]
              else paint("Sin fallas conocidas en las fuentes elegidas", "1;32") if r["asked"]
              else paint("Sin revisar: activa una fuente que cubra este tipo de instalación", "1;33"))
    print(f"\n{paint(name, '1;35')} {version}  {status}")
    if r.get("note"):
        print(paint(f"  Aviso: {r['note']}", "33"))
    for error in r["errors"]:
        print(paint(f"  Sin respuesta de {scan.clean(error)}", "33"))
    for f in r["findings"][:5]:
        flags = paint(" · SE ESTÁ EXPLOTANDO", "1;31") if f["kev"] else ""
        score = f" ({f['score']})" if f["score"] else ""
        print(f"\n  {f['id']} · {f['severity']}{score}{flags}")
        print(textwrap.fill(f"Qué pasa: {f['what']}", 78, initial_indent="    ", subsequent_indent="    "))
        if f["detail"]:
            print(paint(textwrap.fill(f"Original: {f['detail']}", 78, initial_indent="    ", subsequent_indent="    "), "90"))
        if f["fix"]:
            print(f"    Corregida en: {f['fix']}")
        print(f"    {f['url']}")
    if total > 5:
        print(f"\n  … y {total - 5} más (todas quedan en el informe).")
    if not total:
        return
    if r.get("package"):
        fixed = sum(bool(f["fix"]) for f in r["findings"])
        if fixed:
            print(paint(f"\n  → {fixed} ya tienen parche: {apt_command(r)}", "1;36"))
        if total - fixed:
            print(f"    {total - fixed} aún sin parche en tu distribución.")
    elif r["target"]:
        print(paint(f"\n  → Actualiza a {name} {r['target']}", "1;36"))
    else:
        print(paint("\n  → No encontré una versión más nueva que recomendar: revisa la página oficial.", "1;33"))


def apt_command(r: dict) -> str:
    return f"sudo apt update && sudo apt install --only-upgrade {' '.join(r.get('packages') or [r['package']])}"


def open_link(url: str) -> None:
    print(f"  {url}")
    if scan.is_wsl():  # abre el navegador de Windows
        explorer = shutil.which("explorer.exe") or "/mnt/c/Windows/explorer.exe"
        if os.path.exists(explorer):
            subprocess.run([explorer, url], check=False)
            return
    webbrowser.open(url)


def act(results: list[dict]) -> None:
    pending = [r for r in results if r["findings"]]
    while pending:
        print(paint("\n¿Qué quieres actualizar?", "1"))
        for i, r in enumerate(pending, 1):
            goal = r["target"] or ("con apt" if r.get("package") else "ver página")
            print(f"   [{i}] {scan.TOOLS[r['tool']][0]} {r['version']} → {goal}")
        answer = ask("   Número (Enter = salir):")
        if not answer.isdigit() or not 0 < int(answer) <= len(pending):
            return
        r = pending[int(answer) - 1]
        if r.get("package"):
            print(f"\n  Lo instaló tu sistema; actualízalo así (no lo ejecuto por ti):\n  {apt_command(r)}")
            if yes("  ¿Abro la ficha oficial de la falla más grave?"):
                open_link(r["findings"][0]["url"])
            continue
        choice = ask("   (a) abrir el sitio oficial · (d) descargar · Enter volver:").lower()
        if choice == "a":
            open_link(scan.TOOLS[r["tool"]][4])
        elif choice == "d":
            download(r)


def download(r: dict) -> None:
    tool = r["tool"]
    try:
        found = scan.asset(tool, r["target"], scan.system(), scan.arch()) if r["target"] else None
        if not found and tool == "python" and r["target"]:
            latest = max(scan.releases(tool, r["version"], scan.system()), key=scan.vkey)
            found = scan.asset(tool, latest, scan.system(), scan.arch())
            if found:
                print(f"  Python {r['target']} solo se publica como código fuente. La última con instalador es {latest}, de otra versión mayor.")
        if not found:
            print("  No hay archivo oficial para descargar en este sistema. Te abro la página.")
            open_link(scan.TOOLS[tool][4])
            return
        url, sha = found
        folder = Path.home() / "Downloads" / "vulneral"
        print(f"\n  {url}\n  Destino: {folder}")
        if not sha:
            print(paint("  El proyecto no publica SHA-256 para este archivo: no podré verificarlo.", "33"))
        if not yes("  ¿Descargo?", bool(sha)):
            return
        path = scan.download(url, sha, folder)
        print(paint(f"  Guardado y verificado: {path}" if sha else f"  Guardado sin verificar: {path}", "1;32" if sha else "1;33"))
        if path.name.endswith((".tar.gz", ".tar.xz")) and tool != "nodejs":
            print("  Es el código fuente: hay que compilarlo e instalarlo según el sitio oficial.")
        else:
            print("  No lo he instalado. Ábrelo tú cuando quieras.")
    except (OSError, ValueError, KeyError) as ex:
        print(paint(f"  No se pudo descargar: {scan.clean(ex)}", "31"))


def manual(args: list[str]) -> list[dict]:
    out = []
    for arg in args:
        tool, _, version = arg.lower().partition("=")
        tool = {"node": "nodejs", "httpd": "apache"}.get(tool, tool)
        if tool not in scan.TOOLS or not version or not version[0].isdigit():
            print(f"  No entiendo «{scan.clean(arg)}». Usa nombre=versión; nombres: {', '.join(scan.TOOLS)}.")
            continue
        out.append({"tool": tool, "version": version})
    return out


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    if os.name == "nt":
        os.system("")  # activa los colores en la consola de Windows
    args = [a for a in (sys.argv[1:] if argv is None else argv) if a != "revisar"]
    print(paint(banner(), "1;35"))
    if any(a in ("-h", "--help", "--ayuda") for a in args):
        print("\nUso: vulneral                 pregunta y revisa lo instalado\n     vulneral php=8.1.2 ...   revisa las versiones que escribas")
        return 0
    try:
        cfg = choose()
        scan.prune(HOME, cfg["days"])
        items = manual(args)
        if not args:
            print(paint("\n3. ¿Reviso las herramientas instaladas?", "1"))
            print(f"   Ejecuto solo sus órdenes de versión: {', '.join(t[0] for t in scan.TOOLS.values())}.")
            if yes("  "):
                items = scan.detect()
            else:
                items = manual(ask("\n   Escribe qué revisar, por ejemplo php=8.1.2 (Enter = salir):").split())
        if not items:
            print("\nNo hay nada que revisar.")
            return 0
        print(f"\nEncontradas: {', '.join(scan.TOOLS[i['tool']][0] + ' ' + i['version'] for i in items)}")
        print("Consultando… NVD limita las consultas, así que puede tardar un par de minutos.")
        kev = None
        if "kev" in cfg["sources"]:
            try:
                kev = scan.kev_ids()
            except (OSError, ValueError) as ex:
                print(paint(f"  Sin respuesta de CISA KEV: {scan.clean(ex)}", "33"))
        results = []
        for item in items:
            results.append(review(item, cfg["sources"], kev))
            show(results[-1])
        if cfg["days"] > 0:
            report = HOME / f"informe-{time.strftime('%Y%m%d-%H%M%S')}.json"
            report.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
            print(f"\nInforme guardado: {report}")
        if any(r["errors"] and "CERTIFICATE" in " ".join(r["errors"]) for r in results):
            print(f"Tu Python no tiene certificados raíz ({ssl.get_default_verify_paths().cafile}). En macOS ejecuta «Install Certificates.command».")
        print("\nNo ver fallas no garantiza estar a salvo: solo cubre lo que las fuentes han publicado.")
        act(results)
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
