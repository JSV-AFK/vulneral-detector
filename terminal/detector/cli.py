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

from . import catalog, inventory, project, scan, weekly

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


def flush_input() -> None:
    """Lo tecleado mientras se consultaba (un Enter de impaciencia) no debe contestar la siguiente pregunta."""
    if not sys.stdin.isatty():
        return
    try:
        if os.name == "nt":
            import msvcrt
            while msvcrt.kbhit():
                msvcrt.getwch()
        else:
            import termios
            termios.tcflush(sys.stdin, termios.TCIFLUSH)
    except (ImportError, OSError, ValueError):
        pass


def ask(question: str, default: str = "") -> str:
    flush_input()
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
    checks = []  # las mismas fuentes, para probar después la versión recomendada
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
        if "nvd" in sources and scan.TOOLS[tool][3]:
            try:
                cpes = scan.TOOLS[tool][3]
                records, latest = scan.nvd_records(cpes, version), scan.recent_records(tool)
                checks += [lambda v: scan.from_nvd(records, cpes, v, scan.system()), lambda v: scan.from_recent(latest, tool, v)]
                for check in checks:
                    add(scan.only_relevant(tool, check(version)))
                asked = True
            except (OSError, ValueError) as ex:
                errors.append(f"NVD: {ex}")
        if "local" in sources:
            db = os.environ.get("MONITOR_DB") or str(Path(__file__).resolve().parents[2] / "pagina-web" / "monitor.db")
            if os.path.exists(db):
                checks.append(lambda v: scan.from_local(db, tool, v))
                add(scan.only_relevant(tool, checks[-1](version)))
                asked = asked or "nvd" not in sources
    for f in findings.values():
        if kev and f["id"] in kev:
            f["kev"] = True
    result = {**item, "findings": scan.worst_first(list(findings.values())), "errors": errors, "asked": asked, "target": "", "left": 0, "stay": "", "stay_left": 0,
              "minimum": False, "nodb": not scan.TOOLS[tool][3] and not ecosystem}
    if result["findings"] and not ecosystem:
        try:
            releases = scan.releases(tool, version, scan.system())
            result["target"] = scan.recommend(version, result["findings"], releases, tool)
            if not releases:
                fixes = [f["fix"] for f in result["findings"] if f["fix"] and scan.vkey(f["fix"]) > scan.vkey(version)]
                result["target"], result["minimum"] = (max(fixes, key=scan.vkey), True) if fixes else ("", False)

            def left(candidate: str) -> int:
                return len({f["id"] for check in checks for f in check(candidate)}.intersection(findings))

            if result["target"]:
                result["left"] = left(result["target"])
                stay = scan.same_branch(version, releases, tool)
                if stay and stay != result["target"]:
                    result["stay"], result["stay_left"] = stay, left(stay)
        except (OSError, ValueError, KeyError) as ex:
            errors.append(f"Versiones oficiales: {ex}")
    return result


def detail(r: dict) -> None:
    name = scan.TOOLS[r["tool"]][0]
    version = r.get("full") or r["version"]
    total = len(r["findings"])
    status = (paint(f"{total} por confirmar", "1;33") if total and r.get("bundled")
              else paint(f"VULNERABLE: {total} falla{'s' * (total != 1)}", "1;31") if total
              else paint("No se pudo consultar", "1;33") if r["errors"]
              else paint("Sin fallas conocidas en las fuentes elegidas", "1;32") if r["asked"]
              else paint("Sin revisar: activa una fuente que cubra este tipo de instalación", "1;33"))
    print(f"\n{paint(name, '1;35')} {version}  {status}")
    if r.get("note"):
        print(paint(f"  Aviso: {r['note']}", "33"))
    if r.get("bundled") and total:
        print(paint("  Viene con el sistema operativo: sus parches llegan con las actualizaciones del sistema sin cambiar\n"
                    "  el número de versión, y algunas fallas son de otras plataformas. Mantén el sistema al día.", "33"))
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
        print(paint(f"\n  → Actualiza a {name} {r['target']}{' o superior' * r.get('minimum', False)}", "1;36"))
        if r["target"].split(".")[:2] != r["version"].split(".")[:2] and r["tool"] not in scan.MAJOR_BRANCH:
            print("    Es un cambio de rama: comprueba que tus programas sigan funcionando.")
        if r.get("left"):
            print(f"    {r['left']} de estas fallas siguen en esa versión: aún no hay una publicada que las corrija.")
        if r.get("stay"):
            print(f"    Sin cambiar de rama: {r['stay']}{remain(r['stay_left'])}.")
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


# Programas conocidos que aún no se revisan: se dice, para que nadie los crea cubiertos.
OTHERS = {"Azure CLI": "az", "Google Cloud CLI": "gcloud"}


def remain(n: int) -> str:
    return f" ({'quedaría' if n == 1 else 'quedarían'} {n})" if n else ""


def summary(results: list[dict], full: bool) -> str:
    """Un renglón por herramienta. `full` = se revisó el equipo, así que también se dice lo que no está."""
    lines, number = [paint("\n  RESUMEN", "1;35")], 0
    category, missing = "", []
    for tool in scan.ORDERED:
        mine = [r for r in results if r["tool"] == tool]
        if not mine:
            missing.append(scan.TOOLS[tool][0])
        elif scan.CATEGORY[tool] != category:
            category = scan.CATEGORY[tool]
            lines.append(paint(f"\n  {category}", "1"))
        for r in mine:
            number, line = _row(r, scan.TOOLS[tool][0], number)
            lines.append(line)
    if full and missing:
        lines.append(paint("\n" + textwrap.fill("No encontré: " + ", ".join(m.replace(" ", "\xa0") for m in missing), 78, initial_indent="  ",
                                                    subsequent_indent="  ").replace("\xa0", " "), "90"))
    return "\n".join(lines)


def _row(r: dict, name: str, number: int) -> tuple[int, str]:
    total, tag = len(r["findings"]), "   "
    if total:
        number += 1
        tag = f"[{number}]"
        worst = "se están explotando" if any(f["kev"] for f in r["findings"]) else f"la peor: {r['findings'][0]['severity'].lower()}"
        goal = f" → {r['target']}{remain(r.get('left', 0))}" if r["target"] else " → con apt" if r.get("package") else ""
        if r.get("minimum"):
            goal = f" → {r['target']} o superior{remain(r['left'])}"
        if r.get("stay"):
            goal = f" → {r['stay']}{remain(r['stay_left'])} o {r['target']}{remain(r['left'])}"
        status = paint(f"{total} falla{'s' * (total != 1)} ({worst}){goal}", "1;31")
        if r.get("bundled"):
            status = paint(f"{total} por confirmar (viene con el sistema)", "33")
    elif r["errors"]:
        status = paint("no se pudo consultar", "33")
    elif r["asked"]:
        status = paint("sin fallas conocidas", "32")
    elif r.get("nodb"):
        status = paint("sin base para comprobarla", "33")
    else:
        status = paint("sin revisar con estas fuentes", "33")
    return number, f"  {tag:<5}{name:<20}{r['version']:<10}{status}"



def actions(r: dict) -> None:
    detail(r)
    while True:
        print(paint(f"\n  ¿Qué hago con {scan.TOOLS[r['tool']][0]}?", "1"))
        if r.get("package") or r.get("winget") or r.get("brew"):
            print("   1) Mostrar el comando para actualizar")
        elif r["target"]:
            print(f"   1) Descargar la versión {r['target']}")
        print("   2) Abrir el sitio oficial")
        if r.get("stay") and not r.get("package"):
            print(f"   4) Descargar la {r['stay']}, sin cambiar de rama")
        print("   3) Abrir la ficha de la falla más grave")
        print("   0) Volver al resumen")
        choice = ask("  Elige un número:")
        if choice == "0":
            return
        if choice == "1" and (r.get("package") or r.get("winget") or r.get("brew")):
            command = (apt_command(r) if r.get("package") else f"winget upgrade --id {r['winget']}" if r.get("winget") else f"brew upgrade {r['brew']}")
            print(f"\n  No lo ejecuto por ti. Copia y pega:\n  {command}")
        elif choice == "1" and r["target"]:
            download(r)
        elif choice == "4" and r.get("stay"):
            download({**r, "target": r["stay"]})
        elif choice == "2":
            open_link(scan.TOOLS[r["tool"]][4])
        elif choice == "3":
            open_link(r["findings"][0]["url"])


def menu(results: list[dict], full: bool = False) -> None:
    order = scan.ORDERED
    pending = sorted((r for r in results if r["findings"]), key=lambda r: order.index(r["tool"]))
    while pending:
        print(summary(results, full))
        answer = ask("\n  Número para ver el detalle y actualizar (0 = salir):")
        if answer == "0":
            return
        if answer.isdigit() and 0 < int(answer) <= len(pending):
            actions(pending[int(answer) - 1])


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


def check_installed(args: list[str]) -> None:
    cfg = choose()
    scan.prune(HOME, cfg["days"])
    items = manual(args)
    scanned = False
    if not args:
        print(paint("\n3. ¿Reviso las herramientas instaladas?", "1"))
        print(f"   Busco {len(scan.TOOLS)} herramientas de desarrollo, seguridad y bases de datos: ejecuto solo sus órdenes")
        print("   de versión y, en Windows y macOS, leo la lista de winget o brew.")
        if yes("  "):
            items, scanned = scan.detect(), True
        else:
            items = manual(ask("\n   Escribe qué revisar, por ejemplo php=8.1.2 (Enter = salir):").split())
    if not items:
        print("\nNo hay nada que revisar.")
        return
    print(f"\nEncontradas: {', '.join(scan.TOOLS[i['tool']][0] + ' ' + i['version'] for i in items)}")
    minutes = max(1, round(len(items) * 2 * (1 if os.environ.get("NVD_API_KEY") else 8) / 60))
    print(f"Consultando… NVD limita las consultas: calcula unos {minutes} min.")
    kev = None
    if "kev" in cfg["sources"]:
        try:
            kev = scan.kev_ids()
        except (OSError, ValueError) as ex:
            print(paint(f"  Sin respuesta de CISA KEV: {scan.clean(ex)}", "33"))
    results = []
    for i, item in enumerate(items, 1):
        print(f"  Revisando {scan.TOOLS[item['tool']][0]} {item['version']} ({i} de {len(items)})…", flush=True)
        results.append(review(item, cfg["sources"], kev))
    if cfg["days"] > 0:
        report = HOME / f"informe-{time.strftime('%Y%m%d-%H%M%S')}.json"
        report.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"\nInforme guardado: {report}")
    if any(r["errors"] and "CERTIFICATE" in " ".join(r["errors"]) for r in results):
        print(f"Tu Python no tiene certificados raíz ({ssl.get_default_verify_paths().cafile}). En macOS ejecuta «Install Certificates.command».")
    print("\nNo ver fallas no garantiza estar a salvo: solo cubre lo que las fuentes han publicado.")
    full = not args and scanned
    others = [name for name, cmd in OTHERS.items() if shutil.which(cmd)] if full else []
    if others:
        print(paint(f"\nTambién veo instalados, pero todavía NO los reviso: {', '.join(others)}.", "33"))
    if any(r["findings"] for r in results):
        menu(results, full)
    else:
        print(summary(results, full))


def check_project(folder: str = "") -> None:
    folder = folder or ask("\n  Ruta de la carpeta del proyecto (Enter = la actual):", ".")
    path = Path(folder.strip('"')).expanduser()
    if not path.is_dir():
        print("  Esa carpeta no existe.")
        return
    try:
        deps, loose = project.read(path)
    except (OSError, ValueError) as ex:
        print(f"  No pude leer el proyecto: {scan.clean(ex)}")
        return
    if loose:
        print(paint(f"  {len(loose)} líneas sin versión exacta (==) no se pueden revisar, por ejemplo: {loose[0]}", "33"))
    if not deps:
        print("  No encontré versiones exactas en package-lock.json ni en requirements*.txt.")
        return
    print(f"  Encontré {len(deps)} librerías. Sus nombres y versiones se envían a OSV (osv.dev) para compararlas.")
    if not yes("  ¿Continúo?", True):
        return
    try:
        found = project.review(deps)
    except (OSError, ValueError, KeyError) as ex:
        print(paint(f"  No se pudo consultar OSV: {scan.clean(ex)}", "33"))
        return
    if not found:
        print(paint("\n  Sin fallas conocidas en OSV para estas versiones.", "32"))
        return
    print(paint(f"\n  {len(found)} librerías con fallas:", "1;31"))
    for item in found:
        worst = item["findings"][0] if item["findings"] else None
        print(f"\n  {paint(item['name'], '1;35')} {item['version']} · {item['total']} aviso{'s' * (item['total'] != 1)}")
        if worst:
            print(textwrap.fill(f"{worst['severity']}: {worst['detail']}", 78, initial_indent="    ", subsequent_indent="    "))
            print(f"    {worst['url']}")
        fix = project.command(item)
        print(paint(f"    → {fix}", "1;36") if fix else "    Sin versión corregida publicada.")
    if any(project.command(i) for i in found):
        print("\n  No ejecuto nada por ti. Actualizar puede romper tu proyecto: pruébalo después.")


def weekly_menu() -> None:
    launcher = Path(__file__).resolve().parents[1] / ("vulneral.cmd" if scan.system() == "windows" else "vulneral")
    print(paint("\n  Revisión semanal", "1"))
    print("  Revisa sola lo instalado y avisa solo de fallas nuevas. Crea una tarea en tu sistema.")
    print("   1) Activar\n   2) Desactivar\n   0) Volver")
    choice = ask("  Elige un número:")
    if choice == "1":
        choose()
        print("  " + weekly.schedule(str(launcher), True))
    elif choice == "2":
        print("  " + weekly.schedule(str(launcher), False))


def weekly_run() -> None:
    """Sin preguntas: la persona lo autorizó al activar la tarea."""
    try:
        sources = json.loads((HOME / "config.json").read_text(encoding="utf-8"))["sources"]
    except (OSError, ValueError, KeyError):
        sources = [k for k, _ in SOURCES]
    first = not (HOME / "estado.json").is_file()
    try:
        before = json.loads((HOME / "estado.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        before = {}
    kev = None
    if "kev" in sources:
        try:
            kev = scan.kev_ids()
        except (OSError, ValueError):
            pass
    results = [review(item, sources, kev) for item in scan.detect()]
    new, state = weekly.compare(before, results)
    HOME.mkdir(parents=True, exist_ok=True)
    (HOME / "estado.json").write_text(json.dumps(state), encoding="utf-8")
    failed = sum(bool(r["errors"]) for r in results)
    lines = [f"Revisión del {time.strftime('%Y-%m-%d %H:%M')}: {len(new)} fallas nuevas; {failed} herramientas sin consultar del todo."]
    if first:
        lines = [f"Primera revisión ({time.strftime('%Y-%m-%d %H:%M')}): {len(new)} fallas conocidas. Desde ahora solo aviso de las nuevas."]
    lines += [f"  {what}: {cid}" for what, cid in new]
    (HOME / "novedades.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    if new and not first:
        weekly.notify(f"{len(new)} fallas nuevas en lo que tienes instalado. Abre Vulneral Detector.")


MENU = """
  1) Revisar lo que tengo instalado
  2) Revisar un proyecto (package-lock.json, requirements.txt)
  3) Ver todo lo instalado y sus actualizaciones
  4) Revisión semanal automática
  0) Salir"""


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")
    if os.name == "nt":
        os.system("")  # activa los colores en la consola de Windows
    args = [a for a in (sys.argv[1:] if argv is None else argv) if a != "revisar"]
    try:
        if args[:1] == ["semanal"]:
            weekly_run()
            return 0
        print(paint(banner(), "1;35"))
        if any(a in ("-h", "--help", "--ayuda") for a in args):
            print("\nUso: vulneral                  menú principal\n     vulneral php=8.1.2 ...    revisa las versiones que escribas\n"
                  "     vulneral proyecto RUTA    revisa las librerías de un proyecto\n     vulneral todo             todo lo instalado\n"
                  "     vulneral semanal          revisión sin preguntas, avisa de lo nuevo")
        elif args[:1] == ["proyecto"]:
            check_project(" ".join(args[1:]) or ".")
        elif args[:1] == ["todo"]:
            inventory.show()
        elif args:
            check_installed(args)
        else:
            news = HOME / "novedades.txt"
            if news.is_file():
                print(paint(f"\n  {news.read_text(encoding='utf-8', errors='replace').splitlines()[0]}\n  Detalle: {news}", "33"))
            while True:
                print(MENU)
                choice = ask("  Elige un número:")
                if choice == "0":
                    break
                action = {"1": lambda: check_installed([]), "2": check_project, "3": inventory.show, "4": weekly_menu}.get(choice)
                if action:
                    try:
                        action()
                    except (OSError, ValueError) as ex:
                        print(paint(f"  No se pudo completar: {scan.clean(ex)}", "33"))
    except (KeyboardInterrupt, EOFError):
        print("\nCancelado.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
