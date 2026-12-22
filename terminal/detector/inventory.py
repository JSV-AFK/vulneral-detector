"""Todo lo instalado. En Ubuntu y Debian se comparan todos los paquetes con sus fallas; en Windows y macOS
solo se puede decir qué tiene una actualización pendiente, sin afirmar que sea vulnerable."""
from __future__ import annotations

import json
import shutil
import subprocess

from . import scan

LIST = ["dpkg-query", "-W", "-f=${source:Package}\t${source:Version}\t${Package}\t${db:Status-Status}\n"]


def sources(listing: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in listing.splitlines():
        parts = line.split("\t")
        if len(parts) == 4 and parts[3] == "installed":
            item = out.setdefault(parts[0], {"version": parts[1], "binaries": []})
            item["binaries"] = sorted({*item["binaries"], parts[2]})
    # sin imagen de kernel (WSL, contenedores) de «linux» solo hay cabeceras: sus fallas no aplican
    if "linux" in out and not any(b.startswith("linux-image") for b in out["linux"]["binaries"]):
        del out["linux"]
    return out


def upgradable(listing: str) -> set[str]:
    return {line.split("/")[0] for line in listing.splitlines() if "/" in line and "upgradable" in line}


def rows(packages: dict, counts: dict, pending: set[str]) -> list[tuple[str, int, list[str]]]:
    """(paquete, número de fallas, binarios con actualización disponible), primero lo que ya se puede arreglar."""
    found = [(name, counts[name], [b for b in info["binaries"] if b in pending]) for name, info in packages.items() if counts.get(name)]
    return sorted(found, key=lambda r: (not r[2], -r[1], r[0]))


def count_flaws(packages: dict, ecosystem: str) -> dict[str, int]:
    names = list(packages)
    out = {}
    for i in range(0, len(names), 500):
        chunk = names[i:i + 500]
        queries = [{"package": {"ecosystem": ecosystem, "name": n}, "version": packages[n]["version"]} for n in chunk]
        answer = scan.get_json(scan.OSV + "batch", data=json.dumps({"queries": queries}).encode())["results"]
        out.update({n: len(r.get("vulns", [])) for n, r in zip(chunk, answer)})
    return out


def show() -> None:
    os_name = scan.system()
    ecosystem = scan.distro_ecosystem()
    if os_name == "linux" and ecosystem and shutil.which("dpkg-query"):
        packages = sources(scan.run(LIST))
        print(f"\n  Comparando {len(packages)} paquetes con las fallas de {ecosystem}… (se envían sus nombres y versiones a OSV)")
        found = rows(packages, count_flaws(packages, ecosystem), upgradable(scan.run(["apt", "list", "--upgradable"])))
        ready = [r for r in found if r[2]]
        print(f"\n  {len(found)} paquetes con fallas conocidas; {len(ready)} ya tienen actualización disponible.\n")
        for name, total, binaries in found[:30]:
            print(f"  {name:<28}{total:>4} falla{'s' if total != 1 else ' '}  {'ACTUALIZABLE' if binaries else 'sin parche aún'}")
        if len(found) > 30:
            print(f"  … y {len(found) - 30} más.")
        if ready:
            print("\n  Para aplicar lo disponible (no lo ejecuto por ti):\n  sudo apt update && sudo apt upgrade")
        else:
            print("\n  Ejecuta «sudo apt update» y repite: la lista de actualizaciones puede estar atrasada.")
        return
    tools = {"windows": ["winget", "upgrade"], "mac": ["brew", "outdated", "--verbose"]}
    command = tools.get(os_name)
    if not command or not shutil.which(command[0]):
        print("\n  En este sistema no puedo listar todo: hace falta apt (Ubuntu o Debian), winget (Windows) o brew (macOS).")
        return
    print("\n  Programas con actualización pendiente. Que estén pendientes no significa que sean vulnerables.\n", flush=True)
    subprocess.run([shutil.which(command[0]), *command[1:]], check=False)
