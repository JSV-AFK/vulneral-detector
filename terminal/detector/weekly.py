"""Revisión semanal: corre sola, compara con la anterior y avisa solo de lo nuevo."""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess

from . import scan

TASK = "VulneralDetector"
MARK = "# vulneral-detector"


def compare(before: dict, results: list[dict]) -> tuple[list[tuple[str, str]], dict]:
    new, state = [], {}
    for r in results:
        key = f"{r['tool']} {r['version']}"
        seen = set(before.get(key, []))
        ids = {f["id"] for f in r["findings"]}
        new += [(key, i) for i in sorted(ids - seen)]
        if r["errors"] or not r["asked"]:  # consulta incompleta: no se olvida lo ya visto
            ids |= seen
        state[key] = sorted(ids)
    return new, state


def windows_create(launcher: str) -> list[str]:
    return ["schtasks", "/Create", "/SC", "WEEKLY", "/D", "MON", "/ST", "10:00", "/TN", TASK, "/TR", f'"{launcher}" semanal', "/F"]


def crontab(table: str, launcher: str | None, path: str) -> str:
    """La tabla sin nuestra línea; con `launcher`, se añade de nuevo (lunes a las 10:00)."""
    lines = [line for line in table.splitlines() if MARK not in line]
    if launcher:
        lines.append(f"0 10 * * 1 PATH={shlex.quote(path)} {shlex.quote(launcher)} semanal {MARK}".replace("%", r"\%"))
    return "".join(f"{line}\n" for line in lines)


def schedule(launcher: str, enable: bool) -> str:
    """Activa o quita la tarea del sistema. Devuelve el mensaje para la persona."""
    if scan.system() == "windows":
        args = windows_create(launcher) if enable else ["schtasks", "/Delete", "/TN", TASK, "/F"]
        r = subprocess.run(args, capture_output=True, text=True, errors="replace")
        if r.returncode:
            return f"No se pudo: {scan.clean(r.stderr or r.stdout)}"
        return "Activada: lunes a las 10:00 (si el equipo está encendido y con tu sesión abierta)." if enable else "Desactivada."
    if not shutil.which("crontab"):
        return "Este sistema no tiene cron: instálalo o ejecuta «vulneral semanal» a mano."
    old = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    if old.returncode and "no crontab" not in old.stderr.lower():
        return f"No pude leer tu crontab; no la toco. {scan.clean(old.stderr)}"
    r = subprocess.run(["crontab", "-"], input=crontab(old.stdout, launcher if enable else None, os.environ.get("PATH", "")), capture_output=True, text=True)
    if r.returncode:
        return f"No se pudo: {scan.clean(r.stderr)}"
    if not enable:
        return "Desactivada."
    note = " En WSL solo corre si WSL está abierto y el servicio cron activo: sudo service cron start." if scan.is_wsl() else " Si el equipo está apagado a esa hora, se salta esa semana."
    return "Activada: lunes a las 10:00." + note


def notify(message: str) -> None:
    """Aviso del sistema. El texto lo genera el programa (solo números), no viene de internet."""
    os_name = scan.system()
    if os_name == "windows" or scan.is_wsl():
        script = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $n=New-Object System.Windows.Forms.NotifyIcon; "
                  "$n.Icon=[System.Drawing.SystemIcons]::Warning; $n.Visible=$true; "
                  f"$n.ShowBalloonTip(10000,'Vulneral Detector','{message}','Warning'); Start-Sleep 11; $n.Dispose()")
        exe = shutil.which("powershell.exe") or "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
        command = [exe, "-NoProfile", "-WindowStyle", "Hidden", "-Command", script]
    elif os_name == "mac":
        command = ["osascript", "-e", f'display notification "{message}" with title "Vulneral Detector"']
    else:
        command = ["notify-send", "Vulneral Detector", message]
    try:
        subprocess.run(command, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass
