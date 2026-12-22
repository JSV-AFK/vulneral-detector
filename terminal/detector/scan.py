"""Revisión de las herramientas instaladas en este equipo. Solo biblioteca estándar: corre sin instalar nada.

Nada se instala ni se actualiza aquí: se informa, se abre el enlace oficial o se descarga y verifica el archivo.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import catalog

# Cómo llama cada fuente a estos productos en la base de la página web.
NAMES = {"php": {"php"}, "python": {"python", "cpython"}, "nodejs": {"node", "node.js", "nodejs"},
         "nginx": {"nginx", "nginx open source", "nginx plus"}, "apache": {"apache", "http server", "apache http server", "apache2", "httpd"},
         "openssl": {"openssl"}, "git": {"git"}, "java": {"oracle java se"}, "dotnet": {".net"}, "npm": {"npm"}, "pip": {"pip"},
         "kubectl": {"kubernetes", "kubectl"}, "awscli": {"aws cli"}, "vscode": {"visual studio code"},
         "docker": {"docker", "docker engine", "docker.io", "github.com/docker/docker", "github.com/moby/moby", "github.com/moby/moby/v2", "moby"}}
AGENT = {"User-Agent": "vulneral-detector"}
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV = "https://api.osv.dev/v1/query"
OFFICIAL_HOSTS = {"www.php.net", "windows.php.net", "downloads.php.net", "nodejs.org", "www.python.org", "nginx.org",
                  "downloads.apache.org", "github.com", "mirrors.edge.kernel.org", "download.docker.com"}
# En estos la «rama» es solo el número mayor.
MAJOR_BRANCH = ("nodejs", "docker", "java", "npm", "pip", "awscli", "vscode")

# nombre, comandos para preguntar la versión, cómo leerla, identificadores en NVD y página oficial
TOOLS = {
    "php": ("PHP", [["php", "--version"]], r"PHP (\d+\.\d+\.\d+)", ["php:php"], "https://www.php.net/downloads"),
    "python": ("Python", [["python3", "--version"], ["python", "--version"]], r"Python (\d+\.\d+\.\d+)", ["python:python"], "https://www.python.org/downloads/"),
    "nodejs": ("Node.js", [["node", "--version"]], r"^v(\d+\.\d+\.\d+)", ["nodejs:node.js"], "https://nodejs.org/en/download"),
    "nginx": ("nginx", [["nginx", "-v"]], r"nginx/(\d+\.\d+\.\d+)", ["f5:nginx", "f5:nginx_open_source", "nginx:nginx"], "https://nginx.org/en/download.html"),
    "apache": ("Apache HTTP Server", [["httpd", "-v"], ["apache2", "-v"]], r"Apache/(\d+\.\d+\.\d+)", ["apache:http_server"], "https://httpd.apache.org/download.cgi"),
    "openssl": ("OpenSSL", [["openssl", "version"]], r"^OpenSSL (\d+\.\d+\.\d+[a-z]*)", ["openssl:openssl"], "https://openssl-library.org/source/"),
    "git": ("Git", [["git", "--version"]], r"git version (\d+\.\d+\.\d+)", ["git-scm:git", "git:git"], "https://git-scm.com/downloads"),
    "docker": ("Docker Engine", [["docker", "version", "--format", "{{.Server.Version}}"], ["docker", "--version"]],
               r"(?:^|Docker version )(\d+\.\d+\.\d+)", ["mobyproject:moby", "docker:engine", "docker:docker"], "https://docs.docker.com/engine/release-notes/"),
    # Java 8 y anteriores numeran «1.8.0_x», que las fuentes no usan: no se revisan.
    "java": ("Java (JDK)", [["java", "-version"]], r'version "((?:\d\d|[2-9])(?:\.\d+){0,3})', ["oracle:openjdk", "oracle:jdk", "oracle:jre"], "https://adoptium.net/temurin/releases/"),
    "dotnet": (".NET", [["dotnet", "--list-runtimes"]], r"Microsoft\.NETCore\.App (\d+\.\d+\.\d+)", ["microsoft:.net"], "https://dotnet.microsoft.com/download"),
    "npm": ("npm", [["npm", "--version"]], r"^(\d+\.\d+\.\d+)$", ["npmjs:npm"], "https://docs.npmjs.com/downloading-and-installing-node-js-and-npm"),
    "pip": ("pip", [["pip3", "--version"], ["pip", "--version"]], r"^pip (\d+(?:\.\d+){1,2})", ["pypa:pip"], "https://pip.pypa.io/en/stable/installation/"),
    "kubectl": ("kubectl", [["kubectl", "version", "--client", "-o", "json"]], r'"gitVersion":\s*"v(\d+\.\d+\.\d+)', ["kubernetes:kubernetes"], "https://kubernetes.io/releases/download/"),
    "awscli": ("AWS CLI", [["aws", "--version"]], r"aws-cli/(\d+\.\d+\.\d+)", ["amazon:aws_command_line_interface"], "https://aws.amazon.com/cli/"),
    "vscode": ("VS Code", [["code", "--version"]], r"^(\d+\.\d+\.\d+)$", ["microsoft:visual_studio_code"], "https://code.visualstudio.com/Download"),
}

CATEGORY = dict(catalog.BASE)
for _t in catalog.TOOLS:
    TOOLS[_t.id] = (_t.name, [_t.command.split()] if _t.command else [], _t.pattern, [_t.cpe] if _t.cpe else [], _t.page)
    CATEGORY[_t.id] = _t.category
    NAMES[_t.id] = {_t.name.lower(), _t.cpe.split(":")[-1].replace("_", " ").replace("\\", "")} - {""}
# mismo orden en el resumen y en el menú: por categoría
ORDERED = sorted(TOOLS, key=lambda t: catalog.CATEGORIES.index(CATEGORY[t]))


def system() -> str:
    return {"Windows": "windows", "Darwin": "mac"}.get(platform.system(), "linux")


def is_wsl() -> bool:
    return "microsoft" in platform.release().lower()


def arch() -> str:
    return "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"


def clean(text: str) -> str:
    """Los textos vienen de internet: sin caracteres de control que manipulen la terminal."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(text)).split())


def vkey(version: str) -> tuple:
    parts = [(0, int(p)) if p.isdigit() else (1, p) for p in re.findall(r"\d+|[a-z]+", version.lower())]
    while parts and parts[-1] == (0, 0):
        parts.pop()
    return tuple(parts)


# ---------- detección ----------

def run(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (r.stdout + r.stderr).strip() if r.returncode == 0 else ""


def parse_versions(tool: str, output: str) -> list[str]:
    if tool == "vim":
        return catalog.vim_version(output)
    found = re.findall(TOOLS[tool][2], output, re.M)
    if tool != "dotnet":  # .NET convive en varias ramas; del resto manda la primera
        return found[:1]
    newest = {vkey(v)[:2]: v for v in sorted(found, key=vkey)}
    return list(newest.values())


def parse_version(tool: str, output: str) -> str | None:
    found = parse_versions(tool, output)
    return found[0] if found else None


def only_relevant(tool: str, findings: list[dict]) -> list[dict]:
    """kubectl comparte identificador con todo Kubernetes: solo cuentan las fallas que lo nombran."""
    return [f for f in findings if "kubectl" in f["detail"].lower()] if tool == "kubectl" else findings


def installed_from(source: str, listing: str) -> list[str]:
    """Todos los paquetes instalados de la misma fuente: actualizar solo el ejecutable deja la librería vulnerable."""
    rows = (line.split("\t") for line in listing.splitlines())
    return sorted({r[1] for r in rows if len(r) == 3 and r[0] == source and r[2] == "installed"})


def origin(path: str) -> dict:
    """De dónde salió el programa: un paquete de la distribución lleva parches que el número no refleja."""
    real = os.path.realpath(path)
    if system() == "mac" and real.startswith("/usr/bin/"):
        return {"note": "Viene con macOS: Apple aplica parches propios que el número de versión no refleja."}
    if system() != "linux":
        return {}
    if shutil.which("dpkg"):
        owner = run(["dpkg", "-S", real]).split(":")[0]
        if owner:
            info = run(["dpkg-query", "-W", "-f=${source:Package}\t${Version}\t${Maintainer}", owner]).split("\t")
            if len(info) == 3 and re.search(r"ubuntu|debian", info[2], re.I) and "sury" not in info[1]:
                listing = run(["dpkg-query", "-W", "-f=${source:Package}\t${Package}\t${db:Status-Status}\n"])
                return {"package": owner, "packages": installed_from(info[0], listing) or [owner], "source": info[0], "full": info[1]}
            return {"note": "Instalado desde un repositorio de terceros: puede tener parches que el número no refleja."}
    elif shutil.which("rpm") and run(["rpm", "-qf", real]):
        return {"note": "Paquete de tu distribución: puede tener parches que el número no refleja. Confírmalo con tu gestor de paquetes."}
    return {}


def detect() -> list[dict]:
    found = []
    for tool, (_, commands, *_rest) in TOOLS.items():
        for cmd in commands:
            path = shutil.which(cmd[0])
            # Windows busca primero en la carpeta actual: un ejecutable plantado ahí no se ejecuta.
            if not path or os.path.dirname(os.path.abspath(path)) == os.getcwd():
                continue
            versions = parse_versions(tool, run([path, *cmd[1:]]))
            if versions:
                found += [{"tool": tool, "version": v, "path": path, "bundled": bundled(path, system()), **origin(path)} for v in versions]
                break
    return found + [f for f in packaged() if f["tool"] not in {x["tool"] for x in found}]


def bundled(path: str, os_name: str) -> bool:
    """Viene con Windows o macOS: el fabricante lo parchea sin cambiar el número, así que la versión no basta."""
    if os_name == "windows":
        return "\\windows\\system32\\" in path.lower()
    return os_name == "mac" and path.startswith(("/usr/bin/", "/usr/sbin/", "/bin/"))


def packaged() -> list[dict]:
    """Programas con ventanas, que no responden en la terminal: se preguntan al gestor de paquetes."""
    if system() == "windows" and shutil.which("winget"):
        return catalog.from_winget(run([shutil.which("winget"), "list", "--accept-source-agreements", "--disable-interactivity"]))
    if system() == "mac" and shutil.which("brew"):
        return catalog.from_brew(run([shutil.which("brew"), "list", "--versions"]))
    return []


def distro_ecosystem(release: str | None = None) -> str | None:
    try:
        text = release if release is not None else Path("/etc/os-release").read_text()
    except OSError:
        return None
    info = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', text, re.M))
    name = {"ubuntu": "Ubuntu", "debian": "Debian"}.get(info.get("ID", ""))
    return f"{name}:{info['VERSION_ID']}" if name and info.get("VERSION_ID") else None


# ---------- red ----------

def get(url: str, data: bytes | None = None, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={**AGENT, **({"Content-Type": "application/json"} if data else {}), **(headers or {})})
    for attempt in (1, 2, 3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read()
        except OSError as ex:
            code = getattr(ex, "code", None)
            if attempt == 3 or (code and code not in (403, 429, 500, 502, 503, 504)):
                raise
            time.sleep(7 * attempt)
    raise OSError("sin respuesta")


def get_json(url: str, **kw):
    return json.loads(get(url, **kw))


_last_nvd = 0.0


def nvd_records(cpes: list[str], version: str) -> list[dict]:
    global _last_nvd
    key = os.environ.get("NVD_API_KEY")
    out = []
    for cpe in cpes:
        start = 0
        while True:
            time.sleep(max(0.0, (0.8 if key else 6.5) - (time.time() - _last_nvd)))  # límite público de NVD
            query = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:a:{cpe}:{version}:*:*:*:*:*:*:*", "startIndex": start})
            page = get_json(f"{NVD}?{query}&noRejected", headers={"apiKey": key} if key else None)
            _last_nvd = time.time()
            out += page.get("vulnerabilities", [])
            start += page.get("resultsPerPage", 0)
            if start >= page.get("totalResults", 0) or not page.get("resultsPerPage"):
                break
    return out


# Quién publica las fallas de cada proyecto. NVD tarda en analizarlas, pero entrega lo que declara el publicador.
PUBLISHERS = {"php": "security@php.net", "python": "cna@python.org", "nodejs": "ce714d77-add3-4f53-aff5-83d477b104bb",
              "nginx": "f5sirt@f5.com", "apache": "security@apache.org", "openssl": "openssl-security@openssl.org",
              "git": "security-advisories@github.com", "docker": "security-advisories@github.com", "java": "secalert_us@oracle.com",
              "dotnet": "secure@microsoft.com", "vscode": "secure@microsoft.com", "npm": "security-advisories@github.com",
              "pip": "cna@python.org", "kubectl": "jordan@liggitt.net", "awscli": "ff89ba41-3aa1-4d27-914a-91399e9639e5"}
_published: dict[str, list[dict]] = {}


def recent_records(tool: str) -> list[dict]:
    """Lo publicado en los últimos 120 días (el máximo que admite una consulta de NVD)."""
    global _last_nvd
    # sin publicador conocido se busca por nombre; después se filtra por el producto exacto
    source = PUBLISHERS.get(tool)
    search = {"sourceIdentifier": source} if source else {"keywordSearch": TOOLS[tool][0]}
    source = source or tool
    if source not in _published:
        key, out, start = os.environ.get("NVD_API_KEY"), [], 0
        now = time.time()
        stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t))
        while True:
            time.sleep(max(0.0, (0.8 if key else 6.5) - (time.time() - _last_nvd)))
            query = urllib.parse.urlencode({**search, "pubStartDate": stamp(now - 119 * 86400), "pubEndDate": stamp(now), "startIndex": start})
            page = get_json(f"{NVD}?{query}&noRejected", headers={"apiKey": key} if key else None)
            _last_nvd = time.time()
            out += page.get("vulnerabilities", [])
            start += page.get("resultsPerPage", 0)
            if start >= page.get("totalResults", 0) or not page.get("resultsPerPage"):
                break
        _published[source] = out
    return _published[source]


def distro_records(source: str, full: str, ecosystem: str) -> list[dict]:
    out, token = [], None
    while True:
        body = {"package": {"name": source, "ecosystem": ecosystem}, "version": full, **({"page_token": token} if token else {})}
        page = get_json(OSV, data=json.dumps(body).encode())
        out += page.get("vulns", [])
        token = page.get("next_page_token")
        if not token:
            return out


def kev_ids() -> set[str]:
    return {v["cveID"] for v in get_json(KEV).get("vulnerabilities", [])}


# ---------- qué afecta ----------

CWE = {"CWE-787": "daña la memoria del programa", "CWE-125": "lee memoria que no debería", "CWE-416": "usa memoria ya liberada",
       "CWE-119": "desborda la memoria", "CWE-120": "desborda la memoria", "CWE-476": "puede hacer caer el programa",
       "CWE-78": "permite ejecutar órdenes del sistema", "CWE-77": "permite ejecutar órdenes", "CWE-94": "permite ejecutar código",
       "CWE-502": "permite ejecutar código con datos manipulados", "CWE-89": "permite manipular la base de datos (inyección SQL)",
       "CWE-79": "permite inyectar código en páginas web", "CWE-22": "permite leer o escribir archivos fuera de lo permitido",
       "CWE-400": "permite agotar recursos y tumbar el servicio", "CWE-770": "permite agotar recursos y tumbar el servicio",
       "CWE-835": "puede dejar el programa en un bucle sin fin", "CWE-287": "permite saltarse el inicio de sesión",
       "CWE-863": "permite hacer cosas sin permiso", "CWE-862": "permite hacer cosas sin permiso", "CWE-269": "permite ganar más permisos",
       "CWE-200": "expone información privada", "CWE-295": "no comprueba bien los certificados",
       "CWE-444": "permite colar peticiones falsas al servidor", "CWE-918": "permite usar el servidor para atacar otros",
       "CWE-20": "no valida bien lo que recibe", "CWE-190": "calcula mal un número y puede dañar la memoria"}
SEVERITY = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "negligible": "Baja"}
ORDER = {"Crítica": 0, "Alta": 1, "Media": 2, "Baja": 3, "Sin nivel": 4}


# Cuando la fuente no clasifica la falla, se lee su descripción en inglés. El orden importa: lo más grave primero.
KEYWORDS = [(r"remote code execution|arbitrary code|code execution", "permite ejecutar código"),
            (r"command injection|arbitrary command", "permite ejecutar órdenes del sistema"),
            (r"path traversal|arbitrary file|outside the intended|arbitrary data can be", "permite leer o escribir archivos fuera de lo permitido"),
            (r"overflow|out.of.bounds|read past|write past|over-read|use.after.free|memory corruption", "daña o lee memoria que no debería"),
            (r"denial.of.service|exhaust|crash|panic|infinite loop|loop indefinitely|\bhang\b|unlimited number", "permite tumbar o bloquear el servicio"),
            (r"bypass|without authentication|excluded from authentication|hostname verification", "permite saltarse un control de seguridad"),
            (r"inject", "permite colar datos u órdenes que el programa no espera"),
            (r"disclos|leak|expos|sensitive information", "expone información privada"),
            (r"privilege", "permite ganar más permisos")]


def explain(cwes: list[str], vector: str, detail: str = "") -> str:
    what = next((CWE[c] for c in cwes if c in CWE), None) or next(
        (text for pattern, text in KEYWORDS if re.search(pattern, detail, re.I)), "tiene una falla de seguridad (lee el original)")
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    how = {"N": "desde la red", "A": "desde la misma red local", "L": "teniendo acceso al equipo", "P": "con acceso físico"}.get(parts.get("AV", ""))
    if how and parts.get("PR") == "N" and parts.get("UI") in (None, "N"):
        how += ", sin contraseña ni ayuda del usuario"
    return f"Un atacante {how}: {what}." if how else f"{what[0].upper()}{what[1:]}."


def finding(cid: str, severity: str, score, cwes: list[str], vector: str, detail: str, fix: str) -> dict:
    cid = clean(cid)
    return {"id": cid, "severity": severity, "score": score, "what": explain(cwes, vector, detail), "detail": clean(detail)[:220], "fix": clean(fix), "kev": False,
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}" if cid.startswith("CVE-") else f"https://osv.dev/vulnerability/{urllib.parse.quote(cid)}"}


_OS_CPES = {"windows": ("microsoft:windows",), "mac": ("apple:macos", "apple:mac_os"), "linux": ("linux:", "canonical:", "debian:", "redhat:", "fedoraproject:")}


def _wrong_platform(config: dict, os_name: str) -> bool:
    """NVD marca fallas que solo ocurren sobre cierto sistema operativo."""
    if config.get("operator") != "AND":
        return False
    needed = [m["criteria"] for n in config.get("nodes", []) for m in n.get("cpeMatch", []) if not m.get("vulnerable") and m["criteria"].startswith("cpe:2.3:o:")]
    return bool(needed) and not any(c.split("cpe:2.3:o:")[1].startswith(_OS_CPES[os_name]) for c in needed)


def _matches(match: dict, cpes: list[str], version: str) -> bool:
    parts = match.get("criteria", "").split(":")
    if not match.get("vulnerable") or len(parts) < 6 or f"{parts[3]}:{parts[4]}" not in cpes:
        return False
    low, below, upto, above = (match.get(k) for k in ("versionStartIncluding", "versionEndExcluding", "versionEndIncluding", "versionStartExcluding"))
    if not (low or below or upto or above):
        return parts[5] == "*" or (parts[5] != "-" and vkey(parts[5]) == vkey(version))  # «-» = sin especificar
    v = vkey(version)
    return not ((low and v < vkey(low)) or (above and v <= vkey(above)) or (below and v >= vkey(below)) or (upto and v > vkey(upto)))


def _level(score) -> str:
    return "Sin nivel" if score is None else "Crítica" if score >= 9 else "Alta" if score >= 7 else "Media" if score >= 4 else "Baja"


def _from_record(cve: dict, fix: str) -> dict:
    metrics = cve.get("metrics", {})
    data = next((metrics[k][0]["cvssData"] for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2") if metrics.get(k)), {})
    f = finding(cve["id"], _level(data.get("baseScore")), data.get("baseScore"), [d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])],
                data.get("vectorString", ""), next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""), fix)
    f["kev"] = "cisaExploitAdd" in cve
    return f


def _same_vendor(tool: str, vendor: str) -> bool:
    """En el catálogo no hay publicador fijo: sin esto, cualquier producto llamado «cli» contaría como GitHub CLI."""
    if tool in PUBLISHERS:
        return True
    plain = lambda text: re.sub(r"[^a-z0-9]", "", text.lower())
    return plain(vendor) in {plain(x) for x in [TOOLS[tool][0], *(part for c in TOOLS[tool][3] for part in c.split(":"))]}


def from_recent(records: list[dict], tool: str, version: str) -> list[dict]:
    """Fallas aún sin analizar por NVD: se usa lo que declara quien las publicó."""
    v, out = vkey(version), []
    for item in records:
        cve = item.get("cve", {})
        if cve.get("configurations"):
            continue  # ya analizada: manda la consulta por versión
        fixes, hit = [], False
        for data in (d for a in cve.get("affected", []) for d in a.get("affectedData", [])):
            product = re.sub(r"^\.net \d+\.\d+ runtime$", ".net", str(data.get("product", "")).lower())
            if product not in NAMES[tool] or not _same_vendor(tool, str(data.get("vendor", ""))):
                continue
            for r in data.get("versions", []):
                since, below, upto = (str(r.get(k) or "").removesuffix(".*") for k in ("version", "lessThan", "lessThanOrEqual"))
                bounds = [b for b in (since, below, upto) if b not in ("", "*")]
                if r.get("status") != "affected" or not all(re.fullmatch(r"v?\d+(\.\d+){0,3}[a-z]*", b) for b in bounds):
                    continue
                if not (below or upto):
                    inside = bool(since) and v == vkey(since)
                else:
                    inside = v >= vkey(since or "0") and (below in ("", "*") or v < vkey(below)) and (upto in ("", "*") or v <= vkey(upto))
                if inside:
                    hit = True
                    if below not in ("", "*"):
                        fixes.append(below)
        if hit:
            out.append(_from_record(cve, max(fixes, key=vkey) if fixes else ""))
    return out


def from_nvd(records: list[dict], cpes: list[str], version: str, os_name: str) -> list[dict]:
    out: dict[str, dict] = {}
    for item in records:
        cve = item.get("cve", {})
        hits = [m for c in cve.get("configurations", []) if not _wrong_platform(c, os_name)
                for n in c.get("nodes", []) for m in n.get("cpeMatch", []) if _matches(m, cpes, version)]
        if not hits:
            continue
        fixes = [m["versionEndExcluding"] for m in hits if m.get("versionEndExcluding")]
        f = _from_record(cve, max(fixes, key=vkey) if fixes else "")
        out[f["id"]] = f
    return list(out.values())


def from_distro(vulns: list[dict], source: str, ecosystem: str) -> list[dict]:
    out: dict[str, dict] = {}
    for v in vulns:
        cid = next((c for c in (v.get("upstream") or []) + (v.get("aliases") or []) if c.startswith("CVE-")), v["id"])
        mine = [a for a in v.get("affected", []) if a.get("package", {}).get("name") == source and a["package"].get("ecosystem", "").startswith(ecosystem)]
        fixes = [e["fixed"] for a in mine for r in a.get("ranges", []) for e in r.get("events", []) if e.get("fixed")]
        severity = v.get("severity") or []
        level = next((s["score"] for s in severity if s.get("type") == "Ubuntu"), None) or next((a.get("ecosystem_specific", {}).get("urgency") for a in mine), None)
        vector = next((s["score"] for s in severity if str(s.get("type", "")).startswith("CVSS")), "")
        out[cid] = finding(cid, SEVERITY.get(str(level).lower(), "Sin nivel"), None, [], vector, v.get("summary") or v.get("details", ""), fixes[-1] if fixes else "")
    return list(out.values())


def from_local(db: str, tool: str, version: str) -> list[dict]:
    """Fallas recientes que el panel ya tiene (CVE.org, OSV, GitHub) y NVD quizá aún no ha analizado."""
    if not os.path.exists(db):
        return []
    names = NAMES[tool]
    try:
        conn = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
        rows = conn.execute("select eid,title,data from events where kind='vuln' and data like '%\"affected\"%'").fetchall()
        conn.close()
    except sqlite3.Error:
        return []
    v, out = vkey(version), []
    for eid, title, raw in rows:
        data = json.loads(raw)
        hits = [r for r in data.get("affected", []) if r.get("n") in names and not r.get("partial")
                and not re.search(r"debian|ubuntu|alpine|red hat|rocky|alma|suse|root|tuxcare|chainguard|wolfi|hardened|minimos", r.get("eco", ""), re.I)
                and not (r.get("from") and v < vkey(r["from"])) and not (r.get("lt") and v >= vkey(r["lt"])) and not (r.get("lte") and v > vkey(r["lte"]))]
        if not hits:
            continue
        fixes = [r["lt"] for r in hits if r.get("lt")]
        score = data.get("cvss")
        severity = "Sin nivel" if score is None else "Crítica" if score >= 9 else "Alta" if score >= 7 else "Media" if score >= 4 else "Baja"
        out.append(finding(eid, severity, score, [], "", title, max(fixes, key=vkey) if fixes else ""))
    return out


def worst_first(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (not f["kev"], ORDER[f["severity"]], -(f["score"] or 0)))


def same_branch(current: str, releases: list[str], tool: str) -> str:
    """La última de tu rama, si es más nueva que la tuya."""
    depth = 1 if tool in MAJOR_BRANCH else 2
    branch = [r for r in releases if vkey(r)[:depth] == vkey(current)[:depth] and vkey(r) > vkey(current)]
    return max(branch, key=vkey) if branch else ""


def recommend(current: str, findings: list[dict], releases: list[str], tool: str = "") -> str:
    """Versión a la que subir: la última de tu misma rama si cubre las correcciones; si no, la última."""
    if not findings or not releases:
        return ""
    fixes = [f["fix"] for f in findings if f["fix"]]
    need = max(fixes, key=vkey) if fixes else current
    cur = vkey(current)
    depth = 1 if tool in MAJOR_BRANCH else 2
    branch = [r for r in releases if vkey(r)[:depth] == cur[:depth]]
    if branch:
        best = max(branch, key=vkey)
        if vkey(best) >= vkey(need) and vkey(best) > cur:
            return best
    best = max(releases, key=vkey)
    return best if vkey(best) > cur else ""


# ---------- versiones y descargas oficiales ----------

def _listing(url: str, pattern: str) -> list[str]:
    return sorted(set(re.findall(pattern, get(url).decode(errors="replace"))), key=vkey)


def _github(repo: str) -> list[dict]:
    return [r for r in get_json(f"https://api.github.com/repos/{repo}/releases?per_page=60") if not r.get("prerelease") and not r.get("draft")]


def _python_releases() -> dict[str, str]:
    out = {}
    for r in get_json("https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false&version=3"):
        m = re.fullmatch(r"Python (\d+\.\d+\.\d+)", r["name"])
        if m:
            out[m[1]] = r["resource_uri"].rstrip("/").split("/")[-1]
    return out


def releases(tool: str, current: str, os_name: str) -> list[str]:
    """Versiones publicadas, preguntadas al sitio oficial de cada proyecto."""
    if tool not in catalog.BASE:
        return []  # del catálogo no hay lista: se recomienda la versión mínima que corrige
    if tool == "php":
        branches = [".".join(current.split(".")[:2]), "8"]
        return [d["version"] for d in (get_json(f"https://www.php.net/releases/?json&version={b}") for b in branches) if d.get("version")]
    if tool == "nodejs":
        return [r["version"][1:] for r in get_json("https://nodejs.org/dist/index.json") if "-" not in r["version"]]
    if tool == "python":
        return list(_python_releases())
    if tool == "nginx":
        return _listing("https://nginx.org/en/download.html", r'/download/nginx-(\d+\.\d+\.\d+)\.tar\.gz"')
    if tool == "apache":
        return _listing("https://downloads.apache.org/httpd/", r'href="httpd-(\d+\.\d+\.\d+)\.tar\.gz"')
    if tool == "openssl":
        return [r["tag_name"][8:] for r in _github("openssl/openssl") if re.fullmatch(r"openssl-\d+\.\d+\.\d+", r["tag_name"])]
    if tool == "git":
        if os_name == "windows":
            return [m[1] for r in _github("git-for-windows/git") if (m := re.match(r"v(\d+\.\d+\.\d+)\.windows", r["tag_name"]))]
        return _listing("https://mirrors.edge.kernel.org/pub/software/scm/git/", r'href="git-(\d+\.\d+\.\d+)\.tar\.xz"')
    if tool != "docker":
        return _extra_releases(tool, current)
    return [r["tag_name"][8:] for r in _github("moby/moby") if re.fullmatch(r"docker-v\d+\.\d+\.\d+", r["tag_name"])]


def _extra_releases(tool: str, current: str) -> list[str]:
    major = current.split(".")[0]
    if tool == "java":
        found = get_json(f"https://api.adoptium.net/v3/assets/latest/{major}/hotspot?image_type=jdk")
        return [found[0]["version"]["openjdk_version"].split("+")[0]] if found else []
    if tool == "dotnet":
        index = get_json("https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json")["releases-index"]
        return [r["latest-runtime"] for r in index if "-" not in r["latest-runtime"]]
    if tool == "npm":
        return [get_json("https://registry.npmjs.org/npm/latest")["version"]]
    if tool == "pip":
        return [get_json("https://pypi.org/pypi/pip/json")["info"]["version"]]
    if tool == "kubectl":
        names = ["stable.txt", f"stable-{'.'.join(current.split('.')[:2])}.txt"]
        return [get(f"https://dl.k8s.io/release/{n}").decode().strip().lstrip("v") for n in names]
    if tool == "awscli":
        return [t["name"] for t in get_json("https://api.github.com/repos/aws/aws-cli/tags?per_page=60") if re.fullmatch(r"\d+\.\d+\.\d+", t["name"])]
    return [v for v in get_json("https://update.code.visualstudio.com/api/releases/stable")[:60]]


def _sum_from(url: str, filename: str) -> str | None:
    for line in get(url).decode(errors="replace").splitlines():
        parts = line.split()
        if parts and re.fullmatch(r"[0-9a-f]{64}", parts[0]) and (len(parts) == 1 or parts[-1].lstrip("*") == filename):
            return parts[0]
    return None


def asset(tool: str, version: str, os_name: str, cpu: str) -> tuple[str, str | None] | None:
    """(enlace, sha256 publicada) del archivo oficial para este sistema, o None si solo hay página."""
    if tool == "php":
        if os_name == "windows":
            branch = get_json("https://windows.php.net/downloads/releases/releases.json").get(".".join(version.split(".")[:2]), {})
            build = next((v for k, v in branch.items() if k.startswith("nts") and k.endswith("x64")), None)
            return (f"https://windows.php.net/downloads/releases/{build['zip']['path']}", build["zip"].get("sha256")) if build and branch.get("version") == version else None
        src = next((s for s in get_json(f"https://www.php.net/releases/?json&version={version}").get("source", []) if s["filename"].endswith(".tar.xz")), None)
        return (f"https://www.php.net/distributions/{src['filename']}", src.get("sha256")) if src else None
    if tool == "nodejs":
        name = f"node-v{version}-" + {"windows": f"{cpu}.msi", "mac": "", "linux": f"linux-{cpu}.tar.xz"}[os_name]
        if os_name == "mac":
            name = f"node-v{version}.pkg"
        base = f"https://nodejs.org/dist/v{version}/"
        return base + name, _sum_from(base + "SHASUMS256.txt", name)
    if tool == "python":
        release = _python_releases().get(version)
        end = {"windows": "-arm64.exe" if cpu == "arm64" else "-amd64.exe", "mac": ".pkg", "linux": ".tar.xz"}[os_name]
        files = get_json(f"https://www.python.org/api/v2/downloads/release_file/?release={release}") if release else []
        f = next((f for f in files if f["url"].endswith(end)), None)
        return (f["url"], f.get("sha256_sum") or None) if f else None
    if tool == "nginx":  # nginx.org firma con PGP y no publica sha256
        return f"https://nginx.org/download/nginx-{version}." + ("zip" if os_name == "windows" else "tar.gz"), None
    if tool == "apache" and os_name != "windows":
        name = f"httpd-{version}.tar.gz"
        return f"https://downloads.apache.org/httpd/{name}", _sum_from(f"https://downloads.apache.org/httpd/{name}.sha256", name)
    if tool == "openssl" and os_name != "windows":
        name = f"openssl-{version}.tar.gz"
        base = f"https://github.com/openssl/openssl/releases/download/openssl-{version}/{name}"
        return base, _sum_from(base + ".sha256", name)
    if tool == "git":
        if os_name == "windows":
            end = "-arm64.exe" if cpu == "arm64" else "-64-bit.exe"
            for r in _github("git-for-windows/git"):
                if r["tag_name"].startswith(f"v{version}.windows"):
                    a = next((a for a in r["assets"] if a["name"].startswith("Git-") and a["name"].endswith(end)), None)
                    return (a["browser_download_url"], (a.get("digest") or "").removeprefix("sha256:") or None) if a else None
            return None
        base = "https://mirrors.edge.kernel.org/pub/software/scm/git/"
        name = f"git-{version}.tar.xz"
        return base + name, _sum_from(base + "sha256sums.asc", name)
    if tool == "docker" and os_name == "linux":
        return f"https://download.docker.com/linux/static/stable/{'aarch64' if cpu == 'arm64' else 'x86_64'}/docker-{version}.tgz", None
    return None


def _official(url: str, redirected: bool = False) -> bool:
    u = urllib.parse.urlparse(url)
    host = u.hostname or ""
    return u.scheme == "https" and (host in OFFICIAL_HOSTS or (redirected and host.endswith(".githubusercontent.com")))


def fetch_file(url: str, out) -> None:
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=60) as r:
        if not _official(r.geturl(), redirected=True):
            raise ValueError(f"La descarga redirige fuera de los sitios oficiales: {r.geturl()}")
        shutil.copyfileobj(r, out)


def download(url: str, sha256: str | None, folder: Path, fetch=fetch_file) -> Path:
    if not _official(url):
        raise ValueError(f"No es un sitio oficial: {url}")
    name = re.sub(r"[^\w.+-]", "_", urllib.parse.unquote(urllib.parse.urlparse(url).path.rsplit("/", 1)[-1])).lstrip(".")
    folder.mkdir(parents=True, exist_ok=True)
    part, final = folder / (name + ".part"), folder / name
    try:
        with open(part, "wb") as out:
            fetch(url, out)
        if sha256:
            digest = hashlib.sha256()
            with open(part, "rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    digest.update(block)
            if digest.hexdigest() != sha256.lower():
                raise ValueError("La suma SHA-256 no coincide con la oficial: se borró el archivo.")
        part.replace(final)
    finally:
        part.unlink(missing_ok=True)
    return final


# ---------- informes ----------

def prune(folder: Path, days: int) -> None:
    for report in folder.glob("informe-*.json"):
        if days <= 0 or report.stat().st_mtime < time.time() - days * 86400:
            report.unlink()
