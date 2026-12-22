"""Catálogo de herramientas de desarrollo y seguridad. Añadir una es añadir una línea.

Cada identificador de NVD se comprobó contra su diccionario. Sin identificador, la herramienta se detecta
pero se informa como «sin base para comprobarla»: nunca como segura.
"""
from __future__ import annotations

import re
from typing import NamedTuple

DEV, SEC, DATA = "Desarrollo", "Seguridad y redes", "Bases de datos"
CATEGORIES = (DEV, SEC, DATA)


class Tool(NamedTuple):
    id: str
    name: str
    category: str
    command: str  # "" = programa con ventanas: se busca en winget o brew
    pattern: str
    cpe: str
    winget: str  # prefijo del identificador en winget
    brew: str
    page: str


V = r"(\d+\.\d+(?:\.\d+)?)"

TOOLS = [
    Tool("go", "Go", DEV, "go version", r"go version go" + V, "golang:go", "GoLang.Go", "go", "https://go.dev/dl/"),
    Tool("rust", "Rust", DEV, "rustc --version", "rustc " + V, "rust-lang:rust", "", "rust", "https://www.rust-lang.org/tools/install"),
    Tool("ruby", "Ruby", DEV, "ruby --version", "ruby " + V, "ruby-lang:ruby", "RubyInstallerTeam.Ruby", "ruby", "https://www.ruby-lang.org/es/downloads/"),
    Tool("perl", "Perl", DEV, "perl --version", r"\(v(\d+\.\d+\.\d+)\)", "perl:perl", "StrawberryPerl.StrawberryPerl", "perl", "https://www.perl.org/get.html"),
    Tool("gradle", "Gradle", DEV, "gradle --version", "Gradle " + V, "gradle:gradle", "Gradle.Gradle", "gradle", "https://gradle.org/releases/"),
    Tool("maven", "Maven", DEV, "mvn --version", "Apache Maven " + V, "apache:maven", "Apache.Maven", "maven", "https://maven.apache.org/download.cgi"),
    Tool("composer", "Composer", DEV, "composer --version", "Composer version " + V, "getcomposer:composer", "Composer.Composer", "composer", "https://getcomposer.org/download/"),
    Tool("yarn", "Yarn", DEV, "yarn --version", r"^(\d+\.\d+\.\d+)$", "yarnpkg:yarn", "Yarn.Yarn", "yarn", "https://yarnpkg.com/getting-started/install"),
    Tool("pnpm", "pnpm", DEV, "pnpm --version", r"^(\d+\.\d+\.\d+)$", "pnpm:pnpm", "pnpm.pnpm", "pnpm", "https://pnpm.io/installation"),
    Tool("deno", "Deno", DEV, "deno --version", "deno " + V, "deno:deno", "DenoLand.Deno", "deno", "https://deno.com/"),
    Tool("terraform", "Terraform", DEV, "terraform version", "Terraform v" + V, "hashicorp:terraform", "Hashicorp.Terraform", "terraform", "https://developer.hashicorp.com/terraform/install"),
    Tool("helm", "Helm", DEV, "helm version --short", "v" + V, "helm:helm", "Helm.Helm", "helm", "https://helm.sh/docs/intro/install/"),
    Tool("ghcli", "GitHub CLI", DEV, "gh --version", "gh version " + V, "github:cli", "GitHub.cli", "gh", "https://cli.github.com/"),
    Tool("postman", "Postman", DEV, "", "", "postman:postman", "Postman.Postman", "", "https://www.postman.com/downloads/"),
    Tool("intellij", "IntelliJ IDEA", DEV, "", "", "jetbrains:intellij_idea", "JetBrains.IntelliJIDEA", "", "https://www.jetbrains.com/idea/download/"),
    Tool("pycharm", "PyCharm", DEV, "", "", "jetbrains:pycharm", "JetBrains.PyCharm", "", "https://www.jetbrains.com/pycharm/download/"),
    Tool("androidstudio", "Android Studio", DEV, "", "", "", "Google.AndroidStudio", "", "https://developer.android.com/studio"),
    Tool("vim", "Vim", DEV, "vim --version", "", "vim:vim", "vim.vim", "vim", "https://www.vim.org/download.php"),
    Tool("neovim", "Neovim", DEV, "nvim --version", "NVIM v" + V, "neovim:neovim", "Neovim.Neovim", "neovim", "https://neovim.io/"),
    Tool("notepadpp", "Notepad++", DEV, "", "", r"notepad-plus-plus:notepad\+\+", "Notepad++.Notepad++", "", "https://notepad-plus-plus.org/downloads/"),
    Tool("curl", "curl", SEC, "curl --version", r"^curl (\d+\.\d+\.\d+)", "haxx:curl", "cURL.cURL", "curl", "https://curl.se/download.html"),
    Tool("wget", "Wget", SEC, "wget --version", "GNU Wget " + V, "gnu:wget", "", "wget", "https://www.gnu.org/software/wget/"),
    Tool("openssh", "OpenSSH", SEC, "ssh -V", r"OpenSSH_(?:for_Windows_)?(\d+\.\d+)", "openbsd:openssh", "", "openssh", "https://www.openssh.com/"),
    Tool("putty", "PuTTY", SEC, "", "", "putty:putty", "PuTTY.PuTTY", "putty", "https://www.chiark.greenend.org.uk/~sgtatham/putty/latest.html"),
    Tool("winscp", "WinSCP", SEC, "", "", "winscp:winscp", "WinSCP.WinSCP", "", "https://winscp.net/eng/download.php"),
    Tool("filezilla", "FileZilla", SEC, "", "", "filezilla-project:filezilla_client", "TimKosse.FileZilla.Client", "", "https://filezilla-project.org/"),
    Tool("nmap", "Nmap", SEC, "nmap --version", "Nmap version " + V, "nmap:nmap", "Insecure.Nmap", "nmap", "https://nmap.org/download"),
    Tool("wireshark", "Wireshark", SEC, "tshark --version", r"TShark \(Wireshark\) " + V, "wireshark:wireshark", "WiresharkFoundation.Wireshark", "wireshark", "https://www.wireshark.org/download.html"),
    Tool("metasploit", "Metasploit", SEC, "msfconsole --version", "Framework Version: " + V, "rapid7:metasploit", "", "metasploit", "https://www.metasploit.com/download"),
    Tool("burp", "Burp Suite", SEC, "", "", "portswigger:burp_suite", "PortSwigger.BurpSuite", "", "https://portswigger.net/burp/releases"),
    Tool("zap", "OWASP ZAP", SEC, "", "", "", "ZAP.ZAP", "", "https://www.zaproxy.org/download/"),
    Tool("sqlmap", "sqlmap", SEC, "sqlmap --version", r"^(\d+\.\d+(?:\.\d+)?)", "", "", "sqlmap", "https://sqlmap.org/"),
    Tool("hashcat", "hashcat", SEC, "hashcat --version", r"^v?(\d+\.\d+\.\d+)", "hashcat:hashcat", "", "hashcat", "https://hashcat.net/hashcat/"),
    Tool("openvpn", "OpenVPN", SEC, "openvpn --version", "^OpenVPN " + V, "openvpn:openvpn", "OpenVPNTechnologies.OpenVPN", "openvpn", "https://openvpn.net/community-downloads/"),
    Tool("wireguard", "WireGuard", SEC, "wg --version", "wireguard-tools v" + V, "wireguard:wireguard", "WireGuard.WireGuard", "wireguard-tools", "https://www.wireguard.com/install/"),
    Tool("keepass", "KeePass", SEC, "", "", "keepass:keepass", "DominikReichl.KeePass", "", "https://keepass.info/download.html"),
    Tool("keepassxc", "KeePassXC", SEC, "keepassxc-cli --version", r"^(\d+\.\d+\.\d+)", "keepassxc:keepassxc", "KeePassXCTeam.KeePassXC", "keepassxc", "https://keepassxc.org/download/"),
    Tool("gnupg", "GnuPG", SEC, "gpg --version", r"gpg \(GnuPG[^)]*\) " + V, "gnupg:gnupg", "", "gnupg", "https://gnupg.org/download/"),
    Tool("veracrypt", "VeraCrypt", SEC, "", "", "idrix:veracrypt", "IDRIX.VeraCrypt", "", "https://veracrypt.fr/en/Downloads.html"),
    Tool("trivy", "Trivy", SEC, "trivy --version", "Version: " + V, "aquasec:trivy", "AquaSecurity.Trivy", "trivy", "https://trivy.dev/"),
    Tool("ghidra", "Ghidra", SEC, "", "", "nsa:ghidra", "", "ghidra", "https://github.com/NationalSecurityAgency/ghidra/releases"),
    Tool("suricata", "Suricata", SEC, "suricata -V", "version " + V, "oisf:suricata", "", "suricata", "https://suricata.io/download/"),
    Tool("virtualbox", "VirtualBox", SEC, "VBoxManage --version", r"^(\d+\.\d+\.\d+)", "oracle:vm_virtualbox", "Oracle.VirtualBox", "virtualbox", "https://www.virtualbox.org/wiki/Downloads"),
    Tool("postgresql", "PostgreSQL", DATA, "psql --version", r"\(PostgreSQL\) " + V, "postgresql:postgresql", "PostgreSQL.PostgreSQL", "postgresql", "https://www.postgresql.org/download/"),
    Tool("mysql", "MySQL", DATA, "mysql --version", r"Ver (\d+\.\d+\.\d+)(?!.*MariaDB)", "oracle:mysql", "Oracle.MySQL", "mysql", "https://dev.mysql.com/downloads/"),
    Tool("mariadb", "MariaDB", DATA, "mariadb --version", r"(\d+\.\d+\.\d+)-MariaDB", "mariadb:mariadb", "MariaDB.Server", "mariadb", "https://mariadb.org/download/"),
    Tool("redis", "Redis", DATA, "redis-server --version", "v=" + V, "redis:redis", "Redis.Redis", "redis", "https://redis.io/downloads/"),
    Tool("mongodb", "MongoDB", DATA, "mongod --version", "db version v" + V, "mongodb:mongodb", "MongoDB.Server", "", "https://www.mongodb.com/try/download/community"),
    Tool("sqlite", "SQLite", DATA, "sqlite3 --version", r"^(\d+\.\d+\.\d+)", "sqlite:sqlite", "SQLite.SQLite", "sqlite", "https://sqlite.org/download.html"),
    Tool("dbeaver", "DBeaver", DATA, "", "", "dbeaver:dbeaver", "DBeaver.DBeaver", "", "https://dbeaver.io/download/"),
]

# categoría de las herramientas que ya conocía el detector
BASE = {t: DEV for t in ("php", "python", "nodejs", "java", "dotnet", "npm", "pip", "git", "docker", "kubectl", "awscli", "vscode")}
BASE.update({"nginx": SEC, "apache": SEC, "openssl": SEC})


def vim_version(output: str) -> list[str]:
    """Vim se corrige por parches: «9.1» a secas daría por vulnerable lo ya corregido."""
    base = re.search(r"Vi IMproved (\d+\.\d+)", output)
    patches = re.search(r"Included patches: (?:.*[-,]\s*)?(\d+)", output)
    return [f"{base[1]}.{patches[1]}"] if base and patches else []


def from_winget(listing: str) -> list[dict]:
    """Versiones de `winget list`, emparejando por identificador exacto y nunca por nombre."""
    out = []
    for t in TOOLS:
        if t.winget:
            m = re.search(rf"(?<=\s)({re.escape(t.winget)}(?:\.[\w+-]+)*)\s+v?(\d+(?:\.\d+)+)", listing)
            if m:
                out.append({"tool": t.id, "version": m[2], "path": "", "winget": m[1]})
    return sorted(out, key=lambda f: f["tool"])


def from_brew(listing: str) -> list[dict]:
    installed = {p[0]: p[-1] for p in (line.split() for line in listing.splitlines()) if len(p) > 1}
    out = [{"tool": t.id, "version": installed[t.brew].split("_")[0], "path": "", "brew": t.brew} for t in TOOLS if t.brew in installed]
    return sorted(out, key=lambda f: f["tool"])
