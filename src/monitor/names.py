"""¿La falla es del producto en sí, o solo lo menciona (un plugin, una librería que lo usa)?"""
from __future__ import annotations

import re

OWN = {
    "git": {"git"}, "github": {"github", "enterprise server", "github enterprise server"},
    "gitlab": {"gitlab", "gitlab ce", "gitlab ee", "gitlab community edition", "gitlab enterprise edition"},
    "jenkins": {"jenkins", "org.jenkins-ci.main:jenkins-core"}, "npm": {"npm"}, "pypi": {"pypi", "pip"},
    "docker": {"docker", "docker engine", "docker desktop", "docker.io", "github.com/docker/docker", "github.com/moby/moby", "github.com/moby/moby/v2"},
    "kubernetes": {"kubernetes", "k8s.io/kubernetes", "github.com/kubernetes/kubernetes"},
    "aws": {"aws", "amazon", "amazon web services"}, "azure": {"azure"}, "gcp": {"google cloud"}, "cloudflare": {"cloudflare"},
    "vmware": {"vmware"}, "terraform": {"terraform", "github.com/hashicorp/terraform"},
    "python": {"python", "cpython"}, "nodejs": {"node", "node.js", "nodejs"}, "java": {"openjdk", "jdk", "java se", "oracle java se"},
    "php": {"php"}, "react": {"react", "react-dom"}, "django": {"django"}, "dotnet": {".net", "asp.net core"},
    "nginx": {"nginx", "nginx open source", "nginx plus"}, "apache": {"http server", "apache http server", "apache2", "httpd"},
    "wordpress": {"wordpress"}, "postgresql": {"postgresql"}, "mysql": {"mysql", "mysql server"}, "redis": {"redis"},
    "mongodb": {"mongodb", "mongodb server"}, "linux": {"linux", "linux kernel"}, "windows": {"windows"}, "macos": {"macos"},
    "android": {"android"}, "ios": {"ios", "ipados", "ios and ipados"}, "chrome": {"chrome", "google chrome", "chromium"},
    "firefox": {"firefox", "mozilla firefox", "firefox esr"}, "openssl": {"openssl"}, "cisco": {"cisco"}, "fortinet": {"fortinet", "fortios"},
}
PREFIXES = {"azure": ("azure ", "microsoft azure"), "gcp": ("google cloud ",), "vmware": ("vmware ",), "windows": ("windows ",),
            "react": ("react-server-dom-",), "dotnet": (".net ", "asp.net core ")}
# Los términos que manda el navegador que no son el id de la tecnología.
TERM_IDS = {"k8s": "kubernetes", "amazon web services": "aws", "google cloud": "gcp", "node.js": "nodejs", ".net": "dotnet",
            "pip": "pypi", "postgres": "postgresql", "fortios": "fortinet"}
_DISTRO_SUFFIX = re.compile(r"(?<=[a-z])-?\d+(\.\d+)*$")


def own_of(e) -> list[str]:
    """Tecnologías de las que este evento es una falla propia (según sus productos)."""
    if e.kind != "vuln":
        return []
    products = {str(p).strip().lower() for p in e.data.get("products", [])}
    products |= {_DISTRO_SUFFIX.sub("", p) for p in products}
    out = [t for t, names in OWN.items() if products & names or any(p.startswith(PREFIXES.get(t, ())) for p in products)]
    if "apache" in products and products <= {"apache", "apache software foundation"} and "apache" not in out:
        out.append("apache")
    if "cisco" in products and "ios" in out:  # el IOS de Cisco no es el de Apple
        out.remove("ios")
    return out
