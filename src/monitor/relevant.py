"""Lo más relevante: vulnerabilidades nuevas con su área y su estado.

Se calcula al consultar, así sirve también para lo que ya estaba guardado.
"""
from __future__ import annotations

from collections import Counter

from .models import Event
from .rules import has_word
from .store import Store

# El orden importa: gana la primera área que coincide.
AREAS = {
    "ia": ["ai", "llm", "openai", "anthropic", "claude", "chatgpt", "gemini", "deepseek", "copilot", "ollama",
           "llama", "llama.cpp", "vllm", "litellm", "langchain", "langflow", "flowise", "dify", "crewai", "autogpt",
           "pytorch", "tensorflow", "huggingface", "transformers", "mlflow", "gradio", "comfyui", "open-webui",
           "open webui", "mcp", "model context protocol"],
    "movil": ["chrome", "chromium", "firefox", "safari", "microsoft edge", "android", "ios", "ipados"],
    "sistemas": ["linux", "windows", "macos", "freebsd", "ubuntu", "debian", "red hat", "kernel"],
    "nube": ["aws", "azure", "google cloud", "kubernetes", "docker", "containerd", "terraform", "vmware"],
    "redes": ["cisco", "fortinet", "fortios", "palo alto", "juniper", "ivanti", "citrix", "sonicwall", "vpn",
              "router", "firewall", "openssl", "openssh"],
    "web": ["wordpress", "php", "nginx", "apache", "react", "next.js", "node.js", "drupal", "joomla", "django",
            "laravel", "spring"],
    "librerias": ["npm", "pypi", "pip", "maven", "go", "rubygems", "nuget", "crates.io", "composer", "packagist",
                  "python", "java", "log4j"],
}
SCAN = 3000  # shortcut: se revisan las últimas 3000 vulnerabilidades; más historia exigiría guardar el área.


def area_of(e: Event) -> str:
    text = " ".join([e.title, *map(str, e.tags), *map(str, e.data.get("products", []))])
    return next((area for area, words in AREAS.items() if any(has_word(text, w) for w in words)), "otros")


def state_of(e: Event) -> str:
    if e.data.get("patch_status") == "parche_disponible":
        return "parchada"
    return "actualizada" if e.data.get("updates", 0) > 0 else "igual"


def relevant(store: Store, area: str | None = None, state: str | None = None, limit: int = 60) -> dict:
    rows = []
    for e in store.list_events(kind="vuln", limit=SCAN):
        a = area_of(e)
        if e.alert or e.severity in ("high", "critical") or a == "ia":
            rows.append((a, state_of(e), e))
    # Cada contador respeta el otro filtro, así el número coincide con lo que se ve al pulsarlo.
    areas = Counter(a for a, s, _ in rows if not state or s == state)
    states = Counter(s for a, s, _ in rows if not area or a == area)
    picked = [{**e.to_dict(), "area": a, "state": s} for a, s, e in rows
              if (not area or a == area) and (not state or s == state)]
    return {"events": picked[:limit], "total": len(picked), "areas": areas, "states": states}
