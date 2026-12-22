from __future__ import annotations

from .collectors.advisories import AdvisoriesCollector
from .collectors.cve_org import CveOrgCollector
from .collectors.diplomacy import DiplomacyRssCollector
from .collectors.epss import EpssCollector
from .collectors.extra import (GdacsCollector, HibpCollector, RansomwareCollector, StatusFeedCollector,
                               UsgsCollector, WhoCollector)
from .collectors.kev import KevCollector
from .collectors.markets import MarketsCollector, StocksCollector
from .collectors.nvd import NvdCollector
from .collectors.osv import OsvCollector
from .collectors.press import GuardianCollector
from .collectors.security import (AbuseChCollector, AtlasCollector, AttackCollector, CertWatchCollector,
                                  DetectionCollector, NewsTopicCollector, MalPackagesCollector,
                                  RansomGroupsCollector, SecEdgarCollector, SecFeedCollector)
from .collectors.vendor_rss import VendorRssCollector
from .config import Config
from .store import Store


# Patrones sobre título y resumen de los feeds directos; cada (?=...) es una condición que debe cumplirse.
def _all(*groups: str) -> str:
    return "^" + "".join(rf"(?=.*\b(?:{g}))" for g in groups)


_AI = r"Anthropic|Claude|OpenAI|ChatGPT|DeepSeek|Gemini|Meta AI|Mistral|xAI|Qwen"
_ANY_AI = _AI + r"|AI\b|artificial intelligence|LLM|chatbot"
NEWS_TOPICS = [
    ("ai-releases", "ai", _all(_AI, r"launch|releas|unveil|announc|debut|introduc"), ["lanzamiento"]),
    ("ai-incidents", "ai", _all(_ANY_AI, r"outage|breach|leak|misuse|lawsuit|sued|sues"), ["incidente"]),
    ("ai-security", "ai", _all(_ANY_AI, r"jailbr|prompt injection|vulnerab|flaw|hack|exploit"), ["seguridad-ia"]),
    ("ai-regulation", "ai", _all(_ANY_AI, r"regulat|law\b|laws\b|ban\b|bans\b|fine[sd]?\b|court|AI Act"), ["ia-regulacion"]),
    ("supply-chain", "cyber", _all(r"supply[- ]chain|malicious (?:\w+ )?packages?|compromised (?:package|dependenc|librar)|backdoor|npm|PyPI"),
     ["cadena-suministro", "cadena-noticia"]),
    ("software-failures", "engineering", _all(r"outage|glitch|software (?:failure|bug|error)|meltdown|crash"),
     ["software"]),
    ("product-recalls", "engineering",
     r"^(?!.*\b(?:car|cars|vehicles?|trucks?|motorcycles?|scooters?|e-?bikes?|bikes?|bicycles?|ATVs?|off-road|golf carts?|tires?|boats?)\b)",
     ["retiro-producto"]),
    ("infra-failures", "engineering",
     _all(r"collaps|explosion|blast\b|blackout|power (?:cut|outage)|burst|sinkhole|structural (?:failure|defect)|failure"),
     ["infraestructura"]),
    ("infra-colombia", "engineering",
     r"^(?!.*\b(?:atentado|ataque|explosiv|dólar|precio|acciones|petróleo|bolsa|sistema de salud))"
     r".*\b(?:colaps|derrumb|se desplom|apag[oó]n|cortes? de (?:energía|luz|agua)|falla estructural|socav|"
     r"(?:rotura|ruptura) de (?:un )?tubo|explosión)", ["infraestructura", "infra-colombia"]),
    ("postmortems", "engineering", _all(r"outage|incident|post.?mortem|leak|failure|disrupt"), ["software"]),
    ("cyberwar", "cyberwar", _all(r"cyber ?attack|hack|state-sponsored|ransomware|espionage",
                                  r"Russia|China|Chinese|Iran|North Korea|Ukrain|Israel|Taiwan"), ["guerra-cibernetica"]),
    ("regulation", "regulation", _all(r"cyber|data|privacy|GDPR|NIS2|security",
                                      r"regulat|directive|legislation|rules?\b|fine[sd]?\b|law\b|sanction"), ["regulacion"]),
]


def build_collectors(store: Store, cfg: Config) -> list:
    return [
        CveOrgCollector(store, cfg), KevCollector(cfg), AdvisoriesCollector(store, cfg), OsvCollector(store, cfg),
        NvdCollector(store, cfg), EpssCollector(store, cfg), VendorRssCollector(cfg),
        MarketsCollector(store, cfg), StocksCollector(cfg),
        DiplomacyRssCollector(store, cfg),
        GuardianCollector(store, cfg),
        HibpCollector(store, cfg), RansomwareCollector(cfg), StatusFeedCollector(cfg),
        UsgsCollector(cfg), GdacsCollector(cfg), WhoCollector(cfg),
        AttackCollector(store, cfg), RansomGroupsCollector(store, cfg), AtlasCollector(store, cfg),
        AbuseChCollector(cfg), MalPackagesCollector(store, cfg), SecFeedCollector(cfg), SecEdgarCollector(cfg),
        DetectionCollector(store, cfg), CertWatchCollector(store, cfg),
        SecFeedCollector(cfg, cfg.ai_feeds, "ai-feeds"),
        *(NewsTopicCollector(name, kind, query, tags, cfg) for name, kind, query, tags in NEWS_TOPICS),
    ]
