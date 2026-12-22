from __future__ import annotations

import copy
import re
from functools import lru_cache

from .config import Config
from .models import Event, max_sev, sev_rank

OTHER_KINDS = ("cyber", "infra", "disaster", "health")
URGENT_RE = re.compile(r"actively exploited|exploited in the wild|zero[- ]?day|emergency directive|out[- ]of[- ]band"
                       r"|ransomware|critical vulnerabilit|supply[- ]chain|wiper|apt\d+|state[- ]sponsored", re.I)
ZERODAY_RE = re.compile(r"zero[- ]?day|0[- ]day|día cero|dia cero|exploited (in the wild )?(before|prior to) "
                        r"(a )?(patch|fix)", re.I)


AI_BAD_RE = re.compile(r"outage|breach|leak|vulnerab|jailbr|exploit|hack|malware|prompt injection|zero[- ]?day"
                       r"|stolen|exposed", re.I)
BIG_OUTAGE_RE = re.compile(r"(major|global|massive|worldwide|nationwide) (\w+ )?(outage|failure|disruption)", re.I)

# Deporte, espectáculo, animales y boletines: usan palabras de crisis ("invade", "bloqueo") sin serlo.
NOISE_RE = re.compile(r"\b(?:football|soccer|cricket|rugby|tennis|olympics?|world cup|fifa|uefa|fútbol|futbol|goleada|"
                      r"pitch invasion|invades? pitch|swarm of bees|box office|netflix|movie|celebrity|most[- ]read)\b", re.I)
# Estudios y guías sobre fallos: nombran la caída, pero no ocurrió ninguna.
STUDY_RE = re.compile(r"\b(?:diagnos\w*|predict\w*|prevent\w*|benchmark\w*|how to|guide to)\b", re.I)


def is_noise(title: str) -> bool:
    return bool(NOISE_RE.search(title))


@lru_cache(maxsize=2048)
def _word_re(word: str) -> re.Pattern:
    return re.compile(r"(?<![a-z0-9])" + re.escape(word.lower()) + r"(?![a-z0-9])")


def has_word(text: str, word: str) -> bool:
    return bool(_word_re(word).search(text.lower()))


def detect_countries(text: str, cfg: Config) -> list[str]:
    found = []
    low = text.lower()
    for key, aliases in cfg.watch_countries.items():
        if any(has_word(low, a) for a in aliases):
            found.append(key)
    return found


def _cvss_severity(cvss, cfg: Config) -> str | None:
    if cvss is None:
        return None
    if cvss >= cfg.critical_cvss:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low" if cvss > 0 else "info"


def _union(a: list, b: list) -> list:
    out = list(a)
    for x in b:
        if x not in out:
            out.append(x)
    return out


def apply(e: Event, cfg: Config) -> Event:
    """Fija severidad, alerta y puntaje. No muta el original. Es idempotente y monótona."""
    ev = copy.deepcopy(e)
    w = cfg.score_weights
    if ev.kind == "vuln":
        _apply_vuln(ev, cfg, w)
    elif ev.kind == "diplomacy":
        _apply_diplomacy(ev, cfg, w)
    elif ev.kind == "market":
        _apply_market(ev, cfg, w)
    else:
        _apply_other(ev, cfg, w)
    ev.score = max(0, min(100, int(ev.score)))
    return ev


def _apply_vuln(ev: Event, cfg: Config, w: dict) -> None:
    data = ev.data
    cvss = data.get("cvss")
    derived = _cvss_severity(cvss, cfg)
    if cvss is None and sev_rank(ev.severity) == 0 and "sin-puntaje" not in ev.tags:
        ev.tags = _union(ev.tags, ["sin-puntaje"])
    if cvss is not None and "sin-puntaje" in ev.tags:
        ev.tags = [t for t in ev.tags if t != "sin-puntaje"]
    if "kev" in ev.tags:
        data["exploited"] = True
    ev.severity = max_sev(ev.severity, derived or "info")
    if data.get("exploited"):
        ev.severity = max_sev(ev.severity, "high")
    summary = str(data.get("summary", ""))
    if ZERODAY_RE.search(ev.title + " " + summary) or (data.get("exploited") and data.get("patch_status") == "sin_parche"):
        ev.tags = _union(ev.tags, ["zero-day"])
    if data.get("patch_status") == "parche_disponible" and (data.get("exploited") or ev.severity == "critical"):
        ev.tags = _union(ev.tags, ["parche-urgente"])
    haystack = " ".join([ev.title, " ".join(map(str, ev.tags)), " ".join(map(str, data.get("products", [])))])
    watched = any(has_word(haystack, word) for word in cfg.watchlist)
    derived_alert = (ev.severity == "critical" or bool(data.get("exploited")) or "kev" in ev.tags
                     or (watched and (ev.severity in ("high", "critical") or "sin-puntaje" in ev.tags)))
    ev.alert = ev.alert or derived_alert
    score = 0
    if data.get("exploited"):
        score += w["exploited"]
    if data.get("ransomware"):
        score += w["ransomware"]
    if ev.severity == "critical":
        score += w["critical"]
    if watched:
        score += w["watch"]
    if (data.get("epss") or 0) >= 0.5:
        score += w["epss"]
    ev.score = score


def _apply_diplomacy(ev: Event, cfg: Config, w: dict) -> None:
    text = ev.title + " " + str(ev.data.get("summary", ""))
    countries = _union(ev.data.get("country", []), detect_countries(text, cfg))
    ev.data["country"] = countries
    ev.tags = _union(ev.tags, [f"pais:{c}" for c in countries])
    high = any(has_word(text, k) for k in cfg.diplomacy_high_keywords)
    sanctions = "sanciones" in ev.tags
    if high:
        ev.severity = max_sev(ev.severity, "high")
    elif sev_rank(ev.severity) == 0:
        ev.severity = "info"
    ev.alert = ev.alert or high or (sanctions and bool(countries))
    if sanctions and countries:
        ev.severity = max_sev(ev.severity, "high")
    score = 0
    if high:
        score += w["dip_high"]
    if countries:
        score += w["dip_country"]
    if "corroborado" in ev.tags:
        score += w["dip_corroborated"]
    if sanctions:
        score += w["dip_sanctions"]
    ev.score = score


def _apply_market(ev: Event, cfg: Config, w: dict) -> None:
    drop = abs(float(ev.data.get("drop_pct", 0) or 0))
    thr = float(ev.data.get("threshold_pct", 0) or 0)
    ev.alert = True
    ev.score = w["market_double"] if thr and drop >= 2 * thr else w["market"]


def _apply_other(ev: Event, cfg: Config, w: dict) -> None:
    countries = _union(ev.data.get("country", []), detect_countries(ev.title, cfg))
    if countries:
        ev.data["country"] = countries
        ev.tags = _union(ev.tags, [f"pais:{c}" for c in countries])
    if ev.kind in ("advisory", "cyberwar", "regulation", "research") and URGENT_RE.search(ev.title):
        ev.severity = max_sev(ev.severity, "high" if ev.kind in ("advisory", "cyberwar") else "medium")
    if "paquete-malicioso" in ev.tags:
        ev.tags = _union(ev.tags, ["cadena-suministro"])
    # En IA e ingeniería solo los problemas alertan; lanzamientos e investigación quedan informativos.
    if (ev.kind == "ai" and {"incidente", "seguridad-ia"} & set(ev.tags) and AI_BAD_RE.search(ev.title) and not STUDY_RE.search(ev.title)) \
            or (ev.kind == "engineering" and BIG_OUTAGE_RE.search(ev.title) and not STUDY_RE.search(ev.title)):
        ev.severity = max_sev(ev.severity, "high")
    ev.alert = ev.alert or (sev_rank(ev.severity) >= sev_rank("high") and ev.kind not in ("ioc", "detection", "research"))
    base = w.get(f"sev_{ev.severity}", w["sev_info"])
    ev.score = base + (w["country"] if countries else 0)
