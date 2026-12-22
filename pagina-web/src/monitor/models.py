from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

SEVERITIES = ["info", "low", "medium", "high", "critical"]
KINDS = ["vuln", "diplomacy", "market", "cyber", "infra", "disaster", "health",
         "ioc", "advisory", "detection", "research", "regulation", "cyberwar", "cert", "ai", "engineering"]


def sev_rank(s: str | None) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def max_sev(a: str | None, b: str | None) -> str:
    return a if sev_rank(a) >= sev_rank(b) else (b or "info")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def norm_ts(value: Any) -> str:
    """Convierte varios formatos de fecha a ISO 8601 UTC. Devuelve '' si no puede."""
    if value is None or value == "":
        return ""
    try:
        if isinstance(value, (int, float)):
            seconds = value / 1000 if value > 1e11 else value
            return to_iso(datetime.fromtimestamp(seconds, timezone.utc))
        if isinstance(value, time.struct_time):
            return to_iso(datetime(*value[:6], tzinfo=timezone.utc))
        if isinstance(value, datetime):
            return to_iso(value)
        s = str(value).strip()
        if len(s) == 16 and s[8] == "T" and s.endswith("Z") and s[:8].isdigit():  # 20261221T181500Z
            return to_iso(datetime.strptime(s, "%Y%m%dT%H%M%SZ"))
        if len(s) == 8 and s.isdigit():
            return to_iso(datetime.strptime(s, "%Y%m%d"))
        try:
            return to_iso(datetime.fromisoformat(s.replace("Z", "+00:00")))
        except ValueError:
            try:
                return to_iso(parsedate_to_datetime(s))
            except (ValueError, TypeError):
                return to_iso(datetime.strptime(s, "%B %d, %Y"))  # CPSC
    except Exception:
        return ""


def stable_id(prefix: str, text: str) -> str:
    return f"{prefix}:{hashlib.sha1(text.encode('utf-8')).hexdigest()[:16]}"


@dataclass
class Event:
    id: str
    kind: str
    title: str
    source: str
    severity: str = "info"
    published_at: str = ""
    detected_at: str = ""
    url: str = ""
    tags: list = field(default_factory=list)
    data: dict = field(default_factory=dict)
    alert: bool = False
    score: int = 0
    rowid: int = 0
    seq: int = 0
    updated_at: str = ""

    def __post_init__(self) -> None:
        # Los enlaces vienen de fuentes externas y acaban en un href: solo web.
        if not str(self.url or "").lower().startswith(("http://", "https://")):
            self.url = ""

    def to_dict(self) -> dict:
        return asdict(self)
