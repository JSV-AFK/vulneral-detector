"""Utilidades para leer RSS y Atom con feedparser."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import feedparser
import httpx

from ..models import norm_ts, to_iso
from .base import get_text


async def read_feed(client: httpx.AsyncClient, url: str) -> list[dict]:
    parsed = feedparser.parse(await get_text(client, url, timeout=30))
    if parsed.bozo and not parsed.entries:
        raise ValueError(f"feed ilegible: {url}")
    out = []
    for e in parsed.entries:
        published = norm_ts(e.get("published_parsed") or e.get("updated_parsed")
                            or e.get("published") or e.get("updated"))
        out.append({"id": e.get("id") or e.get("guid") or e.get("link", ""), "title": (e.get("title") or "").strip(),
                    "summary": " ".join((e.get("summary") or "").split())[:500], "link": e.get("link", ""),
                    "published": published, "raw": e})
    return out


def newer_than(published: str, days: float = 0, hours: float = 0) -> bool:
    if not published:
        return True
    cutoff = to_iso(datetime.now(timezone.utc) - timedelta(days=days, hours=hours))
    return published >= cutoff
