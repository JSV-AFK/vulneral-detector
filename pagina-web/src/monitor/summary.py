"""Resumen del día: lo más grave publicado en las últimas 24 horas, sin que un solo tema lo llene."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from .models import Event, sev_rank, to_iso
from .store import Store

KINDS = ("vuln", "cyber", "cyberwar", "infra", "engineering", "ai", "diplomacy", "disaster", "health", "market")
PER_KIND = 2


def summary(store: Store, top: int = 5) -> list[Event]:
    since = to_iso(datetime.now(timezone.utc) - timedelta(hours=24))
    pool = [e for kind in KINDS for e in store.list_events(kind=kind, limit=1000)
            if (e.published_at or e.detected_at) >= since and sev_rank(e.severity) >= sev_rank("high")]
    pool.sort(key=lambda e: (e.score, sev_rank(e.severity), e.published_at), reverse=True)
    used, seen, out = Counter(), set(), []
    for e in pool:
        title = e.title.strip().lower()
        ransom = e.source == "ransomware.live"  # son reclamos sin confirmar: basta uno
        if used[e.kind] >= PER_KIND or title in seen or (ransom and used["ransom"]):
            continue
        used[e.kind] += 1
        used["ransom"] += ransom
        seen.add(title)
        out.append(e)
        if len(out) == top:
            break
    return out
