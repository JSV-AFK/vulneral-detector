"""Mi tecnología: lo guardado que nombra alguna de las tecnologías que eligió el visitante.

No guarda nada de nadie: las palabras llegan en cada consulta y la selección vive en su navegador.
"""
from __future__ import annotations

from .models import Event
from .names import TERM_IDS, own_of
from .rules import has_word
from .store import Store

NEWS_KINDS = ("cyber", "advisory", "research", "infra", "engineering", "ai", "cyberwar", "regulation")
SCAN = 3000  # shortcut: últimas 3000 por tipo; más historia exigiría un índice de texto.


def types_of(e: Event) -> list[str]:
    if e.kind != "vuln":
        return ["noticia"]
    out = ["vuln"]
    if e.data.get("patch_status") == "parche_disponible":
        out.append("parche")
    if e.data.get("updates", 0) > 0:
        out.append("actualizacion")
    return out


def _text(e: Event) -> str:
    extra = [*e.tags, *e.data.get("products", []), *e.data.get("ecosystems", [])]
    # "github.com/autor/paquete" es dónde vive el código, no una falla de GitHub.
    return " ".join([e.title, *map(str, extra)]).replace("github.com/", " ").replace("Github.com/", " ")


def mytech(store: Store, terms: list[str], types: set[str], limit: int = 20, since: str = "", scope: str = "") -> dict:
    words = [t.strip().lower()[:40] for t in terms if t.strip()][:60]
    if not words:
        return {"events": [], "total": 0, "counts": {"direct": 0, "related": 0}}
    ids = {TERM_IDS.get(w, w) for w in words}
    picked = []
    for kind in ("vuln", *NEWS_KINDS):
        for e in store.list_events(kind=kind, limit=SCAN):
            mine = types_of(e)
            if (e.updated_at or e.detected_at) > since and types.intersection(mine) and any(has_word(_text(e), w) for w in words):
                own = own_of(e)
                if kind == "vuln":  # propia: el producto es la tecnología; una escrita a mano, por su nombre exacto
                    direct = bool(ids.intersection(own)) or any(str(p).lower() in words for p in e.data.get("products", []))
                else:
                    direct = any(has_word(e.title, w) for w in words)
                picked.append((e.published_at or e.detected_at, e, mine, own, direct))
    counts = {"direct": sum(x[4] for x in picked), "related": sum(not x[4] for x in picked)}
    if scope:
        picked = [x for x in picked if x[4] == (scope == "direct")]
    picked.sort(key=lambda x: x[0], reverse=True)
    return {"events": [{**e.to_dict(), "types": mine, "own_of": own} for _, e, mine, own, _ in picked[:limit]], "total": len(picked), "counts": counts}
