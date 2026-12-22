from __future__ import annotations

import asyncio
import contextlib
import json
import os
import pathlib
import time
from typing import AsyncIterator

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .bus import Bus
from .collectors.markets import ranking
from .config import Config
from .models import KINDS, Event, now_iso
from .mytech import mytech
from .names import own_of
from .relevant import relevant
from .summary import summary
from .store import Store


CACHE_SECONDS = 15  # los visitantes comparten cada consulta durante este tiempo
CACHE_ENTRIES = 200  # los parámetros los elige quien visita: sin tope la memoria crecería sin fin


def _sse(seq: int, status: str, e: Event) -> str:
    payload = json.dumps({"status": status, "event": {**e.to_dict(), "own_of": own_of(e)}}, ensure_ascii=False)
    return f"id: {seq}\nevent: event\ndata: {payload}\n\n"


async def event_stream(store: Store, bus: Bus, last_id: int | None, heartbeat: float = 20.0) -> AsyncIterator[str]:
    """Flujo SSE. Con `last_id` reenvía lo que cambió mientras el cliente estuvo desconectado."""
    q = bus.subscribe()
    try:
        sent = -1
        yield "retry: 3000\n\n"
        if last_id is not None:
            for seq, e in store.since(last_id):
                sent = max(sent, seq)
                yield _sse(seq, "replay", e)
        while True:
            try:
                seq, e, status = await asyncio.wait_for(q.get(), timeout=heartbeat)
            except asyncio.TimeoutError:
                yield ": ping\n\n"
                continue
            if seq <= sent:
                continue
            sent = max(sent, seq)
            yield _sse(seq, status, e)
    finally:
        bus.unsubscribe(q)


def create_app(store: Store, bus: Bus, health: dict, cfg: Config, scheduler=None, token: str | None = None,
               web_dir: str | None = None) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(scheduler.run()) if scheduler else None
        try:
            yield
        finally:
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            if scheduler:
                await scheduler.client.aclose()

    app = FastAPI(title="Vulneral Detector", lifespan=lifespan)
    cached: dict[str, tuple[float, bytes, dict]] = {}
    locks: dict[str, asyncio.Lock] = {}

    # Se registra antes que los demás para quedar por dentro: el token y CORS se aplican siempre.
    @app.middleware("http")
    async def share_answers(request: Request, call_next):
        if request.method != "GET" or not request.url.path.startswith("/api/"):
            return await call_next(request)
        key = f"{request.url.path}?{request.url.query}"
        lock = locks.get(key)
        if lock is None:
            lock = locks[key] = asyncio.Lock()
            if len(locks) > CACHE_ENTRIES:
                locks.pop(next(iter(locks)))
        hit = cached.get(key)
        # mientras alguien la recalcula, los demás reciben la anterior en vez de hacer cola
        if not (hit and (time.monotonic() - hit[0] < CACHE_SECONDS or lock.locked())):
            async with lock:
                hit = cached.get(key)
                if not (hit and time.monotonic() - hit[0] < CACHE_SECONDS):
                    response = await call_next(request)
                    if response.status_code != 200:
                        return response
                    body = b"".join([chunk async for chunk in response.body_iterator])
                    hit = cached[key] = (time.monotonic(), body, dict(response.headers))
                    if len(cached) > CACHE_ENTRIES:
                        cached.pop(min(cached, key=lambda k: cached[k][0]))
        return Response(hit[1], headers=hit[2])

    origins = os.environ.get("MONITOR_CORS", "*").split(",")
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET"], allow_headers=["*"],
                       expose_headers=["*"])

    @app.middleware("http")
    async def revalidate_html(request: Request, call_next):
        # sin esto el navegador sigue mostrando la página anterior después de compilar una nueva
        response = await call_next(request)
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers["cache-control"] = "no-cache"
        return response

    if token:
        @app.middleware("http")
        async def auth(request: Request, call_next):
            p = request.url.path
            if (p.startswith("/api") or p.startswith("/stream")) and request.method != "OPTIONS":
                given = request.query_params.get("token") or request.headers.get("authorization", "").removeprefix("Bearer ")
                if given != token:
                    return JSONResponse({"error": "token requerido"}, status_code=401)
            return await call_next(request)

    # el último registrado es el más externo; el canal en vivo (text/event-stream) queda sin comprimir
    app.add_middleware(GZipMiddleware, minimum_size=500, compresslevel=5)

    @app.get("/api/events")
    def events(kind: str | None = None, severity: str | None = None, q: str | None = None,
               only_alerts: bool = False, patch_status: str | None = None, country: str | None = None,
               tag: str | None = None, exploited: bool = False,
               limit: int = Query(200, le=500), before: int | None = None):
        rows = store.list_events(kind, severity, q, only_alerts, patch_status, country, limit, before, tag, exploited)
        return {"events": [e.to_dict() for e in rows], "next_before": rows[-1].rowid if len(rows) == limit else None}

    @app.get("/api/relevant")
    def most_relevant(area: str | None = None, state: str | None = None, limit: int = Query(60, le=500)):
        return relevant(store, area, state, limit)

    @app.get("/api/mytech")
    def my_tech(terms: str = Query("", max_length=1500), types: str = "vuln,parche,actualizacion,noticia",
                limit: int = Query(20, ge=1, le=500), since: str = Query("", max_length=30), scope: str = Query("", pattern="^(direct|related)?$")):
        return mytech(store, terms.split(","), set(types.split(",")), limit, since, scope)

    @app.get("/api/summary")
    def day_summary():
        return {"events": [e.to_dict() for e in summary(store)]}

    @app.get("/api/cloud")
    def cloud(days: int = Query(90, ge=1, le=90)):
        since = _hours_ago(days * 24)
        rows = [e for e in store.list_events(kind="infra", limit=1000) if e.data.get("reported_at", "") >= since]
        rows.sort(key=lambda e: e.data["reported_at"], reverse=True)
        providers = []
        for f in cfg.status_feeds:
            mine = [e for e in rows if e.source == f["name"]]
            providers.append({"name": f["name"], "count": len(mine),
                              "last": mine[0].data["reported_at"] if mine else "",
                              "date_only": bool(mine and mine[0].data.get("date_only"))})
        return {"days": days, "providers": providers, "incidents": [e.to_dict() for e in rows[:40]],
                "reports": [[e.source, e.data["reported_at"]] for e in rows]}

    @app.get("/api/directory")
    def directory(kind: str | None = None, q: str | None = None, limit: int = Query(200, le=500)):
        rows = store.list_directory(cfg.directory_min_score, kind, q, limit)
        return {"events": [e.to_dict() for e in rows], "min_score": cfg.directory_min_score}

    @app.get("/api/stats")
    def stats():
        tags = ("zero-day", "parche-urgente", "cadena-suministro")
        return {"last_24h": store.counts_today(), "totals": store.totals(), "last_seq": store.last_seq(),
                "tag_totals": {t: store.count_tag(t) for t in tags},
                "tag_24h": {t: store.count_tag(t, 24) for t in tags},
                "alerts_24h": store.count_alerts(24), "now": now_iso()}

    @app.get("/api/health")
    def get_health():
        ok = sum(1 for h in health.values() if h["ok"])
        return {"sources": health, "ok": ok, "total": len(health)}

    @app.get("/api/markets")
    def markets():
        return {"prices": store.latest_prices(), "ranking": ranking(store)}

    @app.get("/api/markets/history")
    def market_history(hours: int = Query(168, ge=1, le=720)):
        return {"history": store.price_history(hours)}

    @app.get("/api/markets/ranking")
    def market_ranking():
        return {"ranking": ranking(store)}

    @app.get("/api/countries")
    def countries():
        counts = store.counts_by_country()
        return {"countries": [{"key": k, "count": counts.get(k, 0)} for k in cfg.watch_countries]}

    @app.get("/api/actors")
    def actors(q: str | None = None, type: str | None = None, origin: str | None = None, limit: int = 300):
        rows = store.list_catalog("actor", q, 2000)
        if type:
            rows = [r for r in rows if r.get("type") == type]
        if origin:
            rows = [r for r in rows if r.get("origin") == origin]
        slim = [{k: r.get(k) for k in ("id", "name", "aliases", "type", "origin", "first_seen", "modified",
                                       "source", "victims_total")} | {"techniques": len(r.get("techniques", [])),
                                                                       "software": len(r.get("software", []))}
                for r in rows[: int(limit)]]
        return {"actors": slim, "total": len(rows),
                "origins": sorted({r.get("origin") for r in rows if r.get("origin")})}

    @app.get("/api/actors/{actor_id:path}")
    def actor(actor_id: str):
        a = store.get_catalog("actor", actor_id)
        if not a:
            return JSONResponse({"error": "no encontrado"}, status_code=404)
        names = [a["name"]] + list(a.get("aliases", []))
        recent = store.events_mentioning(names, 15)
        return {**a, "recent_events": [e.to_dict() for e in recent]}

    @app.get("/api/atlas")
    def atlas(q: str | None = None, limit: int = 300):
        return {"techniques": store.list_catalog("atlas", q, int(limit))}

    @app.get("/api/iocs/export")
    def iocs_export(type: str | None = None, limit: int = 5000):
        from fastapi.responses import PlainTextResponse
        return PlainTextResponse("\n".join(store.list_iocs(type, limit)) + "\n")

    @app.get("/api/config")
    def public_config():
        return {"watchlist": cfg.watchlist, "directory_min_score": cfg.directory_min_score,
                "countries": list(cfg.watch_countries), "kinds": KINDS,
                "auth_required": bool(token)}

    @app.get("/stream")
    async def stream(request: Request):
        last = request.headers.get("last-event-id") or request.query_params.get("last_id")
        try:
            last_id = int(last) if last not in (None, "") else None
        except ValueError:
            last_id = None
        return StreamingResponse(event_stream(store, bus, last_id), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    web = pathlib.Path(web_dir or os.environ.get("MONITOR_WEB") or pathlib.Path(__file__).resolve().parents[2] / "web" / "dist")
    if web.is_dir():
        app.mount("/", StaticFiles(directory=str(web), html=True), name="web")
    return app


def _hours_ago(h: int) -> str:
    from datetime import datetime, timedelta, timezone
    from .models import to_iso
    return to_iso(datetime.now(timezone.utc) - timedelta(hours=h))
