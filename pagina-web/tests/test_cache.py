import asyncio

import httpx

import monitor.app as appmod
from monitor.bus import Bus
from monitor.config import Config
from monitor.store import Store


def make(monkeypatch, token=None):
    calls = []

    def slow(store):
        calls.append(1)
        import time; time.sleep(0.2)
        return []

    monkeypatch.setattr(appmod, "summary", slow)
    app = appmod.create_app(Store(":memory:"), Bus(), {}, Config(), token=token, web_dir="/nonexistent")
    return app, calls


def run(app, *requests):
    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
            return await asyncio.gather(*(c.get(u, headers=h) for u, h in requests))
    return asyncio.run(go())


def test_many_visitors_at_once_compute_it_once(monkeypatch):
    app, calls = make(monkeypatch)
    res = run(app, *[("/api/summary", {})] * 20)
    assert [r.status_code for r in res] == [200] * 20 and len(calls) == 1
    run(app, ("/api/summary", {}))
    assert len(calls) == 1, "dentro del plazo sale de la memoria"
    monkeypatch.setattr(appmod, "CACHE_SECONDS", 0)
    run(app, ("/api/summary", {}))
    assert len(calls) == 2, "pasado el plazo se recalcula"


def test_cache_does_not_skip_the_token(monkeypatch):
    app, _ = make(monkeypatch, token="s3")
    ok, no = run(app, ("/api/summary", {"authorization": "Bearer s3"}), ("/api/summary", {}))
    assert (ok.status_code, no.status_code) == (200, 401)
    assert run(app, ("/api/summary", {}))[0].status_code == 401


def test_large_answers_travel_compressed(monkeypatch):
    app, _ = make(monkeypatch)
    big, = run(app, ("/api/config", {"accept-encoding": "gzip"}))
    assert big.headers.get("content-encoding") == "gzip" and big.json()["kinds"]


def test_memory_of_cached_queries_is_bounded(monkeypatch):
    app, calls = make(monkeypatch)
    monkeypatch.setattr(appmod, "CACHE_ENTRIES", 3)
    run(app, *[(f"/api/summary?x={i}", {}) for i in range(5)])
    run(app, *[(f"/api/summary?x={i}", {}) for i in range(5)])
    assert len(calls) > 5, "lo que no cabe se recalcula en vez de acumularse"
