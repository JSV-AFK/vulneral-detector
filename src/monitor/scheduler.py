from __future__ import annotations

import asyncio
import logging

import httpx

from . import rules
from .bus import Bus
from .config import Config
from .models import now_iso
from .store import Store

log = logging.getLogger("monitor.scheduler")


class Scheduler:
    def __init__(self, collectors: list, store: Store, cfg: Config, bus: Bus, client: httpx.AsyncClient) -> None:
        self.collectors = collectors
        self.store = store
        self.cfg = cfg
        self.bus = bus
        self.client = client
        self.health: dict[str, dict] = {
            c.name: {"ok": None, "last_ok": None, "last_error": None, "last_run": None,
                     "count": 0, "interval": c.interval} for c in collectors}

    async def run_once(self, c) -> int:
        """Ejecuta un colector. La primera ejecución exitosa es la línea base: guarda sin publicar."""
        key = f"baseline:{c.name}"
        first = self.store.get_state(key) is None
        h = self.health[c.name]
        h["last_run"] = now_iso()
        try:
            events = await c.fetch(self.client)
        except Exception as ex:  # una fuente caída no detiene a las demás
            h["ok"] = False
            h["last_error"] = f"{type(ex).__name__}: {ex}"[:300]
            log.warning("colector %s falló: %s", c.name, h["last_error"])
            return 0
        changed = 0
        finalize = lambda m: rules.apply(m, self.cfg)  # noqa: E731
        for e in events:
            try:
                status, final, rowid = self.store.upsert(e, finalize=finalize)
            except Exception as ex:
                log.warning("evento %s descartado: %s", getattr(e, "id", "?"), ex)
                continue
            if status != "same":
                changed += 1
                if not first:
                    self.bus.publish(final.seq, final, status)
        if first:
            self.store.set_state(key, now_iso())
        h.update(ok=True, last_ok=now_iso(), last_error=None, count=changed)
        return changed

    async def _loop(self, c, delay: float) -> None:
        await asyncio.sleep(delay)
        while True:
            try:
                await self.run_once(c)
            except Exception:  # nunca debe morir el bucle
                log.exception("error inesperado en %s", c.name)
            await asyncio.sleep(max(5, c.interval))

    async def run(self) -> None:
        tasks = [asyncio.create_task(self._loop(c, i * 1.5)) for i, c in enumerate(self.collectors)]
        await asyncio.gather(*tasks)
