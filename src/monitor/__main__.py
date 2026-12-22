from __future__ import annotations

import asyncio
import logging
import os
import socket
import sys

import httpx

from .config import Config, load_config


def lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def serve() -> None:
    import uvicorn

    from .app import create_app
    from .bus import Bus
    from .registry import build_collectors
    from .scheduler import Scheduler
    from .store import Store

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # registraría las URL con las claves
    cfg = load_config(os.environ.get("MONITOR_CONFIG", "config.json"))
    store = Store(os.environ.get("MONITOR_DB", "monitor.db"))
    bus = Bus()
    client = httpx.AsyncClient(follow_redirects=True)
    scheduler = Scheduler(build_collectors(store, cfg), store, cfg, bus, client)
    token = os.environ.get("MONITOR_TOKEN") or None
    app = create_app(store, bus, scheduler.health, cfg, scheduler=scheduler, token=token)
    host, port = os.environ.get("MONITOR_HOST", "0.0.0.0"), int(os.environ.get("MONITOR_PORT", "8765"))
    print(f"\n  Vulneral Detector\n  En este equipo:  http://localhost:{port}\n  En tu red local: http://{lan_ip()}:{port}"
          + ("\n  Protegido con token (agrega ?token=... al abrirlo)" if token else "") + "\n")
    uvicorn.run(app, host=host, port=port, log_level="warning", timeout_graceful_shutdown=3)


async def check() -> int:
    """Prueba cada fuente en vivo una vez, sin guardar nada. Útil al instalar y al depurar."""
    import time

    from .collectors.cve_org import CveOrgCollector
    from .registry import build_collectors
    from .store import Store

    cfg = load_config(os.environ.get("MONITOR_CONFIG", "config.json"))
    store = Store(":memory:")
    store.set_state(CveOrgCollector.KEY, "2000-01-01T00:00:00.000Z")  # evita descargar 28 MB de historial
    bad = 0
    async with httpx.AsyncClient(follow_redirects=True) as client:
        for c in build_collectors(store, cfg):
            t0 = time.time()
            try:
                if c.name == "cve.org":
                    store.set_state(CveOrgCollector.KEY, "9999-01-01T00:00:00.000Z")
                n = len(await c.fetch(client))
                print(f"  OK   {c.name:<14} {n:>4} eventos  {time.time() - t0:5.1f}s")
            except Exception as ex:
                bad += 1
                print(f"  FALLA {c.name:<13} {type(ex).__name__}: {str(ex)[:110]}")
    print(f"\n  {bad} fuente(s) con problemas. Ajusta su URL en config.json si hace falta.")
    return 1 if bad else 0


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "serve":
        serve()
    elif cmd == "check":
        sys.exit(asyncio.run(check()))
    elif cmd == "config":
        from dataclasses import asdict
        import json
        print(json.dumps(asdict(Config()), indent=2, ensure_ascii=False))
    else:
        print("Uso: python -m monitor [serve|check|config]")


if __name__ == "__main__":
    main()
