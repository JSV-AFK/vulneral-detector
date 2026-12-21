from __future__ import annotations

from datetime import datetime, timedelta, timezone

from urllib.parse import quote

import httpx

from ..config import Config
from ..models import Event, now_iso, to_iso
from ..store import Store
from .base import get_json, get_text

# símbolo -> (clave de config, nombre, etiqueta, signo)  pérdida = signo * variación%
ASSETS = {
    "btc": ("BTCUSD", "Bitcoin (BTC)", "cripto", -1),
    "eur": ("EURUSD", "Euro (EUR)", "divisa", -1),
    "jpy": ("USDJPY", "Yen (JPY)", "divisa", +1),
    "cop": ("USDCOP", "Peso colombiano (COP)", "divisa", +1),
}
MIN_FALLBACK_AGE_MIN = 60


def parse_rates(js: dict) -> dict[str, float]:
    rates = (js.get("data") or {}).get("rates") or {}

    def val(k):
        try:
            v = float(rates[k])
        except (KeyError, TypeError, ValueError):
            return None
        return v if v > 0 else None

    eur, jpy, cop, btc = val("EUR"), val("JPY"), val("COP"), val("BTC")
    out = {}
    if eur: out["EURUSD"] = 1 / eur
    if jpy: out["USDJPY"] = jpy
    if cop: out["USDCOP"] = cop
    if btc: out["BTCUSD"] = 1 / btc
    return out


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def baseline(store: Store, symbol: str, hours: float, now: datetime) -> tuple[float, float] | None:
    """Devuelve (precio base, horas reales de la ventana). Si no hay 24 h de historia usa el dato más antiguo."""
    value = store.price_at_or_before(symbol, to_iso(now - timedelta(hours=hours)))
    if value is not None:
        return value, hours
    oldest = store.oldest_price(symbol)
    if oldest:
        age = (now - _parse(oldest[0])).total_seconds() / 3600
        if age * 60 >= MIN_FALLBACK_AGE_MIN:
            return oldest[1], round(age, 1)
    return None


def _pct(cur: float, base: float) -> float:
    return (cur - base) / base * 100


class MarketsCollector:
    name = "markets"

    def __init__(self, store: Store, cfg: Config) -> None:
        self.store, self.cfg = store, cfg
        self.interval = cfg.intervals.get(self.name, 60)

    def _cooling(self, asset: str, now: datetime) -> bool:
        last = self.store.get_state(f"cooldown:{asset}")
        return bool(last) and (now - _parse(last)) < timedelta(minutes=self.cfg.cooldown_minutes)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        prices = parse_rates(await get_json(client, self.cfg.urls["coinbase"]))
        now = datetime.now(timezone.utc)
        ts = to_iso(now)
        for sym, v in prices.items():
            self.store.add_price(sym, v, ts)
        losses: dict[str, tuple[float, float, float]] = {}  # activo -> (pérdida %, precio, ventana h)
        for asset, (sym, _n, _t, sign) in ASSETS.items():
            if sym in prices and (b := baseline(self.store, sym, 24, now)):
                losses[asset] = (sign * _pct(prices[sym], b[0]), prices[sym], b[1])
        if "EURUSD" in prices and "USDJPY" in prices:
            be, bj = baseline(self.store, "EURUSD", 24, now), baseline(self.store, "USDJPY", 24, now)
            if be and bj:
                usd_loss = max(_pct(prices["EURUSD"], be[0]), -_pct(prices["USDJPY"], bj[0]))
                losses["usd"] = (usd_loss, prices["EURUSD"], be[1])
        events = []
        for asset, (loss, price, window) in losses.items():
            thr = self.cfg.market_drop_pct.get(asset)
            if thr is None or loss < thr or self._cooling(asset, now):
                continue
            name, tag = (ASSETS[asset][1], ASSETS[asset][2]) if asset in ASSETS else ("Dólar (USD)", "divisa")
            events.append(Event(
                id=f"mkt:{asset}:{now.strftime('%Y%m%d%H')}", kind="market", source="Coinbase",
                severity="critical" if loss >= 2 * thr else "high", detected_at=ts, published_at=ts,
                title=f"Caída de {name}: {loss:.2f}% en {window:g} h", tags=[tag, asset],
                url="https://www.coinbase.com/price",
                data={"drop_pct": -round(loss, 3), "threshold_pct": thr, "price": price, "window_h": window,
                      "asset": asset}))
            self.store.set_state(f"cooldown:{asset}", ts)
        return events


def ranking(store: Store, now: datetime | None = None) -> list[dict]:
    """Variación 24 h y 7 d de cada moneda, ordenada de mayor caída a menor."""
    now = now or datetime.now(timezone.utc)
    latest = store.latest_prices()

    def change(fn_cur, hours):
        res = []
        for sym in fn_cur["syms"]:
            if sym not in latest:
                return None
            b = baseline(store, sym, hours, now) if hours <= 24 else _long_baseline(store, sym, hours, now)
            if not b:
                return None
            res.append(fn_cur["pct"](sym, latest[sym], b[0]))
        return round(sum(res) / len(res), 3)

    defs = {
        "BTC": {"syms": ["BTCUSD"], "pct": lambda s, c, b: _pct(c, b), "price": latest.get("BTCUSD")},
        "EUR": {"syms": ["EURUSD"], "pct": lambda s, c, b: _pct(c, b), "price": latest.get("EURUSD")},
        "JPY": {"syms": ["USDJPY"], "pct": lambda s, c, b: _pct(b, c), "price": latest.get("USDJPY")},
        "COP": {"syms": ["USDCOP"], "pct": lambda s, c, b: _pct(b, c), "price": latest.get("USDCOP")},
        "USD": {"syms": ["EURUSD", "USDJPY"],
                "pct": lambda s, c, b: _pct(b, c) if s == "EURUSD" else _pct(c, b), "price": None},
    }
    out = []
    for cur, d in defs.items():
        out.append({"currency": cur, "change_24h_pct": change(d, 24), "change_7d_pct": change(d, 24 * 7),
                    "price": d["price"]})
    out.sort(key=lambda r: (r["change_24h_pct"] is None, r["change_24h_pct"] if r["change_24h_pct"] is not None else 0))
    return out


def _long_baseline(store: Store, sym: str, hours: float, now: datetime):
    """Ventana larga: exige historia completa. Sin ella devuelve None en vez de inventar un 7 d."""
    value = store.price_at_or_before(sym, to_iso(now - timedelta(hours=hours)))
    return (value, hours) if value is not None else None


def parse_yahoo_chart(js: dict) -> tuple[float, float, str] | None:
    """(precio actual, cierre anterior, fecha) de la respuesta de Yahoo Finance, o None si no hay datos."""
    try:
        meta = js["chart"]["result"][0]["meta"]
        price = float(meta["regularMarketPrice"])
        prev = float(meta.get("chartPreviousClose") or meta["previousClose"])
        ts = int(meta.get("regularMarketTime") or 0)
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    if price <= 0 or prev <= 0:
        return None
    date = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d") if ts else now_iso()[:10]
    return price, prev, date


class StocksCollector:
    """Caídas fuertes de índices bursátiles frente al cierre anterior, vía Yahoo Finance."""
    name = "stocks"
    BROWSER_UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                "Chrome/124.0 Safari/537.36"}

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.interval = cfg.intervals.get(self.name, 300)

    async def fetch(self, client: httpx.AsyncClient) -> list[Event]:
        thr = self.cfg.market_drop_pct.get("index", 2.0)
        out, failures = [], 0
        for symbol, label in self.cfg.stock_symbols.items():
            try:
                js = await get_json(client, self.cfg.urls["yahoo_chart"].format(symbol=quote(symbol)),
                                    headers=self.BROWSER_UA)
                parsed = parse_yahoo_chart(js)
            except Exception:
                parsed = None
            if parsed is None:
                failures += 1
                continue
            price, prev, date = parsed
            loss = -_pct(price, prev)
            if loss >= thr:
                out.append(Event(
                    id=f"mkt:idx:{symbol}:{date}", kind="market", source="Yahoo Finance", detected_at=now_iso(),
                    severity="critical" if loss >= 2 * thr else "high", tags=["bolsa"],
                    title=f"Caída de {label}: {loss:.2f}% frente al cierre anterior", published_at=now_iso(),
                    url=f"https://finance.yahoo.com/quote/{quote(symbol)}",
                    data={"drop_pct": -round(loss, 3), "threshold_pct": thr, "price": price, "asset": symbol}))
        if failures == len(self.cfg.stock_symbols) and failures:
            raise RuntimeError("ningún índice respondió")
        return out
