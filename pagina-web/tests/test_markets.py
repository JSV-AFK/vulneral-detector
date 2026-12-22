from datetime import datetime, timedelta, timezone

import httpx
import pytest
import respx

from monitor.collectors.markets import MarketsCollector, StocksCollector, parse_rates, ranking
from monitor.config import Config
from monitor.models import to_iso
from monitor.store import Store

CFG = Config()
URL = CFG.urls["coinbase"]


def rates(eur=1.0, jpy=150.0, cop=4000.0, btc=1 / 100000):
    return {"data": {"currency": "USD", "rates": {"EUR": str(eur), "JPY": str(jpy), "COP": str(cop), "BTC": str(btc)}}}


def seeded(hours_ago=25, eurusd=1.0, usdjpy=150.0, usdcop=4000.0, btcusd=100000.0):
    s = Store(":memory:")
    ts = to_iso(datetime.now(timezone.utc) - timedelta(hours=hours_ago))
    for sym, v in {"EURUSD": eurusd, "USDJPY": usdjpy, "USDCOP": usdcop, "BTCUSD": btcusd}.items():
        s.add_price(sym, v, ts)
    return s


async def run(store, cfg=CFG):
    async with httpx.AsyncClient() as client:
        return await MarketsCollector(store, cfg).fetch(client)


def test_parse_rates_inverts_where_needed():
    p = parse_rates(rates(eur=0.8, btc=0.00002))
    assert p["EURUSD"] == 1.25 and p["USDJPY"] == 150.0 and p["BTCUSD"] == pytest.approx(50000.0)


@respx.mock
async def test_btc_drop_over_threshold_emits_alert_event():
    respx.get(URL).respond(json=rates(btc=1 / 90000))
    ev = await run(seeded())
    assert [e.data["asset"] for e in ev] == ["btc"]
    e = ev[0]
    assert e.kind == "market" and e.severity == "critical" and round(e.data["drop_pct"], 1) == -10.0
    assert e.id.startswith("mkt:btc:")


@respx.mock
async def test_btc_drop_below_threshold_emits_nothing():
    respx.get(URL).respond(json=rates(btc=1 / 98000))
    assert await run(seeded()) == []


@respx.mock
async def test_jpy_weakening_is_usdjpy_rise():
    respx.get(URL).respond(json=rates(jpy=153.0))
    ev = await run(seeded())
    assert [e.data["asset"] for e in ev] == ["jpy"]


@respx.mock
async def test_usd_drop_detected_from_eurusd_rise():
    respx.get(URL).respond(json=rates(eur=1 / 1.03))
    assets = sorted(e.data["asset"] for e in await run(seeded()))
    assert assets == ["usd"]  # el euro sube, el dólar cae


@respx.mock
async def test_cop_weakening_is_usdcop_rise():
    respx.get(URL).respond(json=rates(cop=4100.0))
    assert [e.data["asset"] for e in await run(seeded())] == ["cop"]


@respx.mock
async def test_zero_or_missing_price_is_ignored():
    respx.get(URL).respond(json=rates(btc=0))
    assert await run(seeded()) == []
    respx.get(URL).respond(json={"data": {"rates": {}}})
    assert await run(seeded()) == []


@respx.mock
async def test_same_drop_not_repeated_within_cooldown():
    respx.get(URL).respond(json=rates(btc=1 / 90000))
    s = seeded()
    assert len(await run(s)) == 1
    assert await run(s) == []


@respx.mock
async def test_no_baseline_yet_emits_nothing():
    respx.get(URL).respond(json=rates(btc=1 / 90000))
    assert await run(Store(":memory:")) == []


@respx.mock
async def test_short_history_uses_oldest_price_and_reports_window():
    respx.get(URL).respond(json=rates(btc=1 / 90000))
    ev = await run(seeded(hours_ago=3))
    assert ev and ev[0].data["window_h"] < 24 and "3" in ev[0].title


def test_ranking_orders_currencies_by_24h_drop():
    s = seeded()
    ts = to_iso(datetime.now(timezone.utc))
    for sym, v in {"EURUSD": 1.0, "USDJPY": 153.0, "USDCOP": 4000.0, "BTCUSD": 90000.0}.items():
        s.add_price(sym, v, ts)
    r = ranking(s)
    assert r[0]["currency"] == "BTC" and r[0]["change_24h_pct"] == -10.0
    jpy = next(x for x in r if x["currency"] == "JPY")
    assert jpy["change_24h_pct"] < 0
    assert [x["currency"] for x in r][-1] == "USD"  # el dólar se fortalece frente al yen


def test_ranking_handles_missing_7d_history():
    s = seeded(hours_ago=30)
    ts = to_iso(datetime.now(timezone.utc))
    for sym, v in {"EURUSD": 1.0, "USDJPY": 150.0, "USDCOP": 4000.0, "BTCUSD": 100000.0}.items():
        s.add_price(sym, v, ts)
    assert all(x["change_7d_pct"] is None for x in ranking(s))
    assert all(x["change_24h_pct"] is not None for x in ranking(s))


def chart(price, prev):
    return {"chart": {"result": [{"meta": {"regularMarketPrice": price, "chartPreviousClose": prev,
                                           "regularMarketTime": 1766340000}}], "error": None}}


@respx.mock
async def test_index_drop_emits_event_and_missing_data_is_survived():
    cfg = Config(); cfg.stock_symbols = {"^GSPC": "S&P 500", "^NDX": "Nasdaq"}
    respx.get(url__regex=r"https://query1\.finance\.yahoo\.com/v8/finance/chart/%5EGSPC.*").respond(json=chart(4850, 5000))
    respx.get(url__regex=r"https://query1\.finance\.yahoo\.com/v8/finance/chart/%5ENDX.*").respond(json={"chart": {"result": None}})
    async with httpx.AsyncClient() as client:
        ev = await StocksCollector(cfg).fetch(client)
    assert len(ev) == 1 and ev[0].data["drop_pct"] == -3.0 and "S&P 500" in ev[0].title


@respx.mock
async def test_stocks_does_not_pose_as_chrome_and_reports_the_reason():
    route = respx.get(url__startswith="https://query1.finance.yahoo.com/").respond(status_code=429)
    async with httpx.AsyncClient() as client:
        with pytest.raises(RuntimeError, match="429"):
            await StocksCollector(Config()).fetch(client)
    assert "Chrome" not in route.calls[0].request.headers["user-agent"]
