from fastapi.testclient import TestClient

from monitor.app import create_app
from monitor.bus import Bus
from monitor.config import Config
from monitor.models import now_iso
from monitor.store import Store


def test_history_is_recent_ordered_and_downsampled():
    s = Store(":memory:")
    s.add_price("BTCUSD", 1.0, "2000-01-01T00:00:00Z")  # fuera de la ventana
    now = now_iso()
    for i in range(500):
        s.add_price("BTCUSD", float(i), now)
    c = TestClient(create_app(s, Bus(), {}, Config(), web_dir="/nonexistent"))
    points = c.get("/api/markets/history").json()["history"]["BTCUSD"]
    assert len(points) <= 121 and points[0][1] == 0.0 and points[-1][1] == 499.0


def test_alert_count_is_not_capped():
    from monitor.models import Event
    s = Store(":memory:")
    for i in range(510):
        s.upsert(Event(id=f"CVE-{i}", kind="vuln", title="t", source="x", alert=True))
    c = TestClient(create_app(s, Bus(), {}, Config(), web_dir="/nonexistent"))
    assert c.get("/api/stats").json()["alerts_24h"] == 510


def test_only_web_urls_survive():
    from monitor.models import Event
    mk = lambda u: Event(id="x", kind="vuln", title="t", source="s", url=u).url  # noqa: E731
    assert mk("javascript:alert(1)") == "" and mk("data:text/html,x") == ""
    assert mk("https://a.test/x") == "https://a.test/x" and mk("HTTP://a.test") == "HTTP://a.test"
