import pathlib
from fastapi.testclient import TestClient
from monitor.app import create_app
from monitor.bus import Bus
from monitor.config import Config
from monitor.store import Store

DIST = pathlib.Path(__file__).resolve().parents[1] / "web" / "dist"


def test_index_served_with_assets():
    app = create_app(Store(":memory:"), Bus(), {}, Config(), web_dir=str(DIST))
    c = TestClient(app)
    r = c.get("/")
    assert r.status_code == 200 and "Vulneral Detector" in r.text
    assert c.get("/manifest.webmanifest").status_code == 200
    assert c.get("/sw.js").status_code == 200
