from fastapi.testclient import TestClient

from monitor.app import create_app
from monitor.bus import Bus
from monitor.config import Config
from monitor.models import Event
from monitor.relevant import area_of, state_of
from monitor.store import Store


def v(id, title, **kw):
    return Event(id=id, kind="vuln", title=title, source="CVE.org", **kw)


def test_area_by_product():
    assert area_of(v("1", "RCE in Ollama server")) == "ia"
    assert area_of(v("2", "Linux kernel use-after-free")) == "sistemas"
    assert area_of(v("3", "XSS in WordPress plugin")) == "web"
    assert area_of(v("4", "Bug en paquete x", tags=["npm"])) == "librerias"
    assert area_of(v("5", "Fallo raro")) == "otros"
    assert area_of(v("6", "maintain the chain")) == "otros"  # "ai" solo como palabra entera


def test_state_patched_updated_or_unchanged():
    assert state_of(v("1", "x", data={"patch_status": "parche_disponible", "updates": 3})) == "parchada"
    assert state_of(v("2", "x", data={"patch_status": "sin_parche", "updates": 1})) == "actualizada"
    assert state_of(v("3", "x")) == "igual"


def test_endpoint_returns_only_relevant_with_counts_and_filters():
    s = Store(":memory:")
    s.upsert(v("CVE-1", "Linux kernel bug", severity="critical"))
    s.upsert(v("CVE-2", "LangChain bug", severity="low"))   # IA siempre entra
    s.upsert(v("CVE-3", "Bug menor", severity="low"))       # no es relevante
    c = TestClient(create_app(s, Bus(), {}, Config(), web_dir="/nonexistent"))
    body = c.get("/api/relevant").json()
    assert [e["id"] for e in body["events"]] == ["CVE-2", "CVE-1"]
    assert body["areas"] == {"ia": 1, "sistemas": 1} and body["states"] == {"igual": 2}
    assert [e["id"] for e in c.get("/api/relevant?area=ia").json()["events"]] == ["CVE-2"]
    assert c.get("/api/relevant?state=parchada").json()["events"] == []


def test_epss_alone_does_not_count_as_update():
    s = Store(":memory:")
    s.upsert(v("CVE-1", "x"))
    _, e, _ = s.upsert(Event(id="CVE-1", kind="vuln", title="", source="EPSS", data={"epss": 0.1}))
    assert e.data["updates"] == 0 and e.data["epss"] == 0.1
    _, e, _ = s.upsert(Event(id="CVE-1", kind="vuln", title="", source="NVD", data={"cvss": 9.8}))
    assert e.data["updates"] == 1
