from fastapi.testclient import TestClient

from monitor.app import create_app
from monitor.bus import Bus
from monitor.config import Config
from monitor.models import Event
from monitor.store import Store


def client():
    s = Store(":memory:")
    for e in [Event(id="v", kind="vuln", source="s", title="Docker Engine escape", published_at="2026-12-20T00:00:00Z"),
              Event(id="p", kind="vuln", source="s", title="flaw", published_at="2026-12-21T00:00:00Z",
                    data={"products": ["Docker"], "patch_status": "parche_disponible"}),
              Event(id="n", kind="engineering", source="s", title="AWS outage hits shops", published_at="2026-12-19T00:00:00Z"),
              Event(id="g", kind="vuln", source="s", title="GitHub Actions flaw")]:
        s.upsert(e)
    return TestClient(create_app(s, Bus(), {}, Config(), web_dir="/nonexistent"))


def ids(q):
    return [e["id"] for e in client().get("/api/mytech?" + q).json()["events"]]


def test_matches_chosen_technologies_newest_first():
    assert ids("terms=docker,aws") == ["p", "v", "n"]


def test_type_filter():
    assert ids("terms=docker,aws&types=parche") == ["p"]
    assert ids("terms=docker,aws&types=noticia") == ["n"]


def test_git_does_not_match_github():
    assert ids("terms=git") == []


def test_without_terms_returns_nothing():
    assert ids("terms=") == []


def test_package_path_on_github_is_not_about_github():
    s = Store(":memory:")
    s.upsert(Event(id="c", kind="vuln", source="s", title="github.com/cri-o/provider: tls disabled"))
    api = TestClient(create_app(s, Bus(), {}, Config(), web_dir="/nonexistent"))
    assert api.get("/api/mytech?terms=github").json()["events"] == []


def test_since_counts_only_new_detections():
    assert ids("terms=docker&since=2999-01-01T00:00:00Z") == []
    assert set(ids("terms=docker&since=2000-01-01T00:00:00Z")) == {"p", "v"}


def test_direct_and_related_are_separated():
    body = client().get("/api/mytech?terms=docker").json()
    assert body["counts"] == {"direct": 1, "related": 1}
    assert ids("terms=docker&scope=direct") == ["p"]
    assert ids("terms=docker&scope=related") == ["v"]
    assert {e["id"]: e["own_of"] for e in body["events"]} == {"p": ["docker"], "v": []}
