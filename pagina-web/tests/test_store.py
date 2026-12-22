from monitor.models import Event, now_iso
from monitor.store import Store


def ev(id="CVE-1", **kw):
    base = dict(id=id, kind="vuln", title="titulo", source="CVE.org", severity="info")
    base.update(kw)
    return Event(**base)


def test_upsert_new_then_same():
    s = Store(":memory:")
    st, e, rowid = s.upsert(ev())
    assert st == "new" and rowid == e.rowid > 0
    st2, _, rowid2 = s.upsert(ev())
    assert st2 == "same" and rowid2 == rowid


def test_upsert_merges_tags_and_raises_alert():
    s = Store(":memory:")
    s.upsert(ev(tags=["php"]))
    st, merged, _ = s.upsert(ev(source="KEV", tags=["kev"], alert=True))
    assert st == "alerted"
    assert merged.alert is True
    assert merged.tags == ["php", "kev"]
    assert merged.data["sources"] == ["CVE.org", "KEV"]


def test_upsert_keeps_higher_severity():
    s = Store(":memory:")
    s.upsert(ev(severity="high"))
    _, merged, _ = s.upsert(ev(severity="low", source="NVD"))
    assert merged.severity == "high"


def test_upsert_never_downgrades_patch_status():
    s = Store(":memory:")
    s.upsert(ev(data={"patch_status": "parche_disponible", "fixed_versions": ["8.3.1"]}))
    _, merged, _ = s.upsert(ev(source="NVD", data={"patch_status": "desconocido", "fixed_versions": ["8.2.9"]}))
    assert merged.data["patch_status"] == "parche_disponible"
    assert merged.data["fixed_versions"] == ["8.3.1", "8.2.9"]


def test_upsert_increments_updates_counter():
    s = Store(":memory:")
    s.upsert(ev())
    _, m1, _ = s.upsert(ev(source="NVD", data={"cvss": 9.8}))
    _, m2, _ = s.upsert(ev(source="NVD", data={"cvss": 9.9}))
    assert m1.data["updates"] == 1 and m2.data["updates"] == 2


def test_upsert_finalize_recomputes_score_and_flags_alert_flip():
    s = Store(":memory:")
    s.upsert(ev())

    def fin(m):
        m.score = 90
        m.alert = True
        return m
    st, m, _ = s.upsert(ev(source="EPSS", data={"epss": 0.9}), finalize=fin)
    assert st == "alerted" and m.score == 90


def test_list_events_filters_by_kind_and_query():
    s = Store(":memory:")
    s.upsert(ev("CVE-1", title="PHP overflow", tags=["php"]))
    s.upsert(ev("CVE-2", title="Otro", kind="diplomacy", tags=["pais:china"]))
    assert [e.id for e in s.list_events(kind="vuln")] == ["CVE-1"]
    assert [e.id for e in s.list_events(q="php")] == ["CVE-1"]
    assert [e.id for e in s.list_events(country="china")] == ["CVE-2"]


def test_list_events_filters_by_patch_status_and_alerts():
    s = Store(":memory:")
    s.upsert(ev("CVE-1", data={"patch_status": "sin_parche"}, alert=True))
    s.upsert(ev("CVE-2", data={"patch_status": "parche_disponible"}))
    assert [e.id for e in s.list_events(patch_status="sin_parche")] == ["CVE-1"]
    assert [e.id for e in s.list_events(only_alerts=True)] == ["CVE-1"]


def test_counts_today_groups_by_severity():
    s = Store(":memory:")
    s.upsert(ev("CVE-1", severity="high"))
    s.upsert(ev("CVE-2", severity="high"))
    s.upsert(ev("CVE-3", severity="low"))
    c = s.counts_today()
    assert c["vuln"] == {"high": 2, "low": 1}
    assert s.totals() == {"vuln": 3}


def test_since_returns_events_after_rowid_in_order():
    s = Store(":memory:")
    _, _, r1 = s.upsert(ev("CVE-1"))
    s.upsert(ev("CVE-2"))
    s.upsert(ev("CVE-3"))
    got = s.since(r1)
    assert [e.id for _, e in got] == ["CVE-2", "CVE-3"]


def test_list_directory_filters_by_min_score_and_orders():
    s = Store(":memory:")
    s.upsert(ev("CVE-1", score=75))
    s.upsert(ev("CVE-2", score=95))
    s.upsert(ev("CVE-3", score=20))
    assert [e.id for e in s.list_directory(70)] == ["CVE-2", "CVE-1"]


def test_price_at_or_before_returns_closest_earlier_value():
    s = Store(":memory:")
    s.add_price("BTCUSD", 100.0, "2026-01-01T00:00:00Z")
    s.add_price("BTCUSD", 90.0, "2026-01-02T00:00:00Z")
    assert s.price_at_or_before("BTCUSD", "2026-01-01T12:00:00Z") == 100.0
    assert s.price_at_or_before("BTCUSD", "2025-12-31T00:00:00Z") is None
    assert s.latest_prices() == {"BTCUSD": 90.0}
    assert s.oldest_price("BTCUSD") == ("2026-01-01T00:00:00Z", 100.0)


def test_state_roundtrip():
    s = Store(":memory:")
    assert s.get_state("k") is None
    s.set_state("k", "1"); s.set_state("k", "2")
    assert s.get_state("k") == "2"


def test_since_includes_modified_old_rows():
    s = Store(":memory:")
    _, _, r1 = s.upsert(ev("CVE-1"))
    s.upsert(ev("CVE-2"))
    last = s.last_seq()
    s.upsert(ev("CVE-1", source="KEV", tags=["kev"], alert=True))  # modifica la fila más antigua
    got = s.since(last)
    assert [e.id for _, e in got] == ["CVE-1"] and got[0][0] > last
