from datetime import datetime, timedelta, timezone

from monitor.models import Event, to_iso
from monitor.store import Store
from monitor.summary import summary

NOW = datetime.now(timezone.utc)


def test_top_five_of_the_day_is_varied_and_ignores_old():
    s = Store(":memory:")
    def add(i, kind="vuln", hours=1, severity="critical", score=50, title=None):
        s.upsert(Event(id=i, kind=kind, source="s", title=title or i, severity=severity, score=score,
                       published_at=to_iso(NOW - timedelta(hours=hours))))
    for n in range(4):
        add(f"v{n}", score=90 - n)
    add("old", hours=60, score=100)
    add("low", severity="low", score=99)
    add("d", kind="diplomacy", severity="high", score=70)
    add("c", kind="cyber", severity="high", score=60)
    add("i", kind="infra", severity="high", score=40)
    add("dup", kind="cyber", severity="high", score=59, title="c")
    assert [e.id for e in summary(s)] == ["v0", "v1", "d", "c", "i"]


def test_only_one_ransomware_claim():
    s = Store(":memory:")
    for i in "ab":
        s.upsert(Event(id=i, kind="cyber", source="ransomware.live", title=i, severity="high",
                       published_at=to_iso(NOW - timedelta(hours=1))))
    assert len(summary(s)) == 1
