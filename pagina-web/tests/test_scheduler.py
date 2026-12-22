import asyncio

import httpx

from monitor.bus import Bus
from monitor.config import Config
from monitor.models import Event
from monitor.scheduler import Scheduler
from monitor.store import Store


class FakeCollector:
    def __init__(self, name, batches=None, boom=False, interval=60):
        self.name, self.interval, self.boom = name, interval, boom
        self.batches = list(batches or [[]])

    async def fetch(self, client):
        if self.boom:
            raise RuntimeError("fuente caída")
        return self.batches.pop(0) if len(self.batches) > 1 else self.batches[0]


def php():
    return Event(id="CVE-2026-1", kind="vuln", title="CVE-2026-1: PHP heap overflow", source="CVE.org",
                 data={"cvss": 9.8})


def make(collectors):
    store, bus = Store(":memory:"), Bus()
    sch = Scheduler(collectors, store, Config(), bus, httpx.AsyncClient())
    return sch, store, bus


async def test_failing_collector_marks_health_down_and_others_continue():
    bad, good = FakeCollector("bad", boom=True), FakeCollector("good", [[php()]])
    sch, store, _ = make([bad, good])
    await sch.run_once(bad)
    await sch.run_once(good)
    assert sch.health["bad"]["ok"] is False and "fuente caída" in sch.health["bad"]["last_error"]
    assert sch.health["good"]["ok"] is True and store.exists("CVE-2026-1")


async def test_first_run_stores_events_but_publishes_nothing():
    c = FakeCollector("c", [[php()]])
    sch, store, bus = make([c])
    q = bus.subscribe()
    await sch.run_once(c)
    assert store.exists("CVE-2026-1") and q.empty()


async def test_second_run_new_alert_is_published_to_bus():
    c = FakeCollector("c", [[], [php()]])
    sch, store, bus = make([c])
    q = bus.subscribe()
    await sch.run_once(c)
    await sch.run_once(c)
    rowid, e, status = q.get_nowait()
    assert status == "new" and e.id == "CVE-2026-1" and e.alert is True and rowid == e.seq
    assert q.empty()


async def test_duplicate_from_two_collectors_inserts_once_and_alerts_once():
    a = FakeCollector("a", [[], [php()]])
    b = FakeCollector("b", [[], [Event(**{**php().to_dict(), "source": "NVD", "rowid": 0})]])
    sch, store, bus = make([a, b])
    q = bus.subscribe()
    for c in (a, b):
        await sch.run_once(c)
    await sch.run_once(a)
    await sch.run_once(b)
    items = []
    while not q.empty():
        items.append(q.get_nowait())
    assert len(store.list_events()) == 1
    assert len([i for i in items if i[2] in ("new", "alerted") and i[1].alert]) == 1


async def test_kev_merge_raises_alert_on_existing_cve():
    plain = Event(id="CVE-2026-9", kind="vuln", title="CVE-2026-9: producto raro", source="CVE.org",
                  data={"cvss": 5.0})
    kev = Event(id="CVE-2026-9", kind="vuln", title="CVE-2026-9", source="CISA KEV", tags=["kev"])
    a, b = FakeCollector("a", [[], [plain]]), FakeCollector("b", [[], [kev]])
    sch, store, bus = make([a, b])
    q = bus.subscribe()
    for c in (a, b):
        await sch.run_once(c)
    await sch.run_once(a)
    assert q.get_nowait()[1].alert is False
    await sch.run_once(b)
    _, e, status = q.get_nowait()
    assert status == "alerted" and e.alert is True and e.data["exploited"] is True


async def test_bus_drops_for_slow_subscriber_without_blocking():
    bus = Bus(maxsize=1)
    q = bus.subscribe()
    bus.publish(1, php()); bus.publish(2, php())
    assert q.qsize() == 1
