from monitor.affected import from_cve, from_github, from_osv
from monitor.models import Event
from monitor.names import own_of
from monitor.store import Store


def cve(*affected):
    return from_cve({"affected": list(affected)})


def test_cve_ranges():
    got = cve({"product": "Apache HTTP Server", "versions": [{"status": "affected", "version": "2.4.17", "lessThanOrEqual": "2.4.63"}]},
              {"product": "nginx", "versions": [{"status": "affected", "version": "0", "lessThan": "1.30.1"}]},
              {"product": "redis", "versions": [{"status": "affected", "version": "7.2.1"}]})
    assert got == [{"n": "apache http server", "from": "2.4.17", "lte": "2.4.63"},
                   {"n": "nginx", "lt": "1.30.1"},
                   {"n": "redis", "from": "7.2.1", "lte": "7.2.1"}]


def test_cve_unreadable_or_open_lists_are_partial():
    assert cve({"product": "x", "versions": [{"status": "affected", "version": "< 2.0"}]}) == [{"n": "x", "partial": True}]
    assert cve({"product": "x", "defaultStatus": "affected", "versions": []}) == [{"n": "x", "partial": True}]
    assert cve({"product": "x", "versions": [{"status": "affected", "version": "1.0", "lessThanOrEqual": "1.*"}]}) == [{"n": "x", "partial": True}]


def test_osv_ranges():
    v = {"affected": [{"package": {"name": "django", "ecosystem": "PyPI"}, "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.2.9"}, {"introduced": "5.0"}, {"fixed": "5.0.1"}]},
        {"type": "GIT", "events": [{"introduced": "abc"}]}]}]}
    assert from_osv(v) == [{"n": "django", "eco": "pypi", "lt": "4.2.9"}, {"n": "django", "eco": "pypi", "from": "5.0", "lt": "5.0.1"}]


def test_github_ranges():
    a = {"vulnerabilities": [{"package": {"name": "React", "ecosystem": "npm"}, "vulnerable_version_range": ">= 19.0.0, < 19.0.1"}]}
    assert from_github(a) == [{"n": "react", "eco": "npm", "from": "19.0.0", "lt": "19.0.1"}]


def own(*products):
    return own_of(Event(id="x", kind="vuln", source="s", title="t", data={"products": list(products)}))


def test_own_product_versus_mention():
    assert own("Apache Software Foundation", "Apache HTTP Server") == ["apache"]
    assert own("Apache Software Foundation", "Apache Tomcat") == []
    assert own("apache") == ["apache"]
    assert own("postgresql-16") == ["postgresql"]
    assert own("Cisco", "IOS") == ["cisco"]
    assert own("some-wp-plugin") == []


def test_new_ranges_are_not_a_news_update():
    s = Store(":memory:")
    s.upsert(Event(id="a", kind="vuln", source="s", title="t"))
    status, e, _ = s.upsert(Event(id="a", kind="vuln", source="s", title="t", data={"affected": [{"n": "x", "lt": "2"}]}))
    assert e.data["affected"] and e.data["updates"] == 0
