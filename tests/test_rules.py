from monitor.config import Config
from monitor.models import Event
from monitor.rules import apply, detect_countries

CFG = Config()


def v(**kw):
    base = dict(id="CVE-1", kind="vuln", title="algo", source="CVE.org")
    base.update(kw)
    return Event(**base)


def test_php_cve_without_score_alerts_via_watchlist():
    e = apply(v(title="CVE-2026-1: Heap overflow in PHP 8.3 parser", data={"cvss": None}), CFG)
    assert e.alert is True and "sin-puntaje" in e.tags


def test_kev_tag_always_alerts():
    e = apply(v(tags=["kev"], title="Producto raro"), CFG)
    assert e.alert and e.data["exploited"] is True and e.severity == "high"


def test_low_unwatched_does_not_alert():
    e = apply(v(title="Bug en libfoo", data={"cvss": 3.1}), CFG)
    assert e.alert is False and e.severity == "low"


def test_watchlisted_low_severity_does_not_alert():
    e = apply(v(title="Bug menor en PHP", data={"cvss": 2.0}), CFG)
    assert e.alert is False


def test_cvss_thresholds_map_to_severity():
    sev = lambda s: apply(v(title="x", data={"cvss": s}), CFG).severity  # noqa: E731
    assert (sev(9.8), sev(7.5), sev(5.0), sev(2.0)) == ("critical", "high", "medium", "low")


def test_watchlist_matches_whole_words_only():
    assert apply(v(title="phpmyadmin xss", data={"cvss": 7.5}), CFG).alert is False
    assert apply(v(title="PHP 8.3 xss", data={"cvss": 7.5}), CFG).alert is True


def test_kev_ransomware_scores_above_directory_threshold():
    e = apply(v(tags=["kev"], data={"ransomware": True}), CFG)
    assert e.score >= CFG.directory_min_score


def test_low_unwatched_scores_below_threshold():
    assert apply(v(title="Bug en libfoo", data={"cvss": 3.1}), CFG).score < CFG.directory_min_score


def test_score_is_capped_at_100():
    e = apply(v(title="PHP", tags=["kev"], data={"cvss": 9.9, "ransomware": True, "epss": 0.99}), CFG)
    assert e.score == 100


def test_apply_is_idempotent_and_does_not_mutate_input():
    e0 = v(title="PHP rce", data={"cvss": 9.8})
    e1 = apply(e0, CFG)
    e2 = apply(e1, CFG)
    assert e0.alert is False and e1.alert is True
    assert (e1.severity, e1.score, e1.alert) == (e2.severity, e2.score, e2.alert)


def test_diplomacy_high_keyword_alerts_and_scores_with_country():
    e = apply(Event(id="d", kind="diplomacy", title="China expels ambassador of Spain", source="x"), CFG)
    assert e.alert and e.severity == "high"
    assert set(e.data["country"]) == {"china", "espana"}
    assert "pais:china" in e.tags


def test_diplomacy_corroborated_reaches_directory():
    e = apply(Event(id="d", kind="diplomacy", title="Israel faces new sanctions", source="x",
                    tags=["corroborado"]), CFG)
    assert e.score >= CFG.directory_min_score


def test_country_alias_detected_in_title():
    assert detect_countries("Beijing responde", CFG) == ["china"]
    assert detect_countries("Visita a Tel Aviv", CFG) == ["israel"]
    assert detect_countries("Terremoto en Japón", CFG) == ["japon"]


def test_market_event_alerts_and_double_threshold_scores_high():
    e = apply(Event(id="m", kind="market", title="BTC", source="c", data={"drop_pct": -11, "threshold_pct": 5}), CFG)
    assert e.alert and e.score >= CFG.directory_min_score
    e2 = apply(Event(id="m2", kind="market", title="BTC", source="c", data={"drop_pct": -6, "threshold_pct": 5}), CFG)
    assert e2.score < CFG.directory_min_score


def test_other_kinds_alert_from_severity_and_country_bonus():
    q = apply(Event(id="q", kind="disaster", title="Sismo M7.1 cerca de Japón", source="u", severity="critical"), CFG)
    assert q.alert and q.score >= CFG.directory_min_score
    low = apply(Event(id="q2", kind="disaster", title="Sismo M4.6", source="u", severity="low"), CFG)
    assert not low.alert


def test_watchlisted_medium_does_not_alert():
    assert apply(v(title="WordPress plugin xss", data={"cvss": 5.3}), CFG).alert is False
