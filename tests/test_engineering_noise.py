import httpx
import pytest
import respx

from monitor.collectors.diplomacy import DiplomacyRssCollector
from monitor.collectors.security import NewsTopicCollector
from monitor.config import Config
from monitor.models import Event, norm_ts
from monitor.registry import NEWS_TOPICS
from monitor.rules import apply, is_noise
from monitor.store import Store

CFG = Config()
TOPICS = {n: (k, p, t) for n, k, p, t in NEWS_TOPICS}


def rss(*titles):
    return "<rss><channel>" + "".join(f"<item><title>{t}</title><link>https://x.test/{i}</link></item>"
                                      for i, t in enumerate(titles)) + "</channel></rss>"


async def topic(name, *titles):
    cfg = Config()
    cfg.topic_feeds = {name: [{"name": "f", "url": "https://x.test/feed"}]}
    respx.get("https://x.test/feed").respond(text=rss(*titles))
    kind, pattern, tags = TOPICS[name]
    async with httpx.AsyncClient() as c:
        return [e.title for e in await NewsTopicCollector(name, kind, pattern, tags, cfg).fetch(c)]


@respx.mock
async def test_recalls_skip_vehicles():
    got = await topic("product-recalls", "Acme Recalls Space Heaters Due to Fire Hazard",
                      "Acme Recalls Electric Scooters", "Acme Recalls Off-Road Vehicles")
    assert got == ["Acme Recalls Space Heaters Due to Fire Hazard"]


@respx.mock
async def test_infrastructure_keeps_only_failures():
    got = await topic("infra-failures", "Bridge collapse closes highway", "New station opens")
    assert got == ["Bridge collapse closes highway"]


@pytest.mark.parametrize("title", [
    "Football match in Benin halted after swarm of bees invades pitch",
    "Iranian teen becomes symbol of defiance after pitch invasion",
    "Most-read Daily Pulse briefings of 2026"])
def test_noise_is_detected(title):
    assert is_noise(title)


def test_real_crisis_is_not_noise():
    assert not is_noise("Russia invades neighbouring country as sanctions loom")


@respx.mock
async def test_diplomacy_drops_noise():
    respx.get("https://d.test/f").respond(text=rss("Swarm of bees invades pitch in Benin", "Spain expels ambassador"))
    async with httpx.AsyncClient() as c:
        ev = await DiplomacyRssCollector(Store(":memory:"), CFG, [{"name": "n", "url": "https://d.test/f"}]).fetch(c)
    assert [e.title for e in ev if e.title] == ["Spain expels ambassador"]


def test_study_about_outages_is_not_an_alert():
    e = apply(Event(id="a", kind="ai", source="s", title="Open models as good as frontier LLMs for diagnosing outages"), CFG)
    assert not e.alert


def test_long_english_date_is_understood():
    assert norm_ts("December 17, 2026") == "2026-12-17T00:00:00Z"


@respx.mock
async def test_colombian_infrastructure_skips_attacks_and_markets():
    got = await topic("infra-colombia", "Derrumbe cierra la vía al Llano", "Apagón deja sin luz a media ciudad",
                      "Atentado con explosivos en la vía Saravena", "Dólar en Colombia se desploma", "Alcaldía abre una estación")
    assert got == ["Derrumbe cierra la vía al Llano", "Apagón deja sin luz a media ciudad"]
