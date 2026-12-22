import httpx
import respx

from test_extra import rss
from monitor.collectors.security import SecFeedCollector
from monitor.config import Config
from monitor.models import Event
from monitor.registry import build_collectors
from monitor.rules import apply
from monitor.store import Store

CFG = Config()


def ai(title, tags, kind="ai"):
    return apply(Event(id="a", kind=kind, title=title, source="x", tags=tags), CFG)


def test_ai_problems_alert_but_progress_does_not():
    assert ai("OpenAI outage hits ChatGPT users", ["incidente"]).alert
    assert ai("Jailbreak exposes DeepSeek model", ["seguridad-ia"]).alert
    assert not ai("Anthropic launches new Claude model", ["lanzamiento"]).alert
    assert not ai("Research on preventing data leaks", ["investigacion"]).alert


def test_engineering_alerts_only_on_big_outages():
    assert ai("Global outage takes banks offline", ["software"], "engineering").alert
    assert not ai("How we improved our deploys", ["software"], "engineering").alert


def test_malicious_packages_belong_to_supply_chain():
    e = apply(Event(id="i", kind="ioc", title="Paquete x", source="OSV", tags=["paquete-malicioso"]), CFG)
    assert "cadena-suministro" in e.tags


def test_new_collectors_are_registered():
    names = {c.name for c in build_collectors(Store(":memory:"), CFG)}
    assert {"ai-feeds", "ai-releases", "ai-incidents", "ai-security", "ai-regulation",
            "supply-chain", "software-failures"} <= names


@respx.mock
async def test_ai_feed_items_keep_company_and_section_tags():
    respx.get("https://ai.test/rss").respond(text=rss([("New model", "d", "")]))
    feeds = [{"name": "OpenAI", "url": "https://ai.test/rss", "kind": "ai", "tags": ["openai", "lanzamiento"]}]
    async with httpx.AsyncClient() as client:
        ev = await SecFeedCollector(CFG, feeds, "ai-feeds").fetch(client)
    assert ev[0].kind == "ai" and ev[0].tags == ["openai", "lanzamiento"]
