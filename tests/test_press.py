import httpx
import pytest
import respx

from monitor.collectors.press import GuardianCollector
from monitor.config import Config
from monitor.registry import build_collectors
from monitor.store import Store

CFG = Config()


async def fetch(c):
    async with httpx.AsyncClient() as client:
        return await c.fetch(client)


def test_gdelt_is_gone_and_new_sources_are_registered():
    names = {c.name for c in build_collectors(Store(":memory:"), CFG)}
    assert "gdelt" not in names and "guardian" in names and "reliefweb" not in names


async def test_missing_key_is_reported(monkeypatch):
    monkeypatch.delenv("GUARDIAN_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GUARDIAN_API_KEY"):
        await fetch(GuardianCollector(Store(":memory:"), CFG))


@respx.mock
async def test_guardian_assigns_the_queried_country(monkeypatch):
    monkeypatch.setenv("GUARDIAN_API_KEY", "k")
    cfg = Config(); cfg.watch_countries = {"japon": ["japan"]}
    respx.get(url__startswith=cfg.urls["guardian"]).respond(json={"response": {"results": [
        {"webTitle": "Tokyo lodges protest", "webUrl": "https://g.test/1", "webPublicationDate": "2026-12-21T10:00:00Z"}]}})
    (e,) = await fetch(GuardianCollector(Store(":memory:"), cfg))
    assert (e.kind, e.source, e.data["country"], e.published_at) == ("diplomacy", "The Guardian", ["japon"], "2026-12-21T10:00:00Z")


@respx.mock
async def test_guardian_error_never_shows_the_key(monkeypatch):
    monkeypatch.setenv("GUARDIAN_API_KEY", "secreto123")
    respx.get(url__startswith=CFG.urls["guardian"]).respond(status_code=401)
    with pytest.raises(RuntimeError) as err:
        await fetch(GuardianCollector(Store(":memory:"), CFG))
    assert "401" in str(err.value) and "secreto123" not in str(err.value)
