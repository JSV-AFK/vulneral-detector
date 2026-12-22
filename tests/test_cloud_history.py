from datetime import datetime, timedelta, timezone

import httpx
import respx
from fastapi.testclient import TestClient

from monitor.app import create_app
from monitor.bus import Bus
from monitor.collectors.extra import StatusFeedCollector
from monitor.config import Config
from monitor.store import Store

NOW = datetime.now(timezone.utc)


async def fetch(feeds):
    async with httpx.AsyncClient() as client:
        return await StatusFeedCollector(Config(), feeds).fetch(client)


@respx.mock
async def test_aws_history_gives_report_and_resolution_times():
    start = int((NOW - timedelta(days=40)).timestamp())
    respx.get("https://s.test/aws").respond(json={"ec2-us-east-1": [
        {"arn": "arn:1", "date": str(start), "summary": "[RESOLVED] Increased Error Rates",
         "event_log": [{"timestamp": start}, {"timestamp": start + 3600}]}]})
    (e,) = await fetch([{"name": "AWS", "url": "https://s.test/aws", "format": "aws"}])
    assert (e.source, e.data["status"]) == ("AWS", "resuelto") and e.data["resolved_at"] > e.data["reported_at"]


@respx.mock
async def test_azure_history_page_gives_the_day():
    day = NOW - timedelta(days=5)
    respx.get("https://s.test/az").respond(text=f'''
      <button data-target="#incident-history-collapse-JR7S-M18">
        <span class="hide-text">{day:%m/%d/%Y}</span>
        <div class="col-md-8 incident-history-title">
            Mitigated - Azure DNS &amp; issues in West Europe
        </div></button>''')
    (e,) = await fetch([{"name": "Azure", "url": "https://s.test/az", "format": "azure"}])
    assert e.title == "Azure: Azure DNS & issues in West Europe"
    assert (e.data["status"], e.data["date_only"], e.data["reported_at"][:10]) == ("resuelto", True, f"{day:%Y-%m-%d}")


def test_html_is_revalidated_after_a_new_build(tmp_path):
    (tmp_path / "index.html").write_text("<p>x</p>")
    client = TestClient(create_app(Store(":memory:"), Bus(), {}, Config(), web_dir=str(tmp_path)))
    assert client.get("/").headers["cache-control"] == "no-cache"
