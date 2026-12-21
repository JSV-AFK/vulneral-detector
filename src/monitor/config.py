from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, fields


def _watchlist():
    return ["php", "linux", "openssl", "openssh", "next.js", "python", "java", "aws", "nginx",
            "apache", "kubernetes", "docker", "chrome", "windows", "android", "ios", "wordpress",
            "log4j", "spring", "node.js", "react", "mysql", "postgresql", "cisco", "fortinet"]


def _countries():
    return {
        "china": ["china", "chinese", "beijing", "pekin", "pekín", "pekín", "xi jinping", "chino", "china's"],
        "usa": ["united states", "u.s.", "usa", "washington", "white house", "pentagon", "american",
                "estados unidos", "ee.uu", "eeuu", "trump", "biden"],
        "espana": ["spain", "spanish", "madrid", "españa", "espana", "español", "moncloa"],
        "japon": ["japan", "japanese", "tokyo", "japón", "japon", "tokio"],
        "colombia": ["colombia", "colombian", "bogota", "bogotá", "petro", "colombiano"],
        "israel": ["israel", "israeli", "jerusalem", "tel aviv", "netanyahu", "idf", "gaza", "israelí"],
    }


def _high_keywords():
    return ["sanctions", "sanction", "expels ambassador", "expel ambassador", "expelled ambassador",
            "recalls ambassador", "recalled ambassador", "severs ties", "severed ties", "breaks ties",
            "cuts diplomatic", "ultimatum", "declares war", "declaration of war", "airstrike",
            "air strike", "military strike", "invasion", "invades", "missile", "nuclear", "embargo",
            "blockade", "state of emergency", "martial law", "ceasefire collapse", "tariffs",
            "sanciones", "sanción", "expulsa embajador", "retira embajador", "rompe relaciones",
            "ultimátum", "bloqueo", "ataque militar", "estado de emergencia", "aranceles"]


def _keywords():
    return ["ambassador", "embassy", "diplomatic", "diplomat", "treaty", "summit", "talks",
            "negotiations", "alliance", "foreign minister", "foreign ministry", "trade war",
            "embajador", "embajada", "cancillería", "tratado", "cumbre", "diplomático"]


def _intervals():
    return {"cve.org": 120, "kev": 900, "ghsa": 300, "osv": 300, "nvd": 600, "epss": 1800,
            "vendor-rss": 300, "markets": 60, "stocks": 300, "gdelt": 900, "diplomacy-rss": 900,
            "hibp": 1800, "ransomware": 900, "status": 300, "usgs": 120, "gdacs": 900, "who": 3600,
            "attack": 86400, "atlas": 86400, "ransom-groups": 21600, "malpkg": 600, "abusech": 900,
            "sec-feeds": 900, "sec-8k": 1800, "detection": 1800, "certs": 3600, "cyberwar": 1800, "regulation": 3600}


def _weights():
    return {"exploited": 55, "ransomware": 20, "critical": 25, "watch": 10, "epss": 20,
            "dip_high": 40, "dip_country": 20, "dip_corroborated": 20, "dip_sanctions": 10,
            "market": 45, "market_double": 75, "country": 10,
            "sev_critical": 85, "sev_high": 65, "sev_medium": 35, "sev_low": 15, "sev_info": 5}


@dataclass
class Config:
    watchlist: list = field(default_factory=_watchlist)
    critical_cvss: float = 9.0
    directory_min_score: int = 70
    market_drop_pct: dict = field(default_factory=lambda: {"btc": 5.0, "eur": 1.0, "jpy": 1.0,
                                                          "usd": 1.0, "cop": 1.5, "index": 2.0})
    cooldown_minutes: int = 60
    watch_countries: dict = field(default_factory=_countries)
    diplomacy_high_keywords: list = field(default_factory=_high_keywords)
    diplomacy_keywords: list = field(default_factory=_keywords)
    score_weights: dict = field(default_factory=_weights)
    intervals: dict = field(default_factory=_intervals)
    backfill_hours: int = 24
    kev_backfill_days: int = 30
    max_records_per_cycle: int = 60
    gdelt_terms: list = field(default_factory=lambda: [
        "sanctions", "ambassador", "diplomatic", "ultimatum", "embargo", "\"severs ties\"",
        "\"military strike\"", "tariffs"])
    gdelt_delay: float = 5.0
    quake_min_mag_global: float = 6.0
    quake_min_mag_watch: float = 4.5
    quake_watch_boxes: dict = field(default_factory=lambda: {"colombia": [-4.5, 13.5, -79.5, -66.5]})
    stock_symbols: dict = field(default_factory=lambda: {"^GSPC": "S&P 500", "^NDX": "Nasdaq 100",
                                                        "^N225": "Nikkei 225", "^DJI": "Dow Jones"})
    vendor_feeds: list = field(default_factory=lambda: [
        {"name": "php", "url": "https://www.php.net/feed.atom"},
        {"name": "microsoft", "url": "https://api.msrc.microsoft.com/update-guide/rss"},
        {"name": "ubuntu", "url": "https://ubuntu.com/security/notices/rss.xml"},
        {"name": "debian", "url": "https://www.debian.org/security/dsa"},
        {"name": "cisco", "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"},
    ])
    diplomacy_feeds: list = field(default_factory=lambda: [
        {"name": "ONU", "url": "https://news.un.org/feed/subscribe/en/news/all/rss.xml"},
        {"name": "BBC", "url": "https://feeds.bbci.co.uk/news/world/rss.xml"},
        {"name": "Al Jazeera", "url": "https://www.aljazeera.com/xml/rss/all.xml"},
        {"name": "Dpto. de Estado EE. UU.", "url": "https://www.state.gov/rss-feed/press-releases/feed/",
         "country": "usa"},
        {"name": "OFAC", "url": "https://ofac.treasury.gov/recent-actions/rss.xml",
         "always": True, "tags": ["sanciones"], "country": "usa"},
        {"name": "Consejo de la UE", "url": "https://www.consilium.europa.eu/en/rss/pressreleases.ashx",
         "always": False, "tags": []},
    ])
    status_feeds: list = field(default_factory=lambda: [
        {"name": "AWS", "url": "https://status.aws.amazon.com/rss/all.rss"},
        {"name": "Azure", "url": "https://azure.status.microsoft/en-us/status/feed/"},
        {"name": "Google Cloud", "url": "https://status.cloud.google.com/en/feed.atom"},
        {"name": "Cloudflare", "url": "https://www.cloudflarestatus.com/history.atom"},
        {"name": "GitHub", "url": "https://www.githubstatus.com/history.atom"},
    ])
    outbreak_feeds: list = field(default_factory=lambda: [
        {"name": "OMS", "url": "https://www.who.int/rss-feeds/news-english.xml", "only_outbreaks": True},
        {"name": "OMS brotes", "url": "https://www.who.int/feeds/entity/don/en/rss.xml"},
    ])
    sec_feeds: list = field(default_factory=lambda: [
        {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
         "kind": "advisory", "tags": ["cisa"], "severity": "medium"},
        {"name": "CISA ICS", "url": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
         "kind": "advisory", "tags": ["cisa", "ics"], "severity": "medium"},
        {"name": "CERT-EU", "url": "https://cert.europa.eu/publications/security-advisories-rss",
         "kind": "advisory", "tags": ["cert-eu"], "severity": "medium"},
        {"name": "NCSC UK", "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
         "kind": "advisory", "tags": ["ncsc-uk"], "severity": "low"},
        {"name": "INCIBE-CERT", "url": "https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed",
         "kind": "advisory", "tags": ["incibe", "espana"], "severity": "low"},
        {"name": "Google TAG", "url": "https://blog.google/threat-analysis-group/rss/",
         "kind": "research", "tags": ["google-tag"]},
        {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/",
         "kind": "research", "tags": ["microsoft"]},
        {"name": "Project Zero", "url": "https://googleprojectzero.blogspot.com/feeds/posts/default",
         "kind": "research", "tags": ["project-zero"]},
        {"name": "Cisco Talos", "url": "https://blog.talosintelligence.com/rss/",
         "kind": "research", "tags": ["talos"]},
        {"name": "Unit 42", "url": "https://unit42.paloaltonetworks.com/feed/",
         "kind": "research", "tags": ["unit42"]},
        {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/",
         "kind": "research", "tags": ["krebs"]},
        {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/",
         "kind": "research", "tags": ["bleepingcomputer"]},
        {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews",
         "kind": "research", "tags": ["thehackernews"]},
        {"name": "SANS ISC", "url": "https://isc.sans.edu/rssfeed.xml",
         "kind": "research", "tags": ["sans-isc"]},
        {"name": "Cloudflare Blog", "url": "https://blog.cloudflare.com/tag/security/rss/",
         "kind": "research", "tags": ["cloudflare"]},
    ])
    detection_repos: list = field(default_factory=lambda: [
        {"name": "Sigma", "repo": "SigmaHQ/sigma", "path": "rules", "engine": "sigma"},
        {"name": "YARA signature-base", "repo": "Neo23x0/signature-base", "path": "yara", "engine": "yara"},
    ])
    cert_domains: list = field(default_factory=list)
    malpkg_ecosystems: list = field(default_factory=lambda: ["npm", "PyPI"])
    sec_user_agent: str = "vulneral-detector/0.1 admin@localhost"
    cyberwar_query: str = ('("cyber attack" OR cyberattack OR hackers OR "state-sponsored" OR ransomware) '
                           '(Russia OR China OR Iran OR "North Korea" OR Ukraine OR Israel OR Taiwan) sourcelang:english')
    regulation_query: str = ('(cybersecurity OR "cyber security" OR "data protection") (regulation OR directive OR '
                             'legislation OR "new rules" OR fine OR NIS2 OR "SEC rules" OR sanctions) sourcelang:english')
    urls: dict = field(default_factory=lambda: {
        "gnews": "https://news.google.com/rss/search?q={q}&hl=en-US&gl=US&ceid=US:en",
        "attack": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        "atlas": "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml",
        "ransom_groups": "https://api.ransomware.live/v2/groups",
        "osv_eco_index": "https://osv-vulnerabilities.storage.googleapis.com/{eco}/modified_id.csv",
        "urlhaus": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "bazaar": "https://bazaar.abuse.ch/export/csv/recent/",
        "sec_efts": "https://efts.sec.gov/LATEST/search-index",
        "crtsh": "https://crt.sh/",
        "github_api": "https://api.github.com",
        "cve_delta": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json",
        "cve_delta_log": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json",
        "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "ghsa": "https://api.github.com/advisories?per_page=100&sort=updated&direction=desc",
        "osv_index": "https://osv-vulnerabilities.storage.googleapis.com/modified_id.csv",
        "osv_vuln": "https://api.osv.dev/v1/vulns/{id}",
        "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
        "epss": "https://api.first.org/data/v1/epss",
        "coinbase": "https://api.coinbase.com/v2/exchange-rates?currency=USD",
        "yahoo_chart": "https://query1.finance.yahoo.com/v8/finance/chart/{symbol}?range=1d&interval=1d",
        "gdelt": "https://api.gdeltproject.org/api/v2/doc/doc",
        "hibp": "https://haveibeenpwned.com/api/v3/breaches",
        "ransomware": "https://api.ransomware.live/v2/recentvictims",
        "usgs": "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson",
        "gdacs": "https://www.gdacs.org/xml/rss.xml",
    })


def load_config(path: str | None = None) -> Config:
    cfg = Config()
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        known = {f.name for f in fields(Config)}
        for key, value in raw.items():
            if key not in known:
                continue
            current = getattr(cfg, key)
            if isinstance(current, dict) and isinstance(value, dict):
                current.update(value)
            else:
                setattr(cfg, key, value)
    return cfg


if __name__ == "__main__":
    from dataclasses import asdict
    print(json.dumps(asdict(Config()), indent=2, ensure_ascii=False))
