from __future__ import annotations

from .collectors.advisories import AdvisoriesCollector
from .collectors.cve_org import CveOrgCollector
from .collectors.diplomacy import DiplomacyRssCollector, GdeltCollector
from .collectors.epss import EpssCollector
from .collectors.extra import (GdacsCollector, HibpCollector, RansomwareCollector, StatusFeedCollector,
                               UsgsCollector, WhoCollector)
from .collectors.kev import KevCollector
from .collectors.markets import MarketsCollector, StocksCollector
from .collectors.nvd import NvdCollector
from .collectors.osv import OsvCollector
from .collectors.security import (AbuseChCollector, AtlasCollector, AttackCollector, CertWatchCollector,
                                  DetectionCollector, GdeltTopicCollector, MalPackagesCollector,
                                  RansomGroupsCollector, SecEdgarCollector, SecFeedCollector)
from .collectors.vendor_rss import VendorRssCollector
from .config import Config
from .store import Store


def build_collectors(store: Store, cfg: Config) -> list:
    return [
        CveOrgCollector(store, cfg), KevCollector(cfg), AdvisoriesCollector(store, cfg), OsvCollector(store, cfg),
        NvdCollector(store, cfg), EpssCollector(store, cfg), VendorRssCollector(cfg),
        MarketsCollector(store, cfg), StocksCollector(cfg),
        GdeltCollector(store, cfg), DiplomacyRssCollector(store, cfg),
        HibpCollector(store, cfg), RansomwareCollector(cfg), StatusFeedCollector(cfg),
        UsgsCollector(cfg), GdacsCollector(cfg), WhoCollector(cfg),
        AttackCollector(store, cfg), RansomGroupsCollector(store, cfg), AtlasCollector(store, cfg),
        AbuseChCollector(cfg), MalPackagesCollector(store, cfg), SecFeedCollector(cfg), SecEdgarCollector(cfg),
        DetectionCollector(store, cfg), CertWatchCollector(store, cfg),
        GdeltTopicCollector("cyberwar", "cyberwar", cfg.cyberwar_query, ["guerra-cibernetica"], cfg),
        GdeltTopicCollector("regulation", "regulation", cfg.regulation_query, ["regulacion"], cfg, "1d"),
    ]
