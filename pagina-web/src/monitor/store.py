from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from .models import Event, max_sev, now_iso, to_iso

PATCH_RANK = {None: 0, "desconocido": 0, "sin_parche": 1, "parche_disponible": 2}
LIST_KEYS = {"fixed_versions", "affected", "products", "sources", "country"}
BOOL_KEYS = {"exploited", "ransomware"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  eid TEXT UNIQUE NOT NULL,
  kind TEXT, severity TEXT, title TEXT, source TEXT,
  published_at TEXT, detected_at TEXT, url TEXT,
  tags TEXT, data TEXT, alert INTEGER DEFAULT 0, score INTEGER DEFAULT 0, updated_at TEXT, seq INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_events_seq ON events(seq);
CREATE INDEX IF NOT EXISTS ix_events_kind ON events(kind);
CREATE INDEX IF NOT EXISTS ix_events_score ON events(score);
CREATE INDEX IF NOT EXISTS ix_events_detected ON events(detected_at);
CREATE TABLE IF NOT EXISTS prices (symbol TEXT, ts TEXT, value REAL);
CREATE INDEX IF NOT EXISTS ix_prices ON prices(symbol, ts);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS catalog (
  type TEXT, cid TEXT, name TEXT, search TEXT, data TEXT, updated_at TEXT, PRIMARY KEY (type, cid)
);
CREATE INDEX IF NOT EXISTS ix_catalog_name ON catalog(type, name);
"""


def _union(a: list, b: list) -> list:
    out = list(a)
    for x in b:
        if x not in out:
            out.append(x)
    return out


def _merge_data(old: dict, new: dict) -> dict:
    out = dict(old)
    for k, v in new.items():
        if v is None or k == "updates":
            continue
        if k == "patch_status":
            if PATCH_RANK.get(v, 0) >= PATCH_RANK.get(out.get(k), 0):
                out[k] = v
        elif k in LIST_KEYS:
            out[k] = _union(list(out.get(k, [])), list(v))
        elif k in BOOL_KEYS:
            out[k] = bool(out.get(k)) or bool(v)
        else:
            out[k] = v
    return out


class Store:
    def __init__(self, path: str) -> None:
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            # En discos lentos (/mnt/c en WSL) sin esto las consultas tardan segundos.
            self.db.execute("PRAGMA synchronous=NORMAL")  # seguro con WAL
            self.db.execute("PRAGMA cache_size=-65536")  # 64 MB en memoria
        self.db.executescript(SCHEMA)
        self.db.commit()

    # ---- conversión ----
    @staticmethod
    def _to_event(row: sqlite3.Row) -> Event:
        return Event(
            id=row["eid"], kind=row["kind"], title=row["title"] or "", source=row["source"] or "",
            severity=row["severity"] or "info", published_at=row["published_at"] or "",
            detected_at=row["detected_at"] or "", url=row["url"] or "",
            tags=json.loads(row["tags"] or "[]"), data=json.loads(row["data"] or "{}"),
            alert=bool(row["alert"]), score=row["score"] or 0, rowid=row["id"], seq=row["seq"] or 0,
            updated_at=row["updated_at"] or "")

    def _next_seq(self) -> int:
        return self.db.execute("SELECT COALESCE(MAX(seq),0)+1 AS n FROM events").fetchone()["n"]

    # ---- eventos ----
    def get(self, eid: str) -> Event | None:
        with self._lock:
            row = self.db.execute("SELECT * FROM events WHERE eid=?", (eid,)).fetchone()
        return self._to_event(row) if row else None

    def exists(self, eid: str) -> bool:
        with self._lock:
            return self.db.execute("SELECT 1 FROM events WHERE eid=?", (eid,)).fetchone() is not None

    def upsert(self, e: Event, finalize=None) -> tuple[str, Event, int]:
        """Inserta o une un evento. Devuelve (estado, evento final, rowid).
        Estado: 'new', 'updated', 'alerted' (alert pasó de falso a verdadero) o 'same'."""
        with self._lock:
            if not e.detected_at:
                e.detected_at = now_iso()
            existing = self.get(e.id)
            if existing is None:
                merged = Event(**{**e.to_dict(), "rowid": 0})
                merged.data = _merge_data({}, merged.data)
                merged.data["sources"] = _union(list(merged.data.get("sources", [])), [e.source])
                merged.data.setdefault("updates", 0)
                if finalize:
                    merged = finalize(merged)
                merged.seq = self._next_seq()
                cur = self.db.execute(
                    "INSERT INTO events (eid,kind,severity,title,source,published_at,detected_at,url,tags,data,alert,score,updated_at,seq)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (merged.id, merged.kind, merged.severity, merged.title, merged.source, merged.published_at,
                     merged.detected_at, merged.url, json.dumps(merged.tags, ensure_ascii=False),
                     json.dumps(merged.data, ensure_ascii=False), int(merged.alert), merged.score, now_iso(), merged.seq))
                self.db.commit()
                merged.rowid = cur.lastrowid
                return "new", merged, merged.rowid

            before = existing.to_dict()
            m = Event(**before)
            m.tags = _union(existing.tags, e.tags)
            m.data = _merge_data(existing.data, e.data)
            m.data["sources"] = _union(list(m.data.get("sources", [])), [e.source])
            m.severity = max_sev(existing.severity, e.severity)
            m.alert = existing.alert or e.alert
            m.score = max(existing.score, e.score)
            if e.title and not existing.title:
                m.title = e.title
            if e.url and not existing.url:
                m.url = e.url
            if e.published_at and (not existing.published_at or e.published_at < existing.published_at):
                m.published_at = e.published_at
            if finalize:
                m = finalize(m)
                m.alert = existing.alert or m.alert
                m.severity = max_sev(existing.severity, m.severity)
            m.rowid = existing.rowid

            def sig(ev: Event):
                d = {k: v for k, v in ev.data.items() if k != "updates"}
                return (ev.title, ev.severity, ev.alert, ev.score, ev.url, ev.published_at,
                        json.dumps(ev.tags, sort_keys=True), json.dumps(d, sort_keys=True, default=str))

            if sig(m) == sig(existing):
                return "same", existing, existing.rowid

            def material(ev: Event):  # EPSS cambia a diario: se guarda, pero no cuenta como novedad
                d = {k: v for k, v in ev.data.items() if k not in ("updates", "epss", "sources", "affected")}
                return (ev.title, ev.severity, ev.alert, ev.url, ev.published_at, sorted(ev.tags), d)

            m.data["updates"] = int(existing.data.get("updates", 0)) + (material(m) != material(existing))
            m.seq = self._next_seq()
            self.db.execute(
                "UPDATE events SET severity=?,title=?,published_at=?,url=?,tags=?,data=?,alert=?,score=?,updated_at=?,seq=? WHERE id=?",
                (m.severity, m.title, m.published_at, m.url, json.dumps(m.tags, ensure_ascii=False),
                 json.dumps(m.data, ensure_ascii=False), int(m.alert), m.score, now_iso(), m.seq, existing.rowid))
            self.db.commit()
            status = "alerted" if (m.alert and not existing.alert) else "updated"
            return status, m, existing.rowid

    def list_events(self, kind=None, severity=None, q=None, only_alerts=False, patch_status=None,
                    country=None, limit=200, before=None, tag=None, exploited=False) -> list[Event]:
        where, args = [], []
        if tag:
            where.append("tags LIKE ?"); args.append(f'%"{tag}"%')
        if kind:
            where.append("kind=?"); args.append(kind)
        if severity:
            where.append("severity=?"); args.append(severity)
        if only_alerts:
            where.append("alert=1")
        if exploited:
            where.append("json_extract(data,'$.exploited')")
        if patch_status:
            where.append("json_extract(data,'$.patch_status')=?"); args.append(patch_status)
        if country:
            where.append("tags LIKE ?"); args.append(f'%"pais:{country}"%')
        if q:
            where.append("(title LIKE ? OR tags LIKE ? OR eid LIKE ?)")
            args += [f"%{q}%"] * 3
        if before:
            where.append("id < ?"); args.append(int(before))
        sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "")
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            rows = self.db.execute(sql, args).fetchall()
        return [self._to_event(r) for r in rows]

    # ---- catálogo (actores, técnicas de IA) ----
    def put_catalog(self, ctype: str, cid: str, name: str, data: dict, search: str = "") -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO catalog(type,cid,name,search,data,updated_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(type,cid) DO UPDATE SET name=excluded.name, search=excluded.search, "
                "data=excluded.data, updated_at=excluded.updated_at",
                (ctype, cid, name, (search or name).lower(), json.dumps(data, ensure_ascii=False), now_iso()))
            self.db.commit()

    def list_catalog(self, ctype: str, q: str | None = None, limit: int = 200, offset: int = 0) -> list[dict]:
        sql, args = "SELECT cid,name,data,updated_at FROM catalog WHERE type=?", [ctype]
        if q:
            sql += " AND search LIKE ?"; args.append(f"%{q.lower()}%")
        sql += " ORDER BY name COLLATE NOCASE LIMIT ? OFFSET ?"
        args += [int(limit), int(offset)]
        with self._lock:
            rows = self.db.execute(sql, args).fetchall()
        return [{**json.loads(r["data"]), "id": r["cid"], "name": r["name"], "updated_at": r["updated_at"]} for r in rows]

    def get_catalog(self, ctype: str, cid: str) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT cid,name,data,updated_at FROM catalog WHERE type=? AND cid=?",
                                (ctype, cid)).fetchone()
        return {**json.loads(r["data"]), "id": r["cid"], "name": r["name"], "updated_at": r["updated_at"]} if r else None

    def count_catalog(self, ctype: str) -> int:
        with self._lock:
            return self.db.execute("SELECT COUNT(*) AS n FROM catalog WHERE type=?", (ctype,)).fetchone()["n"]

    def events_mentioning(self, names: list[str], limit: int = 15) -> list[Event]:
        names = [n for n in dict.fromkeys(names) if len(n) >= 4][:12]
        if not names:
            return []
        clause = " OR ".join(["title LIKE ? OR tags LIKE ?"] * len(names))
        args: list = []
        for n in names:
            args += [f"%{n}%", f"%{n.lower()}%"]
        with self._lock:
            rows = self.db.execute(f"SELECT * FROM events WHERE {clause} ORDER BY id DESC LIMIT ?",
                                   args + [int(limit)]).fetchall()
        return [self._to_event(r) for r in rows]

    def list_iocs(self, ioc_type: str | None, limit: int = 5000) -> list[str]:
        sql, args = "SELECT json_extract(data,'$.value') AS v FROM events WHERE kind='ioc'", []
        if ioc_type:
            sql += " AND json_extract(data,'$.ioc_type')=?"; args.append(ioc_type)
        sql += " ORDER BY id DESC LIMIT ?"; args.append(int(limit))
        with self._lock:
            return [r["v"] for r in self.db.execute(sql, args).fetchall() if r["v"]]

    def list_directory(self, min_score: int, kind=None, q=None, limit: int = 200) -> list[Event]:
        where, args = ["score >= ?"], [int(min_score)]
        if kind:
            where.append("kind=?"); args.append(kind)
        if q:
            where.append("(title LIKE ? OR tags LIKE ? OR eid LIKE ?)"); args += [f"%{q}%"] * 3
        sql = "SELECT * FROM events WHERE " + " AND ".join(where) + " ORDER BY score DESC, id DESC LIMIT ?"
        args.append(int(limit))
        with self._lock:
            rows = self.db.execute(sql, args).fetchall()
        return [self._to_event(r) for r in rows]

    def since(self, seq: int) -> list[tuple[int, Event]]:
        """Eventos nuevos o modificados después de `seq`, en orden. Incluye cambios en filas antiguas."""
        with self._lock:
            rows = self.db.execute("SELECT * FROM events WHERE seq > ? ORDER BY seq ASC LIMIT 500", (int(seq),)).fetchall()
        return [(r["seq"], self._to_event(r)) for r in rows]

    def last_seq(self) -> int:
        with self._lock:
            row = self.db.execute("SELECT COALESCE(MAX(seq),0) AS m FROM events").fetchone()
        return row["m"]

    def recent_ids(self, kind="vuln", days=7, limit=100) -> list[str]:
        cutoff = to_iso(datetime.now(timezone.utc) - timedelta(days=days))
        with self._lock:
            rows = self.db.execute(
                "SELECT eid FROM events WHERE kind=? AND detected_at>=? AND eid LIKE 'CVE-%' ORDER BY id DESC LIMIT ?",
                (kind, cutoff, limit)).fetchall()
        return [r["eid"] for r in rows]

    def recent_by_kind(self, kind: str, hours: int = 6, limit: int = 300) -> list[Event]:
        cutoff = to_iso(datetime.now(timezone.utc) - timedelta(hours=hours))
        with self._lock:
            rows = self.db.execute(
                "SELECT * FROM events WHERE kind=? AND detected_at>=? ORDER BY id DESC LIMIT ?",
                (kind, cutoff, limit)).fetchall()
        return [self._to_event(r) for r in rows]

    def counts_today(self, hours: int = 24) -> dict[str, dict[str, int]]:
        cutoff = to_iso(datetime.now(timezone.utc) - timedelta(hours=hours))
        out: dict[str, dict[str, int]] = {}
        with self._lock:
            rows = self.db.execute(
                "SELECT kind, severity, COUNT(*) AS n FROM events WHERE detected_at>=? GROUP BY kind, severity",
                (cutoff,)).fetchall()
        for r in rows:
            out.setdefault(r["kind"], {})[r["severity"]] = r["n"]
        return out

    def count_tag(self, tag: str, hours: int | None = None) -> int:
        sql, args = "SELECT COUNT(*) AS n FROM events WHERE tags LIKE ?", [f'%"{tag}"%']
        if hours:
            sql += " AND detected_at>=?"; args.append(to_iso(datetime.now(timezone.utc) - timedelta(hours=hours)))
        with self._lock:
            return self.db.execute(sql, args).fetchone()["n"]

    def count_alerts(self, hours: int = 24) -> int:
        cutoff = to_iso(datetime.now(timezone.utc) - timedelta(hours=hours))
        with self._lock:
            return self.db.execute("SELECT COUNT(*) AS n FROM events WHERE alert=1 AND detected_at>=?",
                                   (cutoff,)).fetchone()["n"]

    def totals(self) -> dict[str, int]:
        with self._lock:
            rows = self.db.execute("SELECT kind, COUNT(*) AS n FROM events GROUP BY kind").fetchall()
        return {r["kind"]: r["n"] for r in rows}

    def counts_by_country(self, hours: int = 72) -> dict[str, int]:
        cutoff = to_iso(datetime.now(timezone.utc) - timedelta(hours=hours))
        out: dict[str, int] = {}
        with self._lock:
            rows = self.db.execute(
                "SELECT tags FROM events WHERE kind='diplomacy' AND detected_at>=?", (cutoff,)).fetchall()
        for r in rows:
            for t in json.loads(r["tags"] or "[]"):
                if t.startswith("pais:"):
                    out[t[5:]] = out.get(t[5:], 0) + 1
        return out

    # ---- precios ----
    def add_price(self, symbol: str, value: float, ts: str) -> None:
        with self._lock:
            self.db.execute("INSERT INTO prices VALUES (?,?,?)", (symbol, ts, float(value)))
            self.db.commit()

    def price_at_or_before(self, symbol: str, ts: str) -> float | None:
        with self._lock:
            row = self.db.execute(
                "SELECT value FROM prices WHERE symbol=? AND ts<=? ORDER BY ts DESC LIMIT 1", (symbol, ts)).fetchone()
        return row["value"] if row else None

    def oldest_price(self, symbol: str) -> tuple[str, float] | None:
        with self._lock:
            row = self.db.execute(
                "SELECT ts, value FROM prices WHERE symbol=? ORDER BY ts ASC LIMIT 1", (symbol,)).fetchone()
        return (row["ts"], row["value"]) if row else None

    def latest_prices(self) -> dict[str, float]:
        with self._lock:
            rows = self.db.execute(
                "SELECT p.symbol, p.value FROM prices p JOIN "
                "(SELECT symbol, MAX(ts) AS mts FROM prices GROUP BY symbol) m "
                "ON p.symbol=m.symbol AND p.ts=m.mts").fetchall()
        return {r["symbol"]: r["value"] for r in rows}

    def price_history(self, hours: int = 168, points: int = 120) -> dict[str, list]:
        cutoff = to_iso(datetime.now(timezone.utc) - timedelta(hours=hours))
        with self._lock:
            rows = self.db.execute("SELECT symbol, ts, value FROM prices WHERE ts>=? ORDER BY ts, rowid",
                                   (cutoff,)).fetchall()
        series: dict[str, list] = {}
        for r in rows:
            series.setdefault(r["symbol"], []).append([r["ts"], r["value"]])
        for sym, s in series.items():
            step = -(-len(s) // points)  # techo: como mucho `points`, más el último
            series[sym] = s[::step] + ([s[-1]] if (len(s) - 1) % step else [])
        return series

    # ---- estado ----
    def get_state(self, key: str) -> str | None:
        with self._lock:
            row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def set_state(self, key: str, value: str) -> None:
        with self._lock:
            self.db.execute("INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (key, value))
            self.db.commit()
