"""Tiny SQLite store for scan history, wordlists, search cache and stats."""
import json
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from . import config

DB_PATH = config.DATA_DIR / "homand.db"


def _now():
    return datetime.utcnow().isoformat() + "Z"


def get_conn():
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT,
            query TEXT,
            status TEXT,
            result TEXT,
            report TEXT,
            created_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS wordlists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            path TEXT,
            rows INTEGER,
            source TEXT,
            created_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS search_cache (
            query TEXT PRIMARY KEY,
            results TEXT,
            created_at REAL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS page_cache (
            url TEXT PRIMARY KEY,
            text TEXT,
            created_at REAL
        )
        """
    )
    conn.commit()
    conn.close()


_SEARCH_TTL = 3600.0


def get_cached_search(query):
    conn = get_conn()
    row = conn.execute("SELECT results, created_at FROM search_cache WHERE query=?", (query,)).fetchone()
    conn.close()
    if not row:
        return None
    if time.time() - row["created_at"] > _SEARCH_TTL:
        return None
    try:
        return json.loads(row["results"])
    except Exception:  # noqa
        return None


def put_cached_search(query, results):
    conn = get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO search_cache (query, results, created_at) VALUES (?,?,?)",
        (query, json.dumps(results, ensure_ascii=False), time.time()),
    )
    conn.commit()
    conn.close()


_PAGE_TTL = 3600.0


def get_cached_page(url):
    conn = get_conn()
    row = conn.execute("SELECT text, created_at FROM page_cache WHERE url=?", (url,)).fetchone()
    conn.close()
    if not row:
        return None
    if time.time() - row["created_at"] > _PAGE_TTL:
        return None
    return row["text"]


def put_cached_page(url, text):
    conn = get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO page_cache (url, text, created_at) VALUES (?,?,?)",
        (url, text, time.time()),
    )
    conn.commit()
    conn.close()


def insert_scan(kind, query, status, result, report="") -> int:
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO scans (kind, query, status, result, report, created_at) VALUES (?,?,?,?,?,?)",
        (kind, query, status, json.dumps(result, ensure_ascii=False), report, _now()),
    )
    conn.commit()
    rid = cur.lastrowid
    conn.close()
    return rid


def update_scan(scan_id, status, result, report=""):
    conn = get_conn()
    conn.execute(
        "UPDATE scans SET status=?, result=?, report=? WHERE id=?",
        (status, json.dumps(result, ensure_ascii=False), report, scan_id),
    )
    conn.commit()
    conn.close()


def get_scan(scan_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["result"] = json.loads(d["result"] or "{}")
    return d


def list_scans(limit=50):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["result"] = json.loads(d["result"] or "{}")
        except Exception:
            d["result"] = {}
        out.append(d)
    return out


def delete_scan(scan_id):
    conn = get_conn()
    conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    conn.commit()
    conn.close()


def clear_scans():
    conn = get_conn()
    conn.execute("DELETE FROM scans")
    conn.commit()
    conn.close()


def insert_wordlist(name, path, rows, source):
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO wordlists (name, path, rows, source, created_at) VALUES (?,?,?,?,?)",
        (name, str(path), rows, source, _now()),
    )
    conn.commit()
    wid = cur.lastrowid
    conn.close()
    return wid


def list_wordlists():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM wordlists ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_wordlist(wid):
    conn = get_conn()
    row = conn.execute("SELECT path FROM wordlists WHERE id=?", (wid,)).fetchone()
    conn.execute("DELETE FROM wordlists WHERE id=?", (wid,))
    conn.commit()
    conn.close()
    if row and row["path"] and Path(row["path"]).exists():
        try:
            Path(row["path"]).unlink()
        except OSError:
            pass


def stats():
    conn = get_conn()
    scans = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
    identities = conn.execute("SELECT COUNT(*) c FROM scans WHERE kind='identity'").fetchone()["c"]
    tools = conn.execute("SELECT COUNT(*) c FROM scans WHERE kind LIKE 'tool:%'").fetchone()["c"]
    wl = conn.execute("SELECT COUNT(*) c FROM wordlists").fetchone()["c"]
    conn.close()
    return {"scans": scans, "identities": identities, "tools": tools, "wordlists": wl}
