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
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS chat_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            created_at TEXT,
            updated_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            role TEXT,
            content TEXT,
            actions TEXT,
            created_at TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            job_id TEXT,
            session_id INTEGER,
            target TEXT,
            title TEXT,
            severity TEXT,
            category TEXT,
            location TEXT,
            created_at TEXT,
            data TEXT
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


# ---------------------------------------------------------------- assistant chats
def create_chat_session(title="New chat"):
    conn = get_conn()
    now = _now()
    cur = conn.execute(
        "INSERT INTO chat_sessions (title, created_at, updated_at) VALUES (?,?,?)",
        (title or "New chat", now, now),
    )
    conn.commit()
    sid = cur.lastrowid
    conn.close()
    return sid


def list_chat_sessions(limit=60):
    conn = get_conn()
    rows = conn.execute(
        "SELECT s.id, s.title, s.created_at, s.updated_at, "
        "(SELECT COUNT(*) FROM chat_messages m WHERE m.session_id = s.id) AS message_count "
        "FROM chat_sessions s ORDER BY s.updated_at DESC, s.id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_chat_session(session_id):
    conn = get_conn()
    row = conn.execute("SELECT * FROM chat_sessions WHERE id=?", (session_id,)).fetchone()
    if not row:
        conn.close()
        return None
    msgs = conn.execute(
        "SELECT id, role, content, actions, created_at FROM chat_messages "
        "WHERE session_id=? ORDER BY id ASC",
        (session_id,),
    ).fetchall()
    conn.close()
    session = dict(row)
    out_msgs = []
    for m in msgs:
        d = dict(m)
        try:
            d["actions"] = json.loads(d.get("actions") or "[]")
        except Exception:  # noqa
            d["actions"] = []
        out_msgs.append(d)
    session["messages"] = out_msgs
    return session


def insert_chat_message(session_id, role, content, actions=None):
    conn = get_conn()
    now = _now()
    cur = conn.execute(
        "INSERT INTO chat_messages (session_id, role, content, actions, created_at) VALUES (?,?,?,?,?)",
        (session_id, role, content or "", json.dumps(actions or [], ensure_ascii=False), now),
    )
    conn.execute("UPDATE chat_sessions SET updated_at=? WHERE id=?", (now, session_id))
    conn.commit()
    mid = cur.lastrowid
    conn.close()
    return mid


def delete_chat_session(session_id):
    conn = get_conn()
    conn.execute("DELETE FROM chat_messages WHERE session_id=?", (session_id,))
    conn.execute("DELETE FROM findings WHERE session_id=?", (session_id,))
    conn.execute("DELETE FROM chat_sessions WHERE id=?", (session_id,))
    conn.commit()
    conn.close()


def chat_stats():
    conn = get_conn()
    sessions = conn.execute("SELECT COUNT(*) c FROM chat_sessions").fetchone()["c"]
    messages = conn.execute("SELECT COUNT(*) c FROM chat_messages").fetchone()["c"]
    conn.close()
    return {"sessions": sessions, "messages": messages}


# ---------------------------------------------------------------- findings
def _finding_row(row):
    d = {}
    try:
        d = json.loads(row["data"] or "{}")
    except Exception:  # noqa
        d = {}
    d.update({"id": row["id"], "job_id": row["job_id"], "session_id": row["session_id"],
              "target": row["target"], "title": row["title"], "severity": row["severity"],
              "category": row["category"], "location": row["location"],
              "created_at": row["created_at"]})
    return d


def insert_finding(job_id, session_id, finding) -> int:
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO findings (job_id, session_id, target, title, severity, category, location, created_at, data) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (job_id, session_id, finding.get("target", ""), finding.get("title", ""),
         finding.get("severity", "info"), finding.get("category", ""),
         finding.get("location", ""), _now(), json.dumps(finding, ensure_ascii=False)),
    )
    conn.commit()
    fid = cur.lastrowid
    conn.close()
    return fid


def list_findings(session_id=None, limit=200):
    """List findings. session_id: int -> that session; 'none' -> unscoped; None -> all."""
    conn = get_conn()
    limit = max(1, min(500, int(limit or 200)))
    if session_id == "none":
        rows = conn.execute("SELECT * FROM findings WHERE session_id IS NULL ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
    elif session_id is not None:
        rows = conn.execute("SELECT * FROM findings WHERE session_id=? ORDER BY id ASC LIMIT ?", (int(session_id), limit)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM findings ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [_finding_row(r) for r in rows]


def get_finding(fid):
    conn = get_conn()
    row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    conn.close()
    return _finding_row(row) if row else None


def update_finding_data(fid, finding):
    conn = get_conn()
    conn.execute("UPDATE findings SET data=? WHERE id=?", (json.dumps(finding, ensure_ascii=False), fid))
    conn.commit()
    conn.close()


def delete_finding(fid):
    conn = get_conn()
    conn.execute("DELETE FROM findings WHERE id=?", (fid,))
    conn.commit()
    conn.close()


def delete_session_findings(session_id):
    conn = get_conn()
    conn.execute("DELETE FROM findings WHERE session_id=?", (session_id,))
    conn.commit()
    conn.close()


def finding_stats():
    conn = get_conn()
    rows = conn.execute("SELECT severity, COUNT(*) c FROM findings GROUP BY severity").fetchall()
    conn.close()
    return {r["severity"]: r["c"] for r in rows}
