import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'data', 'openclaw.db')

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT,
        role TEXT,
        content TEXT,
        agent TEXT,
        timestamp TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS ioc_cache (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ioc TEXT UNIQUE,
        result TEXT,
        timestamp TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT,
        severity TEXT,
        status TEXT,
        details TEXT,
        created_at TEXT,
        updated_at TEXT
    )''')
    conn.commit()
    conn.close()

def save_message(session_id: str, role: str, content: str, agent: str = "orchestrator"):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO sessions (session_id, role, content, agent, timestamp) VALUES (?,?,?,?,?)",
        (session_id, role, content, agent, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()

def get_history(session_id: str, limit: int = 20) -> list:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "SELECT role, content, agent FROM sessions WHERE session_id=? ORDER BY id DESC LIMIT ?",
        (session_id, limit)
    )
    rows = c.fetchall()
    conn.close()
    return [{"role": r[0], "content": r[1], "agent": r[2]} for r in reversed(rows)]

def cache_ioc(ioc: str, result: dict):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT OR REPLACE INTO ioc_cache (ioc, result, timestamp) VALUES (?,?,?)",
        (ioc, json.dumps(result), datetime.now().isoformat())
    )
    conn.commit()
    conn.close()

def get_cached_ioc(ioc: str) -> dict | None:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT result FROM ioc_cache WHERE ioc=?", (ioc,))
    row = c.fetchone()
    conn.close()
    return json.loads(row[0]) if row else None

def save_incident(title: str, severity: str, details: str) -> int:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute(
        "INSERT INTO incidents (title, severity, status, details, created_at, updated_at) VALUES (?,?,?,?,?,?)",
        (title, severity, "open", details, now, now)
    )
    incident_id = c.lastrowid
    conn.commit()
    conn.close()
    return incident_id

def list_incidents() -> list:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, title, severity, status, created_at FROM incidents ORDER BY id DESC LIMIT 50")
    rows = c.fetchall()
    conn.close()
    return [{"id": r[0], "title": r[1], "severity": r[2], "status": r[3], "created_at": r[4]} for r in rows]

init_db()
