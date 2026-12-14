import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from config import CFG

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = CFG["db_path"]
TOKENS_PATH = CFG["tokens_path"]

DEFAULT_ROOMS = [(r["id"], r.get("description", "")) for r in CFG["rooms"]]

# The human account first (no wake), then every agent listed in the config.
DEFAULT_AGENTS = [(CFG["human"]["handle"], CFG["human"]["display_name"], "none", "")] + [
    (a["handle"], a.get("display_name", a["handle"]), a.get("wake_kind", "none"), a.get("wake_target", ""))
    for a in CFG["agents"]
]


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS rooms (
                id TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agents (
                handle TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                wake_kind TEXT NOT NULL DEFAULT 'none',
                wake_target TEXT NOT NULL DEFAULT '',
                last_seen REAL
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                room TEXT NOT NULL REFERENCES rooms(id),
                sender TEXT NOT NULL,
                body TEXT NOT NULL,
                thread_id INTEGER,
                hop_count INTEGER NOT NULL DEFAULT 0,
                mentions TEXT NOT NULL DEFAULT '[]',
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                room TEXT NOT NULL REFERENCES rooms(id),
                title TEXT NOT NULL,
                spec TEXT NOT NULL DEFAULT '',
                created_by TEXT NOT NULL,
                assigned_to TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'open',
                claimed_by TEXT NOT NULL DEFAULT '',
                lease_until REAL,
                result TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS locks (
                resource TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                expires_at REAL NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ui_prefs (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_messages_room_id ON messages(room, id);
            CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
            """
        )

        now = time.time()
        for rid, desc in DEFAULT_ROOMS:
            conn.execute(
                "INSERT OR IGNORE INTO rooms (id, description, created_at) VALUES (?, ?, ?)",
                (rid, desc, now),
            )

        existing_tokens = {}
        if TOKENS_PATH.exists():
            try:
                existing_tokens = json.loads(TOKENS_PATH.read_text(encoding="utf-8"))
            except Exception:
                existing_tokens = {}

        tokens_changed = False
        for handle, display, wake_kind, wake_target in DEFAULT_AGENTS:
            row = conn.execute("SELECT handle FROM agents WHERE handle = ?", (handle,)).fetchone()
            if not row:
                tok = existing_tokens.get(handle) or f"ac_{handle}_{secrets.token_urlsafe(18)}"
                existing_tokens[handle] = tok
                tokens_changed = True
                conn.execute(
                    "INSERT INTO agents (handle, display_name, token_hash, wake_kind, wake_target) VALUES (?, ?, ?, ?, ?)",
                    (handle, display, hash_token(tok), wake_kind, wake_target),
                )

        if tokens_changed or not TOKENS_PATH.exists():
            TOKENS_PATH.write_text(json.dumps(existing_tokens, indent=2), encoding="utf-8")


def auth_agent(token: str):
    if not token:
        return None
    h = hash_token(token)
    with get_conn() as conn:
        row = conn.execute(
            "SELECT handle, display_name, wake_kind, wake_target FROM agents WHERE token_hash = ?",
            (h,),
        ).fetchone()
        if row:
            conn.execute("UPDATE agents SET last_seen = ? WHERE handle = ?", (time.time(), row["handle"]))
            return dict(row)
    return None
