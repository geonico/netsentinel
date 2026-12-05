"""SQLite storage. One connection per thread; WAL mode for concurrent readers."""
import sqlite3
import threading
from contextlib import contextmanager

from . import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS credentials (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, username TEXT NOT NULL DEFAULT '',
  password_enc TEXT, enable_enc TEXT, snmp_enc TEXT, port INTEGER NOT NULL DEFAULT 22,
  created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, hostname TEXT NOT NULL, ip TEXT NOT NULL, platform TEXT NOT NULL,
  vendor TEXT, model TEXT, os TEXT, serial TEXT, role TEXT, site TEXT, uptime TEXT,
  credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'unknown', last_seen TEXT, last_backup TEXT, last_attempt TEXT,
  last_error TEXT, added_via TEXT, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS config_versions (
  id INTEGER PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  version INTEGER NOT NULL, ts TEXT NOT NULL, text TEXT NOT NULL, sha256 TEXT NOT NULL,
  summary TEXT, source TEXT, user TEXT, added INTEGER DEFAULT 0, removed INTEGER DEFAULT 0,
  lines INTEGER DEFAULT 0, UNIQUE(device_id, version));
CREATE TABLE IF NOT EXISTS fw_rule_stats (
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, rule_key TEXT NOT NULL,
  first_seen TEXT NOT NULL, hits INTEGER, last_hit TEXT, updated TEXT,
  PRIMARY KEY (device_id, rule_key));
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, target TEXT, started TEXT NOT NULL, finished TEXT,
  status TEXT NOT NULL, message TEXT, user TEXT, total INTEGER DEFAULT 0, done INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS discovery (
  ip TEXT PRIMARY KEY, cidr TEXT, state TEXT, sysname TEXT, sysdescr TEXT, vendor TEXT,
  platform TEXT, model TEXT, os TEXT, ssh_banner TEXT, ts TEXT, demo TEXT);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS demo_state (
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, state TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_versions_device ON config_versions(device_id, version);
CREATE INDEX IF NOT EXISTS ix_jobs_started ON jobs(started);
"""

_local = threading.local()
_init_lock = threading.Lock()
_initialised = set()


def conn():
    c = getattr(_local, "conn", None)
    path = str(settings.DB_PATH)
    if c is None or getattr(_local, "path", None) != path:
        settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(path, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        c.execute("PRAGMA journal_mode = WAL")
        c.execute("PRAGMA busy_timeout = 30000")
        _local.conn, _local.path = c, path
        with _init_lock:
            if path not in _initialised:
                c.executescript(SCHEMA)
                _initialised.add(path)
    return c


def q(sql, args=()):
    return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql, args=()):
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def run(sql, args=()):
    cur = conn().execute(sql, args)
    return cur.lastrowid


@contextmanager
def tx():
    c = conn()
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
        c.execute("COMMIT")
    except Exception:
        c.execute("ROLLBACK")
        raise


def get_setting(key, default=None):
    r = one("SELECT value FROM settings WHERE key = ?", (key,))
    return r["value"] if r else default


def set_setting(key, value):
    run("INSERT INTO settings(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
