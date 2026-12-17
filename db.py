"""
db.py  -  The database (SQLite). SQLite is a real database stored in one file
(instance/veriflow.db). It needs no installation and handles very large data.

All queries use "?" placeholders, which blocks SQL-injection attacks.
"""
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('borrower', 'lender')),
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until  TEXT,
    created_at    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS applications (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    full_name       TEXT    NOT NULL,
    cnic_encrypted  TEXT    NOT NULL,      -- CNIC stored encrypted
    cnic_last4      TEXT    NOT NULL,      -- only this part is shown to lenders
    cnic_hash       TEXT    NOT NULL,      -- used to spot duplicate identities
    phone           TEXT    NOT NULL,
    city            TEXT    NOT NULL,
    business_type   TEXT    NOT NULL,
    business_idea   TEXT    NOT NULL,
    loan_amount     INTEGER NOT NULL,
    id_front        TEXT    NOT NULL,
    id_back         TEXT    NOT NULL,
    selfie          TEXT    NOT NULL,
    ip_address      TEXT,
    user_agent      TEXT,
    risk_score      INTEGER NOT NULL,
    risk_level      TEXT    NOT NULL,
    signals         TEXT    NOT NULL,      -- JSON list of risk indicators
    status          TEXT    NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'in_review', 'approved', 'rejected')),
    reviewer_notes  TEXT,
    reviewed_by     INTEGER REFERENCES users(id),
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    action     TEXT NOT NULL,
    detail     TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_app_status  ON applications(status);
CREATE INDEX IF NOT EXISTS idx_app_risk    ON applications(risk_level);
CREATE INDEX IF NOT EXISTS idx_app_created ON applications(created_at);
CREATE INDEX IF NOT EXISTS idx_app_hash    ON applications(cnic_hash);
CREATE INDEX IF NOT EXISTS idx_app_phone   ON applications(phone);
"""


def now() -> str:
    """Current time in UTC as text."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_db() -> sqlite3.Connection:
    """One database connection per web request."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA journal_mode = WAL")
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app):
    """Create all tables (safe to run many times)."""
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def log_action(user_id, action, detail="", ip=""):
    """Write a line to the audit log (who did what, when)."""
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (user_id, action, detail, ip_address, created_at) VALUES (?,?,?,?,?)",
        (user_id, action, detail, ip, now()),
    )
    db.commit()
