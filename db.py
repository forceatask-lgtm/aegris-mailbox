import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def resolve_db_path():
    env_path = os.environ.get("DB_PATH")
    if env_path:
        return env_path
    cpanel_default = "/home/teamzugu/shared_store.db"
    if os.path.isdir(os.path.dirname(cpanel_default)):
        return cpanel_default
    return os.path.abspath(os.path.join(BASE_DIR, "..", "shared_store.db"))


DB_PATH = resolve_db_path()


def get_db():
    db_dir = os.path.dirname(os.path.abspath(DB_PATH))
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000;")
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.OperationalError:
        pass
    return conn


@contextmanager
def db_conn():
    conn = get_db()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def parse_price(price_text):
    cleaned = str(price_text or "").replace(",", "")
    m = re.search(r"\d+(?:\.\d+)?", cleaned)
    return float(m.group(0)) if m else 0.0


def utc_now():
    return datetime.now(timezone.utc)


def compute_expires_at(minutes):
    if minutes is None or int(minutes) <= 0:
        return None
    return (utc_now() + timedelta(minutes=int(minutes))).replace(microsecond=0).isoformat()


def parse_iso_utc(value):
    if not value:
        return None
    try:
        s = str(value).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def remaining_seconds(expires_at):
    dt = parse_iso_utc(expires_at)
    if dt is None:
        return None
    diff = int((dt - utc_now()).total_seconds())
    return max(0, diff)


def is_expired(expires_at):
    rem = remaining_seconds(expires_at)
    return rem is not None and rem <= 0


def format_remaining(expires_at):
    rem = remaining_seconds(expires_at)
    if rem is None:
        return "Unlimited"
    if rem <= 0:
        return "Expired"
    days, rem = divmod(rem, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h left"
    if hours > 0:
        return f"{hours}h {mins}m left"
    if mins > 0:
        return f"{mins}m {secs}s left"
    return f"{secs}s left"


def ensure_column(conn, table_name, column_name, column_def):
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
    if column_name not in cols:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_def}")


def init_db():
    with db_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                price TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS mail_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                email TEXT DEFAULT '',
                client_id TEXT DEFAULT '',
                refresh_token TEXT DEFAULT '',
                note TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                expires_at TEXT DEFAULT NULL,
                daily_limit INTEGER DEFAULT 400,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS mailbox_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                login_username TEXT NOT NULL UNIQUE,
                login_password_hash TEXT NOT NULL,
                provider TEXT DEFAULT 'manual',
                email_address TEXT DEFAULT '',
                client_id TEXT DEFAULT '',
                refresh_token TEXT DEFAULT '',
                note TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                expires_at TEXT DEFAULT NULL
            );
            CREATE TABLE IF NOT EXISTS email_pool (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL DEFAULT 'outlook',
                email TEXT NOT NULL UNIQUE,
                password TEXT DEFAULT '',
                client_id TEXT DEFAULT '',
                refresh_token TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'available',
                assigned_to INTEGER DEFAULT NULL,
                assigned_source TEXT DEFAULT NULL,
                platform TEXT DEFAULT '',
                task_notes TEXT DEFAULT '',
                expires_at TEXT DEFAULT NULL,
                used_at TEXT DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS email_platform_uses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pool_id INTEGER DEFAULT NULL,
                email TEXT NOT NULL,
                platform TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'used',
                task_notes TEXT DEFAULT '',
                assigned_to INTEGER DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS temp_mailboxes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_account_id INTEGER NOT NULL,
                kind TEXT NOT NULL,
                address TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'assigned',
                platform TEXT DEFAULT '',
                task_notes TEXT DEFAULT '',
                mailtm_password TEXT DEFAULT '',
                mailtm_token TEXT DEFAULT '',
                expires_at TEXT DEFAULT NULL,
                used_at TEXT DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS mailbox_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_account_id INTEGER,
                recipient TEXT DEFAULT '',
                sender TEXT DEFAULT '',
                subject TEXT DEFAULT '',
                body TEXT DEFAULT '',
                received_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS payment_methods (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                method_type TEXT NOT NULL DEFAULT 'mobile',
                account_number TEXT NOT NULL,
                account_name TEXT DEFAULT '',
                instructions TEXT DEFAULT '',
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                order_code TEXT NOT NULL UNIQUE,
                customer_name TEXT NOT NULL,
                customer_contact TEXT NOT NULL,
                items_json TEXT NOT NULL,
                total_amount REAL NOT NULL DEFAULT 0,
                payment_method_name TEXT NOT NULL,
                payment_account TEXT DEFAULT '',
                transaction_id TEXT NOT NULL,
                note TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        ensure_column(conn, "mail_users", "is_active", "INTEGER DEFAULT 1")
        ensure_column(conn, "mail_users", "expires_at", "TEXT DEFAULT NULL")
        ensure_column(conn, "mail_users", "daily_limit", "INTEGER DEFAULT 400")
        ensure_column(conn, "mailbox_accounts", "is_active", "INTEGER DEFAULT 1")
        ensure_column(conn, "mailbox_accounts", "expires_at", "TEXT DEFAULT NULL")
        ensure_column(conn, "email_pool", "platform", "TEXT DEFAULT ''")
        ensure_column(conn, "email_pool", "task_notes", "TEXT DEFAULT ''")
        ensure_column(conn, "temp_mailboxes", "status", "TEXT NOT NULL DEFAULT 'assigned'")
        ensure_column(conn, "temp_mailboxes", "platform", "TEXT DEFAULT ''")
        ensure_column(conn, "temp_mailboxes", "task_notes", "TEXT DEFAULT ''")
        ensure_column(conn, "temp_mailboxes", "mailtm_password", "TEXT DEFAULT ''")
        ensure_column(conn, "temp_mailboxes", "mailtm_token", "TEXT DEFAULT ''")
        ensure_column(conn, "temp_mailboxes", "expires_at", "TEXT DEFAULT NULL")
        ensure_column(conn, "temp_mailboxes", "used_at", "TEXT DEFAULT NULL")
        ensure_column(conn, "products", "image_url", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "code", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "name", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "method_type", "TEXT NOT NULL DEFAULT 'mobile'")
        ensure_column(conn, "payment_methods", "account_number", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "account_name", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "instructions", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "is_active", "INTEGER DEFAULT 1")
        ensure_column(conn, "orders", "order_code", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "customer_name", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "customer_contact", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "items_json", "TEXT DEFAULT '[]'")
        ensure_column(conn, "orders", "total_amount", "REAL NOT NULL DEFAULT 0")
        ensure_column(conn, "orders", "payment_method_name", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "payment_account", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "transaction_id", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "note", "TEXT DEFAULT ''")
        ensure_column(conn, "orders", "status", "TEXT NOT NULL DEFAULT 'pending'")
