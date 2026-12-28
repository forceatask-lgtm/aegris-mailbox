import json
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


DEFAULT_STATS = [
    {"value": "500+", "label": "Clients Served"},
    {"value": "99.9%", "label": "Uptime & Reliability"},
    {"value": "24/7", "label": "Active Support"},
    {"value": "Fast", "label": "Instant Delivery"},
]

DEFAULT_PACKAGES = [
    {
        "tier_key": "starter",
        "name": "Starter",
        "billing_label": "One-Time Setup",
        "price_text": "BDT 8,000–15,000",
        "price_suffix": "",
        "features": "\n".join([
            "Logo, Palette, Fonts & 4 Social Pages",
            "Landing Page + Chat Integration",
            "10 Custom Launch Posts",
            "2 Launch Reels / Shorts",
            "Paid Ads: Optional Add-on",
        ]),
        "cta_label": "Get Started",
        "cta_url": "/services",
        "badge_text": "",
        "is_featured": 0,
        "accent": "sky",
        "sort_order": 1,
        "is_active": 1,
    },
    {
        "tier_key": "growth",
        "name": "Growth",
        "billing_label": "Monthly Retainer",
        "price_text": "BDT 15,000–25,000",
        "price_suffix": "/mo",
        "features": "\n".join([
            "Ongoing Brand Consistency",
            "Offer, Banner Updates & Fixes",
            "15–20 Branded Posts / mo",
            "4–8 Reels, TikToks & Shorts",
            "Meta or Google Ads + Report",
        ]),
        "cta_label": "Start Growth",
        "cta_url": "/services",
        "badge_text": "Most Popular",
        "is_featured": 1,
        "accent": "emerald",
        "sort_order": 2,
        "is_active": 1,
    },
    {
        "tier_key": "pro",
        "name": "Pro",
        "billing_label": "Monthly Retainer",
        "price_text": "BDT 30,000–50,000",
        "price_suffix": "/mo",
        "features": "\n".join([
            "Full Creative Direction",
            "Priority Web & Funnel Updates",
            "25–30 Branded Posts / mo",
            "8–12 Edited Videos / mo",
            "Meta + Google Ads Weekly Optimization",
        ]),
        "cta_label": "Go Pro",
        "cta_url": "/services",
        "badge_text": "",
        "is_featured": 0,
        "accent": "indigo",
        "sort_order": 3,
        "is_active": 1,
    },
]


DEFAULT_MAILBOX_PLANS = [
    {
        "tier_key": "silver",
        "name": "Silver Package",
        "badge_text": "Server Rental",
        "price_text": "BDT 20",
        "subtitle": "Limited & Unlimited Time Access",
        "features": "\n".join([
            "1 Hour — BDT 20",
            "12 Hours — BDT 100",
            "24h / Weekly / Monthly Plans",
            "Instant OTP Auto-Fetch",
        ]),
        "cta_label": "Choose Silver Package",
        "cta_url": "/services",
        "accent": "sky",
        "is_featured": 0,
        "sort_order": 1,
        "is_active": 1,
    },
    {
        "tier_key": "premium",
        "name": "Premium Service",
        "badge_text": "All-Inclusive",
        "price_text": "Est. BDT 1–5 / email",
        "subtitle": "We Provide All Emails For You",
        "features": "\n".join([
            "We Provide All Emails",
            "Gmail, Outlook & Hotmail",
            "Est. BDT 1–5 / email",
            "Billed After 24h or Custom Term",
        ]),
        "cta_label": "Choose Premium Service",
        "cta_url": "/services",
        "accent": "emerald",
        "is_featured": 1,
        "sort_order": 2,
        "is_active": 1,
    },
]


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
                image_url TEXT DEFAULT '',
                features TEXT DEFAULT '',
                delivery_time TEXT DEFAULT 'Instant / Within 24h',
                support_info TEXT DEFAULT '24/7 Support Included',
                stock_label TEXT DEFAULT 'Available',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS customers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                phone TEXT DEFAULT '',
                password_hash TEXT NOT NULL,
                is_active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS portfolio_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                company_name TEXT NOT NULL DEFAULT 'Task Force Aegris',
                hero_badge TEXT DEFAULT 'DIGITAL SOLUTIONS & IT SERVICES',
                hero_title TEXT NOT NULL DEFAULT 'Powering Digital Growth with Precision & Security',
                hero_subtitle TEXT NOT NULL DEFAULT 'We deliver reliable digital products, managed services, and scalable subscriptions built for modern teams and individuals.',
                about_title TEXT DEFAULT 'Who We Are',
                about_text TEXT DEFAULT 'Task Force Aegris is a technology-driven digital solutions company specializing in high-reliability accounts, cloud automation, web systems, and tailored IT subscriptions. Every service is backed by responsive human support and transparent delivery.',
                mission_text TEXT DEFAULT 'To make secure, verified, and high-performance digital tools accessible with fast turnaround and dedicated post-purchase care.',
                stats_json TEXT DEFAULT '[]',
                contact_email TEXT DEFAULT 'support@teamaegris.online',
                contact_phone TEXT DEFAULT '',
                banner_image TEXT DEFAULT '/static/images/logo.jpg',
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS portfolio_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                category TEXT DEFAULT 'Project',
                summary TEXT NOT NULL,
                full_description TEXT DEFAULT '',
                image_url TEXT DEFAULT '',
                client_name TEXT DEFAULT '',
                project_url TEXT DEFAULT '',
                is_featured INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS package_section (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                title TEXT NOT NULL DEFAULT 'Core Service Packages',
                subtitle TEXT NOT NULL DEFAULT 'Tailored digital solutions to launch and scale your brand presence',
                footer_note TEXT DEFAULT 'Paid ad spend is billed separately from management fees. À la carte services are also available.',
                is_visible INTEGER DEFAULT 1,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS mailbox_plans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tier_key TEXT DEFAULT 'custom',
                name TEXT NOT NULL,
                badge_text TEXT DEFAULT '',
                price_text TEXT DEFAULT '',
                subtitle TEXT DEFAULT '',
                features TEXT DEFAULT '',
                cta_label TEXT DEFAULT 'Activate Now',
                cta_url TEXT DEFAULT '/services',
                accent TEXT DEFAULT 'emerald',
                is_featured INTEGER DEFAULT 0,
                sort_order INTEGER DEFAULT 1,
                is_active INTEGER DEFAULT 1,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS service_packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tier_key TEXT DEFAULT 'custom',
                name TEXT NOT NULL,
                billing_label TEXT DEFAULT 'Monthly Retainer',
                price_text TEXT NOT NULL,
                price_suffix TEXT DEFAULT '',
                features TEXT DEFAULT '',
                cta_label TEXT DEFAULT 'Get Started',
                cta_url TEXT DEFAULT '/services',
                badge_text TEXT DEFAULT '',
                is_featured INTEGER DEFAULT 0,
                accent TEXT DEFAULT 'emerald',
                sort_order INTEGER DEFAULT 1,
                is_active INTEGER DEFAULT 1,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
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
                customer_id INTEGER DEFAULT NULL,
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

        # Legacy column migrations
        ensure_column(conn, "mail_users", "is_active", "INTEGER DEFAULT 1")
        ensure_column(conn, "mail_users", "expires_at", "TEXT DEFAULT NULL")
        ensure_column(conn, "mail_users", "daily_limit", "INTEGER DEFAULT 400")
        ensure_column(conn, "mail_users", "plan_type", "TEXT DEFAULT 'silver'")
        ensure_column(conn, "mail_users", "can_upload_accounts", "INTEGER DEFAULT 0")
        ensure_column(conn, "mail_users", "upload_auth_code", "TEXT DEFAULT ''")
        ensure_column(conn, "email_pool", "owner_uid", "INTEGER DEFAULT NULL")
        ensure_column(conn, "email_pool", "imap_host", "TEXT DEFAULT ''")
        ensure_column(conn, "email_pool", "imap_port", "INTEGER DEFAULT 993")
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
        ensure_column(conn, "products", "features", "TEXT DEFAULT ''")
        ensure_column(conn, "products", "delivery_time", "TEXT DEFAULT 'Instant / Within 24h'")
        ensure_column(conn, "products", "support_info", "TEXT DEFAULT '24/7 Support Included'")
        ensure_column(conn, "products", "stock_label", "TEXT DEFAULT 'Available'")
        ensure_column(conn, "payment_methods", "code", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "name", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "method_type", "TEXT NOT NULL DEFAULT 'mobile'")
        ensure_column(conn, "payment_methods", "account_number", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "account_name", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "instructions", "TEXT DEFAULT ''")
        ensure_column(conn, "payment_methods", "is_active", "INTEGER DEFAULT 1")
        ensure_column(conn, "orders", "customer_id", "INTEGER DEFAULT NULL")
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

        # Seed default portfolio settings row only if missing
        existing = conn.execute("SELECT id FROM portfolio_settings WHERE id = 1").fetchone()
        if not existing:
            conn.execute(
                """INSERT INTO portfolio_settings
                   (id, company_name, hero_badge, hero_title, hero_subtitle,
                    about_title, about_text, mission_text, stats_json,
                    contact_email, contact_phone, banner_image)
                   VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "Task Force Aegris",
                    "DIGITAL SOLUTIONS & IT SERVICES",
                    "Powering Digital Growth with Precision & Security",
                    "We deliver reliable digital products, managed services, and scalable subscriptions built for modern teams and individuals.",
                    "Who We Are",
                    "Task Force Aegris is a technology-driven digital solutions company specializing in high-reliability accounts, cloud automation, web systems, and tailored IT subscriptions. Every service is backed by responsive human support and transparent delivery.",
                    "To make secure, verified, and high-performance digital tools accessible with fast turnaround and dedicated post-purchase care.",
                    json.dumps(DEFAULT_STATS),
                    "support@teamaegris.online",
                    "",
                    "/static/images/logo.jpg",
                ),
            )

        # Seed default Core Service Packages section only if missing
        pkg_sec = conn.execute("SELECT id FROM package_section WHERE id = 1").fetchone()
        if not pkg_sec:
            conn.execute(
                """INSERT INTO package_section (id, title, subtitle, footer_note, is_visible)
                   VALUES (1, ?, ?, ?, 1)""",
                (
                    "Core Service Packages",
                    "Tailored digital solutions to launch and scale your brand presence",
                    "Paid ad spend is billed separately from management fees. À la carte services are also available.",
                ),
            )

        # Seed default Starter / Growth / Pro packages only if table is empty
        pkg_count = conn.execute("SELECT COUNT(*) FROM service_packages").fetchone()[0]
        if pkg_count == 0:
            for p in DEFAULT_PACKAGES:
                conn.execute(
                    """INSERT INTO service_packages
                       (tier_key, name, billing_label, price_text, price_suffix, features,
                        cta_label, cta_url, badge_text, is_featured, accent, sort_order, is_active)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        p["tier_key"],
                        p["name"],
                        p["billing_label"],
                        p["price_text"],
                        p["price_suffix"],
                        p["features"],
                        p["cta_label"],
                        p["cta_url"],
                        p["badge_text"],
                        p["is_featured"],
                        p["accent"],
                        p["sort_order"],
                        p["is_active"],
                    ),
                )

        # Seed default Mailbox & Code Server plans only if table is empty
        mb_count = conn.execute("SELECT COUNT(*) FROM mailbox_plans").fetchone()[0]
        if mb_count == 0:
            for mp in DEFAULT_MAILBOX_PLANS:
                conn.execute(
                    """INSERT INTO mailbox_plans
                       (tier_key, name, badge_text, price_text, subtitle, features,
                        cta_label, cta_url, accent, is_featured, sort_order, is_active)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        mp["tier_key"], mp["name"], mp["badge_text"], mp["price_text"],
                        mp["subtitle"], mp["features"], mp["cta_label"], mp["cta_url"],
                        mp["accent"], mp["is_featured"], mp["sort_order"], mp["is_active"],
                    ),
                )
