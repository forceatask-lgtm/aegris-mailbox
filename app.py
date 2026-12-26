import email
import imaplib
import os
import re
import secrets
import string
from datetime import timedelta
from email.header import decode_header
from email.utils import parsedate_to_datetime
from functools import wraps
from urllib.parse import urlparse

import requests
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    send_from_directory,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from db import (
    compute_expires_at,
    db_conn,
    format_remaining,
    init_db,
    is_expired,
    parse_iso_utc,
    remaining_seconds,
    utc_now,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=BASE_DIR,
    static_folder=None,
)


@app.route("/static/<path:filename>", endpoint="static")
def safe_static(filename):
    if filename != "style.css":
        return Response("Not found", status=404)
    return send_from_directory(BASE_DIR, "style.css")
app.secret_key = (
    os.environ.get("MAILBOX_SECRET_KEY")
    or os.environ.get("SECRET_KEY")
    or "change-this-mailbox-secret-key"
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FORCE_HTTPS", "0") == "1",
)

STORE_URL = os.environ.get("STORE_URL", "https://teamaegris.online")
MAILTM_API = "https://api.mail.tm"

PLATFORMS = [
    {"id": "facebook", "name": "Facebook", "short": "FB", "color": "#1877f2", "default_fav": True},
    {"id": "twitter", "name": "Twitter / X", "short": "X", "color": "#0f172a", "default_fav": True},
    {"id": "instagram", "name": "Instagram", "short": "IG", "color": "#e1306c", "default_fav": True},
    {"id": "tiktok", "name": "TikTok", "short": "TT", "color": "#111827", "default_fav": False},
    {"id": "linkedin", "name": "LinkedIn", "short": "in", "color": "#0a66c2", "default_fav": False},
    {"id": "youtube", "name": "YouTube", "short": "YT", "color": "#dc2626", "default_fav": False},
    {"id": "discord", "name": "Discord", "short": "DC", "color": "#5865f2", "default_fav": False},
    {"id": "telegram", "name": "Telegram", "short": "TG", "color": "#0088cc", "default_fav": False},
    {"id": "other", "name": "Other", "short": "•", "color": "#64748b", "default_fav": False},
]
PLATFORM_MAP = {p["name"].lower(): p for p in PLATFORMS}
for _p in PLATFORMS:
    PLATFORM_MAP[_p["id"]] = _p


def normalize_platform(raw):
    val = (raw or "").strip()
    if not val:
        return "Other"
    p = PLATFORM_MAP.get(val.lower())
    return p["name"] if p else val[:40]


def platform_meta(raw):
    name = normalize_platform(raw)
    return PLATFORM_MAP.get(name.lower(), PLATFORMS[-1])


init_db()

OTP_REGEX = re.compile(r"\b(\d{4,8})\b")
URL_REGEX = re.compile(r"https?://[^\s<>\"']+")


def extract_code(subject="", body=""):
    text = f"{subject or ''} {body or ''}"
    # Prefer 6-digit codes near OTP keywords first
    near = re.search(
        r"(?:code|otp|pin|verify|verification|security|password|passcode)[^0-9]{0,24}(\d{4,8})\b",
        text,
        re.IGNORECASE,
    )
    if near:
        return near.group(1)
    m = OTP_REGEX.search(text)
    return m.group(1) if m else None


def extract_link(body=""):
    if not body:
        return None
    for m in URL_REGEX.findall(body):
        low = m.lower()
        if any(k in low for k in ("verify", "confirm", "activate", "token", "code", "login", "auth")):
            return m
    return None


def format_relative_time(raw_date):
    if not raw_date:
        return ""
    dt = parse_iso_utc(raw_date)
    if dt is None:
        try:
            dt = parsedate_to_datetime(str(raw_date))
            if dt.tzinfo is None:
                from datetime import timezone
                dt = dt.replace(tzinfo=timezone.utc)
        except Exception:
            return ""
    diff = int((utc_now() - dt).total_seconds())
    if diff < 15:
        return "now"
    if diff < 60:
        return f"{diff}s ago"
    mins = diff // 60
    if mins < 60:
        return f"{mins}m ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    return f"{days}d ago"


app.jinja_env.globals["extract_code"] = extract_code
app.jinja_env.globals["format_remaining"] = format_remaining
app.jinja_env.globals["platform_meta"] = platform_meta
app.jinja_env.globals["PLATFORMS"] = PLATFORMS
app.jinja_env.globals["STORE_URL"] = STORE_URL


def is_safe_next(target):
    if not target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/") and not target.startswith("//")


def load_active_account(conn):
    source = session.get("mailbox_source")
    acct_id = session.get("mailbox_account_id")
    if not source or not acct_id:
        return None
    if source == "mail_users":
        row = conn.execute(
            "SELECT * FROM mail_users WHERE id = ? AND COALESCE(is_active, 1) = 1",
            (acct_id,),
        ).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "username": row["user_id"],
            "email": row["email"] or "",
            "client_id": row["client_id"] or "",
            "refresh_token": row["refresh_token"] or "",
            "expires_at": row["expires_at"],
            "daily_limit": row["daily_limit"] or 400,
            "source": "mail_users",
        }
    row = conn.execute(
        "SELECT * FROM mailbox_accounts WHERE id = ? AND COALESCE(is_active, 1) = 1",
        (acct_id,),
    ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "username": row["login_username"],
        "email": row["email_address"] or "",
        "client_id": row["client_id"] or "",
        "refresh_token": row["refresh_token"] or "",
        "expires_at": row["expires_at"],
        "daily_limit": 400,
        "source": "mailbox_accounts",
    }


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("mailbox_account_id") or not session.get("mailbox_source"):
            return redirect(url_for("login", next=request.full_path.rstrip("?")))
        with db_conn() as conn:
            account = load_active_account(conn)
        if not account:
            session.clear()
            flash("Session ended. Please sign in again.", "error")
            return redirect(url_for("login"))
        if is_expired(account["expires_at"]):
            session.clear()
            flash("Your access time has expired. Contact admin to extend your account.", "error")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def release_expired_assignments(conn):
    now_iso = utc_now().replace(microsecond=0).isoformat()
    conn.execute(
        """UPDATE email_pool
           SET status = 'available', assigned_to = NULL, assigned_source = NULL, expires_at = NULL, platform = ''
           WHERE status = 'assigned' AND expires_at IS NOT NULL AND expires_at <= ?""",
        (now_iso,),
    )
    conn.execute(
        """UPDATE temp_mailboxes
           SET status = 'released'
           WHERE status = 'assigned' AND expires_at IS NOT NULL AND expires_at <= ?""",
        (now_iso,),
    )


def random_str(length=10):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(length))


# ---------------- LIVE MAIL.TM / MAIL.GW ----------------
MAIL_HEADERS = {
    "Accept": "application/ld+json, application/json",
    "User-Agent": "AegrisMailbox/2.0",
}


def _parse_domain_list(data):
    if isinstance(data, dict):
        members = data.get("hydra:member") or data.get("domains") or []
    elif isinstance(data, list):
        members = data
    else:
        members = []
    out = []
    for d in members:
        if isinstance(d, dict) and d.get("domain") and d.get("isActive", True):
            out.append(d["domain"])
        elif isinstance(d, str):
            out.append(d)
    return out


def create_mailtm_inbox():
    last_err = None
    for api_base in ("https://api.mail.tm", "https://api.mail.gw"):
        try:
            d_resp = requests.get(f"{api_base}/domains", headers=MAIL_HEADERS, timeout=12)
            d_resp.raise_for_status()
            active = _parse_domain_list(d_resp.json())
            if not active:
                last_err = f"No active domains on {api_base}"
                continue
            domain = active[0]
            addr = f"{random_str(10)}@{domain}"
            pw = random_str(14)

            acc_resp = requests.post(
                f"{api_base}/accounts",
                json={"address": addr, "password": pw},
                headers=MAIL_HEADERS,
                timeout=12,
            )
            acc_resp.raise_for_status()

            tok_resp = requests.post(
                f"{api_base}/token",
                json={"address": addr, "password": pw},
                headers=MAIL_HEADERS,
                timeout=12,
            )
            tok_resp.raise_for_status()
            token = tok_resp.json()["token"]
            return addr, pw, token
        except Exception as exc:
            last_err = exc
    raise RuntimeError(str(last_err or "No active temp mail domains available."))


def fetch_mailtm_messages(token, limit=10):
    api_used = MAILTM_API
    r = requests.get(
        f"{MAILTM_API}/messages",
        headers={**MAIL_HEADERS, "Authorization": f"Bearer {token}"},
        timeout=12,
    )
    if r.status_code == 401:
        api_used = "https://api.mail.gw"
        r = requests.get(
            f"{api_used}/messages",
            headers={**MAIL_HEADERS, "Authorization": f"Bearer {token}"},
            timeout=12,
        )
    r.raise_for_status()
    body_json = r.json()
    items = (body_json.get("hydra:member") if isinstance(body_json, dict) else body_json) or []
    items = items[:limit]
    out = []
    for item in items:
        msg_id = item.get("id")
        subj = item.get("subject") or "(No Subject)"
        sender_obj = item.get("from") or {}
        sender_addr = sender_obj.get("address", "")
        sender_name = sender_obj.get("name", "")
        sender = f'"{sender_name}" <{sender_addr}>' if sender_name and sender_addr else (sender_addr or sender_name)
        date = item.get("createdAt") or ""
        preview = item.get("intro") or ""
        if msg_id:
            try:
                dr = requests.get(
                    f"{api_used}/messages/{msg_id}",
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=10,
                )
                if dr.status_code == 200:
                    detail = dr.json()
                    txt = detail.get("text") or ""
                    if txt:
                        preview = txt.strip()[:800]
            except Exception:
                pass
        out.append(
            {
                "subject": subj,
                "from": sender,
                "date": date,
                "ago": format_relative_time(date),
                "preview": preview,
                "code": extract_code(subj, preview),
                "link": extract_link(preview),
            }
        )
    return out


# ---------------- MICROSOFT OAUTH2 (DUAL-MODE: GRAPH 443 -> IMAP XOAUTH2 993) ----------------
def _extract_ms_error(resp):
    try:
        j = resp.json()
        return (j.get("error_description") or j.get("error") or resp.text).splitlines()[0][:220]
    except Exception:
        return f"HTTP {resp.status_code}"


def get_ms_access_token(client_id, refresh_token):
    """Try Microsoft Graph (port 443) first, then Outlook IMAP XOAUTH2 (port 993).
    Returns (access_token, mode) where mode is 'graph' or 'imap'.
    """
    errors = []

    # 1) Try Graph API first (works on Namecheap shared hosting over HTTPS 443)
    graph_attempts = [
        ("consumers", "https://graph.microsoft.com/Mail.Read offline_access"),
        ("consumers", "https://graph.microsoft.com/Mail.Read"),
        ("common", "https://graph.microsoft.com/Mail.Read offline_access"),
    ]
    for tenant, scope in graph_attempts:
        payload = {
            "client_id": client_id,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
            "scope": scope,
        }
        r = requests.post(
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            data=payload,
            timeout=15,
        )
        if r.status_code == 200 and r.json().get("access_token"):
            return r.json()["access_token"], "graph"
        errors.append(f"[graph/{tenant}] {_extract_ms_error(r)}")

    # 2) Fallback: Outlook IMAP XOAUTH2 (works smoothly for Thunderbird 9e5f94bc-... tokens on VPS / Render / Railway)
    imap_attempts = [
        ("consumers", "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"),
        ("common", "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"),
        ("consumers", None),
    ]
    for tenant, scope in imap_attempts:
        payload = {
            "client_id": client_id,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
        if scope:
            payload["scope"] = scope
        r = requests.post(
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            data=payload,
            timeout=15,
        )
        if r.status_code == 200 and r.json().get("access_token"):
            return r.json()["access_token"], "imap"
        errors.append(f"[imap/{tenant}] {_extract_ms_error(r)}")

    raise RuntimeError("Microsoft OAuth2 failed: " + " | ".join(errors[:2]))


def fetch_graph(token, limit=10):
    resp = requests.get(
        f"https://graph.microsoft.com/v1.0/me/messages?$top={limit}&$orderby=receivedDateTime%20desc",
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    if resp.status_code != 200:
        detail = resp.text[:260]
        try:
            err = resp.json().get("error", {})
            detail = f"{err.get('code', resp.status_code)}: {err.get('message', detail)}"
        except Exception:
            pass
        raise RuntimeError(f"Graph HTTP {resp.status_code} — {detail}")
    out = []
    for m in resp.json().get("value", []):
        subj = m.get("subject") or "(No Subject)"
        preview = m.get("bodyPreview") or ""
        from_obj = m.get("from", {}).get("emailAddress", {})
        fname = from_obj.get("name", "")
        faddr = from_obj.get("address", "")
        sender = f'"{fname}" <{faddr}>' if fname and faddr else (faddr or fname)
        date = m.get("receivedDateTime", "")
        out.append(
            {
                "subject": subj,
                "from": sender,
                "date": date,
                "ago": format_relative_time(date),
                "preview": preview,
                "code": extract_code(subj, preview),
                "link": extract_link(preview),
            }
        )
    return out


def extract_imap_preview(msg, max_len=800):
    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain" and "attachment" not in str(
                    part.get("Content-Disposition") or ""
                ):
                    payload = part.get_payload(decode=True)
                    if payload:
                        return payload.decode(
                            part.get_content_charset() or "utf-8", errors="ignore"
                        ).strip()[:max_len]
        else:
            payload = msg.get_payload(decode=True)
            if payload:
                return payload.decode(
                    msg.get_content_charset() or "utf-8", errors="ignore"
                ).strip()[:max_len]
    except Exception:
        pass
    return ""


def decode_mime_header(value):
    if not value:
        return "(No Subject)"
    out = []
    for text, enc in decode_header(value):
        out.append(text.decode(enc or "utf-8", errors="ignore") if isinstance(text, bytes) else str(text))
    return "".join(out) or "(No Subject)"


def fetch_imap_messages(host, addr, token_or_pw, use_oauth=True, limit=10):
    conn = imaplib.IMAP4_SSL(host, 993)
    try:
        if use_oauth:
            auth_str = f"user={addr}\x01auth=Bearer {token_or_pw}\x01\x01"
            conn.authenticate("XOAUTH2", lambda _: auth_str.encode())
        else:
            conn.login(addr, token_or_pw)
        conn.select("INBOX")
        _, data = conn.search(None, "ALL")
        ids = data[0].split()[-limit:][::-1]
        out = []
        for num in ids:
            _, msg_data = conn.fetch(num, "(RFC822)")
            if not msg_data or not msg_data[0]:
                continue
            msg = email.message_from_bytes(msg_data[0][1])
            subj = decode_mime_header(msg.get("Subject"))
            sender = decode_mime_header(msg.get("From", ""))
            raw_date = msg.get("Date", "")
            preview = extract_imap_preview(msg)
            out.append(
                {
                    "subject": subj,
                    "from": sender,
                    "date": raw_date,
                    "ago": format_relative_time(raw_date),
                    "preview": preview,
                    "code": extract_code(subj, preview),
                    "link": extract_link(preview),
                }
            )
        return out
    finally:
        try:
            conn.logout()
        except Exception:
            pass


# ---------------- ROUTES ----------------
@app.route("/favicon.ico")
def favicon():
    return Response(status=204)


@app.route("/")
def root():
    if session.get("mailbox_account_id"):
        return redirect(url_for("inbox"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    next_url = request.values.get("next") or ""
    if not is_safe_next(next_url):
        next_url = ""

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        with db_conn() as conn:
            mu = conn.execute(
                """SELECT * FROM mail_users
                   WHERE (LOWER(user_id) = LOWER(?) OR (email != '' AND LOWER(email) = LOWER(?)))
                     AND COALESCE(is_active, 1) = 1""",
                (username, username),
            ).fetchone()
            if mu and check_password_hash(mu["password_hash"], password):
                if is_expired(mu["expires_at"]):
                    error = "Your access time has expired. Contact admin to extend your account."
                else:
                    session["mailbox_account_id"] = mu["id"]
                    session["mailbox_source"] = "mail_users"
                    session["mailbox_username"] = mu["user_id"]
                    return redirect(next_url or url_for("inbox"))
            else:
                ma = conn.execute(
                    """SELECT * FROM mailbox_accounts
                       WHERE (LOWER(login_username) = LOWER(?) OR (email_address != '' AND LOWER(email_address) = LOWER(?)))
                         AND COALESCE(is_active, 1) = 1""",
                    (username, username),
                ).fetchone()
                if ma and ma["login_password_hash"]:
                    try:
                        ok = check_password_hash(ma["login_password_hash"], password)
                    except ValueError:
                        ok = secrets.compare_digest(ma["login_password_hash"], password)
                    if ok:
                        if is_expired(ma["expires_at"]):
                            error = "Your access time has expired. Contact admin to extend your account."
                        else:
                            session["mailbox_account_id"] = ma["id"]
                            session["mailbox_source"] = "mailbox_accounts"
                            session["mailbox_username"] = ma["login_username"]
                            return redirect(next_url or url_for("inbox"))
        if not error:
            error = "Invalid username or password."
        flash(error, "error")
    return render_template("mailbox_login.html", error=error, next_url=next_url)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/inbox")
@login_required
def inbox():
    tab = (request.args.get("tab") or "assigned").strip().lower()
    if tab not in ("all", "assigned", "used"):
        tab = "assigned"
    query = (request.args.get("q") or "").strip().lower()

    with db_conn() as conn:
        account = load_active_account(conn)
        release_expired_assignments(conn)

        pool_rows = conn.execute(
            """SELECT * FROM email_pool
               WHERE assigned_to = ? AND assigned_source = ?
               ORDER BY id DESC""",
            (account["id"], account["source"]),
        ).fetchall()
        temp_rows = conn.execute(
            """SELECT * FROM temp_mailboxes
               WHERE mailbox_account_id = ? AND status IN ('assigned', 'used')
               ORDER BY id DESC""",
            (account["id"],),
        ).fetchall()

        cards = []
        for r in pool_rows:
            plat = (r["platform"] or "").strip() if "platform" in r.keys() else ""
            cards.append(
                {
                    "id": r["id"],
                    "source": "pool",
                    "kind": r["kind"],
                    "address": r["email"],
                    "platform": plat,
                    "status": r["status"],
                    "task_notes": (r["task_notes"] or "") if "task_notes" in r.keys() else "",
                    "rem_seconds": remaining_seconds(r["expires_at"]),
                    "expires_at": r["expires_at"],
                }
            )
        for r in temp_rows:
            plat = (r["platform"] or "").strip() if "platform" in r.keys() else ""
            cards.append(
                {
                    "id": r["id"],
                    "source": "temp",
                    "kind": "tempmail",
                    "address": r["address"],
                    "platform": plat,
                    "status": r["status"],
                    "task_notes": (r["task_notes"] or "") if "task_notes" in r.keys() else "",
                    "rem_seconds": remaining_seconds(r["expires_at"]),
                    "expires_at": r["expires_at"],
                }
            )

        assigned_count = sum(1 for c in cards if c["status"] == "assigned")
        used_count = sum(1 for c in cards if c["status"] == "used")
        pool_avail_count = conn.execute(
            "SELECT COUNT(*) FROM email_pool WHERE kind IN ('outlook', 'hotmail') AND status = 'available'"
        ).fetchone()[0]
        gmail_avail_count = conn.execute(
            "SELECT COUNT(*) FROM email_pool WHERE kind = 'gmail' AND status = 'available'"
        ).fetchone()[0]

        if tab == "assigned":
            shown = [c for c in cards if c["status"] == "assigned"]
        elif tab == "used":
            shown = [c for c in cards if c["status"] == "used"]
        else:
            shown = cards

        if query:
            shown = [
                c for c in shown
                if query in c["address"].lower()
                or query in c["kind"].lower()
                or query in (c["platform"] or "").lower()
            ]

        daily_used = used_count + assigned_count
        daily_limit = max(1, int(account.get("daily_limit") or 400))
        usage_pct = min(100, int((daily_used / daily_limit) * 100))

    return render_template(
        "mailbox.html",
        account=account,
        cards=shown,
        all_cards=cards,
        tab=tab,
        query=request.args.get("q") or "",
        assigned_count=assigned_count,
        used_count=used_count,
        pool_avail_count=pool_avail_count,
        gmail_avail_count=gmail_avail_count,
        daily_used=daily_used,
        daily_limit=daily_limit,
        usage_pct=usage_pct,
        rem_seconds=remaining_seconds(account["expires_at"]),
        platforms=PLATFORMS,
    )


@app.route("/get-email", methods=["POST"])
@login_required
def get_email():
    platform = normalize_platform(request.form.get("platform") or "Other")
    with db_conn() as conn:
        account = load_active_account(conn)
        release_expired_assignments(conn)

        # 1) Prefer an available Outlook/Hotmail account NOT already used for this platform
        row = conn.execute(
            """SELECT ep.* FROM email_pool ep
               WHERE ep.kind IN ('outlook', 'hotmail')
                 AND ep.status = 'available'
                 AND NOT EXISTS (
                     SELECT 1 FROM email_platform_uses u
                     WHERE LOWER(u.email) = LOWER(ep.email)
                       AND LOWER(u.platform) = LOWER(?)
                 )
               ORDER BY ep.id ASC LIMIT 1""",
            (platform,),
        ).fetchone()
        if row:
            exp = compute_expires_at(20)
            conn.execute(
                """UPDATE email_pool
                   SET status = 'assigned', assigned_to = ?, assigned_source = ?, expires_at = ?, platform = ?, task_notes = ''
                   WHERE id = ?""",
                (account["id"], account["source"], exp, platform, row["id"]),
            )
            flash(f"Assigned Outlook for {platform}: {row['email']}", "success")
            return redirect(url_for("inbox", tab="assigned"))

    # 2) Fallback: create a live Mail.tm / Mail.gw disposable inbox tagged with the selected platform
    try:
        addr, pw, token = create_mailtm_inbox()
        exp = compute_expires_at(20)
        with db_conn() as conn:
            account = load_active_account(conn)
            conn.execute(
                """INSERT INTO temp_mailboxes
                   (mailbox_account_id, kind, address, status, platform, mailtm_password, mailtm_token, expires_at)
                   VALUES (?, 'tempmail', ?, 'assigned', ?, ?, ?, ?)""",
                (account["id"], addr, platform, pw, token, exp),
            )
        flash(f"Created live {platform} inbox: {addr}", "success")
    except Exception as exc:
        flash(f"Could not create a live email right now: {exc}", "error")
    return redirect(url_for("inbox", tab="assigned"))


@app.route("/get-gmail", methods=["POST"])
@login_required
def get_gmail():
    platform = normalize_platform(request.form.get("platform") or "Gmail")
    with db_conn() as conn:
        account = load_active_account(conn)
        release_expired_assignments(conn)

        row = conn.execute(
            """SELECT * FROM email_pool
               WHERE kind = 'gmail' AND status = 'available'
               ORDER BY id ASC LIMIT 1"""
        ).fetchone()
        if not row:
            flash(
                "No real Gmail accounts available in your pool yet. Add Gmail accounts (email|app_password) in Admin Panel → Email Pool.",
                "error",
            )
            return redirect(url_for("inbox", tab="assigned"))

        exp = compute_expires_at(20)
        conn.execute(
            """UPDATE email_pool
               SET status = 'assigned', assigned_to = ?, assigned_source = ?, expires_at = ?, platform = ?, task_notes = ''
               WHERE id = ?""",
            (account["id"], account["source"], exp, platform if platform != "Other" else "Gmail", row["id"]),
        )
        flash(f"Assigned Gmail: {row['email']}", "success")
    return redirect(url_for("inbox", tab="assigned"))


@app.route("/box/<source>/<int:box_id>/action", methods=["POST"])
@login_required
def box_action(source, box_id):
    action = (request.form.get("action") or "").strip().lower()
    task_notes = (request.form.get("task_notes") or "").strip()[:500]
    with db_conn() as conn:
        account = load_active_account(conn)
        table = "email_pool" if source == "pool" else "temp_mailboxes"
        owner_col = "assigned_to" if source == "pool" else "mailbox_account_id"
        row = conn.execute(f"SELECT * FROM {table} WHERE id = ? AND {owner_col} = ?", (box_id, account["id"])).fetchone()
        if not row:
            flash("Mailbox item not found.", "error")
            return redirect(url_for("inbox"))

        if action == "extend":
            cur = parse_iso_utc(row["expires_at"])
            base_dt = cur if (cur and cur > utc_now()) else utc_now()
            new_exp = (base_dt + timedelta(minutes=20)).replace(microsecond=0).isoformat()
            conn.execute(f"UPDATE {table} SET expires_at = ? WHERE id = ?", (new_exp, box_id))
            flash("Extended auto-release timer by +20 min.", "success")
        elif action == "used":
            now_iso = utc_now().replace(microsecond=0).isoformat()
            addr = row["email"] if source == "pool" else row["address"]
            plat = (row["platform"] or "").strip() if "platform" in row.keys() else ""
            if not plat:
                plat = "Gmail" if (row["kind"] or "").lower() == "gmail" else "Other"
            conn.execute(
                f"UPDATE {table} SET status = 'used', used_at = ?, expires_at = NULL, task_notes = ? WHERE id = ?",
                (now_iso, task_notes, box_id),
            )
            conn.execute(
                """INSERT INTO email_platform_uses (pool_id, email, platform, status, task_notes, assigned_to)
                   VALUES (?, ?, ?, 'used', ?, ?)""",
                (box_id if source == "pool" else None, addr, plat, task_notes, account["id"]),
            )
            flash(f"Completed & released {addr} for {plat}.", "success")
        elif action == "release":
            if source == "pool":
                conn.execute(
                    """UPDATE email_pool
                       SET status = 'available', assigned_to = NULL, assigned_source = NULL, expires_at = NULL, platform = ''
                       WHERE id = ?""",
                    (box_id,),
                )
            else:
                conn.execute("UPDATE temp_mailboxes SET status = 'released', expires_at = NULL WHERE id = ?", (box_id,))
            flash("Mailbox released back to pool.", "success")
    return redirect(url_for("inbox", tab="assigned"))


@app.route("/api/search")
@login_required
def api_search():
    q = (request.args.get("q") or "").strip().lower()
    results = []
    with db_conn() as conn:
        account = load_active_account(conn)
        like = f"%{q}%"

        # Search pool emails (assigned, used, or available/released)
        if q:
            pool_rows = conn.execute(
                """SELECT id, kind, email, status, platform, task_notes, assigned_to, used_at
                   FROM email_pool
                   WHERE LOWER(email) LIKE ? OR LOWER(COALESCE(platform, '')) LIKE ? OR LOWER(COALESCE(task_notes, '')) LIKE ?
                   ORDER BY id DESC LIMIT 30""",
                (like, like, like),
            ).fetchall()
            temp_rows = conn.execute(
                """SELECT id, kind, address, status, platform, task_notes, used_at
                   FROM temp_mailboxes
                   WHERE mailbox_account_id = ?
                     AND (LOWER(address) LIKE ? OR LOWER(COALESCE(platform, '')) LIKE ? OR LOWER(COALESCE(task_notes, '')) LIKE ?)
                   ORDER BY id DESC LIMIT 20""",
                (account["id"], like, like, like),
            ).fetchall()
        else:
            pool_rows = conn.execute(
                """SELECT id, kind, email, status, platform, task_notes, assigned_to, used_at
                   FROM email_pool
                   ORDER BY id DESC LIMIT 20"""
            ).fetchall()
            temp_rows = conn.execute(
                """SELECT id, kind, address, status, platform, task_notes, used_at
                   FROM temp_mailboxes
                   WHERE mailbox_account_id = ?
                   ORDER BY id DESC LIMIT 15""",
                (account["id"],),
            ).fetchall()

        for r in pool_rows:
            results.append(
                {
                    "id": r["id"],
                    "source": "pool",
                    "kind": r["kind"],
                    "address": r["email"],
                    "status": r["status"],
                    "platform": r["platform"] or "",
                    "task_notes": r["task_notes"] or "",
                }
            )
        for r in temp_rows:
            results.append(
                {
                    "id": r["id"],
                    "source": "temp",
                    "kind": "tempmail",
                    "address": r["address"],
                    "status": r["status"],
                    "platform": r["platform"] or "",
                    "task_notes": r["task_notes"] or "",
                }
            )
    return jsonify({"results": results})


@app.route("/api/box/<source>/<int:box_id>/messages")
@login_required
def api_box_messages(source, box_id):
    with db_conn() as conn:
        account = load_active_account(conn)
        if source == "pool":
            # Allow owner OR search-opened pool email lookup
            row = conn.execute("SELECT * FROM email_pool WHERE id = ?", (box_id,)).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM temp_mailboxes WHERE id = ? AND mailbox_account_id = ?",
                (box_id, account["id"]),
            ).fetchone()

    if not row:
        return jsonify({"error": "Mailbox not found", "messages": []}), 404

    try:
        if source == "temp":
            if not row["mailtm_token"]:
                return jsonify({"messages": [], "info": "Old placeholder address has no live inbox. Click Get New Email."})
            msgs = fetch_mailtm_messages(row["mailtm_token"])
            return jsonify({"mode": "mail.tm", "messages": msgs})

        kind = (row["kind"] or "").lower()
        if kind == "gmail":
            if not row["password"]:
                return jsonify({"error": "No Gmail App Password configured for this account.", "messages": []}), 400
            msgs = fetch_imap_messages("imap.gmail.com", row["email"], row["password"], use_oauth=False)
            return jsonify({"mode": "gmail-imap", "messages": msgs})

        # Outlook / Hotmail dual-mode OAuth2 (Graph 443 -> IMAP XOAUTH2 993)
        if not row["client_id"] or not row["refresh_token"]:
            return jsonify({"error": "No Microsoft OAuth2 refresh_token configured.", "messages": []}), 400
        token, mode = get_ms_access_token(row["client_id"], row["refresh_token"])
        if mode == "graph":
            msgs = fetch_graph(token)
        else:
            msgs = fetch_imap_messages("outlook.office365.com", row["email"], token, use_oauth=True)
        return jsonify({"mode": mode, "messages": msgs})
    except OSError as exc:
        if getattr(exc, "errno", None) == 101 or "Network is unreachable" in str(exc):
            return jsonify({
                "error": "This host blocks outbound IMAP port 993 (Namecheap shared hosting restriction). Deploy mailbox_web on a VPS, Render, or Railway (using the included Procfile/Dockerfile) so Thunderbird Outlook tokens and Gmail App Passwords read smoothly over port 993.",
                "messages": []
            }), 502
        return jsonify({"error": str(exc), "messages": []}), 502
    except Exception as exc:
        return jsonify({"error": str(exc), "messages": []}), 502


@app.route("/healthz")
def healthz():
    try:
        with db_conn() as conn:
            pool_avail = conn.execute("SELECT COUNT(*) FROM email_pool WHERE status='available'").fetchone()[0]
            users = conn.execute("SELECT COUNT(*) FROM mail_users").fetchone()[0]
        return jsonify({"status": "ok", "app": "mailbox_web", "db_ok": True, "pool_available": pool_avail, "mail_users": users})
    except Exception as exc:
        return jsonify({"status": "error", "app": "mailbox_web", "db_ok": False, "error": str(exc)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5050")), debug=False)