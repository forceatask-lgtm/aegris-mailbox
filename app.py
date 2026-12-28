import email
import html
import imaplib
import os
import re
import secrets
import socket
import ssl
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
from werkzeug.security import check_password_hash, generate_password_hash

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
IGNORE_YEARS = {"2023", "2024", "2025", "2026", "2027", "2028", "2029", "2030"}


def strip_html_to_text(raw_html):
    if not raw_html:
        return ""
    s = re.sub(r"<!--.*?-->", " ", raw_html, flags=re.DOTALL)
    s = re.sub(r"<(style|script|head)[^>]*>.*?</\1>", " ", s, flags=re.DOTALL | re.IGNORECASE)
    s = re.sub(r"<br\s*/?>", "\n", s, flags=re.IGNORECASE)
    s = re.sub(r"</(p|div|tr|li|h[1-6])>", "\n", s, flags=re.IGNORECASE)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    s = re.sub(r"[ \t\r\f\v]+", " ", s)
    s = re.sub(r"\n\s*\n+", "\n\n", s)
    return s.strip()


def extract_code(subject="", body=""):
    text = f"{subject or ''} {body or ''}"
    # 1) Exact 6-digit code right next to 'is your' / 'adalah' / OTP keywords
    for pat in (
        r"\b(\d{6})\s+(?:is your|adalah)",
        r"(?:code|otp|pin|kode|verify|verification|security|passcode)[^0-9]{0,28}(\d{6,8})\b",
        r"(?:code|otp|pin|kode|passcode)\s*(?:is|:)?\s*(\d{4,5})\b",
    ):
        for m in re.finditer(pat, text, re.IGNORECASE):
            val = m.group(1)
            if val not in IGNORE_YEARS:
                return val
    # 2) Any standalone 6-digit code (standard for Instagram, Facebook, X, Microsoft, Google)
    for m in re.finditer(r"\b(\d{6})\b", text):
        return m.group(1)
    # Do NOT fall back to random 4-digit footer/template numbers like 1035 or 2026
    return None


def extract_link(body=""):
    if not body:
        return None
    for m in URL_REGEX.findall(html.unescape(body)):
        low = m.lower()
        if any(k in low for k in ("verify", "confirm", "activate", "token", "code", "login", "auth")):
            return m.rstrip(").,;")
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


def extract_imap_content(msg, max_len=1500):
    """Returns (preview_text, full_text_for_otp, raw_for_links) with clean HTML stripping."""
    plain_parts = []
    html_parts = []
    try:
        if msg.is_multipart():
            for part in msg.walk():
                disp = str(part.get("Content-Disposition") or "")
                if "attachment" in disp.lower():
                    continue
                ctype = part.get_content_type()
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                decoded = payload.decode(part.get_content_charset() or "utf-8", errors="ignore")
                if ctype == "text/plain":
                    plain_parts.append(decoded.strip())
                elif ctype == "text/html":
                    html_parts.append(decoded)
        else:
            ctype = msg.get_content_type()
            payload = msg.get_payload(decode=True)
            if payload:
                decoded = payload.decode(msg.get_content_charset() or "utf-8", errors="ignore")
                if ctype == "text/html" or "<html" in decoded.lower() or "<!doctype" in decoded.lower():
                    html_parts.append(decoded)
                else:
                    plain_parts.append(decoded.strip())
    except Exception:
        pass

    plain_full = "\n".join(plain_parts).strip()
    html_raw = "\n".join(html_parts)
    html_clean = strip_html_to_text(html_raw)

    # Prefer plain text if readable; otherwise clean stripped HTML (never dump raw HTML!)
    if plain_full and "<html" not in plain_full.lower() and "<!doctype" not in plain_full.lower():
        best_full = plain_full
    else:
        best_full = html_clean or strip_html_to_text(plain_full)

    raw_for_links = html_raw or plain_full
    return best_full[:max_len], best_full, raw_for_links


def decode_mime_header(value):
    if not value:
        return "(No Subject)"
    out = []
    for text, enc in decode_header(value):
        out.append(text.decode(enc or "utf-8", errors="ignore") if isinstance(text, bytes) else str(text))
    return "".join(out) or "(No Subject)"


class _IMAP4_SSL_IPv4(imaplib.IMAP4_SSL):
    def _create_socket(self, timeout):
        infos = socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        last_err = None
        for af, socktype, proto, _, sa in infos:
            sock = None
            try:
                sock = socket.socket(af, socktype, proto)
                sock.settimeout(timeout if timeout is not None else 15)
                sock.connect(sa)
                return self.ssl_context.wrap_socket(sock, server_hostname=self.host)
            except OSError as exc:
                last_err = exc
                if sock:
                    sock.close()
        raise last_err or OSError("Could not resolve IPv4 address for IMAP host")


def fetch_imap_messages(host, addr, token_or_pw, use_oauth=True, limit=10):
    ctx = ssl.create_default_context()
    conn = _IMAP4_SSL_IPv4(host, 993, ssl_context=ctx, timeout=15)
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
            preview, full_text, raw_for_links = extract_imap_content(msg)
            out.append(
                {
                    "subject": subj,
                    "from": sender,
                    "date": raw_date,
                    "ago": format_relative_time(raw_date),
                    "preview": preview,
                    "code": extract_code(subj, full_text),
                    "link": extract_link(raw_for_links),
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
            host = (row["imap_host"] if "imap_host" in row.keys() and row["imap_host"] else "imap.gmail.com").strip()
            msgs = fetch_imap_messages(host, row["email"], row["password"], use_oauth=False)
            return jsonify({"mode": "gmail-imap", "messages": msgs})

        if kind == "custom":
            host = (row["imap_host"] if "imap_host" in row.keys() and row["imap_host"] else "").strip()
            if not host and "@" in (row["email"] or ""):
                host = "mail." + row["email"].split("@")[-1].strip()
            if not host or not row["password"]:
                return jsonify({"error": "Custom IMAP host or password missing for this account.", "messages": []}), 400
            msgs = fetch_imap_messages(host, row["email"], row["password"], use_oauth=False)
            return jsonify({"mode": "custom-imap", "messages": msgs})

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
        return jsonify({
            "error": f"Network/IMAP error ({type(exc).__name__}): {exc}",
            "messages": []
        }), 502
    except Exception as exc:
        return jsonify({"error": str(exc), "messages": []}), 502



# ---------------- BUILT-IN ADMIN PANEL (/admin) ----------------
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def get_admin_creds():
    user = (os.environ.get("ADMIN_USER") or os.environ.get("ADMIN_USERNAME") or "admin").strip()
    pw = os.environ.get("ADMIN_PASS") or os.environ.get("ADMIN_PASSWORD") or ""
    return user, pw


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper


def parse_outlook_line(line):
    parts = [p.strip() for p in line.strip().split("|") if p.strip() != ""]
    if len(parts) < 3:
        return None
    addr = parts[0]
    if "@" not in addr:
        return None
    password = ""
    client_id = ""
    refresh_token = ""
    if len(parts) >= 4:
        password = parts[1]
        if UUID_RE.match(parts[3]):
            refresh_token, client_id = parts[2], parts[3]
        elif UUID_RE.match(parts[2]):
            client_id, refresh_token = parts[2], parts[3]
        else:
            refresh_token, client_id = parts[2], parts[3]
    else:
        if UUID_RE.match(parts[1]):
            client_id, refresh_token = parts[1], parts[2]
        elif UUID_RE.match(parts[2]):
            refresh_token, client_id = parts[1], parts[2]
        else:
            client_id, refresh_token = parts[1], parts[2]
    if not client_id or not refresh_token:
        return None
    return addr, password, client_id, refresh_token


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    admin_user, admin_pw = get_admin_creds()
    if request.method == "POST":
        if not admin_pw:
            flash("Set ADMIN_PASS (or ADMIN_PASSWORD) in Railway Variables first to unlock the Admin Panel.", "error")
            return render_template("admin_login.html")
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        if secrets.compare_digest(u, admin_user) and secrets.compare_digest(p, admin_pw):
            session["is_admin"] = True
            return redirect(url_for("admin_dashboard"))
        flash("Invalid admin username or password.", "error")
    return render_template("admin_login.html")


@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    return redirect(url_for("admin_login"))


@app.route("/admin")
@admin_required
def admin_dashboard():
    pstatus = (request.args.get("status") or "all").strip().lower()
    if pstatus not in ("all", "available", "assigned", "used"):
        pstatus = "all"
    with db_conn() as conn:
        release_expired_assignments(conn)
        users = conn.execute("SELECT * FROM mail_users ORDER BY id DESC").fetchall()
        stats = {
            "users": len(users),
            "available": conn.execute("SELECT COUNT(*) FROM email_pool WHERE status = 'available'").fetchone()[0],
            "assigned": conn.execute("SELECT COUNT(*) FROM email_pool WHERE status = 'assigned'").fetchone()[0],
            "used": conn.execute("SELECT COUNT(*) FROM email_pool WHERE status = 'used'").fetchone()[0],
        }
        if pstatus == "all":
            pool = conn.execute("SELECT * FROM email_pool ORDER BY id DESC LIMIT 200").fetchall()
        else:
            pool = conn.execute("SELECT * FROM email_pool WHERE status = ? ORDER BY id DESC LIMIT 200", (pstatus,)).fetchall()
    return render_template("admin.html", users=users, pool=pool, stats=stats, pstatus=pstatus)


@app.route("/admin/users/add", methods=["POST"])
@admin_required
def admin_add_user():
    user_id = (request.form.get("user_id") or "").strip()
    pw = request.form.get("password") or ""
    mins = int(request.form.get("access_minutes") or 0)
    daily_limit = max(1, int(request.form.get("daily_limit") or 400))
    if not user_id or not pw:
        flash("Username and password are required.", "error")
        return redirect(url_for("admin_dashboard"))
    exp = compute_expires_at(mins) if mins > 0 else None
    try:
        with db_conn() as conn:
            conn.execute(
                """INSERT INTO mail_users (user_id, password_hash, is_active, expires_at, daily_limit)
                   VALUES (?, ?, 1, ?, ?)""",
                (user_id, generate_password_hash(pw), exp, daily_limit),
            )
        flash(f"Created user: {user_id}", "success")
    except Exception as exc:
        flash(f"Could not create user: {exc}", "error")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:uid>/action", methods=["POST"])
@admin_required
def admin_user_action(uid):
    action = (request.form.get("action") or "").strip().lower()
    with db_conn() as conn:
        row = conn.execute("SELECT * FROM mail_users WHERE id = ?", (uid,)).fetchone()
        if not row:
            flash("User not found.", "error")
            return redirect(url_for("admin_dashboard"))
        if action == "toggle":
            new_val = 0 if (row["is_active"] if row["is_active"] is not None else 1) else 1
            conn.execute("UPDATE mail_users SET is_active = ? WHERE id = ?", (new_val, uid))
            flash(f"Updated status for {row['user_id']}.", "success")
        elif action == "extend24h":
            cur = parse_iso_utc(row["expires_at"])
            base_dt = cur if (cur and cur > utc_now()) else utc_now()
            new_exp = (base_dt + timedelta(hours=24)).replace(microsecond=0).isoformat()
            conn.execute("UPDATE mail_users SET expires_at = ? WHERE id = ?", (new_exp, uid))
            flash(f"Extended {row['user_id']} by +24h.", "success")
        elif action == "delete":
            conn.execute("DELETE FROM mail_users WHERE id = ?", (uid,))
            flash(f"Deleted user {row['user_id']}.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/pool/import", methods=["POST"])
@admin_required
def admin_import_pool():
    kind = (request.form.get("kind") or "outlook").strip().lower()
    if kind not in ("outlook", "gmail"):
        kind = "outlook"
    raw_lines = (request.form.get("lines") or "").splitlines()
    added = 0
    updated = 0
    skipped = 0
    with db_conn() as conn:
        for line in raw_lines:
            s = line.strip()
            if not s:
                continue
            if kind == "gmail":
                parts = [p.strip() for p in s.split("|")]
                if len(parts) < 2 or "@" not in parts[0] or not parts[1]:
                    skipped += 1
                    continue
                addr, app_pw = parts[0], parts[1]
                existing = conn.execute("SELECT id FROM email_pool WHERE LOWER(email) = LOWER(?)", (addr,)).fetchone()
                if existing:
                    conn.execute("UPDATE email_pool SET kind='gmail', password=? WHERE id=?", (app_pw, existing["id"]))
                    updated += 1
                else:
                    conn.execute(
                        "INSERT INTO email_pool (kind, email, password, status) VALUES ('gmail', ?, ?, 'available')",
                        (addr, app_pw),
                    )
                    added += 1
            else:
                parsed = parse_outlook_line(s)
                if not parsed:
                    skipped += 1
                    continue
                addr, pw, cid, rtok = parsed
                existing = conn.execute("SELECT id FROM email_pool WHERE LOWER(email) = LOWER(?)", (addr,)).fetchone()
                if existing:
                    conn.execute(
                        "UPDATE email_pool SET kind='outlook', password=?, client_id=?, refresh_token=? WHERE id=?",
                        (pw, cid, rtok, existing["id"]),
                    )
                    updated += 1
                else:
                    conn.execute(
                        """INSERT INTO email_pool (kind, email, password, client_id, refresh_token, status)
                           VALUES ('outlook', ?, ?, ?, ?, 'available')""",
                        (addr, pw, cid, rtok),
                    )
                    added += 1
    flash(f"Import complete: {added} added, {updated} updated, {skipped} skipped.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/pool/<int:pid>/action", methods=["POST"])
@admin_required
def admin_pool_action(pid):
    action = (request.form.get("action") or "").strip().lower()
    with db_conn() as conn:
        if action == "reset":
            conn.execute(
                """UPDATE email_pool
                   SET status = 'available', assigned_to = NULL, assigned_source = NULL, expires_at = NULL, platform = ''
                   WHERE id = ?""",
                (pid,),
            )
            flash("Reset email back to available.", "success")
        elif action == "delete":
            conn.execute("DELETE FROM email_pool WHERE id = ?", (pid,))
            flash("Deleted pool email.", "success")
    return redirect(url_for("admin_dashboard"))




# ---------------- USER SELF-UPLOAD (BY AUTHENTICATION CODE) ----------------
@app.route("/my-accounts", methods=["GET", "POST"])
@login_required
def my_accounts():
    with db_conn() as conn:
        acc = load_active_account(conn)
        if not acc:
            return redirect(url_for("login"))
        uid = acc["id"]
        source = session.get("auth_source", "mail_users")
        can_upload = bool(acc["can_upload_accounts"]) if ("can_upload_accounts" in acc.keys() and source == "mail_users") else False
        global_code = (os.environ.get("USER_UPLOAD_CODE") or "").strip()

        if request.method == "POST":
            action = (request.form.get("action") or "import").strip().lower()
            if action == "unlock":
                entered = (request.form.get("auth_code") or "").strip()
                user_code = (acc["upload_auth_code"] or "").strip() if ("upload_auth_code" in acc.keys() and source == "mail_users") else ""
                valid = (
                    (user_code and entered and secrets.compare_digest(entered, user_code))
                    or (global_code and entered and secrets.compare_digest(entered, global_code))
                )
                if valid:
                    if source == "mail_users":
                        conn.execute("UPDATE mail_users SET can_upload_accounts = 1 WHERE id = ?", (uid,))
                    session["upload_unlocked"] = True
                    flash("Authentication code verified! You can now add your own accounts.", "success")
                else:
                    flash("Invalid authentication code. Ask the admin for your code.", "error")
                return redirect(url_for("my_accounts"))

            if not (can_upload or session.get("upload_unlocked")):
                flash("Enter your authentication code first to unlock uploads.", "error")
                return redirect(url_for("my_accounts"))

            kind = (request.form.get("kind") or "gmail").strip().lower()
            raw = (request.form.get("lines") or "").strip()
            default_host = (request.form.get("imap_host") or "").strip()
            if not raw:
                flash("Paste at least one account line.", "error")
                return redirect(url_for("my_accounts"))

            added = 0
            skipped = 0
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split("|")]
                email_addr, pw, cid, rt, imap_host = "", "", "", "", default_host
                imap_port = 993
                row_kind = kind
                if kind == "gmail":
                    if len(parts) < 2:
                        skipped += 1
                        continue
                    email_addr, pw = parts[0], parts[1]
                    imap_host = "imap.gmail.com"
                elif kind == "custom":
                    if len(parts) < 2:
                        skipped += 1
                        continue
                    email_addr, pw = parts[0], parts[1]
                    if len(parts) >= 3 and parts[2]:
                        imap_host = parts[2]
                    if len(parts) >= 4 and parts[3].isdigit():
                        imap_port = int(parts[3])
                    if not imap_host and "@" in email_addr:
                        imap_host = "mail." + email_addr.split("@")[-1]
                else:
                    parsed = parse_outlook_line(line)
                    if not parsed:
                        skipped += 1
                        continue
                    row_kind, email_addr, pw, cid, rt = parsed
                try:
                    conn.execute(
                        """INSERT INTO email_pool
                           (kind, email, password, client_id, refresh_token, status,
                            assigned_to, assigned_source, owner_uid, imap_host, imap_port)
                           VALUES (?, ?, ?, ?, ?, 'assigned', ?, ?, ?, ?, ?)""",
                        (row_kind, email_addr, pw, cid, rt, uid, source, uid, imap_host, imap_port),
                    )
                    added += 1
                except sqlite3.IntegrityError:
                    skipped += 1
            flash(f"Added {added} private account(s), skipped {skipped} (duplicate or missing password).", "success")
            return redirect(url_for("my_accounts"))

        unlocked = can_upload or bool(session.get("upload_unlocked"))
        my_boxes = conn.execute(
            """SELECT id, kind, email, imap_host, status, platform, created_at
               FROM email_pool
               WHERE owner_uid = ?
               ORDER BY id DESC LIMIT 200""",
            (uid,),
        ).fetchall()
    return render_template("my_accounts.html", account=acc, unlocked=unlocked, my_boxes=my_boxes)


@app.route("/my-accounts/<int:pid>/delete", methods=["POST"])
@login_required
def my_accounts_delete(pid):
    with db_conn() as conn:
        acc = load_active_account(conn)
        if acc:
            conn.execute("DELETE FROM email_pool WHERE id = ? AND owner_uid = ?", (pid, acc["id"]))
    flash("Removed account.", "success")
    return redirect(url_for("my_accounts"))


@app.route("/admin/users/<int:uid>/permissions", methods=["POST"])
@admin_required
def admin_user_permissions(uid):
    plan_type = (request.form.get("plan_type") or "silver").strip().lower()
    can_upload = 1 if request.form.get("can_upload_accounts") == "1" else 0
    auth_code = (request.form.get("upload_auth_code") or "").strip()
    if can_upload and not auth_code:
        auth_code = "AEG-" + secrets.token_hex(3).upper()
    with db_conn() as conn:
        conn.execute(
            """UPDATE mail_users
               SET plan_type = ?, can_upload_accounts = ?, upload_auth_code = ?
               WHERE id = ?""",
            (plan_type, can_upload, auth_code, uid),
        )
    flash("Updated user plan & upload auth code.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/sync-remote", methods=["POST"])
@admin_required
def admin_sync_remote():
    sync_url = (request.form.get("sync_url") or os.environ.get("ADMIN_SYNC_URL") or "").strip()
    sync_token = (request.form.get("sync_token") or os.environ.get("SYNC_TOKEN") or "").strip()
    if not sync_url or not sync_token:
        flash("Provide both Sync URL (https://admin.teamaegris.online/api/sync/mailbox-users) and SYNC_TOKEN.", "error")
        return redirect(url_for("admin_dashboard"))
    try:
        r = requests.get(sync_url, params={"token": sync_token}, timeout=15)
        r.raise_for_status()
        data = r.json()
        users = data.get("users") or []
        synced = 0
        with db_conn() as conn:
            for u in users:
                ex = conn.execute("SELECT id FROM mail_users WHERE LOWER(user_id) = LOWER(?)", (u["user_id"],)).fetchone()
                if ex:
                    conn.execute(
                        """UPDATE mail_users
                           SET password_hash=?, email=?, client_id=?, refresh_token=?, note=?,
                               is_active=?, expires_at=?, daily_limit=?, plan_type=?,
                               can_upload_accounts=?, upload_auth_code=?
                           WHERE id=?""",
                        (
                            u.get("password_hash", ""), u.get("email", ""), u.get("client_id", ""),
                            u.get("refresh_token", ""), u.get("note", ""), int(u.get("is_active", 1)),
                            u.get("expires_at"), int(u.get("daily_limit", 400)),
                            u.get("plan_type", "silver"), int(u.get("can_upload_accounts", 0)),
                            u.get("upload_auth_code", ""), ex["id"],
                        ),
                    )
                else:
                    conn.execute(
                        """INSERT INTO mail_users
                           (user_id, password_hash, email, client_id, refresh_token, note,
                            is_active, expires_at, daily_limit, plan_type,
                            can_upload_accounts, upload_auth_code)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            u["user_id"], u.get("password_hash", ""), u.get("email", ""),
                            u.get("client_id", ""), u.get("refresh_token", ""), u.get("note", ""),
                            int(u.get("is_active", 1)), u.get("expires_at"), int(u.get("daily_limit", 400)),
                            u.get("plan_type", "silver"), int(u.get("can_upload_accounts", 0)),
                            u.get("upload_auth_code", ""),
                        ),
                    )
                synced += 1
        flash(f"Synced {synced} user(s) from admin.teamaegris.online!", "success")
    except Exception as exc:
        flash(f"Sync failed: {exc}", "error")
    return redirect(url_for("admin_dashboard"))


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