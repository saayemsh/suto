"""Suto: private one-to-one messenger.

    pip install -r pip.txt
    python python.py            -> http://localhost:3000

Settings (environment variables):
    PORT                  default 3000
    FIREBASE_DB_URL       Firebase Realtime Database URL (all persistent data lives there)
    RTDB_ROOT             master node that holds every table, default suto_rtdb
    FIREBASE_SERVICE_ACCOUNT  service-account JSON pasted as the value (or that JSON base64-encoded).
                          Environment only, no key file. Recommended. Needs: pip install google-auth requests
    FIREBASE_CLIENT_EMAIL / FIREBASE_PRIVATE_KEY / FIREBASE_PROJECT_ID
                          alternative to FIREBASE_SERVICE_ACCOUNT, as three separate variables
    FIREBASE_DB_SECRET    legacy database secret (alternative to a service account)
    CLEAR_BANS=1          remove every saved IP ban at startup (use once, then delete the variable)
    DATA_DIR              small local folder (only holds the auto-generated .secret), default ./data
    NODE_ENV              or APP_ENV=production: secure cookies + HSTS (needs HTTPS)
    TRUST_PROXY           number of reverse proxies in front (usually 1)
    ALLOW_SIGNUP=0        close registration
    ALLOWED_HOSTS         comma-separated allowed Host header values (e.g. chat.example.com)
    SUTO_SECRET           optional HMAC secret (auto-persisted in DATA_DIR/.secret if unset)
    TURNSTILE_SITE_KEY    Cloudflare Turnstile site key
    TURNSTILE_SECRET_KEY  Cloudflare Turnstile secret key
    TURNSTILE_VERIFY_URL  optional Turnstile siteverify URL override
    B2_KEY_ID             Backblaze B2 application key ID (for direct image/video uploads)
    B2_APP_KEY            Backblaze B2 application key
    B2_BUCKET             Backblaze B2 bucket name
    B2_ENDPOINT           Backblaze B2 S3 endpoint (e.g. s3.eu-central-003.backblazeb2.com)
    B2_REGION             optional B2 region (auto-detected from B2_ENDPOINT if omitted)

Storage: every user, chat, message, reaction, session and ban is saved under the single
master node `suto_rtdb` of the Firebase Realtime Database (see the RTDB section below).
The server keeps a live in-memory copy for fast queries and writes every change through
to the RTDB, so nothing is lost when the host's disk is wiped (Render, Heroku, ...).

Run a single process only: live updates, challenges and rate limits are held in memory.
The front end (page, styles, script, fonts, icons) all lives in html.html.
"""
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

HERE = Path(__file__).resolve().parent


def load_dotenv(path):
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError):
        return
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if val.startswith("{"):
            # A pasted JSON value (e.g. the whole service-account key file) may span many lines.
            for _ in range(200):
                try:
                    json.loads(val, strict=False)
                    break
                except ValueError:
                    if i >= len(lines):
                        break
                    val += "\n" + lines[i]
                    i += 1
        elif len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        if key:
            os.environ.setdefault(key, val)


load_dotenv(HERE / ".env")
PORT = int(os.environ.get("PORT") or 3000)
DATA_DIR = Path(os.environ.get("DATA_DIR") or HERE / "data")
PROD = "production" in (os.environ.get("NODE_ENV"), os.environ.get("APP_ENV"))
PROXY_HOPS = int(os.environ.get("TRUST_PROXY") or 0)
ALLOW_SIGNUP = os.environ.get("ALLOW_SIGNUP") != "0"
ALLOWED_HOSTS = {h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()}

SESSION_SECONDS = int(os.environ.get("SESSION_SECONDS") or 30 * 24 * 3600)
IDLE_SECONDS = int(os.environ.get("IDLE_SECONDS") or 14 * 24 * 3600)
MAX_SESSIONS_PER_USER = 10

TURNSTILE_SITE_KEY = os.environ.get("TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET_KEY = os.environ.get("TURNSTILE_SECRET_KEY", "").strip()
TURNSTILE_VERIFY_URL = (
    os.environ.get("TURNSTILE_VERIFY_URL", "").strip()
    or "https://challenges.cloudflare.com/turnstile/v0/siteverify"
)

B2_KEY_ID = os.environ.get("B2_KEY_ID", "").strip()
B2_APP_KEY = os.environ.get("B2_APP_KEY", "").strip()
B2_BUCKET = os.environ.get("B2_BUCKET", "").strip()
_raw_b2_ep = os.environ.get("B2_ENDPOINT", "").strip()
if "://" in _raw_b2_ep:
    _raw_b2_ep = urlsplit(_raw_b2_ep).netloc
B2_ENDPOINT = _raw_b2_ep.rstrip("/").lower()
_b2_region_match = re.fullmatch(r"s3\.([a-z0-9-]+)\.backblazeb2\.com", B2_ENDPOINT)
B2_REGION = (os.environ.get("B2_REGION", "").strip() or (_b2_region_match.group(1) if _b2_region_match else "us-east-1")).lower()
MAX_IMAGE_BYTES = int(os.environ.get("MAX_IMAGE_MB") or 20) * 1024 * 1024
MAX_VIDEO_BYTES = int(os.environ.get("MAX_VIDEO_MB") or 100) * 1024 * 1024

FIREBASE_DB_URL = (os.environ.get("FIREBASE_DB_URL", "").strip()
                   or "https://suto-263b8-default-rtdb.firebaseio.com").rstrip("/")
RTDB_ROOT = (os.environ.get("RTDB_ROOT", "").strip() or "suto_rtdb").strip("/")
FIREBASE_SERVICE_ACCOUNT = os.environ.get("FIREBASE_SERVICE_ACCOUNT", "").strip()
FIREBASE_CLIENT_EMAIL = os.environ.get("FIREBASE_CLIENT_EMAIL", "").strip()
FIREBASE_PRIVATE_KEY = os.environ.get("FIREBASE_PRIVATE_KEY", "").strip().strip('"')
FIREBASE_PROJECT_ID = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
HAS_SERVICE_ACCOUNT = bool(FIREBASE_SERVICE_ACCOUNT or (FIREBASE_CLIENT_EMAIL and FIREBASE_PRIVATE_KEY))
FIREBASE_DB_SECRET = os.environ.get("FIREBASE_DB_SECRET", "").strip()

# ---------- server secret ----------
DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_secret():
    env_secret = os.environ.get("SUTO_SECRET", "").strip()
    if len(env_secret) >= 16:
        return hashlib.sha256(env_secret.encode("utf-8")).digest()
    secret_path = DATA_DIR / ".secret"
    try:
        if secret_path.exists():
            raw = secret_path.read_bytes().strip()
            if len(raw) >= 32:
                return hashlib.sha256(raw).digest()
        secret = secrets.token_bytes(32)
        secret_path.write_bytes(secret)
        try:
            os.chmod(secret_path, 0o600)
        except OSError:
            pass
        return secret
    except OSError:
        return secrets.token_bytes(32)


SECRET = load_secret()

# ---------- database ----------
# Working copy only (fast SQL for joins/counts). The durable copy is the Firebase RTDB.
db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 4000;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
  salt BLOB NOT NULL, hash BLOB NOT NULL, created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS session_meta(
  token TEXT PRIMARY KEY REFERENCES sessions(token) ON DELETE CASCADE,
  created INTEGER NOT NULL, last_seen INTEGER NOT NULL, ua_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS bans(
  ip TEXT PRIMARY KEY, until INTEGER NOT NULL, reason TEXT NOT NULL, strikes INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY, a INTEGER NOT NULL REFERENCES users(id), b INTEGER NOT NULL REFERENCES users(id),
  created INTEGER NOT NULL, UNIQUE(a, b));
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER NOT NULL REFERENCES chats(id),
  sender INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL, reply_to INTEGER,
  client_id TEXT NOT NULL, created INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0,
  UNIQUE(sender, client_id));
CREATE INDEX IF NOT EXISTS messages_chat ON messages(chat_id, id);
CREATE TABLE IF NOT EXISTS message_media(
  message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
  obj_key TEXT NOT NULL, kind TEXT NOT NULL, mime TEXT NOT NULL,
  size INTEGER NOT NULL, w INTEGER NOT NULL DEFAULT 0, h INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS loves(
  message_id INTEGER NOT NULL REFERENCES messages(id), user_id INTEGER NOT NULL REFERENCES users(id),
  PRIMARY KEY(message_id, user_id));
CREATE TABLE IF NOT EXISTS reads(
  chat_id INTEGER NOT NULL, user_id INTEGER NOT NULL, last_read INTEGER NOT NULL, PRIMARY KEY(chat_id, user_id));
CREATE TABLE IF NOT EXISTS blocks(
  user_id INTEGER NOT NULL, blocked_id INTEGER NOT NULL, PRIMARY KEY(user_id, blocked_id));
""")
if "last_seen" not in {r["name"] for r in db.execute("PRAGMA table_info(users)").fetchall()}:
    db.execute("ALTER TABLE users ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0")


# ---------- Firebase Realtime Database: the persistent store ----------
# Layout (everything under ONE master node):
#   suto_rtdb/users/<id>  suto_rtdb/chats/<id>  suto_rtdb/messages/<id>  suto_rtdb/message_media/<message_id>
#   suto_rtdb/loves/<message_id>_<user_id>  suto_rtdb/reads/<chat_id>_<user_id>  suto_rtdb/blocks/<user>_<blocked>
#   suto_rtdb/sessions/<token hash>  suto_rtdb/session_meta/<token hash>  suto_rtdb/bans/<ip with . as _>
# Each row is stored as a flat object holding all its columns (binary columns as base64).
RT_TABLES = {  # table: (primary-key columns, base64 columns); order = load order (parents first)
    "users": (("id",), ("salt", "hash")),
    "sessions": (("token",), ()),
    "session_meta": (("token",), ()),
    "bans": (("ip",), ()),
    "chats": (("id",), ()),
    "messages": (("id",), ()),
    "message_media": (("message_id",), ()),
    "loves": (("message_id", "user_id"), ()),
    "reads": (("chat_id", "user_id"), ()),
    "blocks": (("user_id", "blocked_id"), ()),
}
RT_COLS = {t: [r["name"] for r in db.execute(f"PRAGMA table_info({t})").fetchall()] for t in RT_TABLES}
_RT_BAD_KEY = re.compile(r"[.$#\[\]/\x00-\x1f\x7f]")
_rt_lock = threading.Lock()
_rt_creds = None
_fcm_lock = threading.Lock()
_fcm_creds = None
FCM_TOPIC = "all"
FCM_TTL_SECONDS = 3600


def rt_key(values):
    return "_".join(_RT_BAD_KEY.sub("_", str(v)) for v in values)


def rt_encode(table, row):
    blobs = RT_TABLES[table][1]
    out = {}
    for col in RT_COLS[table]:
        value = row[col]
        if value is None:
            continue  # RTDB has no null values; a missing field reads back as NULL
        out[col] = base64.b64encode(bytes(value)).decode("ascii") if col in blobs else value
    return out


def service_account_info():
    """Service-account credentials from ENVIRONMENT VARIABLES only (no key file needed), or None.

    FIREBASE_SERVICE_ACCOUNT = the service-account JSON pasted as the value, or that same JSON base64-encoded.
    Alternative: FIREBASE_CLIENT_EMAIL + FIREBASE_PRIVATE_KEY (+ optional FIREBASE_PROJECT_ID).
    """
    raw = FIREBASE_SERVICE_ACCOUNT.strip()
    if raw:
        if not raw.startswith("{"):
            try:
                raw = base64.b64decode(raw, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                raise SystemExit("FIREBASE_SERVICE_ACCOUNT must be the service-account JSON (or that JSON base64-encoded).")
        try:
            info = json.loads(raw, strict=False)  # strict=False tolerates real newlines inside the private key
        except ValueError:
            raise SystemExit("FIREBASE_SERVICE_ACCOUNT is not valid JSON. Paste the whole downloaded key file, or its base64.")
    elif FIREBASE_CLIENT_EMAIL and FIREBASE_PRIVATE_KEY:
        info = {"type": "service_account", "project_id": FIREBASE_PROJECT_ID, "client_email": FIREBASE_CLIENT_EMAIL,
                "private_key": FIREBASE_PRIVATE_KEY, "token_uri": "https://oauth2.googleapis.com/token"}
    else:
        return None
    if not isinstance(info, dict) or not info.get("client_email") or not info.get("private_key"):
        raise SystemExit("Service account credentials need client_email and private_key.")
    info["private_key"] = str(info["private_key"]).replace("\\n", "\n")  # env vars often carry a literal \n
    info.setdefault("token_uri", "https://oauth2.googleapis.com/token")
    return info


def _rt_access_token():
    """OAuth token for a service account, or None when another auth mode is used."""
    global _rt_creds
    if not HAS_SERVICE_ACCOUNT:
        return None
    with _rt_lock:
        if _rt_creds is None:
            try:
                from google.oauth2 import service_account
            except ImportError:
                raise SystemExit("A Firebase service account is configured but google-auth is missing: pip install google-auth requests")
            _rt_creds = service_account.Credentials.from_service_account_info(
                service_account_info(), scopes=["https://www.googleapis.com/auth/firebase.database",
                              "https://www.googleapis.com/auth/userinfo.email"])
        if not _rt_creds.valid:
            from google.auth.transport.requests import Request as GoogleRequest
            _rt_creds.refresh(GoogleRequest())
        return _rt_creds.token


def _fcm_access_token_and_project():
    """OAuth token and project_id for Firebase Cloud Messaging, or (None, None) if unconfigured."""
    global _fcm_creds
    if not HAS_SERVICE_ACCOUNT:
        print("[fcm] NOT ready: HAS_SERVICE_ACCOUNT is False (set FIREBASE_SERVICE_ACCOUNT or FIREBASE_CLIENT_EMAIL + FIREBASE_PRIVATE_KEY)", flush=True)
        return None, None
    with _fcm_lock:
        if _fcm_creds is None:
            info = service_account_info()
            if not info:
                print("[fcm] NOT ready: service_account_info() returned None", flush=True)
                return None, None
            try:
                from google.oauth2 import service_account
            except ImportError as err:
                print(f"[fcm] NOT ready: google-auth missing ({err})", flush=True)
                return None, None
            _fcm_creds = service_account.Credentials.from_service_account_info(
                info, scopes=["https://www.googleapis.com/auth/firebase.messaging"])
        if not _fcm_creds.valid:
            from google.auth.transport.requests import Request as GoogleRequest
            _fcm_creds.refresh(GoogleRequest())
        project_id = getattr(_fcm_creds, "project_id", None) or FIREBASE_PROJECT_ID
        if not project_id:
            m = re.match(r"https://([a-z0-9-]+?)(?:-default-rtdb)?\.firebaseio\.com", FIREBASE_DB_URL)
            if m:
                project_id = m.group(1)
        if not project_id:
            print("[fcm] NOT ready: project_id is empty", flush=True)
        return _fcm_creds.token, project_id


def fcm_check_ready():
    """Verify FCM credentials at startup and log readiness."""
    try:
        token, project_id = _fcm_access_token_and_project()
        if token and project_id:
            print(f"[fcm] READY (project_id={project_id}, topic={FCM_TOPIC})", flush=True)
        else:
            print(f"[fcm] NOT ready (token={bool(token)}, project_id={project_id!r})", flush=True)
    except Exception as err:
        print(f"[fcm] NOT ready ({type(err).__name__}: {err})", flush=True)


def send_fcm_notification(title, body):
    """Send a DATA-ONLY, HIGH priority FCM message to topic 'all' (matches send_notification.py)."""
    print(f"[fcm] sending title={title!r} body={body!r} topic={FCM_TOPIC!r}", flush=True)
    try:
        token, project_id = _fcm_access_token_and_project()
        if not token or not project_id:
            print(f"[fcm] NOT sent: missing token={bool(token)} or project_id={project_id!r}", flush=True)
            return
        payload = {
            "message": {
                "topic": FCM_TOPIC,
                # DATA-ONLY: app's onMessageReceived always runs, so custom vibration works
                "data": {"title": str(title), "body": str(body)},
                "android": {
                    "priority": "HIGH",
                    "ttl": f"{FCM_TTL_SECONDS}s",
                },
            }
        }
        req = urllib.request.Request(
            f"https://fcm.googleapis.com/v1/projects/{project_id}/messages:send",
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json; charset=UTF-8",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp_body = resp.read().decode("utf-8", "replace")
            print(f"[fcm] SENT OK ({resp.status}): {resp_body}", flush=True)
    except urllib.error.HTTPError as err:
        err_body = err.read().decode("utf-8", "replace") if err.fp else ""
        print(f"[fcm] SEND FAILED HTTP {err.code}: {err_body}", flush=True)
    except Exception as err:
        print(f"[fcm] SEND FAILED ({type(err).__name__}): {err}", flush=True)


def rt_request(method, path, body=None, timeout=30, params=None):
    query = dict(params or {})
    headers = {"Content-Type": "application/json"}
    token = _rt_access_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    elif FIREBASE_DB_SECRET:
        query["auth"] = FIREBASE_DB_SECRET
    url = f"{FIREBASE_DB_URL}/{path}.json" + (f"?{urllib.parse.urlencode(query)}" if query else "")
    data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    return json.loads(raw) if raw else None


class RtdbWriter(threading.Thread):
    """Background writer: coalesces changes per path and sends them as multi-path PATCH updates."""

    def __init__(self):
        super().__init__(daemon=True, name="rtdb-writer")
        self.cond = threading.Condition()
        self.pending = {}  # "table/key" -> row dict (or None to delete)
        self.stopping = False

    def put(self, path, value):
        with self.cond:
            self.pending[path] = value
            self.cond.notify()

    def backlog(self):
        with self.cond:
            return len(self.pending)

    def stop(self, timeout=10):
        with self.cond:
            self.stopping = True
            self.cond.notify()
        self.join(timeout)

    def run(self):
        failures = 0
        while True:
            with self.cond:
                while not self.pending:
                    if self.stopping:
                        return
                    self.cond.wait()
            if not self.stopping:
                time.sleep(0.15)  # let near-simultaneous changes coalesce
            with self.cond:
                batch, self.pending = self.pending, {}
            items = list(batch.items())
            sent = 0
            try:
                while sent < len(items):
                    rt_request("PATCH", RTDB_ROOT, dict(items[sent:sent + 400]), timeout=30)
                    sent += 400
                failures = 0
            except Exception as err:  # network, auth or rules problem: keep the data and retry
                failures += 1
                detail = ""
                if isinstance(err, urllib.error.HTTPError):
                    detail = " " + err.read().decode("utf-8", "replace")[:160]
                print(f"WARNING: RTDB write failed ({err}){detail}; retrying ({len(items) - sent} pending)", flush=True)
                with self.cond:
                    for path, value in items[sent:]:
                        self.pending.setdefault(path, value)  # never overwrite a newer change
                    if self.stopping:
                        return
                time.sleep(min(30, 2 ** min(failures, 5)))


def rt_hydrate():
    """Load every table from the RTDB into the in-memory working copy."""
    total = skipped = 0
    for table in RT_TABLES:
        try:
            rows = rt_request("GET", f"{RTDB_ROOT}/{table}", timeout=120) or {}
        except urllib.error.HTTPError as err:
            hint = " (check FIREBASE_SERVICE_ACCOUNT / FIREBASE_DB_SECRET and the database rules)" if err.code in (401, 403) else ""
            raise SystemExit(f"Cannot read {RTDB_ROOT}/{table} from the Realtime Database: HTTP {err.code}{hint}")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as err:
            raise SystemExit(f"Cannot reach the Realtime Database at {FIREBASE_DB_URL}: {err}")
        except Exception as err:  # e.g. the service-account key was rejected by Google
            raise SystemExit(f"Realtime Database authentication failed: {err}")
        if isinstance(rows, list):  # RTDB returns dense integer keys (1,2,3...) as a JSON array
            rows = dict(enumerate(rows))
        blobs = RT_TABLES[table][1]
        cols = set(RT_COLS[table])
        for row in rows.values():
            if not isinstance(row, dict):
                continue
            rec = {c: v for c, v in row.items() if c in cols}
            try:
                for c in blobs:
                    if c in rec:
                        rec[c] = base64.b64decode(rec[c])
                db.execute(f"INSERT OR REPLACE INTO {table}({','.join(rec)}) VALUES({','.join('?' * len(rec))})",
                           tuple(rec.values()))
                total += 1
            except (sqlite3.Error, ValueError, TypeError):
                skipped += 1
    print(f"Loaded {total} rows from {FIREBASE_DB_URL}/{RTDB_ROOT}" + (f" ({skipped} unreadable rows skipped)" if skipped else ""),
          flush=True)


def rt_install_change_tracking():
    # Every insert/update/delete (including cascades) marks the row dirty; rt_collect() then
    # copies the row's current state to the RTDB. Installed AFTER hydrate so loading is not re-written.
    db.execute("CREATE TABLE IF NOT EXISTS _dirty(tbl TEXT NOT NULL, a, b, PRIMARY KEY(tbl, a, b))")
    for table, (pk, _blobs) in RT_TABLES.items():
        for event, ref in (("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD")):
            a = f"{ref}.{pk[0]}"
            b = f"{ref}.{pk[1]}" if len(pk) > 1 else "''"
            db.execute(f"CREATE TRIGGER IF NOT EXISTS rt_{table}_{event.lower()} AFTER {event} ON {table} "
                       f"BEGIN INSERT INTO _dirty(tbl, a, b) VALUES('{table}', {a}, {b}) ON CONFLICT DO NOTHING; END")


def rt_collect():
    """Queue the current state of every changed row for the background writer."""
    dirty = db.execute("SELECT tbl, a, b FROM _dirty").fetchall()
    if not dirty:
        return
    db.execute("DELETE FROM _dirty")
    for tbl, a, b in dirty:
        pk = RT_TABLES[tbl][0]
        values = (a, b)[:len(pk)]
        row = db.execute(f"SELECT * FROM {tbl} WHERE " + " AND ".join(f"{c} = ?" for c in pk), values).fetchone()
        rt_writer.put(f"{tbl}/{rt_key(values)}", rt_encode(tbl, row) if row else None)


async def rt_flusher():
    while True:
        await asyncio.sleep(0.2)
        try:
            rt_collect()
        except sqlite3.Error as err:
            print(f"WARNING: RTDB change collection failed: {err}", flush=True)


if not (HAS_SERVICE_ACCOUNT or FIREBASE_DB_SECRET):
    print("WARNING: no FIREBASE_SERVICE_ACCOUNT / FIREBASE_DB_SECRET set: using unauthenticated RTDB access. "
          "That only works with open database rules, which would expose every user's data. Set a credential "
          "and lock the rules to {\".read\": false, \".write\": false}.", flush=True)
rt_hydrate()
rt_install_change_tracking()
if os.environ.get("CLEAR_BANS", "").strip() == "1":
    removed = db.execute("DELETE FROM bans").rowcount
    print(f"CLEAR_BANS=1: removed {removed} IP ban(s). Remove CLEAR_BANS from the environment afterwards.", flush=True)
else:
    _live = db.execute("SELECT ip, until, reason, strikes FROM bans WHERE until > ? ORDER BY until DESC LIMIT 20",
                       (int(time.time() * 1000),)).fetchall()
    for _b in _live:
        print(f"ACTIVE BAN {_b['ip']} until {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(_b['until'] / 1000))} UTC "
              f"(strike {_b['strikes']}): {_b['reason']}", flush=True)
    if _live:
        print(f"{len(_live)} IP ban(s) are active. Set CLEAR_BANS=1 for one start to remove them.", flush=True)
rt_writer = RtdbWriter()
rt_writer.start()
rt_writer.put("_meta", {"app": "suto", "schema": 1, "lastBoot": int(time.time() * 1000)})


def one(sql, *args):
    return db.execute(sql, args).fetchone()


def many(sql, *args):
    return db.execute(sql, args).fetchall()


def run(sql, *args):
    return db.execute(sql, args)


# ---------- helpers ----------
class HttpError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


def now_ms():
    return int(time.time() * 1000)


def sha(value):
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode("utf-8", "replace")).hexdigest()


def num(value):
    """A safe SQLite integer from untrusted input; 0 if it is not a number."""
    try:
        return max(-(2 ** 62), min(2 ** 62, int(value)))
    except (TypeError, ValueError, OverflowError):
        return 0


def text(body, key):
    value = body.get(key)
    return value if isinstance(value, str) else ""


def hash_password(password, salt):
    # Same parameters as the earlier Node server, so existing accounts keep working.
    return hashlib.scrypt(password.encode("utf-8", "replace"), salt=salt, n=16384, r=8, p=1, dklen=64)


COMMON_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789", "1234567890",
    "qwerty123", "qwertyui", "qwertyuiop", "iloveyou", "admin123", "welcome1",
    "letmein1", "passw0rd", "abc12345", "11111111", "00000000", "aaaaaaaa",
    "suto1234", "changeme", "trustno1", "sunshine", "princess", "football",
}

CTRL_OR_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

buckets = {}
MAX_BUCKETS = 50_000


def _prune_buckets(now):
    expired = [k for k, b in buckets.items() if b[1] < now]
    for k in expired:
        buckets.pop(k, None)
    if len(buckets) >= MAX_BUCKETS:
        overflow = len(buckets) - MAX_BUCKETS + 1000
        for k in list(buckets.keys())[:overflow]:
            buckets.pop(k, None)


def limit(key, maximum, window_seconds):
    now = time.monotonic()
    bucket = buckets.get(key)
    if not bucket or bucket[1] < now:
        if len(buckets) >= MAX_BUCKETS:
            _prune_buckets(now)
        bucket = buckets[key] = [0, now + window_seconds]
    bucket[0] += 1
    if bucket[0] > maximum:
        raise HttpError(429, "Too many attempts. Wait a moment and try again.")


def _valid_ip(candidate):
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def resolve_ip(xff_values, client_host):
    # Count from the right: those entries were added by trusted proxies and cannot be forged by the client.
    if PROXY_HOPS and xff_values:
        parts = [p.strip() for v in xff_values for p in v.split(",") if p.strip()]
        if len(parts) >= PROXY_HOPS:
            parsed = _valid_ip(parts[-PROXY_HOPS])
            if parsed:
                return parsed
    return _valid_ip(client_host or "") or "unknown"


def client_ip(request):
    xff = request.headers.getlist("x-forwarded-for") if PROXY_HOPS else []
    return resolve_ip(xff, request.client.host if request.client else None)


def ip_prefix(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{addr}/24", strict=False))
    return str(ipaddress.ip_network(f"{addr}/48", strict=False))


def is_https(request):
    if PROD:
        return True
    if request.url.scheme == "https":
        return True
    return bool(PROXY_HOPS and request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https")


def is_https_scope(scope, headers_dict):
    if PROD or scope.get("scheme") == "https":
        return True
    if PROXY_HOPS:
        proto = headers_dict.get(b"x-forwarded-proto", b"").decode("latin-1").split(",")[0].strip().lower()
        return proto == "https"
    return False


# ---------- IP bans & scanner strike tracking ----------
ban_cache = {}  # ip -> until_ms
strikes = {}    # ip -> [count, expires_monotonic]


def is_banned(ip):
    if ip == "unknown":
        return False
    now = now_ms()
    cached = ban_cache.get(ip)
    if cached is not None:
        if cached > now:
            return True
        ban_cache.pop(ip, None)
    row = one("SELECT until FROM bans WHERE ip = ?", ip)
    if row:
        if row["until"] > now:
            ban_cache[ip] = row["until"]
            return True
        run("DELETE FROM bans WHERE ip = ?", ip)
    return False


def ban_ip(ip, seconds, reason):
    if ip == "unknown":
        return
    try:
        public = ipaddress.ip_address(ip).is_global
    except ValueError:
        return
    if not public:
        # A private/loopback address is normally your own reverse proxy (TRUST_PROXY wrong). Banning it would block everyone.
        print(f"NOTE: not banning non-public address {ip} ({reason}). If every visitor shows this address, "
              f"set TRUST_PROXY to the number of proxies in front of the server.", flush=True)
        return
    prev = one("SELECT strikes FROM bans WHERE ip = ?", ip)
    count = (prev["strikes"] + 1) if prev else 1
    multiplier = min(24, 2 ** min(count - 1, 4))
    until = now_ms() + seconds * multiplier * 1000
    run("INSERT INTO bans(ip, until, reason, strikes) VALUES(?,?,?,?) "
        "ON CONFLICT(ip) DO UPDATE SET until = MAX(until, excluded.until), reason = excluded.reason, strikes = ?",
        ip, until, reason[:120], count, count)
    ban_cache[ip] = until
    print(f"BANNED {ip} until {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(until / 1000))} UTC "
          f"(strike {count}): {reason}", flush=True)


def record_strike(ip, reason, threshold=2, ban_seconds=3600):
    if ip == "unknown":
        return
    now = time.monotonic()
    entry = strikes.get(ip)
    if not entry or entry[1] < now:
        if len(strikes) >= MAX_BUCKETS:
            strikes.clear()
        entry = strikes[ip] = [0, now + 900]
    entry[0] += 1
    if entry[0] >= threshold:
        strikes.pop(ip, None)
        ban_ip(ip, ban_seconds, reason)


async def read_json(request):
    ct = request.headers.get("content-type", "")
    if ct.split(";")[0].strip().lower() != "application/json":
        raise HttpError(415, "Send JSON.")
    cl = request.headers.get("content-length")
    if cl and num(cl) > 32 * 1024:
        raise HttpError(413, "That is too large.")
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > 32 * 1024:
            raise HttpError(413, "That is too large.")
    try:
        value = json.loads(data.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError, RecursionError):
        value = None
    if not isinstance(value, dict):
        raise HttpError(400, "Could not read that request.")
    return value


# ---------- cookies & Cloudflare Turnstile verification ----------
COOKIE = "__Host-suto" if PROD else "suto"


def make_cookie(name, value, max_age, secure):
    return f"{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{'; Secure' if secure else ''}"


def turnstile_configured():
    return bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY)


def _verify_turnstile_sync(cf_token, remote_ip, idempotency_key):
    payload = {
        "secret": TURNSTILE_SECRET_KEY,
        "response": cf_token,
        "idempotency_key": idempotency_key,
    }
    if remote_ip and remote_ip != "unknown":
        try:
            if ipaddress.ip_address(remote_ip).is_global:
                payload["remoteip"] = remote_ip
        except ValueError:
            pass
    body = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(
        TURNSTILE_VERIFY_URL,
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def strip_port(host):
    h = host.strip().lower()
    if h.startswith("["):
        end = h.find("]")
        return h[:end + 1] if end != -1 else h
    return h.rsplit(":", 1)[0]


async def verify_turnstile_request(request, body):
    if not turnstile_configured():
        raise HttpError(503, "Turnstile is not configured on this server.")
    ip = client_ip(request)
    telemetry = body.get("telemetry")
    if isinstance(telemetry, dict) and telemetry.get("auto") is True:
        ban_ip(ip, 3600, "automated browser")
        raise HttpError(403, "Automated browsers are not permitted.")

    cf_token = text(body, "cfToken").strip()
    if not cf_token or len(cf_token) > 4096:
        raise HttpError(403, "Please complete the Cloudflare verification.")

    try:
        result = await asyncio.to_thread(_verify_turnstile_sync, cf_token, ip, secrets.token_hex(16))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        raise HttpError(502, "Could not reach Cloudflare Turnstile. Please try again.")

    if not isinstance(result, dict) or result.get("success") is not True:
        raise HttpError(403, "Cloudflare verification failed. Please try again.")

    action = result.get("action")
    if action and action != "suto_auth":
        raise HttpError(403, "Verification action mismatch.")

    cf_host = (result.get("hostname") or "").strip().lower()
    req_host = strip_port(request.headers.get("host", ""))
    if cf_host and not TURNSTILE_SITE_KEY.startswith(("1x0000", "2x0000", "3x0000")):
        if ALLOWED_HOSTS:
            allowed_only = {strip_port(h) for h in ALLOWED_HOSTS}
            if cf_host not in allowed_only:
                raise HttpError(403, "Verification domain mismatch.")
        elif req_host and cf_host != req_host:
            raise HttpError(403, "Verification domain mismatch.")


# ---------- Backblaze B2 S3-compatible direct upload/streaming ----------
IMAGE_MIMES = {
    "image/jpeg": "jpg", "image/jpg": "jpg", "image/png": "png",
    "image/webp": "webp", "image/gif": "gif", "image/avif": "avif",
}
VIDEO_MIMES = {"video/mp4": "mp4", "video/webm": "webm", "video/quicktime": "mov"}


def b2_configured():
    return bool(B2_KEY_ID and B2_APP_KEY and B2_BUCKET and B2_ENDPOINT)


def sign_payload(payload_dict):
    raw = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_signed_payload(token):
    if not token or "." not in token or len(token) > 2048:
        return None
    b64, sig = token.rsplit(".", 1)
    expected = hmac.new(SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        padded = b64 + "=" * (-len(b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (ValueError, UnicodeDecodeError):
        return None


def _hmac_bytes(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def b2_presign(method, obj_key, expires=3600, content_type=None, quantize=0):
    now = int(time.time())
    if quantize:
        now = (now // quantize) * quantize
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    date_stamp = amz_date[:8]
    scope = f"{date_stamp}/{B2_REGION}/s3/aws4_request"
    canonical_uri = f"/{urllib.parse.quote(B2_BUCKET, safe='-_.~')}/{urllib.parse.quote(obj_key, safe='/-_.~')}"

    if content_type:
        signed_headers = "content-type;host"
        canonical_headers = f"content-type:{content_type}\nhost:{B2_ENDPOINT}\n"
    else:
        signed_headers = "host"
        canonical_headers = f"host:{B2_ENDPOINT}\n"

    params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", f"{B2_KEY_ID}/{scope}"),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", str(expires)),
        ("X-Amz-SignedHeaders", signed_headers),
    ]
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in params
    )
    canonical_request = "\n".join([
        method,
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        "UNSIGNED-PAYLOAD",
    ])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    k_date = _hmac_bytes(("AWS4" + B2_APP_KEY).encode("utf-8"), date_stamp)
    k_region = _hmac_bytes(k_date, B2_REGION)
    k_service = _hmac_bytes(k_region, "s3")
    k_signing = _hmac_bytes(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"https://{B2_ENDPOINT}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"


def b2_delete_object_sync(obj_key):
    if not b2_configured() or not obj_key:
        return
    try:
        url = b2_presign("DELETE", obj_key, expires=300)
        req = urllib.request.Request(url, method="DELETE")
        with urllib.request.urlopen(req, timeout=8):
            pass
    except (urllib.error.URLError, TimeoutError, OSError):
        pass


def b2_desired_cors_rule():
    if ALLOWED_HOSTS:
        scheme = "https" if PROD else "http"
        origins = sorted({f"{scheme}://{h}" for h in ALLOWED_HOSTS} | ({f"https://{h}" for h in ALLOWED_HOSTS} if not PROD else set()))
    else:
        origins = ["*"]
    return {
        "corsRuleName": "suto-direct-media",
        "allowedOrigins": origins,
        "allowedOperations": ["s3_put", "s3_get", "s3_head"],
        "allowedHeaders": ["content-type", "range", "x-amz-date", "x-amz-content-sha256", "authorization"],
        "exposeHeaders": ["ETag", "Accept-Ranges", "Content-Range", "Content-Length"],
        "maxAgeSeconds": 3600,
    }


def b2_ensure_cors_sync():
    if not b2_configured():
        return
    try:
        creds = base64.b64encode(f"{B2_KEY_ID}:{B2_APP_KEY}".encode("utf-8")).decode("ascii")
        auth_req = urllib.request.Request(
            "https://api.backblazeb2.com/b2api/v2/b2_authorize_account",
            headers={"Authorization": f"Basic {creds}"},
        )
        with urllib.request.urlopen(auth_req, timeout=8) as resp:
            auth_data = json.loads(resp.read().decode("utf-8"))
        api_url = auth_data["apiUrl"]
        token = auth_data["authorizationToken"]
        account_id = auth_data["accountId"]

        list_req = urllib.request.Request(
            f"{api_url}/b2api/v2/b2_list_buckets",
            data=json.dumps({"accountId": account_id, "bucketName": B2_BUCKET}).encode("utf-8"),
            headers={"Authorization": token, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(list_req, timeout=8) as resp:
            buckets = json.loads(resp.read().decode("utf-8")).get("buckets", [])
        bucket = next((b for b in buckets if b.get("bucketName") == B2_BUCKET), None)
        if not bucket:
            print(f"WARNING: Backblaze B2 bucket {B2_BUCKET!r} not found while checking CORS.", flush=True)
            return

        desired = b2_desired_cors_rule()
        existing = bucket.get("corsRules") or []
        if existing and existing[0] == desired:
            return
        others = [r for r in existing if r.get("corsRuleName") != desired["corsRuleName"]]
        new_rules = [desired, *others]

        upd_req = urllib.request.Request(
            f"{api_url}/b2api/v2/b2_update_bucket",
            data=json.dumps({
                "accountId": account_id,
                "bucketId": bucket["bucketId"],
                "ifRevisionIs": bucket["revision"],
                "corsRules": new_rules,
            }).encode("utf-8"),
            headers={"Authorization": token, "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(upd_req, timeout=8):
            pass
        print(f"Backblaze B2 CORS rule configured for bucket {B2_BUCKET!r}.", flush=True)
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", "replace")[:200]
        print(f"WARNING: Could not auto-configure Backblaze B2 CORS ({err.code}): {detail}", flush=True)
    except (urllib.error.URLError, TimeoutError, OSError, KeyError, ValueError) as err:
        print(f"WARNING: Could not auto-configure Backblaze B2 CORS: {err}", flush=True)


# ---------- sessions ----------
def set_cookie(value, max_age, secure=PROD):
    return make_cookie(COOKIE, value, max_age, secure)


def try_auth(request):
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    now = now_ms()
    row = one(
        "SELECT u.id, u.username, u.name, s.token, s.expires, m.last_seen, m.ua_hash "
        "FROM sessions s JOIN users u ON u.id = s.user_id "
        "LEFT JOIN session_meta m ON m.token = s.token "
        "WHERE s.token = ? AND s.expires > ?",
        sha(token), now,
    )
    if not row:
        return None
    ua_h = sha(request.headers.get("user-agent", ""))[:24]
    # Require bound session metadata and matching User-Agent hash.
    if not row["ua_hash"] or not hmac.compare_digest(row["ua_hash"], ua_h):
        return None
    if row["last_seen"] and row["last_seen"] + IDLE_SECONDS * 1000 < now:
        run("DELETE FROM sessions WHERE token = ?", row["token"])
        return None
    if not row["last_seen"] or now - row["last_seen"] > 60_000:
        run("UPDATE session_meta SET last_seen = ? WHERE token = ?", now, row["token"])
    return row


def auth(request):
    row = try_auth(request)
    if not row:
        raise HttpError(401, "Please sign in.")
    return row


def start_session(user_id, username, name, request):
    token = secrets.token_urlsafe(32)
    t_hash = sha(token)
    now = now_ms()
    ua_h = sha(request.headers.get("user-agent", ""))[:24]
    # Cap active sessions per user by keeping the newest (MAX_SESSIONS_PER_USER - 1).
    old = many(
        "SELECT s.token FROM sessions s LEFT JOIN session_meta m ON m.token = s.token "
        "WHERE s.user_id = ? ORDER BY COALESCE(m.last_seen, s.expires) DESC LIMIT -1 OFFSET ?",
        user_id, MAX_SESSIONS_PER_USER - 1,
    )
    for row in old:
        run("DELETE FROM sessions WHERE token = ?", row["token"])
        for stream in streams.get(user_id, ()):
            if stream.token == row["token"]:
                stream.put(None)

    run("INSERT INTO sessions VALUES(?,?,?)", t_hash, user_id, now + SESSION_SECONDS * 1000)
    run("INSERT INTO session_meta(token, created, last_seen, ua_hash) VALUES(?,?,?,?)", t_hash, now, now, ua_h)

    secure = is_https(request)
    return JSONResponse(
        {"user": {"id": user_id, "username": username, "name": name}},
        headers={"Set-Cookie": set_cookie(token, SESSION_SECONDS, secure)},
    )


# ---------- realtime (Server-Sent Events) ----------
streams = {}        # user id -> set of Stream
user_presence = {}  # user id -> "active" | "away"


def _sync_rtdb_presence(user_id, online, state, ts):
    rt_writer.put(
        f"presence/{user_id}",
        {"online": bool(online), "state": state, "lastSeen": ts, "updatedAt": ts},
    )


def _set_user_presence(user_id, state, reason):
    ts = now_ms()
    if state == "active":
        was_inactive = user_presence.get(user_id) != "active"
        user_presence[user_id] = "active"
        run("UPDATE users SET last_seen = ? WHERE id = ?", ts, user_id)
        for partner in partners_of(user_id):
            emit(partner, "presence", {"userId": user_id, "online": True})
        _sync_rtdb_presence(user_id, True, "active", ts)
        if was_inactive:
            print(f"[presence] user={user_id} came ONLINE ({reason}) -> triggering FCM", flush=True)
            threading.Thread(target=send_fcm_notification, args=("Suto", "Online"), daemon=True).start()
        return was_inactive

    prev = user_presence.get(user_id)
    if state == "offline":
        user_presence.pop(user_id, None)
    else:
        user_presence[user_id] = "away"
    run("UPDATE users SET last_seen = ? WHERE id = ?", ts, user_id)
    for partner in partners_of(user_id):
        emit(partner, "presence", {"userId": user_id, "online": False, "lastSeen": ts})
    _sync_rtdb_presence(user_id, False, state, ts)
    print(f"[presence] user={user_id} went {state.upper()} ({reason}, prev={prev}, last_seen={ts})", flush=True)
    return False


class Stream:
    def __init__(self, token):
        self.token = token
        self.queue = asyncio.Queue()

    def put(self, chunk):  # None ends the stream
        self.queue.put_nowait(chunk)


def emit(user_id, event, data):
    chunk = f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
    for stream in streams.get(user_id, ()):
        stream.put(chunk)


def partners_of(user_id):
    rows = many(
        "SELECT CASE WHEN a = ?1 THEN b ELSE a END AS id FROM chats WHERE (a = ?1 OR b = ?1) "
        "AND NOT EXISTS(SELECT 1 FROM blocks WHERE (user_id = a AND blocked_id = b) OR (user_id = b AND blocked_id = a))",
        user_id)
    return [r["id"] for r in rows]


async def event_source(user_id, token):
    stream = Stream(token)
    group = streams.setdefault(user_id, set())
    was_offline = not group
    group.add(stream)
    print(f"[presence] user={user_id} SSE connected (was_offline={was_offline}, streams={len(group)})", flush=True)
    try:
        if was_offline:
            _set_user_presence(user_id, "active", "sse-connect")
        yield "retry: 2500\n\n:ok\n\n"
        while True:
            try:
                chunk = await asyncio.wait_for(stream.queue.get(), 25)
            except asyncio.TimeoutError:
                # Close streams whose session was ended or has expired.
                if not one("SELECT 1 FROM sessions WHERE token = ? AND expires > ?", token, now_ms()):
                    return
                chunk = ":ping\n\n"
            if chunk is None:
                return
            yield chunk
    finally:
        group.discard(stream)
        print(f"[presence] user={user_id} SSE disconnected (remaining_streams={len(group)})", flush=True)
        if not group and streams.get(user_id) is group:
            del streams[user_id]
            _set_user_presence(user_id, "offline", "sse-disconnect")


# ---------- chat logic ----------
def chat_for(chat_id, me):
    chat = one("SELECT * FROM chats WHERE id = ? AND (a = ? OR b = ?)", num(chat_id), me["id"], me["id"])
    if not chat:
        raise HttpError(404, "Conversation not found.")
    chat = dict(chat)
    chat["other"] = chat["b"] if chat["a"] == me["id"] else chat["a"]
    return chat


def blocked_by(user, target):
    return one("SELECT 1 FROM blocks WHERE user_id = ? AND blocked_id = ?", user, target) is not None


def any_block(x, y):
    return blocked_by(x, y) or blocked_by(y, x)


def shape_message(m):
    reply = None
    if m["reply_to"]:
        r = one("SELECT id, sender, body, deleted FROM messages WHERE id = ?", m["reply_to"])
        if r:
            rm = None if r["deleted"] else one("SELECT kind FROM message_media WHERE message_id = ?", r["id"])
            reply = {
                "id": r["id"], "sender": r["sender"],
                "body": "" if r["deleted"] else r["body"][:140],
                "deleted": bool(r["deleted"]),
                "mediaKind": rm["kind"] if rm else None,
            }
    media = None
    if not m["deleted"]:
        mm = one("SELECT obj_key, kind, mime, size, w, h FROM message_media WHERE message_id = ?", m["id"])
        if mm and b2_configured():
            media = {
                "kind": mm["kind"],
                "mime": mm["mime"],
                "size": mm["size"],
                "w": mm["w"],
                "h": mm["h"],
                "url": b2_presign("GET", mm["obj_key"], expires=3600, quantize=900),
            }
    return {
        "id": m["id"], "chatId": m["chat_id"], "sender": m["sender"], "body": "" if m["deleted"] else m["body"],
        "deleted": bool(m["deleted"]), "clientId": m["client_id"], "created": m["created"], "reply": reply,
        "media": media,
        "loves": [r["user_id"] for r in many("SELECT user_id FROM loves WHERE message_id = ?", m["id"])],
    }


def get_message(message_id):
    return one("SELECT * FROM messages WHERE id = ?", num(message_id))


def shape_chat(c, me):
    other_id = c["b"] if c["a"] == me["id"] else c["a"]
    user = one("SELECT id, username, name, last_seen FROM users WHERE id = ?", other_id)
    last = one("SELECT * FROM messages WHERE chat_id = ? ORDER BY id DESC LIMIT 1", c["id"])
    mine = one("SELECT last_read FROM reads WHERE chat_id = ? AND user_id = ?", c["id"], me["id"])
    theirs = one("SELECT last_read FROM reads WHERE chat_id = ? AND user_id = ?", c["id"], other_id)
    unread = one("SELECT COUNT(*) AS n FROM messages WHERE chat_id = ? AND sender != ? AND deleted = 0 AND id > ?",
                 c["id"], me["id"], mine["last_read"] if mine else 0)["n"]
    blocked = any_block(me["id"], other_id)
    return {
        "id": c["id"],
        "other": {
            "id": user["id"],
            "username": user["username"],
            "name": user["name"],
            "online": not blocked and other_id in streams and user_presence.get(other_id, "active") == "active",
            "lastSeen": None if blocked else (user["last_seen"] or None),
        },
        "last": shape_message(last) if last else None,
        "unread": unread,
        "theirRead": theirs["last_read"] if theirs else 0,
        "blocked": blocked_by(me["id"], other_id),
        "created": c["created"],
    }


def broadcast(chat, event, message):
    emit(chat["a"], event, message)
    emit(chat["b"], event, message)


# ---------- app ----------
async def housekeeping():
    while True:
        await asyncio.sleep(600)
        now_m = time.monotonic()
        now_epoch = now_ms()
        for key in [k for k, b in buckets.items() if b[1] < now_m]:
            buckets.pop(key, None)
        for key in [k for k, s in strikes.items() if s[1] < now_m]:
            strikes.pop(key, None)
        for key in [k for k, until in ban_cache.items() if until < now_epoch]:
            ban_cache.pop(key, None)
        run("DELETE FROM sessions WHERE expires < ?", now_epoch)
        run("DELETE FROM bans WHERE until < ?", now_epoch)


@asynccontextmanager
async def lifespan(_app):
    task = asyncio.create_task(housekeeping())
    flush_task = asyncio.create_task(rt_flusher())
    cors_task = asyncio.create_task(asyncio.to_thread(b2_ensure_cors_sync)) if b2_configured() else None
    fcm_task = asyncio.create_task(asyncio.to_thread(fcm_check_ready))
    if not turnstile_configured():
        print("WARNING: TURNSTILE_SITE_KEY / TURNSTILE_SECRET_KEY not set; human gate will return 503.", flush=True)
    print(f"Suto running on http://localhost:{PORT} (data: {FIREBASE_DB_URL}/{RTDB_ROOT})", flush=True)
    yield
    task.cancel()
    flush_task.cancel()
    if cors_task:
        cors_task.cancel()
    fcm_task.cancel()
    rt_collect()  # push the last changes to the RTDB before exiting
    await asyncio.to_thread(rt_writer.stop)
    db.close()


api = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)


@api.exception_handler(HttpError)
async def on_http_error(_request, error):
    return JSONResponse({"error": error.message}, status_code=error.status, headers={"Cache-Control": "no-store"})


@api.exception_handler(StarletteHTTPException)
async def on_not_found(_request, _error):
    return JSONResponse({"error": "Not found."}, status_code=404, headers={"Cache-Control": "no-store"})


@api.get("/healthz")
async def health():
    one("SELECT 1")
    return {"ok": True}


# ---------- auth & account endpoints ----------
@api.get("/api/config")
async def config():
    return {
        "signup": ALLOW_SIGNUP,
        "turnstileSiteKey": TURNSTILE_SITE_KEY,
        "media": b2_configured(),
        "maxImageBytes": MAX_IMAGE_BYTES,
        "maxVideoBytes": MAX_VIDEO_BYTES,
        "firebaseDbUrl": FIREBASE_DB_URL,
        "rtdbRoot": RTDB_ROOT,
    }


@api.post("/api/register")
async def register(request: Request):
    if try_auth(request):
        raise HttpError(400, "Already signed in.")
    if not ALLOW_SIGNUP:
        raise HttpError(403, "New accounts are closed on this server.")
    ip = client_ip(request)
    limit("reg:" + ip, 30, 1800)
    body = await read_json(request)
    await verify_turnstile_request(request, body)
    username = text(body, "username").strip().lower()
    raw_name = text(body, "name")
    if CTRL_OR_BIDI_RE.search(raw_name):
        raise HttpError(400, "Name contains unsupported characters.")
    name = " ".join(raw_name.split())
    password = text(body, "password")
    if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
        raise HttpError(400, "Username: 3 to 20 letters, numbers or underscores.")
    if not name or len(name) > 40:
        raise HttpError(400, "Enter your name (40 characters at most).")
    if not 8 <= len(password) <= 200 or not password.strip():
        raise HttpError(400, "Password needs at least 8 characters.")
    pw_lower = password.strip().lower()
    if pw_lower in COMMON_PASSWORDS or pw_lower in (username, name.lower()) or len(set(password)) < 3:
        raise HttpError(400, "Choose a stronger password.")
    salt = secrets.token_bytes(16)
    digest = await asyncio.to_thread(hash_password, password, salt)
    try:
        cursor = run("INSERT INTO users(username,name,salt,hash,created) VALUES(?,?,?,?,?)",
                     username, name, salt, digest, now_ms())
    except sqlite3.IntegrityError:
        raise HttpError(409, "That username is taken. Try another.")
    return start_session(cursor.lastrowid, username, name, request)


@api.post("/api/login")
async def login(request: Request):
    existing_user = try_auth(request)
    ip = client_ip(request)
    limit("login:" + ip, 10, 600)
    body = await read_json(request)
    await verify_turnstile_request(request, body)
    username = text(body, "username").strip().lower()
    limit("login-user:" + sha(username[:40])[:16], 10, 900)
    user = one("SELECT * FROM users WHERE username = ?", username) if re.fullmatch(r"[a-z0-9_]{3,20}", username) else None
    # Hash even when the user does not exist, so timing does not reveal usernames.
    digest = await asyncio.to_thread(
        hash_password,
        text(body, "password")[:200],
        user["salt"] if user else b"0123456789abcdef",
    )
    if not user or not hmac.compare_digest(digest, bytes(user["hash"])):
        record_strike(ip, "login brute force", threshold=10, ban_seconds=900)
        raise HttpError(401, "Username or password is wrong.")
    if existing_user and existing_user["token"]:
        run("DELETE FROM sessions WHERE token = ?", existing_user["token"])
    return start_session(user["id"], user["username"], user["name"], request)


@api.post("/api/logout")
async def logout(request: Request):
    me = auth(request)
    run("DELETE FROM sessions WHERE token = ?", me["token"])
    for stream in streams.get(me["id"], ()):
        if stream.token == me["token"]:
            stream.put(None)
    return JSONResponse(
        {"ok": True},
        headers={"Set-Cookie": set_cookie("", 0, is_https(request)), "Cache-Control": "no-store"},
    )


@api.get("/api/me")
async def who_am_i(request: Request):
    me = auth(request)
    return {"user": {"id": me["id"], "username": me["username"], "name": me["name"]}}


@api.get("/api/events")
async def events(request: Request):
    me = auth(request)
    if len(streams.get(me["id"], ())) >= 8:
        raise HttpError(429, "Too many open tabs.")
    return StreamingResponse(event_source(me["id"], me["token"]), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no"})


@api.post("/api/presence")
async def update_presence(request: Request):
    me = auth(request)
    body = await read_json(request)
    state = text(body, "state").strip().lower()
    reason = text(body, "reason").strip()[:40] or "client"
    if state not in ("active", "away"):
        raise HttpError(400, "Invalid presence state.")
    notified = _set_user_presence(me["id"], state, reason)
    return {"ok": True, "state": state, "notified": notified}


@api.get("/api/chats")
async def list_chats(request: Request):
    me = auth(request)
    chats = [shape_chat(c, me) for c in many("SELECT * FROM chats WHERE a = ? OR b = ?", me["id"], me["id"])]
    chats.sort(key=lambda c: c["last"]["created"] if c["last"] else c["created"], reverse=True)
    return {"chats": chats}


@api.post("/api/chats")
async def add_chat(request: Request):
    me = auth(request)
    limit(f"add:{me['id']}", 25, 3600)
    username = re.sub(r"^@", "", text(await read_json(request), "username").strip()).lower()
    user = one("SELECT id FROM users WHERE username = ?", username) if re.fullmatch(r"[a-z0-9_]{3,20}", username) else None
    if not user or blocked_by(user["id"], me["id"]):
        raise HttpError(404, "No one has that username. Check the spelling.")
    if user["id"] == me["id"]:
        raise HttpError(400, "That is your own username.")
    a, b = sorted((me["id"], user["id"]))
    run("INSERT OR IGNORE INTO chats(a,b,created) VALUES(?,?,?)", a, b, now_ms())
    chat = one("SELECT * FROM chats WHERE a = ? AND b = ?", a, b)
    emit(user["id"], "chats", {})
    return {"chat": shape_chat(chat, me)}


@api.get("/api/chats/{chat_id:int}/messages")
async def history(chat_id: int, request: Request):
    chat = chat_for(chat_id, auth(request))
    before = num(request.query_params.get("before")) or 2 ** 62
    rows = many("SELECT * FROM messages WHERE chat_id = ? AND id < ? ORDER BY id DESC LIMIT 51", chat["id"], before)
    return {"messages": [shape_message(m) for m in reversed(rows[:50])], "more": len(rows) > 50}


@api.post("/api/media/upload-url")
async def media_upload_url(request: Request):
    me = auth(request)
    if not b2_configured():
        raise HttpError(503, "Backblaze B2 storage is not configured in .env.")
    data = await read_json(request)
    chat = chat_for(data.get("chatId"), me)
    if any_block(me["id"], chat["other"]):
        raise HttpError(403, "You cannot send media in this conversation.")
    limit(f"media:{me['id']}", 30, 600)

    mime = text(data, "contentType").split(";")[0].strip().lower()
    if mime in IMAGE_MIMES:
        kind, ext, max_bytes = "image", IMAGE_MIMES[mime], MAX_IMAGE_BYTES
        norm_mime = "image/jpeg" if mime == "image/jpg" else mime
    elif mime in VIDEO_MIMES:
        kind, ext, max_bytes = "video", VIDEO_MIMES[mime], MAX_VIDEO_BYTES
        norm_mime = mime
    else:
        raise HttpError(400, "Only JPG, PNG, WebP, GIF, AVIF images and MP4, WebM, MOV videos are allowed.")

    size = num(data.get("size"))
    if size <= 0 or size > max_bytes:
        limit_mb = max_bytes // (1024 * 1024)
        raise HttpError(400, f"File must be under {limit_mb} MB.")

    obj_key = f"chats/{chat['id']}/{me['id']}/{secrets.token_hex(16)}.{ext}"
    upload_url = b2_presign("PUT", obj_key, expires=600, content_type=norm_mime)
    upload_token = sign_payload({
        "k": obj_key,
        "c": chat["id"],
        "u": me["id"],
        "m": norm_mime,
        "kind": kind,
        "s": size,
        "exp": now_ms() + 660_000,
    })
    return {
        "uploadUrl": upload_url,
        "uploadToken": upload_token,
        "contentType": norm_mime,
        "kind": kind,
    }


@api.post("/api/chats/{chat_id:int}/messages")
async def send_message(chat_id: int, request: Request):
    me = auth(request)
    chat = chat_for(chat_id, me)
    data = await read_json(request)
    body = text(data, "body").replace("\x00", "").strip()
    client_id = text(data, "clientId")
    media_in = data.get("media")
    if not isinstance(media_in, dict):
        media_in = None

    if media_in:
        if len(body) > 4000:
            raise HttpError(400, "Caption can be at most 4000 characters.")
    elif not body or len(body) > 4000:
        raise HttpError(400, "Messages can be 1 to 4000 characters.")

    body = body.encode("utf-8", "replace").decode("utf-8")  # drop broken surrogate characters
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", client_id):
        raise HttpError(400, "Missing message id.")
    # A retry of an already saved message returns the saved one (no duplicates on bad networks).
    prior = one("SELECT * FROM messages WHERE sender = ? AND client_id = ?", me["id"], client_id)
    if prior:
        return {"message": shape_message(prior)}
    limit(f"send:{me['id']}", 40, 20)
    if any_block(me["id"], chat["other"]):
        raise HttpError(403, "You cannot send messages in this conversation.")

    media_meta = None
    if media_in:
        if not b2_configured():
            raise HttpError(503, "Backblaze B2 storage is not configured in .env.")
        tok = verify_signed_payload(text(media_in, "uploadToken"))
        if not tok or tok.get("c") != chat["id"] or tok.get("u") != me["id"] or num(tok.get("exp")) <= now_ms():
            raise HttpError(400, "Media upload expired or invalid. Please send again.")
        w = max(0, min(10000, num(media_in.get("w"))))
        h = max(0, min(10000, num(media_in.get("h"))))
        media_meta = (tok["k"], tok["kind"], tok["m"], num(tok["s"]), w, h)

    reply_to = None
    if data.get("replyTo"):
        found = one("SELECT id FROM messages WHERE id = ? AND chat_id = ?", num(data["replyTo"]), chat["id"])
        reply_to = found["id"] if found else None
    cursor = run("INSERT INTO messages(chat_id,sender,body,reply_to,client_id,created) VALUES(?,?,?,?,?,?)",
                 chat["id"], me["id"], body, reply_to, client_id, now_ms())
    msg_id = cursor.lastrowid
    if media_meta:
        run("INSERT INTO message_media(message_id,obj_key,kind,mime,size,w,h) VALUES(?,?,?,?,?,?,?)",
            msg_id, *media_meta)
    message = shape_message(get_message(msg_id))
    broadcast(chat, "message", message)
    return JSONResponse({"message": message}, status_code=201)


@api.post("/api/chats/{chat_id:int}/read")
async def mark_read(chat_id: int, request: Request):
    me = auth(request)
    chat = chat_for(chat_id, me)
    wanted = num((await read_json(request)).get("upTo"))
    top = one("SELECT COALESCE(MAX(id),0) AS m FROM messages WHERE chat_id = ?", chat["id"])["m"]
    up_to = min(wanted, top)
    run("INSERT INTO reads VALUES(?,?,?) ON CONFLICT(chat_id,user_id) "
        "DO UPDATE SET last_read = MAX(last_read, excluded.last_read)", chat["id"], me["id"], up_to)
    if not any_block(me["id"], chat["other"]):
        emit(chat["other"], "read", {"chatId": chat["id"], "upTo": up_to})
    emit(me["id"], "selfread", {"chatId": chat["id"], "upTo": up_to})
    return {"ok": True}


@api.post("/api/chats/{chat_id:int}/typing")
async def typing(chat_id: int, request: Request):
    me = auth(request)
    chat = chat_for(chat_id, me)
    await read_json(request)
    limit(f"typing:{me['id']}", 30, 30)
    if not any_block(me["id"], chat["other"]):
        emit(chat["other"], "typing", {"chatId": chat["id"]})
    return {"ok": True}


@api.post("/api/chats/{chat_id:int}/block")
async def block(chat_id: int, request: Request):
    me = auth(request)
    chat = chat_for(chat_id, me)
    if (await read_json(request)).get("blocked"):
        run("INSERT OR IGNORE INTO blocks VALUES(?,?)", me["id"], chat["other"])
    else:
        run("DELETE FROM blocks WHERE user_id = ? AND blocked_id = ?", me["id"], chat["other"])
    emit(me["id"], "chats", {})
    emit(chat["other"], "chats", {})
    return {"ok": True}


@api.post("/api/messages/{message_id:int}/love")
async def love(message_id: int, request: Request):
    me = auth(request)
    m = get_message(message_id)
    if not m:
        raise HttpError(404, "Message not found.")
    chat = chat_for(m["chat_id"], me)
    on = bool((await read_json(request)).get("love"))
    limit(f"love:{me['id']}", 60, 30)
    m = get_message(message_id)
    if any_block(me["id"], chat["other"]) or m["deleted"]:
        raise HttpError(403, "You cannot react to this message.")
    if on:
        run("INSERT OR IGNORE INTO loves VALUES(?,?)", m["id"], me["id"])
    else:
        run("DELETE FROM loves WHERE message_id = ? AND user_id = ?", m["id"], me["id"])
    message = shape_message(m)
    broadcast(chat, "update", message)
    return {"message": message}


@api.delete("/api/messages/{message_id:int}")
async def delete_message(message_id: int, request: Request):
    me = auth(request)
    m = get_message(message_id)
    if not m:
        raise HttpError(404, "Message not found.")
    chat = chat_for(m["chat_id"], me)
    if m["sender"] != me["id"]:
        raise HttpError(403, "You can only delete your own messages.")
    mm = one("SELECT obj_key FROM message_media WHERE message_id = ?", m["id"])
    run("DELETE FROM message_media WHERE message_id = ?", m["id"])
    run("UPDATE messages SET deleted = 1, body = '' WHERE id = ?", m["id"])
    run("DELETE FROM loves WHERE message_id = ?", m["id"])
    if mm and b2_configured():
        asyncio.create_task(asyncio.to_thread(b2_delete_object_sync, mm["obj_key"]))
    message = shape_message(get_message(m["id"]))
    if any_block(me["id"], chat["other"]):
        emit(me["id"], "update", message)
    else:
        broadcast(chat, "update", message)
    return {"message": message}


# ---------- front end: unpack html.html into the files the browser asks for ----------
TYPES = {
    ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".woff2": "font/woff2",
    ".webmanifest": "application/manifest+json",
}


HTML_PATH = HERE / "html.html"


def load_front_end():
    source = HTML_PATH.read_text(encoding="utf-8")
    files = {}

    def packed(match):  # <!--@@ /path [base64] ... @@-->
        path, encoding, content = match.groups()
        files[path] = base64.b64decode(content) if encoding else content.encode()
        return ""

    source = re.sub(r"<!--@@ (\S+)( base64)?\n(.*?)\n@@-->\n?", packed, source, flags=re.S)

    def inline(tag, path, reference):
        nonlocal source
        found = re.search(rf'<{tag} data-file="{path}">\n(.*?)</{tag}>', source, flags=re.S)
        if not found:
            raise ValueError(f"html.html is missing the {path} block")
        files[path] = found.group(1).encode()
        source = source[:found.start()] + reference + source[found.end():]

    inline("style", "/app.css", '<link rel="stylesheet" href="/app.css?v=__CSS_V__">')
    inline("script", "/app.js", '<script src="/app.js?v=__JS_V__" defer></script>')
    css_v = sha(files["/app.css"])[:12]
    js_v = sha(files["/app.js"])[:12]
    source = source.replace("__CSS_V__", css_v).replace("__JS_V__", js_v)
    if "/emoji-data.js" in files:
        emoji_v = sha(files["/emoji-data.js"])[:12]
        source = source.replace('src="/emoji-data.js"', f'src="/emoji-data.js?v={emoji_v}"')
    files["/index.html"] = source.encode()

    # The offline cache name follows the content, so every edit reaches installed apps.
    if "/sw.js" in files:
        version = sha(b"".join(files[k] for k in sorted(files)))[:10]
        files["/sw.js"] = files["/sw.js"].replace(b"__VERSION__", version.encode())

    return {path: (data, TYPES.get(Path(path).suffix, "application/octet-stream"), f'"{sha(data)[:20]}"')
            for path, data in files.items()}


_front_end_stamp = None
FILES = {}


def front_end_files():
    global FILES, _front_end_stamp
    try:
        stat = HTML_PATH.stat()
        stamp = (stat.st_mtime_ns, stat.st_size)
        if stamp != _front_end_stamp:
            was_loaded = _front_end_stamp is not None
            FILES = load_front_end()
            _front_end_stamp = stamp
            if was_loaded:
                print("Reloaded html.html", flush=True)
    except (OSError, ValueError) as err:
        if not FILES:
            raise SystemExit(str(err))
        print(f"html.html reload skipped: {err}", flush=True)
    return FILES


front_end_files()


@api.api_route("/{path:path}", methods=["GET", "HEAD"])
async def static(path: str, request: Request):
    if path.startswith("api/"):
        raise HttpError(404, "Not found.")

    norm = "/" + (path or "index.html")
    if norm in ("/lab.html", "/lab.css", "/lab.js") and try_auth(request) is None:
        raise HttpError(403, "Sign in required.")

    found = front_end_files().get(norm)
    if not found:
        raise HttpError(404, "Not found.")
    data, content_type, etag = found
    if content_type == "font/woff2":
        headers = {"Content-Type": content_type, "ETag": etag,
                   "Cache-Control": "public, max-age=31536000, immutable"}
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers=headers)
        return Response(data, headers=headers)
    headers = {
        "Content-Type": content_type,
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "Expires": "0",
    }
    return Response(data, headers=headers)


# ---------- security headers, domain safety, and bot/scanner protection ----------
_b2_csp_origin = f"https://{B2_ENDPOINT} " if B2_ENDPOINT else ""
DEFAULT_CSP = (
    b"default-src 'self'; "
    b"script-src 'self' https://challenges.cloudflare.com https://static.cloudflareinsights.com https://www.gstatic.com https://*.firebaseio.com https://*.firebasedatabase.app; "
    b"style-src 'self' 'unsafe-inline'; "
    b"frame-src https://challenges.cloudflare.com https://*.firebaseio.com https://*.firebasedatabase.app; "
    b"connect-src 'self' https://www.gstatic.com https://cloudflareinsights.com https://*.backblazeb2.com https://*.firebaseio.com wss://*.firebaseio.com https://*.firebasedatabase.app wss://*.firebasedatabase.app " + _b2_csp_origin.encode("ascii") + b"; "
    b"media-src 'self' blob: https://*.backblazeb2.com " + _b2_csp_origin.encode("ascii") + b"; "
    b"img-src 'self' data: blob: https://em-content.zobj.net https://*.backblazeb2.com " + _b2_csp_origin.encode("ascii") + b"; "
    b"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"x-robots-tag", b"noindex, nofollow, noarchive"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"x-permitted-cross-domain-policies", b"none"),
]

ALLOWED_METHODS = {"GET", "HEAD", "POST", "DELETE"}
HOST_RE = re.compile(r"^([a-z0-9.-]{1,253}|\[[0-9a-f:]+\])(:\d{1,5})?$", re.I)

SCANNER_UA_RE = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|nuclei|hydra|medusa|"
    r"burpsuite|owasp|acunetix|nessus|openvas|wpscan|havij|commix|jaeles|dalfox)",
    re.I,
)
BOT_UA_RE = re.compile(
    r"(curl/|wget/|python-requests|python-urllib|aiohttp|httpx/|scrapy|mechanize|go-http-client|"
    r"libwww-perl|java/|okhttp|node-fetch|undici|axios/|headlesschrome|phantomjs|slimerjs|"
    r"playwright|puppeteer|selenium|webdriver|powershell|invoke-webrequest|httpie)",
    re.I,
)
SEVERE_PROBE_RE = re.compile(
    r"(\.\.|\\|%2e%2e|%5c|%00|\x00|/\.env|/\.git|/\.ssh|/\.svn|/\.hg|/\.htaccess|/\.htpasswd|"
    r"/\.secret|/suto\.db|/python\.py|/html\.html|/pip\.txt|/data/|/__pycache__/|"
    r"/etc/passwd|/etc/shadow|/proc/|/windows/|/win\.ini)",
    re.I,
)
COMMON_PROBE_RE = re.compile(
    r"(\.(php|asp|aspx|jsp|cgi|sql|bak|tar|gz|zip|log|ini|conf|yaml|yml|xml|py|pyc|db|sqlite|wal|shm)$|"
    r"/(wp-admin|wp-login|wp-content|wp-includes|phpmyadmin|adminer|actuator|swagger|openapi|"
    r"graphql|console|shell|cmd|eval|debug|xmlrpc\.php))",
    re.I,
)
PROBE_QUERY_RE = re.compile(
    r"(union\s+select|information_schema|sleep\(|benchmark\(|\.\./|\.\.\\|/etc/passwd|<script|javascript:|\$\{jndi:)",
    re.I,
)


class Guard:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)

        method = scope.get("method", "").upper()
        path = scope.get("path", "/")
        raw_path = scope.get("raw_path", b"").decode("latin-1", "replace")
        query = scope.get("query_string", b"").decode("latin-1", "replace")

        raw_headers = scope.get("headers", [])
        if len(raw_headers) > 64:
            return await JSONResponse({"error": "Bad request."}, status_code=400)(scope, receive, send)

        headers = {}
        host_count = 0
        cl_count = 0
        total_header_bytes = 0
        xff_values = []
        for k, v in raw_headers:
            kl = k.lower()
            total_header_bytes += len(k) + len(v)
            if total_header_bytes > 16384:
                return await JSONResponse({"error": "Headers too large."}, status_code=431)(scope, receive, send)
            if kl == b"host":
                host_count += 1
            elif kl == b"content-length":
                cl_count += 1
            elif kl == b"x-forwarded-for":
                xff_values.append(v.decode("latin-1", "replace"))
            headers[kl] = v

        # Prevent request smuggling and malformed Host headers.
        if host_count != 1 or cl_count > 1 or (cl_count and b"transfer-encoding" in headers):
            return await JSONResponse({"error": "Bad request."}, status_code=400)(scope, receive, send)

        host = headers.get(b"host", b"").decode("latin-1").strip()
        if not HOST_RE.fullmatch(host):
            return await JSONResponse({"error": "Invalid host."}, status_code=400)(scope, receive, send)

        host_lower = host.lower()
        host_only = strip_port(host_lower)
        if ALLOWED_HOSTS and host_lower not in ALLOWED_HOSTS and host_only not in ALLOWED_HOSTS:
            return await JSONResponse({"error": "Forbidden domain."}, status_code=403)(scope, receive, send)

        xfh = headers.get(b"x-forwarded-host", b"").decode("latin-1").strip().lower()
        if xfh and xfh != host_lower and (not ALLOWED_HOSTS or xfh not in ALLOWED_HOSTS):
            return await JSONResponse({"error": "Invalid forwarded host."}, status_code=403)(scope, receive, send)

        ip = resolve_ip(xff_values, scope["client"][0] if scope.get("client") else None)
        https = is_https_scope(scope, headers)
        started = False

        async def secured(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                resp_headers = list(message.get("headers", [])) + SECURITY_HEADERS
                existing_keys = {k.lower() for k, _ in resp_headers}
                if b"content-security-policy" not in existing_keys:
                    resp_headers.append((b"content-security-policy", DEFAULT_CSP))
                if https and b"strict-transport-security" not in existing_keys:
                    resp_headers.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                if path.startswith("/api/") and b"cache-control" not in existing_keys:
                    resp_headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": resp_headers}
            await send(message)

        async def reject(msg, status=403):
            return await JSONResponse({"error": msg}, status_code=status,
                                      headers={"Cache-Control": "no-store"})(scope, receive, secured)

        if is_banned(ip):
            return await reject("Access denied.", 403)

        if method not in ALLOWED_METHODS:
            record_strike(ip, f"disallowed method {method}", threshold=3, ban_seconds=1800)
            return await reject("Method not allowed.", 405)

        if len(raw_path) > 2048 or len(query) > 512:
            return await reject("Request URI too long.", 414)

        if SEVERE_PROBE_RE.search(raw_path) or SEVERE_PROBE_RE.search(path) or PROBE_QUERY_RE.search(query):
            ban_ip(ip, 3600, "local file or traversal probe")
            return await reject("Access denied.", 403)

        if COMMON_PROBE_RE.search(path):
            record_strike(ip, "scanner path probe", threshold=2, ban_seconds=3600)
            return await reject("Access denied.", 403)

        # Allow /healthz for load balancers/monitoring without exposing app data.
        if path == "/healthz" and method in ("GET", "HEAD"):
            try:
                return await self.inner(scope, receive, secured)
            except Exception:
                return await reject("Unavailable.", 503)

        ua = headers.get(b"user-agent", b"").decode("latin-1", "replace").strip()
        if SCANNER_UA_RE.search(ua):
            ban_ip(ip, 86400, "scanner user-agent")
            return await reject("Access denied.", 403)
        if len(ua) < 10 or BOT_UA_RE.search(ua):
            record_strike(ip, "bot user-agent", threshold=4, ban_seconds=1800)
            return await reject("Browser required.", 403)

        # Strict same-origin & CSRF checks on state-changing requests and API/gate calls.
        sfs = headers.get(b"sec-fetch-site", b"").decode("latin-1").strip().lower()
        if sfs and (method not in ("GET", "HEAD") or path.startswith("/api/")):
            if sfs != "same-origin":
                return await reject("Cross-site request refused.", 403)

        if method not in ("GET", "HEAD"):
            origin = headers.get(b"origin", b"").decode("latin-1").strip()
            referer = headers.get(b"referer", b"").decode("latin-1").strip()
            check_url = origin or (referer if sfs == "same-origin" else "")
            if not check_url or origin.lower() == "null":
                return await reject("Origin required.", 403)
            parsed = urlsplit(check_url)
            if parsed.netloc.lower() != host_lower:
                return await reject("Cross-site request refused.", 403)
            if https and parsed.scheme.lower() != "https":
                return await reject("HTTPS origin required.", 403)

        try:
            await self.inner(scope, receive, secured)
        except Exception:
            if started:
                raise
            import traceback
            traceback.print_exc()
            await JSONResponse({"error": "Something went wrong on our side."}, status_code=500)(scope, receive, secured)


app = Guard(api)


class Server(uvicorn.Server):
    def handle_exit(self, sig, frame):
        # Live streams never end by themselves; end them so Ctrl+C stops cleanly.
        for group in list(streams.values()):
            for stream in list(group):
                stream.put(None)
        super().handle_exit(sig, frame)


if __name__ == "__main__":
    server = Server(uvicorn.Config(app, host="0.0.0.0", port=PORT, log_level="warning", access_log=False,
                                   proxy_headers=False, server_header=False, timeout_graceful_shutdown=3))
    try:
        server.run()
    except KeyboardInterrupt:  # Ctrl+C: already shut down cleanly
        pass
