#!/usr/bin/env python3
"""TrustVault - secure document sharing. Python 3.8+ standard library only (no pip install)."""
import hashlib, hmac, json, mimetypes, os, re, secrets, smtplib, sqlite3, ssl, threading, time, uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("DATA_DIR", os.path.join(BASE, "data"))
FILES = os.path.join(DATA, "files")
STATIC = os.path.join(BASE, "static")
os.makedirs(FILES, exist_ok=True)
PORT = int(os.environ.get("PORT", "8000"))
HOST = os.environ.get("HOST", "0.0.0.0")
MAX_UPLOAD = int(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024
SESSION_TTL = int(os.environ.get("SESSION_HOURS", "12")) * 3600
TRUST_PROXY = os.environ.get("TRUST_PROXY", "0") == "1"
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
APP_URL = os.environ.get("APP_URL", "").rstrip("/")
SMTP_HOST = os.environ.get("SMTP_HOST", "")

# ---------------------------------------------------------------- database
LOCK = threading.RLock()
DB = sqlite3.connect(os.path.join(DATA, "trustvault.db"), check_same_thread=False, isolation_level=None)
DB.row_factory = sqlite3.Row
DB.execute("PRAGMA journal_mode=WAL")
DB.execute("PRAGMA foreign_keys=ON")
_HAD_AUDIT_HEAD = DB.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_head'").fetchone() is not None
DB.executescript("""
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  pw_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS docs(id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), name TEXT NOT NULL,
  kind TEXT NOT NULL, url TEXT, mime TEXT, size INTEGER, stored TEXT, created_at TEXT NOT NULL, deleted_at TEXT);
CREATE TABLE IF NOT EXISTS grants(doc_id TEXT NOT NULL REFERENCES docs(id), user_id INTEGER NOT NULL REFERENCES users(id),
  perm TEXT NOT NULL CHECK(perm IN ('view','download')), expires_at TEXT, created_at TEXT NOT NULL,
  revoked_at TEXT, granted_by INTEGER NOT NULL, PRIMARY KEY(doc_id, user_id));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor_id INTEGER, actor_email TEXT NOT NULL,
  action TEXT NOT NULL, doc_id TEXT NOT NULL, doc_name TEXT NOT NULL, doc_owner_id INTEGER, detail TEXT NOT NULL,
  ip TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit log is append-only'); END;
CREATE TABLE IF NOT EXISTS audit_head(audit_id INTEGER PRIMARY KEY, entry_count INTEGER NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_head_no_update BEFORE UPDATE ON audit_head BEGIN SELECT RAISE(ABORT,'audit checkpoint is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_head_no_delete BEFORE DELETE ON audit_head BEGIN SELECT RAISE(ABORT,'audit checkpoint is append-only'); END;
CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, ts TEXT NOT NULL, kind TEXT NOT NULL,
  message TEXT NOT NULL, data TEXT NOT NULL, dedupe TEXT, is_read INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_grants_user ON grants(user_id);
CREATE INDEX IF NOT EXISTS ix_audit_owner ON audit(doc_owner_id);
""")


class tx:
    """Serialised write transaction (BEGIN IMMEDIATE ... COMMIT/ROLLBACK)."""
    def __enter__(self):
        LOCK.acquire()
        DB.execute("BEGIN IMMEDIATE")
        return DB
    def __exit__(self, et, ev, tb):
        try:
            DB.execute("COMMIT" if et is None else "ROLLBACK")
        finally:
            LOCK.release()
        return False


def q(sql, args=()):
    with LOCK:
        return DB.execute(sql, args).fetchall()


def q1(sql, args=()):
    with LOCK:
        return DB.execute(sql, args).fetchone()


def now(offset=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- audit (hash-chained, append-only)
def audit(actor, action, doc=None, detail="", ip=""):
    """Call inside tx(): the audited change and its log entry commit together or not at all."""
    last = DB.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else "0" * 64
    fields = [now(), actor["id"] if actor else None, actor["email"] if actor else "", action,
              doc["id"] if doc else "", doc["name"] if doc else "", doc["owner_id"] if doc else None, detail, ip]
    h = hashlib.sha256((prev + json.dumps(fields, separators=(",", ":"))).encode()).hexdigest()
    cur = DB.execute("INSERT INTO audit(ts,actor_id,actor_email,action,doc_id,doc_name,doc_owner_id,detail,ip,prev_hash,hash)"
                     " VALUES(?,?,?,?,?,?,?,?,?,?,?)", fields + [prev, h])
    last_head = DB.execute("SELECT entry_count FROM audit_head ORDER BY audit_id DESC LIMIT 1").fetchone()
    entry_count = (last_head["entry_count"] if last_head else 0) + 1
    DB.execute("INSERT INTO audit_head(audit_id,entry_count,hash) VALUES(?,?,?)", (cur.lastrowid, entry_count, h))


def verify_chain():
    prev, n = "0" * 64, 0
    with LOCK:
        rows = DB.execute("SELECT * FROM audit ORDER BY id").fetchall()
        checkpoints = DB.execute("SELECT audit_id,entry_count,hash FROM audit_head ORDER BY audit_id").fetchall()
        checkpoint_by_id = {r["audit_id"]: r for r in checkpoints}
        for r in rows:
            n += 1
            fields = [r["ts"], r["actor_id"], r["actor_email"], r["action"], r["doc_id"], r["doc_name"],
                      r["doc_owner_id"], r["detail"], r["ip"]]
            good = hashlib.sha256((prev + json.dumps(fields, separators=(",", ":"))).encode()).hexdigest()
            checkpoint = checkpoint_by_id.get(r["id"])
            if (r["id"] != n or r["prev_hash"] != prev or r["hash"] != good or not checkpoint
                    or checkpoint["entry_count"] != n or checkpoint["hash"] != r["hash"]):
                return {"ok": False, "broken_at": r["id"], "entries": n}
            prev = r["hash"]
        if len(checkpoints) != n:
            broken_at = checkpoints[-1]["audit_id"] if checkpoints else 1
            return {"ok": False, "broken_at": broken_at, "entries": n}
    return {"ok": True, "entries": n, "head": prev}


def migrate_audit_head():
    if _HAD_AUDIT_HEAD:
        return
    prev, n = "0" * 64, 0
    rows = q("SELECT * FROM audit ORDER BY id")
    checkpoints = []
    for r in rows:
        n += 1
        fields = [r["ts"], r["actor_id"], r["actor_email"], r["action"], r["doc_id"], r["doc_name"],
                  r["doc_owner_id"], r["detail"], r["ip"]]
        good = hashlib.sha256((prev + json.dumps(fields, separators=(",", ":"))).encode()).hexdigest()
        if r["id"] != n or r["prev_hash"] != prev or r["hash"] != good:
            raise RuntimeError("Cannot initialize audit checkpoints: existing audit chain is invalid")
        checkpoints.append((r["id"], n, r["hash"]))
        prev = r["hash"]
    if checkpoints:
        with tx():
            DB.executemany("INSERT INTO audit_head(audit_id,entry_count,hash) VALUES(?,?,?)", checkpoints)


migrate_audit_head()


# ---------------------------------------------------------------- passwords, sessions, notifications
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return "scrypt$%s$%s" % (salt.hex(), hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex())


def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        return hmac.compare_digest(hash_pw(pw, bytes.fromhex(salt)), stored)
    except Exception:
        return False


DUMMY = hash_pw("dummy-password")
FAILS = {}


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def new_session(uid):
    tok = secrets.token_urlsafe(32)
    DB.execute("INSERT INTO sessions VALUES(?,?,?,?)", (sha(tok), uid, now(), now(SESSION_TTL)))
    return tok


def notify(uid, kind, message, data, dedupe=None, window=0):
    """Inside tx(). Returns False when suppressed as a duplicate within `window` seconds."""
    if dedupe and DB.execute("SELECT 1 FROM notifications WHERE user_id=? AND dedupe=? AND ts>?",
                             (uid, dedupe, now(-window))).fetchone():
        return False
    DB.execute("INSERT INTO notifications(user_id,ts,kind,message,data,dedupe) VALUES(?,?,?,?,?,?)",
               (uid, now(), kind, message, json.dumps(data), dedupe))
    return True


def send_mail(to, subject, body):
    if not SMTP_HOST:
        return
    def run():
        try:
            m = EmailMessage()
            m["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", "trustvault@localhost"))
            m["To"], m["Subject"] = to, subject
            m.set_content(body)
            with smtplib.SMTP(SMTP_HOST, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
                s.starttls(context=ssl.create_default_context())
                if os.environ.get("SMTP_USER"):
                    s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
                s.send_message(m)
        except Exception as e:
            print("mail failed:", e)
    threading.Thread(target=run, daemon=True).start()


# ---------------------------------------------------------------- access control (single source of truth)
PREVIEW_OK = re.compile(r"^(image/(png|jpeg|gif|webp|bmp)|video/(mp4|webm|ogg)|audio/.+|application/pdf|text/plain)$")


def access(doc_id, user):
    """Returns (doc|None, 'owner'|'view'|'download'|None). Evaluated on every request: revoke/expiry are instant."""
    d = q1("SELECT * FROM docs WHERE id=? AND deleted_at IS NULL", (doc_id,))
    if not d:
        return None, None
    if d["owner_id"] == user["id"]:
        return d, "owner"
    g = q1("SELECT perm FROM grants WHERE doc_id=? AND user_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",
           (doc_id, user["id"], now()))
    return d, (g["perm"] if g else None)


def deny(h, u, doc_id, d, action):
    ip, ua = h.ip(), h.headers.get("User-Agent", "")[:200]
    owner = None
    with tx():
        if d:
            audit(u, "access_denied", d, "attempted " + action, ip)
            data = {"doc_id": d["id"], "doc_name": d["name"], "user_id": u["id"], "name": u["name"], "email": u["email"],
                    "ip": ip, "user_agent": ua, "action": action, "time": now()}
            msg = "%s (%s) tried to %s \u201c%s\u201d without permission" % (u["name"], u["email"], action, d["name"])
            if notify(d["owner_id"], "access_denied", msg, data, "deny:%s:%s" % (u["id"], d["id"]), 600):
                owner = DB.execute("SELECT email FROM users WHERE id=?", (d["owner_id"],)).fetchone()
                mail = (owner["email"], msg + "\nIP: %s\nDevice: %s\nTime: %s UTC" % (ip, ua, data["time"]))
        else:
            audit(u, "access_denied", None, "attempted %s on unknown id %s" % (action, str(doc_id)[:40]), ip)
    if owner:
        send_mail(mail[0], "TrustVault: unauthorised access attempt", mail[1])
    h.send_json(403, {"error": "You don't have permission to do that with this document.", "can_request": True})


def manage(h, u, doc_id, action):
    d, perm = access(doc_id, u)
    if d and (perm == "owner" or u["is_admin"]):
        return d
    deny(h, u, doc_id, d, action)
    return None


def doc_row(d):
    return {"id": d["id"], "name": d["name"], "kind": d["kind"], "mime": d["mime"], "size": d["size"], "created_at": d["created_at"]}


# ---------------------------------------------------------------- HTTP plumbing
ROUTES = []


def route(method, pattern, auth=True):
    def deco(f):
        ROUTES.append((method, re.compile("^" + pattern + "$"), f, auth))
        return f
    return deco


class H(BaseHTTPRequestHandler):
    server_version = "TrustVault"
    sys_version = ""

    def log_message(self, *a):
        pass

    def ip(self):
        if TRUST_PROXY and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[0].strip()[:64]
        return self.client_address[0]

    def secure(self):
        return os.environ.get("COOKIE_SECURE") == "1" or self.headers.get("X-Forwarded-Proto") == "https"

    def send_json(self, code, obj, cookie=None):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.common()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def err(self, code, msg):
        self.send_json(code, {"error": msg})

    def common(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if not getattr(self, "_framable", False):
            self.send_header("X-Frame-Options", "DENY")

    def json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
            raise ValueError("body too large")
        try:
            b = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            raise ValueError("invalid JSON")
        if not isinstance(b, dict):
            raise ValueError("invalid JSON")
        return b

    def user(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "tv_session" and v:
                return q1("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",
                          (sha(v), now()))
        return None

    def dispatch(self, method):
        path = urlparse(self.path).path
        if method == "GET" and not path.startswith("/api/"):
            return self.static(path)
        if method != "GET":  # CSRF: custom header (not sendable cross-site without CORS) + same-origin check
            origin = self.headers.get("Origin")
            if self.headers.get("X-Requested-With") != "TrustVault" or (origin and urlparse(origin).netloc != self.headers.get("Host")):
                return self.err(403, "Cross-site request blocked")
        for m, rx, fn, auth in ROUTES:
            mt = rx.match(path)
            if m == method and mt:
                u = self.user()
                if auth and not u:
                    return self.err(401, "Please sign in")
                try:
                    return fn(self, u, *mt.groups())
                except ValueError as e:
                    return self.err(400, str(e))
        self.err(404, "Not found")

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _go(self, method):
        try:
            self.dispatch(method)
        except (BrokenPipeError, ConnectionResetError):
            raise
        except Exception as e:  # never leak internals
            print("ERROR", method, self.path, repr(e))
            try:
                self.err(500, "Something went wrong on the server")
            except Exception:
                pass

    def do_GET(self): self._go("GET")
    def do_POST(self): self._go("POST")
    def do_DELETE(self): self._go("DELETE")

    def static(self, path):
        name = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}.get(path)
        if path == "/healthz":
            return self.send_json(200, {"ok": True})
        if not name:
            name = "index.html"  # SPA fallback
        raw = open(os.path.join(STATIC, name), "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", {"js": "text/javascript", "css": "text/css"}.get(name.rsplit(".", 1)[1], "text/html") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; media-src 'self'; frame-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.common()
        self.end_headers()
        self.wfile.write(raw)

    def serve_file(self, d, inline):
        path = os.path.join(FILES, d["stored"])
        if not os.path.exists(path):
            return self.err(410, "File is no longer available")
        size = os.path.getsize(path)
        start, end, code = 0, size - 1, 200
        m = re.match(r"bytes=(\d*)-(\d*)$", self.headers.get("Range") or "")
        if m and size:
            a, b = m.groups()
            if a == "" and b != "":
                start = max(0, size - int(b))
            elif a != "":
                start = int(a)
                end = min(end, int(b)) if b else end
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", "bytes */%d" % size)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            code = 206
        self._framable = True
        self.send_response(code)
        self.send_header("Content-Type", d["mime"] if inline else "application/octet-stream")
        self.send_header("Content-Length", str(end - start + 1 if size else 0))
        self.send_header("Accept-Ranges", "bytes")
        if code == 206:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, size))
        self.send_header("Content-Disposition", "%s; filename*=UTF-8''%s" % ("inline" if inline else "attachment", quote(d["name"])))
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        if d["mime"] != "application/pdf" or not inline:
            self.send_header("Content-Security-Policy", "sandbox; default-src 'none'; media-src 'self'; img-src 'self'")
        self.common()
        self.end_headers()
        with open(path, "rb") as f:
            f.seek(start)
            left = end - start + 1 if size else 0
            while left > 0:
                chunk = f.read(min(65536, left))
                if not chunk:
                    break
                self.wfile.write(chunk)
                left -= len(chunk)


# ---------------------------------------------------------------- accounts
EMAIL_RX = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


def login_reply(h, user_row, tok, code=200):
    ck = "tv_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s" % (tok, SESSION_TTL, "; Secure" if h.secure() else "")
    h.send_json(code, me_json(user_row), ck)


def me_json(u):
    return {"id": u["id"], "name": u["name"], "email": u["email"], "is_admin": bool(u["is_admin"])}


@route("POST", "/api/signup", auth=False)
def signup(h, _):
    b = h.json()
    email, name, pw = str(b.get("email", "")).strip().lower(), str(b.get("name", "")).strip()[:80], str(b.get("password", ""))
    if not EMAIL_RX.match(email) or not name or len(pw) < 8 or len(pw) > 200:
        return h.err(400, "Enter your name, a valid email and a password of at least 8 characters")
    ph = hash_pw(pw)
    with tx():
        if DB.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            return h.err(409, "An account with this email already exists")
        user_count = DB.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
        admin = int(email == ADMIN_EMAIL or (not ADMIN_EMAIL and user_count == 0))
        uid = DB.execute("INSERT INTO users(email,name,pw_hash,is_admin,created_at) VALUES(?,?,?,?,?)", (email, name, ph, admin, now())).lastrowid
        u = {"id": uid, "email": email, "name": name, "is_admin": admin}
        audit(u, "signup", None, "", h.ip())
        tok = new_session(uid)
    login_reply(h, u, tok, 201)


@route("POST", "/api/login", auth=False)
def login(h, _):
    b = h.json()
    email, pw = str(b.get("email", "")).strip().lower(), str(b.get("password", ""))[:200]
    key = (h.ip(), email)
    FAILS[key] = [t for t in FAILS.get(key, []) if t > time.time() - 300]
    if len(FAILS[key]) >= 5:
        return h.err(429, "Too many failed attempts. Try again in a few minutes.")
    u = q1("SELECT * FROM users WHERE email=?", (email,))
    ok = check_pw(pw, u["pw_hash"] if u else DUMMY) and u is not None
    with tx():
        if not ok:
            FAILS[key].append(time.time())
            audit(None, "login_failed", None, "email=" + email[:120], h.ip())
        else:
            audit(u, "login", None, "", h.ip())
            tok = new_session(u["id"])
    if not ok:
        return h.err(401, "Incorrect email or password")
    FAILS.pop(key, None)
    login_reply(h, u, tok)


@route("POST", "/api/logout")
def logout(h, u):
    for part in (h.headers.get("Cookie") or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "tv_session":
            with tx():
                DB.execute("DELETE FROM sessions WHERE token_hash=?", (sha(v),))
    h.send_json(200, {"ok": True}, "tv_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")


@route("GET", "/api/me", auth=False)
def me(h, u):
    h.send_json(200, me_json(u) if u else {"id": None})


# ---------------------------------------------------------------- documents
@route("POST", "/api/docs")
def upload(h, u):
    name = re.sub(r"[\x00-\x1f/\\]", "_", unquote(h.headers.get("X-Filename", "")).strip())[:200]
    try:
        length = int(h.headers.get("Content-Length", "-1"))
    except ValueError:
        length = -1
    if not name:
        return h.err(400, "Missing file name")
    if length < 0:
        return h.err(411, "Content-Length required")
    if length > MAX_UPLOAD:
        return h.err(413, "File is larger than the %d MB limit" % (MAX_UPLOAD // 1048576))
    stored, tmp = uuid.uuid4().hex, None
    tmp = os.path.join(FILES, stored + ".part")
    try:
        with open(tmp, "wb") as f:
            left = length
            while left > 0:
                chunk = h.rfile.read(min(65536, left))
                if not chunk:
                    raise ValueError("Upload interrupted")
                f.write(chunk)
                left -= len(chunk)
        os.replace(tmp, os.path.join(FILES, stored))
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        d = {"id": secrets.token_urlsafe(16), "owner_id": u["id"], "name": name, "kind": "file", "mime": mime, "size": length, "created_at": now()}
        with tx():
            DB.execute("INSERT INTO docs(id,owner_id,name,kind,mime,size,stored,created_at) VALUES(?,?,?,?,?,?,?,?)",
                       (d["id"], u["id"], name, "file", mime, length, stored, d["created_at"]))
            audit(u, "upload", d, "size=%d" % length, h.ip())
    except Exception:
        for p in (tmp, os.path.join(FILES, stored)):
            if os.path.exists(p):
                os.remove(p)
        raise
    h.send_json(201, doc_row(d))


@route("POST", "/api/docs/url")
def add_url(h, u):
    b = h.json()
    url, name = str(b.get("url", "")).strip(), str(b.get("name", "")).strip()[:200]
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.netloc or len(url) > 2000:
        return h.err(400, "Enter a full http(s) link")
    name = name or p.netloc
    d = {"id": secrets.token_urlsafe(16), "owner_id": u["id"], "name": name, "kind": "url", "mime": "text/uri-list", "size": 0, "created_at": now()}
    with tx():
        DB.execute("INSERT INTO docs(id,owner_id,name,kind,url,mime,size,created_at) VALUES(?,?,?,?,?,?,?,?)",
                   (d["id"], u["id"], name, "url", url, d["mime"], 0, d["created_at"]))
        audit(u, "upload", d, "link", h.ip())
    h.send_json(201, doc_row(d))


@route("GET", "/api/docs")
def list_docs(h, u):
    now_ = now()
    owned = [dict(r) for r in q(
        "SELECT d.id,d.name,d.kind,d.mime,d.size,d.created_at,(SELECT COUNT(*) FROM grants g WHERE g.doc_id=d.id AND g.revoked_at IS NULL"
        " AND (g.expires_at IS NULL OR g.expires_at>?)) AS shared_with FROM docs d WHERE d.owner_id=? AND d.deleted_at IS NULL ORDER BY d.created_at DESC", (now_, u["id"]))]
    shared = [dict(r) for r in q(
        "SELECT d.id,d.name,d.kind,d.mime,d.size,g.perm,g.expires_at,g.created_at AS shared_at,o.name AS owner_name,o.email AS owner_email"
        " FROM grants g JOIN docs d ON d.id=g.doc_id JOIN users o ON o.id=d.owner_id WHERE g.user_id=? AND g.revoked_at IS NULL"
        " AND (g.expires_at IS NULL OR g.expires_at>?) AND d.deleted_at IS NULL ORDER BY g.created_at DESC", (u["id"], now_))]
    out = {"owned": owned, "shared": shared}
    if u["is_admin"]:
        out["all"] = [dict(r) for r in q("SELECT d.id,d.name,d.kind,d.created_at,o.email AS owner_email FROM docs d JOIN users o ON o.id=d.owner_id"
                                         " WHERE d.deleted_at IS NULL ORDER BY d.created_at DESC LIMIT 500")]
    h.send_json(200, out)


@route("GET", r"/api/docs/([\w-]{1,64})")
def doc_meta(h, u, doc_id):
    d, perm = access(doc_id, u)
    if not (d and (perm or u["is_admin"])):
        return deny(h, u, doc_id, d, "open")
    out = doc_row(d)
    out["previewable"] = d["kind"] == "url" or bool(PREVIEW_OK.match(d["mime"] or ""))
    if perm == "owner" or u["is_admin"]:
        out["role"] = "owner" if perm == "owner" else "admin"
        out["grants"] = [dict(r) for r in q(
            "SELECT g.user_id,u.name,u.email,g.perm,g.expires_at,g.created_at FROM grants g JOIN users u ON u.id=g.user_id"
            " WHERE g.doc_id=? AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>?) ORDER BY g.created_at DESC", (doc_id, now()))]
        out["can_view"] = perm == "owner"
        out["can_download"] = perm == "owner" and d["kind"] == "file"
    else:
        g = q1("SELECT expires_at FROM grants WHERE doc_id=? AND user_id=?", (doc_id, u["id"]))
        o = q1("SELECT name FROM users WHERE id=?", (d["owner_id"],))
        out.update(role=perm, expires_at=g["expires_at"], owner_name=o["name"], can_view=True, can_download=perm == "download" and d["kind"] == "file")
    h.send_json(200, out)


def serve_doc(h, u, doc_id, mode):
    d, perm = access(doc_id, u)
    if not d or not (perm == "owner" or perm == "download" or (perm == "view" and mode == "view")):
        return deny(h, u, doc_id, d, mode)
    if d["kind"] == "url":
        if mode == "download":
            return h.err(400, "Links can be opened but not downloaded")
        with tx():
            audit(u, "view", d, "", h.ip())
        return h.send_json(200, {"url": d["url"]})
    if mode == "view" and not PREVIEW_OK.match(d["mime"] or ""):
        return h.err(415, "This file type can't be previewed. Ask the owner for download access.")
    with tx():
        audit(u, mode, d, "", h.ip())
    h.serve_file(d, inline=(mode == "view"))


@route("GET", r"/api/docs/([\w-]{1,64})/view")
def view(h, u, doc_id): serve_doc(h, u, doc_id, "view")


@route("GET", r"/api/docs/([\w-]{1,64})/download")
def download(h, u, doc_id): serve_doc(h, u, doc_id, "download")


@route("POST", r"/api/docs/([\w-]{1,64})/share")
def share(h, u, doc_id):
    d = manage(h, u, doc_id, "share")
    if not d:
        return
    b = h.json()
    email, perm = str(b.get("email", "")).strip().lower(), b.get("permission")
    mins = b.get("duration_minutes")
    if perm not in ("view", "download"):
        return h.err(400, "Permission must be view or download")
    if d["kind"] == "url" and perm == "download":
        perm = "view"
    if mins is not None:
        if not isinstance(mins, int) or isinstance(mins, bool) or not 1 <= mins <= 60 * 24 * 365 * 5:
            return h.err(400, "Invalid duration")
    target = q1("SELECT * FROM users WHERE email=?", (email,))
    if not target:
        return h.err(404, "No TrustVault account uses that email. Ask them to sign up first.")
    if target["id"] == d["owner_id"]:
        return h.err(400, "That user already owns this document")
    exp = now(mins * 60) if mins else None
    with tx():
        DB.execute("INSERT INTO grants(doc_id,user_id,perm,expires_at,created_at,revoked_at,granted_by) VALUES(?,?,?,?,?,NULL,?)"
                   " ON CONFLICT(doc_id,user_id) DO UPDATE SET perm=excluded.perm,expires_at=excluded.expires_at,created_at=excluded.created_at,"
                   "revoked_at=NULL,granted_by=excluded.granted_by", (doc_id, target["id"], perm, exp, now(), u["id"]))
        audit(u, "share", d, "to=%s perm=%s expires=%s" % (email, perm, exp or "never"), h.ip())
        notify(target["id"], "shared", "%s shared \u201c%s\u201d with you (%s%s)" % (u["name"], d["name"], perm, ", until " + exp if exp else ""),
               {"doc_id": doc_id})
    send_mail(email, "TrustVault: %s shared a document with you" % u["name"], "%s shared \u201c%s\u201d with you (%s).\nOpen: %s/#/d/%s" % (u["name"], d["name"], perm, APP_URL, doc_id))
    h.send_json(200, {"ok": True, "user_id": target["id"], "perm": perm, "expires_at": exp})


@route("POST", r"/api/docs/([\w-]{1,64})/revoke")
def revoke(h, u, doc_id):
    d = manage(h, u, doc_id, "revoke")
    if not d:
        return
    uid = h.json().get("user_id")
    if not isinstance(uid, int):
        return h.err(400, "user_id required")
    with tx():
        cur = DB.execute("UPDATE grants SET revoked_at=? WHERE doc_id=? AND user_id=? AND revoked_at IS NULL", (now(), doc_id, uid))
        if cur.rowcount == 0:
            return h.err(404, "That user has no active access")
        t = DB.execute("SELECT email FROM users WHERE id=?", (uid,)).fetchone()
        audit(u, "revoke", d, "from=%s" % t["email"], h.ip())
        notify(uid, "revoked", "Your access to \u201c%s\u201d was removed" % d["name"], {"doc_id": doc_id})
    h.send_json(200, {"ok": True})


@route("DELETE", r"/api/docs/([\w-]{1,64})")
def delete(h, u, doc_id):
    d = manage(h, u, doc_id, "delete")
    if not d:
        return
    with tx():
        DB.execute("UPDATE docs SET deleted_at=? WHERE id=?", (now(), doc_id))
        DB.execute("UPDATE grants SET revoked_at=? WHERE doc_id=? AND revoked_at IS NULL", (now(), doc_id))
        audit(u, "delete", d, "", h.ip())
    if d["stored"]:
        try:
            os.remove(os.path.join(FILES, d["stored"]))
        except OSError:
            pass
    h.send_json(200, {"ok": True})


@route("POST", r"/api/docs/([\w-]{1,64})/request")
def request_access(h, u, doc_id):
    """Like Drive's 'Request access'. Same answer whether or not the document exists."""
    d, perm = access(doc_id, u)
    with tx():
        audit(u, "request_access", d, "" if d else "unknown id " + doc_id[:40], h.ip())
        if d and perm is None:
            data = {"doc_id": d["id"], "doc_name": d["name"], "user_id": u["id"], "name": u["name"], "email": u["email"], "ip": h.ip(), "time": now()}
            notify(d["owner_id"], "access_request", "%s (%s) is requesting access to \u201c%s\u201d" % (u["name"], u["email"], d["name"]),
                   data, "req:%s:%s" % (u["id"], d["id"]), 300)
    h.send_json(200, {"ok": True, "message": "If this document exists, its owner has been notified."})


# ---------------------------------------------------------------- audit trail & notifications
AUDIT_COLS = "id,ts,actor_email,action,doc_id,doc_name,detail,ip"


@route("GET", r"/api/docs/([\w-]{1,64})/audit")
def doc_audit(h, u, doc_id):
    d = manage(h, u, doc_id, "read audit of")
    if d:
        h.send_json(200, [dict(r) for r in q("SELECT %s FROM audit WHERE doc_id=? ORDER BY id DESC LIMIT 1000" % AUDIT_COLS, (doc_id,))])


@route("GET", "/api/audit")
def all_audit(h, u):
    if u["is_admin"]:
        rows = q("SELECT %s FROM audit ORDER BY id DESC LIMIT 1000" % AUDIT_COLS)
    else:
        rows = q("SELECT %s FROM audit WHERE doc_owner_id=? OR (actor_id=? AND doc_id='') ORDER BY id DESC LIMIT 1000" % AUDIT_COLS,
                 (u["id"], u["id"]))
    h.send_json(200, [dict(r) for r in rows])


@route("GET", "/api/audit/verify")
def audit_verify(h, u):
    h.send_json(200, verify_chain())


@route("GET", "/api/notifications")
def notifications(h, u):
    rows = [dict(r) for r in q("SELECT id,ts,kind,message,data,is_read FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50", (u["id"],))]
    for r in rows:
        r["data"] = json.loads(r["data"])
    h.send_json(200, {"items": rows, "unread": sum(1 for r in rows if not r["is_read"])})


@route("POST", "/api/notifications/read")
def notifications_read(h, u):
    with tx():
        DB.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (u["id"],))
    h.send_json(200, {"ok": True})


def cleanup_loop():
    while True:
        time.sleep(3600)
        try:
            with tx():
                DB.execute("DELETE FROM sessions WHERE expires_at<?", (now(),))
        except Exception as e:
            print("cleanup failed", e)


if __name__ == "__main__":
    for f in os.listdir(FILES):  # drop interrupted uploads
        if f.endswith(".part"):
            os.remove(os.path.join(FILES, f))
    threading.Thread(target=cleanup_loop, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), H)
    srv.daemon_threads = True
    print("TrustVault listening on http://%s:%d  (data: %s)" % (HOST, PORT, DATA))
    srv.serve_forever()
