"""SQLite storage: users, sessions, scans. Standard library only. Never stores leaked or real passwords."""
import hashlib, hmac, json, os, secrets, sqlite3
from datetime import datetime, timezone

DB_PATH = os.getenv("EXPOSUREX_DB", os.path.join(os.path.dirname(__file__), "..", "database", "exposurex.db"))
SECRET = os.getenv("APP_SECRET", "dev-only-change-me").encode()  # set APP_SECRET for real use

def conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c

def init():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(user_id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL
            REFERENCES users(user_id) ON DELETE CASCADE, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(scan_id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL
            REFERENCES users(user_id) ON DELETE CASCADE, email_hmac TEXT NOT NULL, email_masked TEXT NOT NULL,
            scan_date TEXT NOT NULL, source TEXT, status TEXT, incidents INTEGER, orgs INTEGER,
            score INTEGER, level TEXT, breaches_json TEXT);
        CREATE INDEX IF NOT EXISTS ix_scans_user ON scans(user_id, scan_date);""")

def now(): return datetime.now(timezone.utc).isoformat()
def _hash(pw, salt): return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()
def _th(tok): return hashlib.sha256(tok.encode()).hexdigest()
def mask(email):
    u, d = email.split("@", 1); return u[0] + "***@" + d
def email_hmac(email): return hmac.new(SECRET, email.lower().encode(), "sha256").hexdigest()

def register(email, pw):
    salt = secrets.token_bytes(16)
    try:
        with conn() as c:
            c.execute("INSERT INTO users(email,pw_hash,salt,created_at) VALUES(?,?,?,?)",
                      (email.lower(), _hash(pw, salt), salt.hex(), now()))
    except sqlite3.IntegrityError:
        return False
    return True

def login(email, pw):
    with conn() as c:
        u = c.execute("SELECT * FROM users WHERE email=?", (email.lower(),)).fetchone()
        if not u or not hmac.compare_digest(u["pw_hash"], _hash(pw, bytes.fromhex(u["salt"]))): return None
        tok = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (_th(tok), u["user_id"], now()))
    return tok

def user_for(token):
    if not token: return None
    with conn() as c:
        r = c.execute("SELECT user_id FROM sessions WHERE token_hash=?", (_th(token),)).fetchone()
    return r["user_id"] if r else None

def logout(token):
    with conn() as c: c.execute("DELETE FROM sessions WHERE token_hash=?", (_th(token),))

def save_scan(uid, email, d):
    with conn() as c:
        c.execute("INSERT INTO scans(user_id,email_hmac,email_masked,scan_date,source,status,incidents,orgs,score,level,breaches_json)"
                  " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (uid, email_hmac(email), mask(email), d["scanned_at"], d["source"], d["status"], d["incidents"],
                   d["unique_organisations"], d["score"], d["level"], json.dumps(d["breaches"])))

def history(uid):
    with conn() as c:
        rows = c.execute("SELECT scan_id,email_masked,scan_date,source,status,incidents,orgs,score,level FROM scans"
                         " WHERE user_id=? ORDER BY scan_date DESC", (uid,)).fetchall()
    return [dict(r) for r in rows]

def delete_scan(uid, sid=None):
    with conn() as c:
        if sid is None: return c.execute("DELETE FROM scans WHERE user_id=?", (uid,)).rowcount
        return c.execute("DELETE FROM scans WHERE user_id=? AND scan_id=?", (uid, sid)).rowcount
