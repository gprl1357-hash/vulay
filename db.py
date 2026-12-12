import os
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisory(
  id TEXT PRIMARY KEY, cve_id TEXT, vendor_advisory_id TEXT, url TEXT, title TEXT, summary TEXT,
  published TEXT, modified TEXT,
  cvss_score REAL, cvss_threat_score REAL, cvss_severity TEXT, cvss_vector TEXT, cwe TEXT,
  exploited INTEGER, conditions_text TEXT, mitigation TEXT,
  portal TEXT, request_url TEXT, detail_url TEXT, fetched_at TEXT, sha256 TEXT, raw_json TEXT);
CREATE TABLE IF NOT EXISTS advisory_affected(
  advisory_id TEXT, product TEXT, branch TEXT, affected_raw TEXT, fixed_raw TEXT, star INTEGER, eta INTEGER);
CREATE TABLE IF NOT EXISTS catalog_product(
  id INTEGER PRIMARY KEY, vendor TEXT, name_raw TEXT, name TEXT, has_versions INTEGER DEFAULT 0,
  missing INTEGER DEFAULT 0, UNIQUE(vendor, name));
CREATE TABLE IF NOT EXISTS catalog_version(
  product_id INTEGER, version TEXT, missing INTEGER DEFAULT 0, UNIQUE(product_id, version));
CREATE TABLE IF NOT EXISTS kev(
  cve_id TEXT PRIMARY KEY, date_added TEXT, due_date TEXT, ransomware TEXT,
  required_action TEXT, name TEXT, vendor_project TEXT, product TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS translation(lang TEXT, src TEXT, out TEXT, PRIMARY KEY(lang, src));
CREATE TABLE IF NOT EXISTS usage(account TEXT PRIMARY KEY, used INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS customer(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE, contact_name TEXT, contact_email TEXT);
CREATE TABLE IF NOT EXISTS asset(
  id INTEGER PRIMARY KEY, customer_id INTEGER, vendor TEXT, product TEXT, version TEXT, custom INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS asset_attr(asset_id INTEGER, key TEXT, value TEXT);
CREATE TABLE IF NOT EXISTS verdict(
  advisory_id TEXT, customer_id INTEGER, result TEXT, reason TEXT, computed_at TEXT,
  PRIMARY KEY(advisory_id, customer_id));
CREATE TABLE IF NOT EXISTS draft(
  advisory_id TEXT, customer_id INTEGER, body TEXT, status TEXT, warnings TEXT, updated_at TEXT,
  PRIMARY KEY(advisory_id, customer_id));
"""


def connect(path=None):
    path = path or os.environ.get("VULAY_DB") or str(Path(__file__).parent / "vulay.db")
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    if "notes" not in [r[1] for r in db.execute("PRAGMA table_info(kev)")]:  # notes 열 없이 만든 기존 DB
        db.execute("ALTER TABLE kev ADD COLUMN notes TEXT")
    return db


FREE_LIMIT = 3  # 무료 플랜: 계정당 AI 기능(초안 생성·번역) 횟수


def take_use(db, account, limit=FREE_LIMIT):
    """남은 횟수가 있으면 1회 차감하고 True. 한 UPDATE로 처리해 동시에 눌러도 넘지 않는다."""
    with db:
        db.execute("INSERT OR IGNORE INTO usage VALUES(?,0)", (account,))
        return db.execute("UPDATE usage SET used=used+1 WHERE account=? AND used<?", (account, limit)).rowcount == 1


def give_back(db, account):
    """AI 호출이 실패하면 차감한 1회를 돌려준다."""
    with db:
        db.execute("UPDATE usage SET used=used-1 WHERE account=? AND used>0", (account,))


def uses_left(db, account, limit=FREE_LIMIT):
    r = db.execute("SELECT used FROM usage WHERE account=?", (account,)).fetchone()
    return limit - (r[0] if r else 0)


def add_customer(db, name, contact_name, contact_email):
    """새 고객사 id. 같은 이름이 있으면 None."""
    try:
        with db:
            return db.execute("INSERT INTO customer(name,contact_name,contact_email) VALUES(?,?,?)",
                              (name, contact_name, contact_email)).lastrowid
    except sqlite3.IntegrityError:
        return None


def set_contact(db, customer_id, name, email):
    with db:
        db.execute("UPDATE customer SET contact_name=?, contact_email=? WHERE id=?", (name, email, customer_id))


def add_asset(db, customer_id, vendor, product, version, custom, attrs):
    with db:
        aid = db.execute("INSERT INTO asset(customer_id,vendor,product,version,custom) VALUES(?,?,?,?,?)",
                         (customer_id, vendor, product, version, int(custom))).lastrowid
        db.executemany("INSERT INTO asset_attr VALUES(?,?,?)", [(aid, k, v) for k, v in attrs.items()])
    return aid


def update_asset(db, asset_id, version, custom, attrs):
    with db:
        db.execute("UPDATE asset SET version=?, custom=? WHERE id=?", (version, int(custom), asset_id))
        db.execute("DELETE FROM asset_attr WHERE asset_id=?", (asset_id,))
        db.executemany("INSERT INTO asset_attr VALUES(?,?,?)", [(asset_id, k, v) for k, v in attrs.items()])


def set_meta(db, key, value):
    db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
    db.commit()


def get_meta(db, key):
    r = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r[0] if r else None
