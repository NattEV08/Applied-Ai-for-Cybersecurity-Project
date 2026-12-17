"""Local SQLite PoC storage. Not hardened enough for real company data."""
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import hashlib
import json

BASE = Path(__file__).resolve().parent.parent
DEFAULT_DB = BASE/'data'/'project.db'

ASSETS = [
 ('AST-ECOM','E-commerce API','Digital Commerce','E-commerce Product Owner','public',5,5),
 ('AST-POS','POS manager','Retail Operations','POS Operations Manager','internal',5,4),
 ('AST-TRAIN','Employee training app','HR Learning','Training Coordinator','isolated',1,1),
]
REPOSITORIES = [
 ('REPO-POS-DEMO','AST-POS','Northstar POS Demo Fixture','fixtures/target-repo'),
 ('REPO-ECOM-DEMO','AST-ECOM','Northstar E-commerce Demo Fixture','fixtures/target-repo'),
]
SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
 asset_id TEXT PRIMARY KEY, name TEXT NOT NULL, business_unit TEXT NOT NULL,
 stakeholder TEXT NOT NULL, exposure TEXT NOT NULL CHECK (exposure IN ('public','internal','isolated')),
 criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
 data_sensitivity INTEGER NOT NULL CHECK (data_sensitivity BETWEEN 1 AND 5)
);
CREATE TABLE IF NOT EXISTS repositories (
 repo_id TEXT PRIMARY KEY,
 asset_id TEXT NOT NULL REFERENCES assets(asset_id),
 name TEXT NOT NULL,
 root_path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
 scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
 repo_id TEXT REFERENCES repositories(repo_id),
 asset_id TEXT NOT NULL REFERENCES assets(asset_id),
 scanner TEXT NOT NULL,
 status TEXT NOT NULL CHECK (status IN ('running','completed','failed')),
 started_at TEXT NOT NULL,
 finished_at TEXT,
 finding_count INTEGER NOT NULL DEFAULT 0,
 error_message TEXT
);
CREATE TABLE IF NOT EXISTS findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 scan_id INTEGER REFERENCES scans(scan_id),
 asset_id TEXT NOT NULL REFERENCES assets(asset_id),
 scanner TEXT NOT NULL,
 source TEXT,
 finding_id TEXT NOT NULL,
 severity TEXT NOT NULL,
 cve_id TEXT,
 cwe_id TEXT,
 cvss_score REAL,
 package TEXT,
 installed_version TEXT,
 fixed_version TEXT,
 file_path TEXT,
 line_number INTEGER,
 code_snippet TEXT,
 description TEXT,
 reference_url TEXT,
 fingerprint TEXT NOT NULL UNIQUE
);
"""
FIELDS=(
 'scan_id','asset_id','scanner','source','finding_id','severity','cve_id','cwe_id',
 'cvss_score','package','installed_version','fixed_version','file_path',
 'line_number','code_snippet','description','reference_url'
)

class _ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()

def connect(db_path=DEFAULT_DB):
    db_path=Path(db_path)
    db_path.parent.mkdir(parents=True,exist_ok=True)
    conn=sqlite3.connect(db_path, factory=_ClosingConnection)
    conn.row_factory=sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn

def _migrate_findings_table(conn):
    existing = {row['name'] for row in conn.execute('PRAGMA table_info(findings)')}
    if 'scan_id' not in existing:
        conn.execute('ALTER TABLE findings ADD COLUMN scan_id INTEGER REFERENCES scans(scan_id)')
    if 'source' not in existing:
        conn.execute('ALTER TABLE findings ADD COLUMN source TEXT')
    if 'line_number' not in existing:
        conn.execute('ALTER TABLE findings ADD COLUMN line_number INTEGER')
    if 'code_snippet' not in existing:
        conn.execute('ALTER TABLE findings ADD COLUMN code_snippet TEXT')

def initialize(db_path=DEFAULT_DB):
    with connect(db_path) as conn:
        conn.executescript(SCHEMA)
        _migrate_findings_table(conn)
        conn.executemany('INSERT OR IGNORE INTO assets VALUES (?,?,?,?,?,?,?)',ASSETS)
        conn.executemany('INSERT OR IGNORE INTO repositories VALUES (?,?,?,?)',REPOSITORIES)

def get_repository(repo_id, db_path=DEFAULT_DB):
    if not repo_id or not isinstance(repo_id, str):
        return None
    with connect(db_path) as conn:
        row = conn.execute(
            'SELECT repo_id, asset_id, name, root_path FROM repositories WHERE repo_id = ?',
            (repo_id.strip(),),
        ).fetchone()
        return dict(row) if row else None

def create_scan(asset_id, scanner, repo_id=None, db_path=DEFAULT_DB):
    now = datetime.now(timezone.utc).isoformat()
    with connect(db_path) as conn:
        cur = conn.execute(
            'INSERT INTO scans (repo_id, asset_id, scanner, status, started_at) VALUES (?, ?, ?, ?, ?)',
            (repo_id, asset_id, scanner, 'running', now),
        )
        return cur.lastrowid

def finish_scan(scan_id, status, finding_count=0, error_message=None, db_path=DEFAULT_DB):
    now = datetime.now(timezone.utc).isoformat()
    with connect(db_path) as conn:
        conn.execute(
            'UPDATE scans SET status = ?, finished_at = ?, finding_count = ?, error_message = ? WHERE scan_id = ?',
            (status, now, int(finding_count), (str(error_message)[:1000] if error_message else None), scan_id),
        )

def fetch_scans(db_path=DEFAULT_DB):
    with connect(db_path) as conn:
        return [dict(x) for x in conn.execute('SELECT * FROM scans ORDER BY scan_id DESC')]

UPSERT_FINDING_SQL = (
    "INSERT INTO findings ("
    "fingerprint, scan_id, asset_id, scanner, source, finding_id, severity, cve_id, cwe_id, "
    "cvss_score, package, installed_version, fixed_version, file_path, line_number, "
    "code_snippet, description, reference_url"
    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT(fingerprint) DO UPDATE SET "
    "scan_id=excluded.scan_id, source=excluded.source, severity=excluded.severity, "
    "cvss_score=excluded.cvss_score, fixed_version=excluded.fixed_version, "
    "line_number=excluded.line_number, code_snippet=excluded.code_snippet, "
    "description=excluded.description, reference_url=excluded.reference_url"
)

def ingest(items,db_path=DEFAULT_DB):
    with connect(db_path) as conn:
        for item in items:
            identity=[item.get(k) for k in ('scan_id','asset_id','scanner','finding_id','package','installed_version','file_path')]
            fingerprint=hashlib.sha256(json.dumps(identity,ensure_ascii=False).encode('utf8')).hexdigest()
            values=(fingerprint,)+tuple(item.get(field) for field in FIELDS)
            conn.execute(UPSERT_FINDING_SQL, values)
    return len(items)

def fetch(db_path=DEFAULT_DB, scan_id=None):
    with connect(db_path) as conn:
        if scan_id is not None:
            return [dict(x) for x in conn.execute("""
              SELECT f.*, a.name AS asset_name, a.business_unit, a.stakeholder,
               a.exposure, a.criticality, a.data_sensitivity
              FROM findings f JOIN assets a USING(asset_id)
              WHERE f.scan_id = ?
              ORDER BY f.id
            """, (scan_id,))]
        return [dict(x) for x in conn.execute("""
          SELECT f.*, a.name AS asset_name, a.business_unit, a.stakeholder,
           a.exposure, a.criticality, a.data_sensitivity
          FROM findings f JOIN assets a USING(asset_id)
          ORDER BY f.id
        """)]

def find_one(finding_id,db_path=DEFAULT_DB):
    with connect(db_path) as conn:
        row=conn.execute("""SELECT f.*,a.name AS asset_name,a.business_unit,a.stakeholder,
            a.exposure,a.criticality,a.data_sensitivity
            FROM findings f JOIN assets a USING(asset_id) WHERE f.id=?""",(finding_id,)).fetchone()
        return dict(row) if row else None
