import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, finished_at TEXT,
 status TEXT NOT NULL, nrd_count INTEGER DEFAULT 0, brand_count INTEGER DEFAULT 0,
 matched_count INTEGER DEFAULT 0, active_count INTEGER DEFAULT 0, url_count INTEGER DEFAULT 0,
 subdomain_count INTEGER DEFAULT 0, error TEXT, phase TEXT DEFAULT 'queued',
 progress_current INTEGER DEFAULT 0, progress_total INTEGER DEFAULT 0,
 progress_message TEXT DEFAULT '', updated_at TEXT, brand_search INTEGER DEFAULT 1,
 input_path TEXT, control TEXT DEFAULT 'run', skipped_existing_count INTEGER DEFAULT 0,
 inactive_count INTEGER DEFAULT 0, parse_lines INTEGER DEFAULT 0, parse_bytes INTEGER DEFAULT 0, parse_total_bytes INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS brands (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, added_by TEXT, added_at TEXT);
CREATE TABLE IF NOT EXISTS domains (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE, brand TEXT,
 match_type TEXT, status TEXT DEFAULT 'pending', http_status INTEGER, final_url TEXT, title TEXT,
 checked_at TEXT, error TEXT, job_id INTEGER);
CREATE TABLE IF NOT EXISTS urls (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL, url TEXT NOT NULL,
 depth INTEGER DEFAULT 0, status_code INTEGER, title TEXT, discovered_at TEXT, job_id INTEGER, UNIQUE(domain,url));
CREATE TABLE IF NOT EXISTS subdomains (id INTEGER PRIMARY KEY AUTOINCREMENT, root_domain TEXT NOT NULL,
 subdomain TEXT NOT NULL, source TEXT, dns_status TEXT, addresses TEXT, discovered_at TEXT, job_id INTEGER,
 UNIQUE(root_domain,subdomain));
CREATE TABLE IF NOT EXISTS crawl_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER, domain TEXT,
 level TEXT, message TEXT, created_at TEXT);
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'analyst', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS job_domains (job_id INTEGER NOT NULL, domain_id INTEGER NOT NULL, PRIMARY KEY(job_id,domain_id));
CREATE TABLE IF NOT EXISTS job_urls (job_id INTEGER NOT NULL, url_id INTEGER NOT NULL, PRIMARY KEY(job_id,url_id));
CREATE TABLE IF NOT EXISTS job_subdomains (job_id INTEGER NOT NULL, subdomain_id INTEGER NOT NULL, PRIMARY KEY(job_id,subdomain_id));
CREATE TABLE IF NOT EXISTS job_skipped_domains (job_id INTEGER NOT NULL, domain_id INTEGER NOT NULL, PRIMARY KEY(job_id,domain_id));
CREATE TABLE IF NOT EXISTS website_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL,
 scanned_at TEXT NOT NULL, http_status INTEGER, final_url TEXT, title TEXT, ip_addresses TEXT,
 rdap_json TEXT, dns_json TEXT, tls_json TEXT, technologies_json TEXT, headers_json TEXT, error TEXT, screenshot_path TEXT, screenshot_error TEXT, target_url TEXT);
CREATE INDEX IF NOT EXISTS idx_domains_job ON domains(job_id);
CREATE INDEX IF NOT EXISTS idx_logs_job ON crawl_logs(job_id);
CREATE INDEX IF NOT EXISTS idx_profiles_domain ON website_profiles(domain);
CREATE TABLE IF NOT EXISTS email_investigations (
 id INTEGER PRIMARY KEY AUTOINCREMENT, analyzed_at TEXT NOT NULL, filename TEXT,
 from_address TEXT, from_domain TEXT, verdict TEXT NOT NULL, risk_score INTEGER NOT NULL,
 spf TEXT, dkim TEXT, dmarc TEXT, result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_investigations_date ON email_investigations(analyzed_at);
CREATE TABLE IF NOT EXISTS verified_domains (
 id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE, organization TEXT NOT NULL,
 verification_source TEXT, verified_by TEXT, verified_at TEXT NOT NULL, expires_at TEXT,
 status TEXT NOT NULL DEFAULT 'active', include_subdomains INTEGER NOT NULL DEFAULT 0,
 notes TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_verified_domains_domain ON verified_domains(domain);
CREATE TABLE IF NOT EXISTS threat_findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER, domain TEXT NOT NULL, url TEXT NOT NULL,
 category TEXT NOT NULL, severity TEXT NOT NULL, evidence TEXT NOT NULL, risk_score INTEGER DEFAULT 0,
 status TEXT NOT NULL DEFAULT 'needs_review', discovered_at TEXT NOT NULL,
 UNIQUE(job_id,url,category));
CREATE INDEX IF NOT EXISTS idx_threat_findings_category ON threat_findings(category);
CREATE INDEX IF NOT EXISTS idx_threat_findings_domain ON threat_findings(domain);
"""
@contextmanager
def connect():
 conn=sqlite3.connect(DB_PATH,timeout=30); conn.row_factory=sqlite3.Row
 try:
  conn.execute('PRAGMA foreign_keys=ON'); yield conn; conn.commit()
 finally: conn.close()
def init_db():
 with connect() as c:
  c.executescript(SCHEMA)
  # Additive migration for databases created by v1.0.
  existing={r['name'] for r in c.execute('PRAGMA table_info(jobs)')}
  additions={'phase':"TEXT DEFAULT 'queued'",'progress_current':'INTEGER DEFAULT 0','progress_total':'INTEGER DEFAULT 0',
   'progress_message':"TEXT DEFAULT ''",'updated_at':'TEXT','brand_search':'INTEGER DEFAULT 1','input_path':'TEXT',
   'control':"TEXT DEFAULT 'run'",'skipped_existing_count':'INTEGER DEFAULT 0','inactive_count':'INTEGER DEFAULT 0','parse_lines':'INTEGER DEFAULT 0','parse_bytes':'INTEGER DEFAULT 0','parse_total_bytes':'INTEGER DEFAULT 0'}
  for name,typ in additions.items():
   if name not in existing: c.execute(f'ALTER TABLE jobs ADD COLUMN {name} {typ}')
  pcols={r['name'] for r in c.execute('PRAGMA table_info(website_profiles)')}
  for name in ('screenshot_path','screenshot_error','target_url'):
   if name not in pcols: c.execute(f'ALTER TABLE website_profiles ADD COLUMN {name} TEXT')
  bcols={r['name'] for r in c.execute('PRAGMA table_info(brands)')}
  for name,typ in {'added_by':'TEXT','added_at':'TEXT'}.items():
   if name not in bcols: c.execute(f'ALTER TABLE brands ADD COLUMN {name} {typ}')
def log(job_id,domain,level,message):
 with connect() as c: c.execute('INSERT INTO crawl_logs(job_id,domain,level,message,created_at) VALUES(?,?,?,?,?)',
  (job_id,domain,level,str(message)[:2000],datetime.now(timezone.utc).isoformat()))
def update_job(job_id, **fields):
 allowed={'status','phase','progress_current','progress_total','progress_message','updated_at','control','finished_at',
          'nrd_count','brand_count','matched_count','active_count','inactive_count','url_count','subdomain_count',
          'skipped_existing_count','error','brand_search','input_path','parse_lines','parse_bytes','parse_total_bytes'}
 fields={k:v for k,v in fields.items() if k in allowed}
 if not fields:return
 fields['updated_at']=datetime.now(timezone.utc).isoformat()
 with connect() as c: c.execute('UPDATE jobs SET '+','.join(f'{k}=?' for k in fields)+' WHERE id=?',(*fields.values(),job_id))
