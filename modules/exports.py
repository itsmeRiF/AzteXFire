"""Cumulative and per-scan ZIP export bundles."""
import csv,io,json,zipfile
from datetime import datetime,timezone
from modules.db import connect

def _rows(c,sql,p=()):return [dict(x) for x in c.execute(sql,p).fetchall()]
def _csv(rows):
 if not rows:return b''
 s=io.StringIO(newline=''); w=csv.DictWriter(s,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows); return s.getvalue().encode('utf-8-sig')
def build_export_zip(job_id=None):
 with connect() as c:
  if job_id is None:
   jobs=_rows(c,'SELECT * FROM jobs ORDER BY id'); domains=_rows(c,'SELECT * FROM domains ORDER BY domain'); urls=_rows(c,'SELECT * FROM urls ORDER BY domain,url'); subs=_rows(c,'SELECT * FROM subdomains ORDER BY root_domain,subdomain'); logs=_rows(c,'SELECT * FROM crawl_logs ORDER BY id'); skipped=_rows(c,'SELECT * FROM job_skipped_domains ORDER BY job_id,domain_id'); findings=_rows(c,'SELECT * FROM threat_findings ORDER BY id'); verified=_rows(c,'SELECT * FROM verified_domains ORDER BY domain'); title='cumulative'
  else:
   job=c.execute('SELECT * FROM jobs WHERE id=?',(job_id,)).fetchone()
   if not job:raise LookupError(f'Scan #{job_id} not found')
   jobs=[dict(job)]; domains=_rows(c,'SELECT d.* FROM job_domains j JOIN domains d ON d.id=j.domain_id WHERE j.job_id=? ORDER BY d.domain',(job_id,))
   urls=_rows(c,'SELECT u.* FROM job_urls j JOIN urls u ON u.id=j.url_id WHERE j.job_id=? ORDER BY u.domain,u.url',(job_id,))
   subs=_rows(c,'SELECT s.* FROM job_subdomains j JOIN subdomains s ON s.id=j.subdomain_id WHERE j.job_id=? ORDER BY s.root_domain,s.subdomain',(job_id,))
   logs=_rows(c,'SELECT * FROM crawl_logs WHERE job_id=? ORDER BY id',(job_id,)); skipped=_rows(c,'SELECT * FROM job_skipped_domains WHERE job_id=?',(job_id,)); findings=_rows(c,'SELECT * FROM threat_findings WHERE job_id=? ORDER BY id',(job_id,)); verified=_rows(c,'SELECT * FROM verified_domains ORDER BY domain'); title=f'scan_{job_id:05d}'
  intel=_rows(c,'SELECT * FROM website_profiles ORDER BY id DESC' if job_id is None else 'SELECT * FROM website_profiles WHERE 1=0')
 summary={'scope':'cumulative' if job_id is None else 'scan_instance','scan_id':job_id,'exported_at':datetime.now(timezone.utc).isoformat(),'jobs':len(jobs),'domains':len(domains),'urls':len(urls),'subdomains':len(subs)}
 payload={'summary':summary,'jobs':jobs,'domains':domains,'urls':urls,'subdomains':subs,'skipped':skipped,'activity_logs':logs,'website_intelligence':intel,'threat_findings':findings,'verified_domains':verified}
 mem=io.BytesIO()
 with zipfile.ZipFile(mem,'w',zipfile.ZIP_DEFLATED) as z:
  z.writestr(f'{title}/summary.json',json.dumps(summary,indent=2,default=str));
  for name,rows in [('scan_jobs.csv',jobs),('domains.csv',domains),('urls.csv',urls),('subdomains.csv',subs),('activity_logs.csv',logs),('website_intelligence.csv',intel),('threat_findings.csv',findings),('verified_domains.csv',verified)]:z.writestr(f'{title}/{name}',_csv(rows))
  z.writestr(f'{title}/discovered_pattern_urls.txt','\n'.join(x['url'] for x in urls)); z.writestr(f'{title}/discovered_subdomains.txt','\n'.join(x['subdomain'] for x in subs)); z.writestr(f'{title}/aztexfire_export.json',json.dumps(payload,indent=2,default=str))
 mem.seek(0); return mem,f'AzteXFire_{title}_export.zip'
def export_all(job_id):
 from config import OUTPUT_DIR
 archive,name=build_export_zip(job_id); folder=OUTPUT_DIR/'scans'; folder.mkdir(exist_ok=True); target=folder/name; target.write_bytes(archive.getvalue()); return str(target)
