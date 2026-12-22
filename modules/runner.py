from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from threading import Event, Lock
import time
from modules.db import connect, log, update_job
from modules.nrd_parser import parse_nrd, parse_brands
from modules.brand_matcher import match_domains
from modules.domain_checker import check_domain
from modules.targeted_url_discovery import discover_targeted_urls
from modules.threat_detection.url_analyzer import analyze_url, analyze_page, risk_score
from modules.verified_domains import verified_match
from modules.subdomain_enum import discover_subdomains
from modules.exports import export_all
from config import INPUT_DIR, MAX_WORKERS

class ScanControl:
 def __init__(self,jid): self.job_id=jid; self.pause_event=Event(); self.stop_event=Event(); self.skip_event=Event()
 def pause(self): self.pause_event.set()
 def resume(self): self.pause_event.clear()
 def stop(self): self.stop_event.set(); self.pause_event.clear()
 def skip(self): self.skip_event.set()
 def checkpoint(self):
  while self.pause_event.is_set() and not self.stop_event.is_set(): time.sleep(.25)
  return not self.stop_event.is_set()
 def consume_skip(self):
  if self.skip_event.is_set(): self.skip_event.clear(); return True
  return False
_control=None; _lock=Lock()
def get_control(): return _control
def run_job(nrd_path=None, brand_list=None, brand_search=True):
 global _control
 started=datetime.now(timezone.utc).isoformat(); nrd_path=nrd_path or INPUT_DIR/'nrd_dump.txt'
 with connect() as c:
  jid=c.execute('INSERT INTO jobs(started_at,status,phase,brand_search,input_path,progress_message) VALUES(?,?,?,?,?,?)',
   (started,'running','parsing',int(brand_search),str(nrd_path),'Starting input parsing')).lastrowid
 control=ScanControl(jid); _control=control
 try:
  if not nrd_path.is_file(): raise FileNotFoundError(f'NRD input file not found: {nrd_path}')
  update_job(jid,phase='parsing',progress_message='Reading NRD dump…',parse_lines=0,parse_bytes=0,parse_total_bytes=nrd_path.stat().st_size)
  def parse_progress(lines, byte_count, total_bytes, unique_domains):
   pct=(100.0*byte_count/total_bytes) if total_bytes else 100.0
   update_job(jid,phase='parsing',parse_lines=lines,parse_bytes=byte_count,parse_total_bytes=total_bytes,progress_message=f'Parsing NRD: {pct:.1f}% · {lines:,} lines · {unique_domains:,} unique domains')
  domains=parse_nrd(nrd_path, progress_callback=parse_progress)
  update_job(jid,phase='brand_matching',nrd_count=len(domains),progress_message=f'NRD parsing complete · {len(domains):,} unique domains; preparing brand matching')
  with connect() as c: db_brands=[r['name'] for r in c.execute('SELECT name FROM brands ORDER BY name')]
  file_brands=parse_brands(INPUT_DIR/'brands.txt') if (INPUT_DIR/'brands.txt').exists() else []
  brands=sorted(set(db_brands+file_brands+(brand_list or [])))
  if brand_search and not brands: raise ValueError('Add at least one brand before running brand matching.')
  matches=match_domains(domains,brands) if brand_search else [(d,None,'brand_search_disabled') for d in domains]
  update_job(jid,phase='domain_checks',nrd_count=len(domains),brand_count=len(brands),matched_count=len(matches),progress_total=len(matches),progress_current=0,progress_message=f'{len(matches)} candidate domains queued')
  with connect() as c:
   for b in brands:c.execute('INSERT OR IGNORE INTO brands(name,added_at) VALUES(?,?)',(b,datetime.now(timezone.utc).isoformat()))
  log(jid,None,'info',f'Parsed {len(domains)} domains; {len(brands)} brands; {len(matches)} candidate matches')
  active=inactive=urls_count=sub_count=skipped=done=verified_count=0
  with connect() as c: verified_rows=[dict(r) for r in c.execute('SELECT * FROM verified_domains')] 
  # sequential processing gives pause/skip/stop deterministic per-domain checkpoints.
  for domain,brand,kind in matches:
   if not control.checkpoint(): break
   if control.consume_skip():
    skipped+=1; log(jid,domain,'warning','Domain skipped by analyst'); done+=1
    update_job(jid,progress_current=done,skipped_existing_count=skipped,progress_message=f'Skipped {domain}'); continue
   with connect() as c:
    c.execute("INSERT OR IGNORE INTO domains(domain,brand,match_type,status,job_id) VALUES(?,?,?,'pending',?)",(domain,brand,kind,jid))
    row=c.execute('SELECT id FROM domains WHERE domain=?',(domain,)).fetchone(); did=row['id']
    c.execute('INSERT OR IGNORE INTO job_domains(job_id,domain_id) VALUES(?,?)',(jid,did))
   match=verified_match(domain, verified_rows)
   if match:
    with connect() as c:
     c.execute("INSERT OR IGNORE INTO domains(domain,brand,match_type,status,checked_at,job_id) VALUES(?,?,?,'verified_genuine',?,?)",(domain,brand,'verified_registry',datetime.now(timezone.utc).isoformat(),jid))
     row=c.execute('SELECT id FROM domains WHERE domain=?',(domain,)).fetchone()
     c.execute("UPDATE domains SET brand=?,match_type='verified_registry',status='verified_genuine',checked_at=?,error=NULL,job_id=? WHERE id=?",(brand,datetime.now(timezone.utc).isoformat(),jid,row['id']))
     c.execute('INSERT OR IGNORE INTO job_domains(job_id,domain_id) VALUES(?,?)',(jid,row['id']))
    verified_count+=1; done+=1
    log(jid,domain,'info',f"Skipped ordinary scanning: verified domain ({match['organization']})")
    update_job(jid,progress_current=done,progress_message=f'Verified genuine · {domain}')
    continue
   update_job(jid,progress_message=f'Checking {domain}')
   result=check_domain(domain)
   with connect() as c:c.execute('UPDATE domains SET brand=?,match_type=?,status=?,http_status=?,final_url=?,title=?,checked_at=?,error=?,job_id=? WHERE id=?',
    (brand,kind,result['status'],result['http_status'],result['final_url'],result['title'],datetime.now(timezone.utc).isoformat(),result['error'],jid,did))
   log(jid,domain,'info',f"Domain check: {result['status']} ({result['http_status']})")
   if result['status']=='active':
    active+=1
    try: targets=discover_targeted_urls(result.get('final_url') or f'https://{domain}/')
    except Exception as e: targets=[]; log(jid,domain,'warning',f'Targeted URL discovery: {e}')
    for target in targets:
     if not control.checkpoint(): break
     url=target['url']; findings=analyze_url(url); page_title=''
     try:
      from modules.domain_checker import request_checked
      response=request_checked(url,allow_redirects=False)
      if 'html' in response.headers.get('Content-Type','').lower():
       page=analyze_page(url,response.text,response.headers); findings.extend(page['findings'])
       from bs4 import BeautifulSoup
       soup=BeautifulSoup(response.text,'html.parser'); page_title=soup.title.get_text(' ',strip=True)[:500] if soup.title else ''
      status_code=response.status_code; response.close()
     except Exception as e:
      status_code=None; log(jid,domain,'warning',f'URL inspection failed for {url}: {e}')
     with connect() as c:
      c.execute('INSERT OR IGNORE INTO urls(domain,url,depth,status_code,title,discovered_at,job_id) VALUES(?,?,?,?,?,?,?)',(domain,url,0,status_code,page_title,datetime.now(timezone.utc).isoformat(),jid))
      uid=c.execute('SELECT id FROM urls WHERE domain=? AND url=?',(domain,url)).fetchone()['id']; c.execute('INSERT OR IGNORE INTO job_urls VALUES(?,?)',(jid,uid))
      score=risk_score(findings)
      for category,severity,evidence in findings:
       c.execute('INSERT OR IGNORE INTO threat_findings(job_id,domain,url,category,severity,evidence,risk_score,discovered_at) VALUES(?,?,?,?,?,?,?,?)',(jid,domain,url,category,severity,evidence,score,datetime.now(timezone.utc).isoformat()))
     urls_count+=1
    try: subs=discover_subdomains(domain)
    except Exception as e: subs=[]; log(jid,domain,'warning',f'CT lookup: {e}')
    with connect() as c:
     for s in subs:
      c.execute('INSERT OR IGNORE INTO subdomains(root_domain,subdomain,source,dns_status,addresses,discovered_at,job_id) VALUES(?,?,?,?,?,?,?)',
       (domain,s['subdomain'],s['source'],s['dns_status'],s['addresses'],datetime.now(timezone.utc).isoformat(),jid))
      sid=c.execute('SELECT id FROM subdomains WHERE root_domain=? AND subdomain=?',(domain,s['subdomain'])).fetchone()['id']; c.execute('INSERT OR IGNORE INTO job_subdomains VALUES(?,?)',(jid,sid))
    sub_count+=len(subs)
   else: inactive+=1
   done+=1; update_job(jid,progress_current=done,active_count=active,inactive_count=inactive,url_count=urls_count,subdomain_count=sub_count,progress_message=f'Processed {done}/{len(matches)} · {domain}')
  stopped=control.stop_event.is_set()
  final_status='stopped' if stopped else 'completed'
  update_job(jid,status=final_status,phase=final_status,finished_at=datetime.now(timezone.utc).isoformat(),progress_current=done,
   active_count=active,inactive_count=inactive,url_count=urls_count,subdomain_count=sub_count,skipped_existing_count=skipped,
   progress_message='Scan stopped by analyst' if stopped else f'Scan completed · {verified_count} verified domain(s) excluded')
  export_all(jid); log(jid,None,'info',f'Scan {final_status}; {done} domains processed')
 except Exception as exc:
  update_job(jid,status='failed',phase='failed',finished_at=datetime.now(timezone.utc).isoformat(),error=str(exc),progress_message=str(exc))
  log(jid,None,'error',str(exc))
 finally:
  _control=None
