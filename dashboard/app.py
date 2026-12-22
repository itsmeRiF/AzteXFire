import os,secrets,threading,hmac,json,sys
from pathlib import Path
from datetime import datetime,timezone
from functools import wraps
from flask import Flask,render_template,request,redirect,url_for,flash,session,abort,jsonify,send_file
PROJECT_ROOT=Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path: sys.path.insert(0,str(PROJECT_ROOT))
from werkzeug.security import generate_password_hash,check_password_hash
from werkzeug.utils import secure_filename
from config import INPUT_DIR,OUTPUT_DIR,UPLOAD_DIR,INTEL_SCREENSHOT_DIR
from modules.db import init_db,connect,log,update_job
from modules.runner import run_job,get_control
from modules.exports import build_export_zip
from modules.website_intel import scan_website
from modules.website_screenshot import capture_website_screenshot
from modules.evidence_analyzer import analyze_profile
from modules.email_investigator import parse_email_headers
from modules.verified_domains import normalize_host
from modules.targeted_url_discovery import discover_targeted_urls
from modules.threat_detection.url_analyzer import analyze_url, analyze_page, risk_score

app=Flask(__name__, static_folder=str(Path(__file__).resolve().parent/'static'), static_url_path='/static'); secret_file=Path(__file__).resolve().parents[1]/'database'/'session_secret.key'
if os.getenv('BW_SECRET_KEY'):app.secret_key=os.environ['BW_SECRET_KEY']
else:
 secret_file.parent.mkdir(exist_ok=True)
 if not secret_file.exists():secret_file.write_text(secrets.token_hex(32),encoding='utf-8')
 app.secret_key=secret_file.read_text(encoding='utf-8').strip()
app.config.update(MAX_CONTENT_LENGTH=1024*1024*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax')
init_db()
with connect() as _c:
 _now=datetime.now(timezone.utc).isoformat()
 _c.execute("UPDATE jobs SET status='interrupted',phase='interrupted',finished_at=?,updated_at=?,progress_message='Dashboard restarted; previous in-process scan was interrupted' WHERE status IN ('running','paused','stopping')",(_now,_now))
UPLOAD_DIR.mkdir(exist_ok=True); scan_lock=threading.Lock(); scan_thread=None; intel_lock=threading.Lock(); intel_thread=None; intel_search_lock=threading.Lock()

def user():
 uid=session.get('uid')
 if not uid:return None
 with connect() as c:r=c.execute('SELECT id,username,role FROM users WHERE id=?',(uid,)).fetchone()
 return dict(r) if r else None
def count_users():
 with connect() as c:return c.execute('SELECT COUNT(*) FROM users').fetchone()[0]
def login_required(fn):
 @wraps(fn)
 def w(*a,**kw):
  if not user():return redirect(url_for('login',next=request.path))
  return fn(*a,**kw)
 return w
@app.before_request
def guard():
 if request.method=='POST':
  if not hmac.compare_digest(session.get('csrf',''),request.form.get('csrf','')):abort(400,'CSRF validation failed; refresh and retry')
 if request.endpoint in ('setup','login','static') or request.endpoint is None:return
 if count_users()==0:return redirect(url_for('setup'))
 if not user():return redirect(url_for('login',next=request.path))
@app.context_processor
def inject():
 session.setdefault('csrf',secrets.token_urlsafe(32));return {'csrf':session['csrf'],'current_user':user()}
@app.route('/setup',methods=['GET','POST'])
def setup():
 if count_users():return redirect(url_for('login'))
 if request.method=='POST':
  name=request.form.get('username','').strip();pw=request.form.get('password','')
  if len(name)<3 or len(pw)<12:flash('Username must be 3+ characters and password 12+ characters.','danger')
  else:
   with connect() as c:c.execute('INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)',(name,generate_password_hash(pw),'admin',datetime.now(timezone.utc).isoformat()));uid=c.execute('SELECT id FROM users WHERE username=?',(name,)).fetchone()['id']
   session['uid']=uid;return redirect(url_for('index'))
 return render_template('auth.html',mode='setup')
@app.route('/login',methods=['GET','POST'])
def login():
 if not count_users():return redirect(url_for('setup'))
 if request.method=='POST':
  with connect() as c:r=c.execute('SELECT * FROM users WHERE username=?',(request.form.get('username','').strip(),)).fetchone()
  if r and check_password_hash(r['password_hash'],request.form.get('password','')):session.clear();session['uid']=r['id'];return redirect(request.args.get('next') or url_for('index'))
  flash('Invalid username or password.','danger')
 return render_template('auth.html',mode='login')
@app.route('/logout',methods=['POST'])
def logout():session.clear();return redirect(url_for('login'))
def stats():
 with connect() as c:
  jobs=[dict(x) for x in c.execute('SELECT * FROM jobs ORDER BY id DESC LIMIT 10')]
  domain_status={r['status']:r['n'] for r in c.execute('SELECT status,COUNT(*) n FROM domains GROUP BY status')}
  url_status={r['bucket']:r['n'] for r in c.execute("SELECT CASE WHEN status_code BETWEEN 200 AND 299 THEN 'Active' WHEN status_code BETWEEN 300 AND 399 THEN 'Redirect' WHEN status_code BETWEEN 400 AND 499 THEN 'Client Error' WHEN status_code BETWEEN 500 AND 599 THEN 'Server Error' ELSE 'Not Available' END bucket,COUNT(*) n FROM urls GROUP BY bucket")}
  intel_total=c.execute('SELECT COUNT(*) FROM website_profiles').fetchone()[0]
  intel_ok=c.execute('SELECT COUNT(*) FROM website_profiles WHERE http_status BETWEEN 200 AND 399').fetchone()[0]
  return {'jobs':c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0], 'brands':c.execute('SELECT COUNT(*) FROM brands').fetchone()[0],
   'matched':c.execute('SELECT COUNT(*) FROM domains').fetchone()[0], 'active':c.execute("SELECT COUNT(*) FROM domains WHERE status='active'").fetchone()[0],
   'inactive':c.execute("SELECT COUNT(*) FROM domains WHERE status!='active'").fetchone()[0], 'urls':c.execute('SELECT COUNT(*) FROM urls').fetchone()[0],
   'subdomains':c.execute('SELECT COUNT(*) FROM subdomains').fetchone()[0],
   'subdomains_resolved':c.execute("SELECT COUNT(*) FROM subdomains WHERE COALESCE(addresses,'')!=''").fetchone()[0],
   'subdomains_unresolved':c.execute("SELECT COUNT(*) FROM subdomains WHERE COALESCE(addresses,'')=''").fetchone()[0], 'jobs_recent':jobs, 'domain_status':domain_status,
   'url_status':url_status,'intel_total':intel_total,'intel_ok':intel_ok,
   'brands_list':[dict(x) for x in c.execute('SELECT name,added_by,added_at FROM brands ORDER BY name')],
   'domains':[dict(x) for x in c.execute('SELECT * FROM domains ORDER BY id DESC LIMIT 15')],
   'urls_recent':[dict(x) for x in c.execute('SELECT * FROM urls ORDER BY id DESC LIMIT 10')],
   'subs_recent':[dict(x) for x in c.execute('SELECT * FROM subdomains ORDER BY id DESC LIMIT 10')],
   'intel':[dict(x) for x in c.execute('SELECT id,domain,scanned_at,http_status,title,final_url FROM website_profiles ORDER BY id DESC LIMIT 10')]}
@app.route('/')
@login_required
def index():return render_template('index.html',data=stats())
@app.route('/run',methods=['POST'])
@login_required
def run():
 global scan_thread
 source=request.form.get('source','default'); path=INPUT_DIR/'nrd_dump.txt'
 if source=='path':
  raw=request.form.get('input_path','').strip()
  if not raw:flash('Enter a full NRD file path.','danger');return redirect(url_for('index'))
  path=Path(raw).expanduser().resolve()
  if not path.is_file():flash('File path does not exist or is not a file on this machine.','danger');return redirect(url_for('index'))
 elif source=='upload':
  f=request.files.get('nrd_file')
  if not f or not f.filename:flash('Choose an NRD file.','danger');return redirect(url_for('index'))
  if Path(f.filename).suffix.lower() not in ('.txt','.csv','.log'):flash('Allowed file types: TXT, CSV, LOG.','danger');return redirect(url_for('index'))
  target=UPLOAD_DIR/(datetime.now().strftime('%Y%m%d_%H%M%S_%f')+'_'+(secure_filename(f.filename) or 'nrd.txt'));f.save(target);path=target
 with scan_lock:
  if scan_thread and scan_thread.is_alive():flash('A scan is already running.','warning')
  else:
   enabled=request.form.get('brand_search')=='on';scan_thread=threading.Thread(target=run_job,args=(path,None,enabled),daemon=True);scan_thread.start();flash('Scan started.','success')
 return redirect(url_for('index'))
@app.route('/brands/add',methods=['POST'])
@login_required
def add_brand():
 names={x.strip().lower() for x in request.form.get('brands','').replace(',', chr(10)).splitlines() if x.strip() and not x.strip().startswith('#')};now=datetime.now(timezone.utc).isoformat()
 with connect() as c:
  before=c.total_changes;c.executemany('INSERT OR IGNORE INTO brands(name,added_by,added_at) VALUES(?,?,?)',[(n,user()['username'],now) for n in names]);added=c.total_changes-before
 flash(f'Added {added} brand(s).','success');return redirect(url_for('index'))
@app.route('/brands/import',methods=['POST'])
@login_required
def import_brands():
 f=request.files.get('brands_file')
 if not f:flash('Select a IOC URLs or domains text file.','danger');return redirect(url_for('index'))
 try:names={x.strip().lower() for x in f.read().decode('utf-8-sig').splitlines() if x.strip() and not x.strip().startswith('#')}
 except UnicodeDecodeError:flash('Input file must be UTF-8 text.','danger');return redirect(url_for('index'))
 now=datetime.now(timezone.utc).isoformat()
 with connect() as c:c.executemany('INSERT OR IGNORE INTO brands(name,added_by,added_at) VALUES(?,?,?)',[(n,user()['username'],now) for n in names])
 flash(f'Imported {len(names)} brand terms (duplicates ignored).','success');return redirect(url_for('index'))
@app.route('/control/<action>',methods=['POST'])
@login_required
def control(action):
 ctl=get_control()
 if not ctl:flash('No active scan.','warning')
 elif action=='pause':ctl.pause();update_job(ctl.job_id,status='paused',control='pause',progress_message='Pause requested; current request will finish');flash('Pause requested.','warning')
 elif action=='resume':ctl.resume();update_job(ctl.job_id,status='running',control='run',progress_message='Scan resumed');flash('Scan resumed.','success')
 elif action=='skip':ctl.skip();flash('Skip requested for next safe domain checkpoint.','warning')
 elif action=='stop':ctl.stop();update_job(ctl.job_id,status='stopping',control='stop',progress_message='Stop requested');flash('Stop requested.','warning')
 else:abort(404)
 return redirect(url_for('index'))
@app.route('/intel/scan',methods=['POST'])
@login_required
def intel_scan():
 global intel_thread
 raw=request.form.get('domains','');domains=list(dict.fromkeys(x.strip() for x in raw.replace(',', chr(10)).splitlines() if x.strip()))[:25]
 if not domains:flash('Enter at least one domain.','warning');return redirect(url_for('website_intelligence'))
 def worker(items):
  for d in items:
   try:
    verified = verified_domain_for(d)
    if verified:
     log(None, d, 'info', f"VERIFIED GENUINE: {verified['organization']}; website intelligence skipped")
     continue
    data=scan_website(d)
    with connect() as c:
     cur=c.execute('INSERT INTO website_profiles(domain,target_url,scanned_at,http_status,final_url,title,ip_addresses,rdap_json,dns_json,tls_json,technologies_json,headers_json,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
      (data['domain'],data.get('target_url'),data['scanned_at'],data['http_status'],data['final_url'],data['title'],json.dumps(data['ip_addresses']),json.dumps(data['rdap']),json.dumps(data['dns']),json.dumps(data['tls']),json.dumps(data['technologies']),json.dumps(data['headers']),data['error']))
     profile_id=cur.lastrowid
    try:
     shot=INTEL_SCREENSHOT_DIR/f'profile_{profile_id}.png'
     capture_website_screenshot(data.get('target_url') or data['domain'],shot)
     with connect() as c:c.execute('UPDATE website_profiles SET screenshot_path=?,screenshot_error=NULL WHERE id=?',(shot.name,profile_id))
    except Exception as shot_error:
     with connect() as c:c.execute('UPDATE website_profiles SET screenshot_error=? WHERE id=?',(str(shot_error)[:1000],profile_id))
   except Exception as e:log(None,d,'warning',f'Website intelligence failed: {e}')
 with intel_lock:
  if intel_thread and intel_thread.is_alive():flash('Website intelligence scan already running.','warning')
  else:intel_thread=threading.Thread(target=worker,args=(domains,),daemon=True);intel_thread.start();flash(f'Website intelligence queued for {len(domains)} URL(s)/domain(s).','success')
 return redirect(url_for('website_intelligence'))
@app.route('/domains')
@login_required
def domains_page():
    page=max(1,request.args.get('page',1,type=int)); per_page=50
    status=request.args.get('status','all').lower(); q=request.args.get('q','').strip()
    where=[]; args=[]
    if status in ('active','inactive'):
        where.append('status=?'); args.append(status)
    if q:
        where.append("(domain LIKE ? OR COALESCE(brand,'') LIKE ?)")
        args.extend([f'%{q}%']*2)
    clause=(' WHERE '+' AND '.join(where)) if where else ''
    with connect() as c:
        total=c.execute('SELECT COUNT(*) FROM domains'+clause,args).fetchone()[0]
        rows=[dict(x) for x in c.execute('SELECT * FROM domains'+clause+' ORDER BY id DESC LIMIT ? OFFSET ?',(*args,per_page,(page-1)*per_page))]
    pages=max(1,(total+per_page-1)//per_page)
    return render_template('domains.html',rows=rows,total=total,page=page,pages=pages,status=status,q=q,counts={
        'active':stats()['active'],'inactive':stats()['inactive'],'all':stats()['matched']})

@app.route('/subdomains')
@login_required
def subdomains_page():
    page=max(1,request.args.get('page',1,type=int)); per_page=50
    status=request.args.get('status','all').lower(); q=request.args.get('q','').strip()
    where=[]; args=[]
    if status=='resolved': where.append("COALESCE(addresses,'')!=''")
    elif status=='unresolved': where.append("COALESCE(addresses,'')=''")
    if q:
        where.append('(subdomain LIKE ? OR root_domain LIKE ?)'); args.extend([f'%{q}%']*2)
    clause=(' WHERE '+' AND '.join(where)) if where else ''
    with connect() as c:
        total=c.execute('SELECT COUNT(*) FROM subdomains'+clause,args).fetchone()[0]
        rows=[dict(x) for x in c.execute('SELECT * FROM subdomains'+clause+' ORDER BY id DESC LIMIT ? OFFSET ?',(*args,per_page,(page-1)*per_page))]
        counts={'all':c.execute('SELECT COUNT(*) FROM subdomains').fetchone()[0],
                'resolved':c.execute("SELECT COUNT(*) FROM subdomains WHERE COALESCE(addresses,'')!=''").fetchone()[0],
                'unresolved':c.execute("SELECT COUNT(*) FROM subdomains WHERE COALESCE(addresses,'')=''").fetchone()[0]}
    pages=max(1,(total+per_page-1)//per_page)
    return render_template('subdomains.html',rows=rows,total=total,page=page,pages=pages,status=status,q=q,counts=counts)

@app.route('/urls')
@login_required
def urls_page():
    page=max(1,request.args.get('page',1,type=int)); per_page=50
    status=request.args.get('status','all').lower(); q=request.args.get('q','').strip()
    bucket="CASE WHEN status_code BETWEEN 200 AND 299 THEN 'active' WHEN status_code BETWEEN 300 AND 399 THEN 'redirect' WHEN status_code BETWEEN 400 AND 499 THEN 'client_error' WHEN status_code BETWEEN 500 AND 599 THEN 'server_error' ELSE 'not_available' END"
    where=[]; args=[]
    if status in ('active','redirect','client_error','server_error','not_available'):
        where.append(f"({bucket})=?"); args.append(status)
    if q:
        where.append('(url LIKE ? OR domain LIKE ? OR COALESCE(title,\'\') LIKE ?)')
        args.extend([f'%{q}%']*3)
    clause=(' WHERE '+' AND '.join(where)) if where else ''
    with connect() as c:
        total=c.execute('SELECT COUNT(*) FROM urls'+clause,args).fetchone()[0]
        rows=[dict(x) for x in c.execute(f'SELECT *, {bucket} AS status_bucket FROM urls{clause} ORDER BY id DESC LIMIT ? OFFSET ?',(*args,per_page,(page-1)*per_page))]
        counts={r['status_bucket']:r['n'] for r in c.execute(f'SELECT {bucket} AS status_bucket,COUNT(*) AS n FROM urls GROUP BY status_bucket')}
    pages=max(1,(total+per_page-1)//per_page)
    return render_template('urls.html',rows=rows,total=total,page=page,pages=pages,per_page=per_page,status=status,q=q,counts=counts)

def normalize_intel_domain(value):
    """Normalize a user-entered URL/domain to a stable hostname key."""
    from urllib.parse import urlsplit
    raw=(value or '').strip()
    if not raw or len(raw)>2048:
        raise ValueError('Enter a valid website URL or domain.')
    parsed=urlsplit(raw if '://' in raw else 'https://'+raw)
    if parsed.scheme.lower() not in ('http','https') or parsed.username or parsed.password:
        raise ValueError('Only public HTTP/HTTPS websites are supported.')
    host=parsed.hostname
    if not host:
        raise ValueError('Could not identify a domain in that input.')
    try:
        host=host.encode('idna').decode('ascii').lower().rstrip('.')
    except UnicodeError:
        raise ValueError('The domain name is not valid.')
    if not host or any(ch.isspace() for ch in host):
        raise ValueError('The domain name is not valid.')
    from urllib.parse import urlunparse
    scheme=parsed.scheme.lower()
    netloc=parsed.netloc.lower()
    path=parsed.path or '/'

    return urlunparse((scheme, netloc, path, '', parsed.query, ''))



def verified_domain_for(value):
    host = normalize_host(value)
    with connect() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM verified_domains WHERE status='active'")]
    from modules.verified_domains import verified_match
    return verified_match(host, rows)

def find_existing_intel(target_url):
    from urllib.parse import urlparse
    parsed=urlparse(target_url)
    host=(parsed.hostname or '').lower().rstrip('.')
    with connect() as c:
        row=c.execute("SELECT id FROM website_profiles WHERE COALESCE(target_url,'')=? ORDER BY scanned_at DESC,id DESC LIMIT 1",(target_url,)).fetchone()
        if not row and parsed.path in ('','/') and not parsed.query:
            row=c.execute("SELECT id FROM website_profiles WHERE lower(rtrim(domain,'.'))=? AND (target_url IS NULL OR target_url='') ORDER BY scanned_at DESC,id DESC LIMIT 1",(host,)).fetchone()
    return row['id'] if row else None


@app.route('/website-intelligence/search',methods=['POST'])
@login_required
def intel_search():
    raw=request.form.get('website','')
    try:
        target_url=normalize_intel_domain(raw)
    except ValueError as exc:
        flash(str(exc),'warning')
        return redirect(url_for('website_intelligence'))

    # Verified registry is checked before any active collection.
    try:
        verified = verified_domain_for(target_url)
    except ValueError:
        verified = None
    if verified:
        flash(f"VERIFIED GENUINE: {verified['domain']} is registered to {verified['organization']}. Routine collection skipped.", 'success')
        return redirect(url_for('website_intelligence'))

    # Serialize lookup + collection so simultaneous searches cannot create duplicate URL profiles.
    with intel_search_lock:
        existing_id=find_existing_intel(target_url)
        if existing_id:
            return redirect(url_for('intel_detail',profile_id=existing_id,source='database'))
        try:
            data=scan_website(target_url)
            with connect() as c:
                cur=c.execute("""INSERT INTO website_profiles
                    (domain,target_url,scanned_at,http_status,final_url,title,ip_addresses,rdap_json,dns_json,tls_json,technologies_json,headers_json,error)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (data['domain'],data.get('target_url'),data['scanned_at'],data['http_status'],data['final_url'],data['title'],
                     json.dumps(data['ip_addresses']),json.dumps(data['rdap']),json.dumps(data['dns']),
                     json.dumps(data['tls']),json.dumps(data['technologies']),json.dumps(data['headers']),data['error']))
                profile_id=cur.lastrowid
            try:
                shot=INTEL_SCREENSHOT_DIR/f'profile_{profile_id}.png'
                capture_website_screenshot(data.get('target_url') or data['domain'],shot)
                with connect() as c:
                    c.execute('UPDATE website_profiles SET screenshot_path=?,screenshot_error=NULL WHERE id=?',(shot.name,profile_id))
            except Exception as shot_error:
                with connect() as c:
                    c.execute('UPDATE website_profiles SET screenshot_error=? WHERE id=?',(str(shot_error)[:1000],profile_id))
            return redirect(url_for('intel_detail',profile_id=profile_id,source='new'))
        except Exception as exc:
            flash(f'Could not collect intelligence for {target_url}: {str(exc)[:500]}','danger')
            return redirect(url_for('website_intelligence'))


@app.route('/website-intelligence')
@login_required
def website_intelligence():
    with connect() as c:
        total=c.execute('SELECT COUNT(*) FROM website_profiles').fetchone()[0]
        ok=c.execute('SELECT COUNT(*) FROM website_profiles WHERE http_status BETWEEN 200 AND 399').fetchone()[0]
        failed=c.execute('SELECT COUNT(*) FROM website_profiles WHERE error IS NOT NULL AND error != \'\'').fetchone()[0]
        profiles=[dict(x) for x in c.execute('SELECT id,domain,target_url,scanned_at,http_status,final_url,title,error,screenshot_path,screenshot_error FROM website_profiles ORDER BY id DESC LIMIT 50')]
        recent_domains=[x['target_url'] or x['domain'] for x in c.execute('SELECT domain,target_url FROM website_profiles GROUP BY COALESCE(target_url,domain) ORDER BY MAX(scanned_at) DESC LIMIT 8')]
    return render_template('intel.html',profiles=profiles,total=total,ok=ok,failed=failed,recent_domains=recent_domains)

@app.route('/website-intelligence/<int:profile_id>')
@login_required
def intel_detail(profile_id):
    with connect() as c:r=c.execute('SELECT * FROM website_profiles WHERE id=?',(profile_id,)).fetchone()
    if not r:abort(404)
    d=dict(r)
    for k in ('ip_addresses','rdap_json','dns_json','tls_json','technologies_json','headers_json'):
        try:d[k]=json.loads(d[k] or '[]')
        except Exception:d[k]={'raw':d[k]}
    return render_template('intel_detail.html',profile=d,source=request.args.get('source',''))

@app.route('/website-intelligence/<int:profile_id>/evidence')
@login_required
def evidence_report(profile_id):
    with connect() as c:
        row=c.execute('SELECT * FROM website_profiles WHERE id=?',(profile_id,)).fetchone()
        brands=[r['name'] for r in c.execute('SELECT name FROM brands ORDER BY name')]
    if not row: abort(404)
    profile=dict(row)
    for key in ('ip_addresses','rdap_json','dns_json','tls_json','technologies_json','headers_json'):
        try: profile[key]=json.loads(profile[key] or '[]')
        except Exception: profile[key]={}
    report=analyze_profile(profile,brands)
    if request.args.get('format')=='json':
        from flask import Response
        return Response(json.dumps(report,indent=2),mimetype='application/json',headers={'Content-Disposition':f'attachment; filename=aztexfire-evidence-{profile_id}.json'})
    return render_template('evidence.html',profile=profile,report=report)


@app.route('/website-intelligence/<int:profile_id>/screenshot')
@login_required
def intel_screenshot(profile_id):
    with connect() as c:r=c.execute('SELECT screenshot_path FROM website_profiles WHERE id=?',(profile_id,)).fetchone()
    if not r:abort(404)
    filename=Path(r['screenshot_path'] or '').name
    if not filename or filename != r['screenshot_path']:abort(404)
    path=INTEL_SCREENSHOT_DIR/filename
    if not path.is_file():abort(404)
    return send_file(path,mimetype='image/png',as_attachment=False,download_name=f'website-profile-{profile_id}.png')

@app.route('/website-intelligence/<int:profile_id>/capture',methods=['POST'])
@login_required
def intel_capture_screenshot(profile_id):
    with connect() as c:r=c.execute('SELECT COALESCE(target_url,domain) AS domain FROM website_profiles WHERE id=?',(profile_id,)).fetchone()
    if not r:abort(404)
    target=INTEL_SCREENSHOT_DIR/f'profile_{profile_id}.png'
    try:
        capture_website_screenshot(r['domain'],target)
        with connect() as c:c.execute('UPDATE website_profiles SET screenshot_path=?,screenshot_error=NULL WHERE id=?',(str(target),profile_id))
        flash('Fresh website screenshot captured.','success')
    except Exception as exc:
        with connect() as c:c.execute('UPDATE website_profiles SET screenshot_error=? WHERE id=?',(str(exc)[:1000],profile_id))
        flash(f'Screenshot capture failed: {exc}','warning')
    return redirect(url_for('intel_detail',profile_id=profile_id))


@app.route('/email-investigation', methods=['GET', 'POST'])
@login_required
def email_investigation():
    if request.method == 'POST':
        uploaded = request.files.get('email_file')
        pasted = request.form.get('raw_headers', '').strip()
        filename = 'pasted-headers'
        try:
            if uploaded and uploaded.filename:
                filename = secure_filename(uploaded.filename) or 'uploaded-email.eml'
                if Path(filename).suffix.lower() not in ('.eml', '.txt', '.headers'):
                    raise ValueError('Upload an .eml, .txt or .headers file.')
                raw = uploaded.stream.read(256 * 1024 + 1)
            else:
                raw = pasted.encode('utf-8', 'replace')
            result = parse_email_headers(raw, filename)
            with connect() as c:
                cur = c.execute("INSERT INTO email_investigations (analyzed_at,filename,from_address,from_domain,verdict,risk_score,spf,dkim,dmarc,result_json) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (result['analyzed_at'], result['filename'], result['from_address'], result['from_domain'],
                     result['verdict'], result['risk_score'], result['spf'], result['dkim'], result['dmarc'],
                     json.dumps(result, ensure_ascii=False)))
                investigation_id = cur.lastrowid
            return redirect(url_for('email_investigation_detail', investigation_id=investigation_id))
        except ValueError as exc:
            flash(str(exc), 'warning')
        except Exception as exc:
            flash(f'Email header analysis failed: {str(exc)[:300]}', 'danger')
    with connect() as c:
        rows = [dict(r) for r in c.execute('SELECT id,analyzed_at,filename,from_address,from_domain,verdict,risk_score,spf,dkim,dmarc FROM email_investigations ORDER BY id DESC LIMIT 30')]
    return render_template('email_investigation.html', investigations=rows)

@app.route('/email-investigation/<int:investigation_id>')
@login_required
def email_investigation_detail(investigation_id):
    with connect() as c:
        row = c.execute('SELECT * FROM email_investigations WHERE id=?', (investigation_id,)).fetchone()
    if not row: abort(404)
    result = json.loads(row['result_json'])
    return render_template('email_investigation_detail.html', result=result, investigation_id=investigation_id)


@app.route('/verified-domains', methods=['GET', 'POST'])
@login_required
def verified_domains_page():
    if request.method == 'POST':
        action = request.form.get('action', 'add')
        if action == 'add':
            try:
                domain = normalize_host(request.form.get('domain', ''))
                organization = request.form.get('organization', '').strip()
                if not organization:
                    raise ValueError('Organization name is required.')
                now = datetime.now(timezone.utc).isoformat()
                expires = request.form.get('expires_at', '').strip() or None
                with connect() as c:
                    c.execute("""INSERT INTO verified_domains(domain,organization,verification_source,verified_by,verified_at,expires_at,status,include_subdomains,notes,created_at)
                        VALUES(?,?,?,?,?,?, 'active',?,?,?)
                        ON CONFLICT(domain) DO UPDATE SET organization=excluded.organization,verification_source=excluded.verification_source,
                        verified_by=excluded.verified_by,verified_at=excluded.verified_at,expires_at=excluded.expires_at,status='active',
                        include_subdomains=excluded.include_subdomains,notes=excluded.notes""",
                        (domain, organization, request.form.get('verification_source','').strip(), user()['username'], now, expires,
                         int(request.form.get('include_subdomains') == 'on'), request.form.get('notes','').strip(), now))
                flash(f'{domain} added to verified-domain registry.', 'success')
            except ValueError as exc:
                flash(str(exc), 'warning')
        elif action == 'revoke':
            with connect() as c: c.execute("UPDATE verified_domains SET status='revoked' WHERE id=?", (request.form.get('id', type=int),))
            flash('Verification revoked.', 'success')
        return redirect(url_for('verified_domains_page'))
    with connect() as c: rows=[dict(r) for r in c.execute('SELECT * FROM verified_domains ORDER BY id DESC')]
    return render_template('verified_domains.html', rows=rows)

@app.route('/threat-findings')
@login_required
def threat_findings_page():
    category=request.args.get('category','').strip(); severity=request.args.get('severity','').strip()
    where=[]; args=[]
    if category: where.append('category=?'); args.append(category)
    if severity: where.append('severity=?'); args.append(severity)
    clause=(' WHERE '+' AND '.join(where)) if where else ''
    with connect() as c:
        rows=[dict(r) for r in c.execute('SELECT * FROM threat_findings'+clause+' ORDER BY id DESC LIMIT 500',args)]
        categories=[r['category'] for r in c.execute('SELECT DISTINCT category FROM threat_findings ORDER BY category')]
    return render_template('threat_findings.html', rows=rows, categories=categories, category=category, severity=severity)

@app.route('/threat-investigation', methods=['GET','POST'])
@login_required
def threat_investigation():
    result=None
    if request.method=='POST':
        raw=request.form.get('url','').strip()
        try:
            target=normalize_intel_domain(raw)
            verified = verified_domain_for(target)
            if verified:
                result={'domain':verified['domain'],'verified':verified,'items':[]}
                return render_template('threat_investigation.html', result=result)
            targets=discover_targeted_urls(target)
            analysed=[]
            for item in targets:
                url=item['url']; findings=analyze_url(url); status=None; title=''
                try:
                    from modules.domain_checker import request_checked
                    response=request_checked(url,allow_redirects=False); status=response.status_code
                    if 'html' in response.headers.get('Content-Type','').lower():
                        page=analyze_page(url,response.text,response.headers); findings.extend(page['findings'])
                        from bs4 import BeautifulSoup
                        soup=BeautifulSoup(response.text,'html.parser'); title=soup.title.get_text(' ',strip=True)[:300] if soup.title else ''
                    response.close()
                except Exception as exc:
                    findings.append(('inspection_error','info',str(exc)[:300]))
                score=risk_score(findings)
                analysed.append({'url':url,'family':item['family'],'status':status,'title':title,'findings':findings,'risk_score':score})
            result={'domain':normalize_host(target),'items':analysed}
            now=datetime.now(timezone.utc).isoformat()
            with connect() as c:
                for item in analysed:
                    for cat,sev,evidence in item['findings']:
                        c.execute('INSERT OR IGNORE INTO threat_findings(job_id,domain,url,category,severity,evidence,risk_score,discovered_at) VALUES(NULL,?,?,?,?,?,?,?)',
                                  (result['domain'],item['url'],cat,sev,evidence,item['risk_score'],now))
        except Exception as exc:
            # Keep failures visible; previously the template did not render flashed messages.
            result = None
            app.logger.exception("Threat investigation failed")
            flash(f'Investigation failed: {type(exc).__name__}: {str(exc)[:400]}', 'danger')
    return render_template('threat_investigation.html', result=result)

@app.route('/api/stats')
@login_required
def api_stats():return jsonify(stats())
@app.route('/api/intel/<int:profile_id>')
@login_required
def api_intel(profile_id):
 with connect() as c:r=c.execute('SELECT * FROM website_profiles WHERE id=?',(profile_id,)).fetchone()
 if not r:abort(404)
 d=dict(r)
 for k in ('ip_addresses','rdap_json','dns_json','tls_json','technologies_json','headers_json'):
  try:d[k]=json.loads(d[k] or '[]')
  except Exception:d[k]=d[k]
 return jsonify(d)
@app.route('/exports/cumulative.zip')
@login_required
def export_all_route():
 mem,name=build_export_zip();return send_file(mem,mimetype='application/zip',as_attachment=True,download_name=name)
@app.route('/exports/scan/<int:jid>.zip')
@login_required
def export_scan(jid):
 try:mem,name=build_export_zip(jid)
 except LookupError:abort(404)
 return send_file(mem,mimetype='application/zip',as_attachment=True,download_name=name)
@app.route('/scans/<int:jid>')
@login_required
def scan_detail(jid):
 with connect() as c:r=c.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone()
 if not r:abort(404)
 return render_template('scan.html',job=dict(r))
if __name__=='__main__':app.run(host='127.0.0.1',port=5000,debug=False,threaded=True)

print("\n========== Powered by CyberX ==========")