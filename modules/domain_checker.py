import ipaddress, socket, time
from urllib.parse import urlparse, urljoin
import requests
from config import REQUEST_TIMEOUT, REQUEST_DELAY, USER_AGENT, MAX_RESPONSE_BYTES
HEADERS={"User-Agent":USER_AGENT}
def public_addresses(host):
 try: rows=socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)
 except socket.gaierror:return []
 ips=sorted({r[4][0] for r in rows})
 for value in ips:
  if not ipaddress.ip_address(value).is_global: raise ValueError(f"Blocked non-public address: {value}")
 return ips
def safe_url(url):
 p=urlparse(url)
 if p.scheme not in ('http','https') or not p.hostname: raise ValueError('Only HTTP/HTTPS URLs are allowed')
 host=p.hostname.encode('idna').decode('ascii').lower()
 if host=='localhost' or host.endswith(('.localhost','.local')): raise ValueError('Local host blocked')
 public_addresses(host)
 return url
def request_checked(url,allow_redirects=False):
 safe_url(url)
 # Redirects are deliberately handled one hop at a time after validating the target.
 session=requests.Session(); session.trust_env=False
 response=session.get(url,headers=HEADERS,timeout=REQUEST_TIMEOUT,allow_redirects=False,stream=True)
 if response.is_redirect or response.is_permanent_redirect:
  location=response.headers.get('Location',''); response.close()
  if not location: raise ValueError('Redirect without Location header')
  target=safe_url(urljoin(url,location))
  response=session.get(target,headers=HEADERS,timeout=REQUEST_TIMEOUT,allow_redirects=False,stream=True)
 total=0; chunks=[]
 for chunk in response.iter_content(65536):
  if not chunk:continue
  total+=len(chunk)
  if total>MAX_RESPONSE_BYTES: response.close(); raise ValueError('Response exceeded configured size limit')
  chunks.append(chunk)
 response._content=b''.join(chunks); response._content_consumed=True
 if REQUEST_DELAY: time.sleep(REQUEST_DELAY)
 return response
def check_domain(domain):
 result={'status':'inactive','http_status':None,'final_url':None,'title':None,'error':None}
 try:
  if not public_addresses(domain): raise ValueError('No public DNS records')
  last=None
  for scheme in ('https','http'):
   try:
    r=request_checked(f'{scheme}://{domain}/'); result.update(status='active',http_status=r.status_code,final_url=r.url)
    if 'text/html' in r.headers.get('Content-Type','').lower():
     from bs4 import BeautifulSoup
     soup=BeautifulSoup(r.content,'html.parser'); result['title']=soup.title.get_text(' ',strip=True)[:500] if soup.title else ''
    r.close(); return result
   except Exception as e:last=str(e)
  result['error']=last or 'HTTP/HTTPS unavailable'
 except Exception as e:result['error']=str(e)
 return result
