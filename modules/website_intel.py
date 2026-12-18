"""Passive, bounded public website intelligence. No port scanning or exploitation."""
import json, socket, ssl, ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse
import requests
from bs4 import BeautifulSoup
from modules.domain_checker import public_addresses, request_checked
from config import REQUEST_TIMEOUT, USER_AGENT

def _dns(domain):
 out={}
 try:
  import dns.resolver
  resolver=dns.resolver.Resolver(); resolver.lifetime=REQUEST_TIMEOUT
  for typ in ('A','AAAA','MX','NS','TXT','CNAME'):
   try: out[typ]=[str(x).strip('"') for x in resolver.resolve(domain,typ)]
   except Exception: out[typ]=[]
 except Exception as e: out['error']=str(e)
 return out

def _tls(domain):
 try:
  ctx=ssl.create_default_context()
  ips=public_addresses(domain)
  if not ips: raise ValueError('No public address for TLS connection')
  with socket.create_connection((ips[0],443),timeout=REQUEST_TIMEOUT) as raw:
   with ctx.wrap_socket(raw,server_hostname=domain) as s:
    cert=s.getpeercert(); return {'subject':cert.get('subject'), 'issuer':cert.get('issuer'),
     'not_before':cert.get('notBefore'),'not_after':cert.get('notAfter'),
     'san':[v for k,v in cert.get('subjectAltName',[]) if k=='DNS'][:100], 'version':s.version()}
 except Exception as e:return {'error':str(e)}

def _rdap(domain):
 try:
  session=requests.Session(); session.trust_env=False
  r=session.get('https://rdap.org/domain/'+domain,headers={'User-Agent':USER_AGENT},timeout=REQUEST_TIMEOUT)
  if not r.ok:return {'error':f'RDAP returned HTTP {r.status_code}'}
  data=r.json(); events=data.get('events',[])
  return {'handle':data.get('handle'),'ldhName':data.get('ldhName'),'status':data.get('status',[]),
   'nameservers':[x.get('ldhName') for x in data.get('nameservers',[]) if x.get('ldhName')],
   'events':events,'entities':[{'roles':e.get('roles',[]),'handle':e.get('handle')} for e in data.get('entities',[])[:20]]}
 except Exception as e:return {'error':str(e)}

def _fingerprint(response, soup):
 h={k:v for k,v in response.headers.items() if k.lower() in {'server','x-powered-by','content-type','content-security-policy','strict-transport-security','x-frame-options','x-content-type-options','referrer-policy','permissions-policy','via','cf-ray'}}
 text=(response.text[:500000] if response.text else '').lower(); tech=[]
 checks=[('WordPress','wp-content' in text or 'wp-includes' in text),('Drupal','drupal.settings' in text or 'sites/default/files' in text),('Joomla','/media/system/js/' in text),('Next.js','__next_data__' in text or '/_next/' in text),('React','reactroot' in text or 'data-reactroot' in text),('Vue.js','__vue__' in text or 'vue' in text and 'cdn.jsdelivr.net/npm/vue' in text),('jQuery','jquery' in text),('Cloudflare','cf-ray' in {k.lower():v for k,v in response.headers.items()}),('Google Analytics','google-analytics.com' in text or 'googletagmanager.com' in text)]
 for name,found in checks:
  if found: tech.append(name)
 generator=soup.find('meta',attrs={'name':'generator'}) if soup else None
 if generator: tech.append('Generator: '+str(generator.get('content',''))[:100])
 return h,sorted(set(tech))

def scan_website(value):
 raw=(value or '').strip()
 parsed=urlparse(raw if '://' in raw else 'https://'+raw)
 if parsed.scheme.lower() not in ('http','https') or parsed.username or parsed.password or not parsed.hostname:
  raise ValueError('Enter a valid public HTTP/HTTPS URL or domain')
 domain=parsed.hostname.encode('idna').decode('ascii').lower().rstrip('.')
 # Preserve the exact requested path and query; remove fragments because they are client-side only.
 path=parsed.path or '/'
 requested_url=urlunparse((parsed.scheme.lower(), parsed.netloc, path, parsed.params, parsed.query, ''))
 ips=public_addresses(domain)
 if not ips: raise ValueError('Domain has no public DNS addresses')
 response=None; error=None
 candidates=[requested_url]
 if '://' not in raw:
  candidates=[urlunparse(('https',parsed.netloc,path,parsed.params,parsed.query,'')),urlunparse(('http',parsed.netloc,path,parsed.params,parsed.query,''))]
 for target in candidates:
  try: response=request_checked(target); break
  except Exception as e:error=str(e)
 if response is None: raise ValueError(error or 'Website could not be reached')
 soup=BeautifulSoup(response.content,'html.parser') if 'html' in response.headers.get('Content-Type','').lower() else None
 title=soup.title.get_text(' ',strip=True)[:500] if soup and soup.title else ''
 headers,tech=_fingerprint(response,soup)
 result={'domain':domain,'target_url':requested_url,'scanned_at':datetime.now(timezone.utc).isoformat(),'http_status':response.status_code,
  'final_url':response.url,'title':title,'ip_addresses':ips,'dns':_dns(domain),'rdap':_rdap(domain),
  'tls':_tls(domain),'technologies':tech,'headers':headers,'error':None}
 response.close(); return result
