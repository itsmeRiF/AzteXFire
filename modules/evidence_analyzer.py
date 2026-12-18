"""Rule-based, passive evidence collection for analyst review; never a phishing verdict."""
import re, json, hashlib
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
from modules.domain_checker import request_checked

SUSPICIOUS_TERMS = {
    'credential_language': ['sign in', 'log in', 'verify your account', 'password', 'one-time password', 'otp', 'secure your account'],
    'urgency_language': ['account suspended', 'account locked', 'immediate action', 'unusual activity', 'verify now'],
    'payment_language': ['card number', 'cvv', 'bank account', 'payment details']
}

def _sim(a, b):
    a=re.sub(r'[^a-z0-9]','', (a or '').lower()); b=re.sub(r'[^a-z0-9]','', (b or '').lower())
    if not a or not b: return 0.0
    if a == b: return 1.0
    if a in b or b in a: return min(len(a),len(b))/max(len(a),len(b))
    # lightweight token overlap; deliberately not presented as a trained classifier
    aa=set(re.findall(r'[a-z0-9]{3,}',a)); bb=set(re.findall(r'[a-z0-9]{3,}',b))
    return len(aa&bb)/max(1,len(aa|bb))

def analyze_profile(profile, brands):
    url=profile.get('final_url') or ('https://'+profile['domain']+'/')
    observed={'url':url,'observed_at':datetime.now(timezone.utc).isoformat(),'fetch_status':'not_attempted',
              'page_title':profile.get('title') or '', 'redirect_target':url, 'form_count':0,
              'forms':[], 'matched_terms':{}, 'brand_candidates':[], 'external_scripts':[],
              'favicon_urls':[], 'page_text_sha256':None, 'fetch_error':None}
    try:
        response=request_checked(url)
        observed['fetch_status']=response.status_code
        observed['redirect_target']=response.url
        content=response.text[:500000]
        soup=BeautifulSoup(content,'html.parser') if 'html' in response.headers.get('Content-Type','').lower() else None
        if soup:
            observed['page_title']=soup.title.get_text(' ',strip=True)[:300] if soup.title else observed['page_title']
            page_text=soup.get_text(' ',strip=True).lower()
            observed['page_text_sha256']=hashlib.sha256(page_text.encode('utf-8')).hexdigest()
            for category, terms in SUSPICIOUS_TERMS.items():
                hits=[term for term in terms if term in page_text]
                if hits: observed['matched_terms'][category]=hits
            base=urlparse(response.url)
            for form in soup.find_all('form')[:30]:
                action=form.get('action') or response.url
                absolute=urljoin(response.url,action)
                fields=[]
                for el in form.find_all(['input','button','select','textarea'])[:40]:
                    fields.append({'tag':el.name,'type':(el.get('type') or el.name).lower(), 'name':(el.get('name') or '')[:100]})
                observed['forms'].append({'method':(form.get('method') or 'get').lower(),'action':absolute,'same_origin':urlparse(absolute).netloc==base.netloc,'fields':fields})
            observed['form_count']=len(observed['forms'])
            observed['external_scripts']=sorted({urljoin(response.url,x.get('src')) for x in soup.find_all('script',src=True) if urlparse(urljoin(response.url,x.get('src'))).netloc != base.netloc})[:50]
            observed['favicon_urls']=[urljoin(response.url,x.get('href')) for x in soup.find_all('link',href=True) if 'icon' in ' '.join(x.get('rel',[])).lower()][:20]
            for brand in brands:
                score=max(_sim(brand,profile['domain'].split('.')[0]),_sim(brand,observed['page_title']))
                if score >= .45: observed['brand_candidates'].append({'brand':brand,'similarity':round(score,3)})
            observed['brand_candidates'].sort(key=lambda x:x['similarity'],reverse=True)
        response.close()
    except Exception as exc:
        observed['fetch_error']=str(exc)[:500]
    indicators=[]
    if observed['matched_terms'].get('credential_language'): indicators.append({'name':'Credential-related language','weight':2,'detail':', '.join(observed['matched_terms']['credential_language'])})
    if observed['matched_terms'].get('urgency_language'): indicators.append({'name':'Urgency / account-pressure language','weight':1,'detail':', '.join(observed['matched_terms']['urgency_language'])})
    if observed['matched_terms'].get('payment_language'): indicators.append({'name':'Payment-data language','weight':2,'detail':', '.join(observed['matched_terms']['payment_language'])})
    if any(any(f['type']=='password' for f in form['fields']) for form in observed['forms']): indicators.append({'name':'Password field observed','weight':2,'detail':'A password input exists; legitimate login pages also use these.'})
    if any(not f['same_origin'] for f in observed['forms']): indicators.append({'name':'Cross-origin form destination','weight':2,'detail':'At least one form submits to a different origin; inspect destination ownership.'})
    if observed['brand_candidates']: indicators.append({'name':'Possible brand similarity','weight':2,'detail':', '.join(x['brand'] for x in observed['brand_candidates'][:5])})
    suspicion=min(100, sum(x['weight'] for x in indicators)*12)
    # Evidence completeness is independent from suspicion.
    checks=[bool(observed['url']),bool(observed['fetch_status']),bool(observed['page_title']),bool(profile.get('ip_addresses')),
            bool(profile.get('dns_json')),bool(profile.get('tls_json')),bool(profile.get('screenshot_path')),bool(observed['page_text_sha256'])]
    completeness=round(100*sum(checks)/len(checks))
    return {'generated_at':datetime.now(timezone.utc).isoformat(),'profile_id':profile['id'],'domain':profile['domain'],
            'classification':'Analyst review required — no automated phishing verdict',
            'scores':{'suspicion_indicator_score':suspicion,'evidence_completeness':completeness},
            'indicators':indicators,'observation':observed,
            'limitations':['Heuristic indicators are not proof of phishing.','Password fields and login language are common on legitimate websites.',
                           'This is one observation from this scanner location and user-agent; cloaking and geo/device variation may change what visitors see.',
                           'No credentials, OTPs, or form submissions were sent.']}
