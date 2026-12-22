"""Discover only high-signal URLs; intentionally does not recursively crawl a site."""
from urllib.parse import urljoin, urlparse, urldefrag
import re
from bs4 import BeautifulSoup
from modules.domain_checker import request_checked

PATH_FAMILIES = {
 'authentication': ('login','log-in','signin','sign-in','auth','authenticate','session'),
 'registration': ('register','registration','signup','sign-up','create-account'),
 'password_recovery': ('reset-password','forgot-password','recover','password-reset','forgot'),
 'account_verification': ('verify','verification','confirm','activate','activation'),
 'payment': ('payment','checkout','billing','invoice','pay-now'),
 'financial': ('wallet','transfer','deposit','withdraw','banking'),
 'support': ('support','helpdesk','contact-support','customer-service'),
 'file_delivery': ('download','update','install','attachment','document'),
}


def classify_url(url):
    p = urlparse(url)
    value = (p.path + ' ' + p.query).lower()
    for family, tokens in PATH_FAMILIES.items():
        if any(token in value for token in tokens):
            return family
    return None


def discover_targeted_urls(start_url, max_candidates=30):
    """Fetch homepage once, then inspect only relevant same-host links/forms."""
    original_host = (urlparse(start_url).hostname or '').lower()
    response = request_checked(start_url, allow_redirects=False)
    final_url = response.url
    base_host = (urlparse(final_url).hostname or '').lower()
    if not original_host or base_host != original_host:
        response.close()
        raise ValueError('External redirect detected; targeted discovery stopped outside the input hostname.')
    found = {final_url: {'url': final_url, 'family': 'homepage', 'source': 'input'}}
    content_type = response.headers.get('Content-Type', '').lower()
    if 'html' not in content_type:
        response.close()
        return list(found.values())
    soup = BeautifulSoup(response.content, 'html.parser')
    candidates = []
    for tag in soup.find_all(['a','form'], href=True) + soup.find_all('form', action=True):
        raw = tag.get('href') or tag.get('action')
        target = urldefrag(urljoin(final_url, raw))[0]
        p = urlparse(target)
        if p.scheme not in ('http','https') or not p.hostname or p.hostname.lower() != base_host:
            continue
        family = classify_url(target)
        if tag.name == 'form' and tag.find('input', attrs={'type': re.compile('^password$', re.I)}):
            family = family or 'authentication'
        if family:
            candidates.append((target, family, tag.name))
    for target, family, source in candidates:
        found.setdefault(target, {'url': target, 'family': family, 'source': source})
        if len(found) >= max_candidates:
            break
    response.close()
    return list(found.values())
