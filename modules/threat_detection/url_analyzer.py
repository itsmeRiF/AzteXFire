"""Evidence-led URL/page triage. Indicators are not proof of compromise."""
import re
from urllib.parse import urlparse, parse_qs
from bs4 import BeautifulSoup


THREAT_TAXONOMY = {
 'phishing': 'Credential or account impersonation',
 'malware': 'Malicious software delivery or execution indicators',
 'web_shell': 'Potential server-side web shell indicators',
 'scam': 'Deceptive or fraudulent solicitation',
 'smishing': 'SMS-delivered phishing indicators',
 'punycode': 'Internationalized-domain homograph or xn-- indicators',
 'qr_code': 'QR-linked URL investigation',
 'phishing_dropsite': 'Page or endpoint receiving phishing submissions',
 'phishkit_archive': 'Archived phishing kit indicators',
 'brand_infringement': 'Unauthorized brand impersonation or use',
 'credential_drop_url': 'Endpoint collecting or receiving credentials',
 'malware_c2': 'Potential malware command-and-control endpoint',
 'malware_distribution_url': 'Potential malware delivery endpoint',
 'shopping_site_skimmer': 'Payment-card skimming indicators on shopping pages',
 'cryptocurrency_miner': 'Browser or server cryptocurrency mining indicators',
 'skimmer_credential_dropsite': 'Endpoint receiving skimmer or credential data',
 'javascript_resource': 'External JavaScript resource requiring review',
 'fake_shop': 'Potential fraudulent online storefront',
 'domain_slamming_payment_url': 'Deceptive domain renewal or payment endpoint',
 'defaced_website': 'Website defacement indicators',
 'cryptocurrency_investment_scam': 'Fraudulent cryptocurrency investment solicitation',
 'fake_pharmacy': 'Potential fraudulent pharmacy or medicine sales',
 'technical_support_scam': 'Fake technical-support or remote-access solicitation',
 'clone_firm_url': 'Potential cloned company or investment-firm site',
 'fake_bank_url': 'Potential bank impersonation URL',
 'health_product_scam': 'Deceptive health-product claims or sales',
 'survey_scam': 'Survey or reward fraud indicators',
 'package_scam': 'Parcel or delivery-payment fraud indicators',
 'fake_game_scam': 'Fraudulent game, reward, or download lure',
 'malware_lure_url': 'URL used as a potential malware lure',
 'fake_investment_platform': 'Potential fraudulent investment platform',
 'activation_scam': 'Deceptive activation or subscription payment request',
 'scambling': 'Scambling category retained as requested; analyst-defined classification',
 'customer_logo_usage': 'Customer logo usage requiring authorization review',
}

CATEGORIES = {
 'phishing': ('credential','password','verify your account','sign in to continue','account suspended','security alert'),
 'scam': ('guaranteed profit','claim your reward','you have won','urgent payment','limited time offer'),
 'fake_shop': ('too good to be true','90% off','clearance sale','limited stock'),
 'technical_support_scam': ('call microsoft support','your computer is infected','call our support'),
 'fake_bank': ('online banking','bank account verification','confirm your bank account'),
 'investment_scam': ('guaranteed returns','double your investment','risk-free investment'),
 'fake_pharmacy': ('no prescription required','miracle cure','buy prescription medicine'),
 'package_scam': ('delivery failed','pay customs fee','package is on hold'),
 'survey_scam': ('complete this survey','claim your gift card','survey reward'),
 'malware_lure': ('download security update','install this codec','urgent software update'),
}
SUSPICIOUS_PATHS = {
 'credential_drop_url': ('login','signin','sign-in','auth','credential','password'),
 'phishing_dropsite': ('verify','account','secure','webmail','portal'),
 'malware_distribution_url': ('download','payload','update','install','setup'),
 'domain_slamming_payment_url': ('renewal','domain-payment','invoice','pay-now'),
 'fake_shop': ('shop','checkout','product','cart'),
 'fake_bank_url': ('bank','banking','secure-login'),
 'clone_firm_url': ('invest','trading','broker','fund'),
 'support_scam': ('support','helpdesk','remote-assistance'),
}

def analyze_url(url):
    p = urlparse(url)
    host = (p.hostname or '').lower()
    path = (p.path or '/').lower()
    query = (p.query or '').lower()
    findings = []
    if host.startswith('xn--') or '.xn--' in host:
        findings.append(('punycode', 'high', 'Internationalized domain uses an xn-- label.'))
    if p.username or p.password:
        findings.append(('url_userinfo_obfuscation', 'high', 'URL embeds user-info before the hostname.'))
    if re.search(r'\b(?:login|signin|password|credential|token)\b', query):
        findings.append(('credential_drop_url', 'medium', 'Credential-related query parameter or value.'))
    for category, tokens in SUSPICIOUS_PATHS.items():
        if any(t in path for t in tokens):
            findings.append((category, 'low', f'URL path matches a {category.replace("_", " ")} pattern.'))
    if len(host.split('.')) >= 5:
        findings.append(('suspicious_subdomain_depth', 'low', 'Hostname has unusually deep subdomain nesting.'))
    return findings

def analyze_page(url, html, headers=None):
    findings = list(analyze_url(url))
    soup = BeautifulSoup(html or '', 'html.parser')
    text = ' '.join(soup.stripped_strings).lower()
    for category, phrases in CATEGORIES.items():
        hits = [phrase for phrase in phrases if phrase in text]
        if hits:
            findings.append((category, 'medium', 'Page text contains indicator(s): ' + ', '.join(hits[:3])))
    forms = []
    for form in soup.find_all('form'):
        action = form.get('action') or ''
        inputs = [x.get('type','text').lower() for x in form.find_all('input')]
        password = 'password' in inputs
        forms.append({'action': action[:1000], 'method': (form.get('method') or 'get').upper(), 'has_password_field': password})
        if password:
            findings.append(('credential_collection_form', 'medium', 'Page contains a password input form.'))
    scripts = []
    for script in soup.find_all('script', src=True):
        scripts.append(script.get('src','')[:1000])
    if scripts:
        findings.append(('javascript_resource', 'info', f'{len(scripts)} external JavaScript resource(s) observed.'))
    source = str(soup).lower()
    if any(x in source for x in ('hacked by ', 'owned by ', 'site defaced')):
        findings.append(('defaced_website', 'high', 'Page source contains common defacement-message indicators.'))
    if any(x in source for x in ('coinhive', 'cryptonight', 'stratum+tcp', 'coinimp')):
        findings.append(('cryptocurrency_miner', 'high', 'Page source contains known browser-mining string indicators.'))
    if any(x in source for x in ('stratum+tcp', '/gate.php', 'command-and-control', 'bot_id=')):
        findings.append(('malware_c2', 'medium', 'Page source or URL contains a possible command-and-control indicator.'))
    if any(x in source for x in ('cardnumber', 'card-number', 'cc-number', 'credit_card')) and any(x in source for x in ('fetch(', 'xmlhttprequest', 'sendbeacon', 'addEventListener')):
        findings.append(('shopping_site_skimmer', 'medium', 'Payment-card field names and script submission behaviour co-occur.'))
    if any(x in source for x in ('eval($_', 'system($_', 'shell_exec(', 'passthru(')):
        findings.append(('web_shell', 'high', 'Source contains server-side command-execution signature strings.'))
    if any(x in source for x in ('download game hack', 'free game currency', 'claim free skins')):
        findings.append(('fake_game_scam', 'medium', 'Page contains game-reward lure phrases.'))
    if any(x in source for x in ('activate your account', 'activation fee', 'pay to activate')):
        findings.append(('activation_scam', 'medium', 'Page contains activation-payment lure phrases.'))
    # Heuristic only: card/payment forms with remote post target merit review.
    for form in forms:
        if form['has_password_field'] and form['action']:
            action_host = urlparse(form['action']).hostname
            page_host = urlparse(url).hostname
            if action_host and page_host and action_host.lower() != page_host.lower():
                findings.append(('credential_drop_url', 'high', 'Password form submits to a different hostname.'))
    return {'findings': findings, 'forms': forms, 'scripts': scripts}


def risk_score(findings):
    weights = {'critical':40,'high':25,'medium':12,'low':4,'info':0}
    return min(100, sum(weights.get(x[1], 0) for x in findings))
