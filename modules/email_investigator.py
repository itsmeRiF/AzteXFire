"""Header-only email authenticity triage. Does not trust sender-supplied auth headers."""
from email import policy
from email.parser import BytesParser, BytesHeaderParser
from email.utils import parseaddr, parsedate_to_datetime
from email.header import decode_header, make_header
from datetime import datetime, timezone
from urllib.parse import urlsplit
import re

MAX_HEADER_BYTES = 256 * 1024
AUTH_FIELDS = ('authentication-results', 'received-spf', 'dkim-signature', 'arc-authentication-results')


def _decoded(value):
    try: return str(make_header(decode_header(value or '')))
    except Exception: return value or ''


def _domain(address):
    address = parseaddr(address or '')[1].strip().lower()
    if '@' not in address: return ''
    return address.rsplit('@', 1)[1].strip().rstrip('.')


def _auth_status(text, method):
    # Only parse explicit result tokens. This is evidence reported by the receiving MTA,
    # not a cryptographic re-verification of the message.
    m = re.search(r'(?i)(?:^|[;\s])' + re.escape(method) + r'\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)', text or '')
    return m.group(1).lower() if m else 'not reported'


def _dns_txt(name):
    try:
        import dns.resolver
        answers = dns.resolver.resolve(name, 'TXT', lifetime=3)
        return [''.join(part.decode('utf-8', 'replace') if isinstance(part, bytes) else str(part) for part in r.strings) for r in answers]
    except Exception as exc:
        return []


def parse_email_headers(raw: bytes, filename='pasted-headers'):
    if not raw: raise ValueError('Paste email headers or upload an .eml file.')
    if len(raw) > MAX_HEADER_BYTES: raise ValueError('Email/header input exceeds 256 KB.')
    # Header-only parsing: message body and attachments are deliberately not read or retained.
    msg = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    from_raw = _decoded(str(msg.get('From', '')))
    sender_raw = _decoded(str(msg.get('Sender', '')))
    reply_raw = _decoded(str(msg.get('Reply-To', '')))
    return_raw = _decoded(str(msg.get('Return-Path', '')))
    from_addr = parseaddr(from_raw)[1]
    sender_addr = parseaddr(sender_raw)[1]
    reply_addr = parseaddr(reply_raw)[1]
    return_addr = parseaddr(return_raw)[1]
    from_domain = _domain(from_raw)
    return_domain = _domain(return_raw)
    reply_domain = _domain(reply_raw)
    message_id = str(msg.get('Message-ID', '')).strip()
    mid_match = re.search(r'@([^>\s]+)', message_id)
    message_id_domain = (mid_match.group(1).strip('>.').lower() if mid_match else '')
    auth_results = [str(x) for x in msg.get_all('Authentication-Results', [])]
    received_spf = [str(x) for x in msg.get_all('Received-SPF', [])]
    dkim_sigs = [str(x) for x in msg.get_all('DKIM-Signature', [])]
    arc_results = [str(x) for x in msg.get_all('ARC-Authentication-Results', [])]
    trusted_auth_text = '\n'.join(auth_results + received_spf + arc_results)
    spf = _auth_status('\n'.join(auth_results + arc_results), 'spf')
    if spf == 'not reported':
        for item in received_spf:
            m = re.match(r'\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b', item, re.I)
            if m:
                spf = m.group(1).lower()
                break
    dkim = _auth_status(trusted_auth_text, 'dkim')
    dmarc = _auth_status(trusted_auth_text, 'dmarc')
    # DNS policy presence is contextual only; it does not prove this message passed.
    spf_policy = _dns_txt(from_domain) if from_domain else []
    dmarc_policy = _dns_txt('_dmarc.' + from_domain) if from_domain else []
    dkim_domains = []
    for sig in dkim_sigs:
        d = re.search(r'(?i)(?:^|;)\s*d\s*=\s*([^;\s]+)', sig)
        s = re.search(r'(?i)(?:^|;)\s*s\s*=\s*([^;\s]+)', sig)
        if d: dkim_domains.append(d.group(1).lower().rstrip('.'))
        if d and s:
            # Query selector record only; do not claim signature cryptographic verification.
            _dns_txt(f"{s.group(1).strip()}._domainkey.{d.group(1).strip()}".rstrip('.'))
    received = [_decoded(str(x)) for x in msg.get_all('Received', [])]
    findings = []
    score = 0
    def add(severity, title, detail, points=0):
        nonlocal score
        score += points
        findings.append({'severity': severity, 'title': title, 'detail': detail})
    if not from_addr or not from_domain:
        add('high', 'Missing or malformed From address', 'The RFC 5322 From field could not be parsed.', 35)
    else:
        add('info', 'From identity', f'{from_addr} (domain: {from_domain})')
    if spf in ('fail', 'softfail', 'permerror', 'temperror'):
        add('high' if spf == 'fail' else 'medium', f'SPF {spf.upper()}', 'A receiving-server authentication result reports an SPF problem.', 25 if spf == 'fail' else 12)
    elif spf == 'pass': add('info', 'SPF PASS reported', 'A receiving server reports SPF pass; this does not establish that the visible sender is trustworthy.')
    else: add('medium', 'SPF result not established', 'No usable SPF result was found in Authentication-Results / Received-SPF.', 8)
    if dkim in ('fail', 'permerror', 'temperror'):
        add('high', f'DKIM {dkim.upper()} reported', 'A receiving-server authentication result reports a DKIM validation problem.', 20)
    elif dkim == 'pass': add('info', 'DKIM PASS reported', 'A receiving server reports DKIM pass.')
    else: add('medium', 'DKIM result not established', 'No usable DKIM result was found in receiver authentication headers.', 6)
    if dmarc in ('fail', 'permerror', 'temperror'):
        add('high', f'DMARC {dmarc.upper()} reported', 'A receiving-server result reports a DMARC problem.', 25)
    elif dmarc == 'pass': add('info', 'DMARC PASS reported', 'A receiving server reports DMARC pass; review alignment and trusted authserv-id.')
    else: add('medium', 'DMARC result not established', 'No usable DMARC result was found in receiver authentication headers.', 8)
    if reply_domain and from_domain and reply_domain != from_domain:
        add('high', 'Reply-To domain differs', f'Reply-To uses {reply_domain}, while From uses {from_domain}. Verify whether this is expected.', 18)
    if return_domain and from_domain and return_domain != from_domain:
        add('medium', 'Return-Path domain differs', f'Return-Path uses {return_domain}; this can be legitimate mailing infrastructure, but deserves review.', 7)
    if message_id:
        if not message_id_domain: add('medium', 'Message-ID format unusual', 'Message-ID does not contain a recognizable domain.', 6)
        elif from_domain and message_id_domain != from_domain and not message_id_domain.endswith('.' + from_domain):
            add('low', 'Message-ID domain differs', f'Message-ID domain is {message_id_domain}, not {from_domain}. Shared mail providers can legitimately do this.', 4)
        else: add('info', 'Message-ID present', f'Message-ID domain: {message_id_domain or "not parsed"}')
    else: add('low', 'Message-ID missing', 'The message has no Message-ID header.', 4)
    if sender_addr and from_addr and sender_addr.lower() != from_addr.lower():
        add('medium', 'Sender differs from From', f'Sender is {sender_addr}; visible From is {from_addr}. This can occur with delegated sending.', 6)
    if not received: add('medium', 'No Received chain', 'No Received headers were supplied; routing provenance is limited.', 6)
    add('info', 'Verify the authentication service', 'Authentication-Results can be forged in a supplied message. Confirm the authserv-id belongs to the recipient mail gateway before treating SPF/DKIM/DMARC results as trusted.')
    if from_domain and not any(x.lower().startswith('v=spf1') for x in spf_policy):
        add('low', 'SPF DNS policy not found', 'A live TXT lookup did not find an SPF policy for the From domain. DNS lookup may be blocked or transient.', 3)
    if from_domain and not any(x.lower().startswith('v=dmarc1') for x in dmarc_policy):
        add('low', 'DMARC DNS policy not found', 'A live TXT lookup did not find a DMARC policy at _dmarc.' + from_domain + '.', 3)
    score = min(100, score)
    verdict = 'High Risk' if score >= 55 else ('Suspicious' if score >= 25 else 'No strong header indicators')
    # Do not equate passing authentication with legitimacy.
    if spf == dkim == dmarc == 'pass' and score < 25:
        verdict = 'Receiver-reported authentication passes — verify trust boundary and review content'
    selected = {}
    for key in ('From','Sender','Reply-To','Return-Path','To','Cc','Subject','Date','Message-ID','MIME-Version','User-Agent','X-Mailer'):
        val = msg.get_all(key, [])
        if val: selected[key] = [_decoded(str(v)) for v in val]
    try:
        date_value = str(msg.get('Date', ''))
        if date_value: parsed_date = parsedate_to_datetime(date_value).isoformat()
        else: parsed_date = None
    except Exception: parsed_date = None
    authserv_ids = [x.split(';', 1)[0].strip() for x in auth_results if x.strip()]
    selected.update({'Authentication-Results': auth_results, 'Authentication-Results authserv-id': authserv_ids, 'Received-SPF': received_spf,
                     'DKIM-Signature': dkim_sigs, 'ARC-Authentication-Results': arc_results,
                     'Received': received[:20]})
    return {
        'filename': filename[:255], 'analyzed_at': datetime.now(timezone.utc).isoformat(),
        'from_address': from_addr, 'from_domain': from_domain, 'reply_to': reply_addr,
        'return_path': return_addr, 'message_id': message_id,
        'message_id_domain': message_id_domain, 'spf': spf, 'dkim': dkim, 'dmarc': dmarc,
        'risk_score': score, 'verdict': verdict, 'findings': findings,
        'headers': selected, 'received_count': len(received), 'authserv_results': auth_results, 'authserv_ids': authserv_ids,
        'spf_dns_policy_found': any(x.lower().startswith('v=spf1') for x in spf_policy),
        'dmarc_dns_policy_found': any(x.lower().startswith('v=dmarc1') for x in dmarc_policy),
        'dkim_signature_domains': dkim_domains, 'parsed_date': parsed_date,
        'limitations': 'Header triage only. Authentication-Results is meaningful only when added by a trusted receiving MTA. DNS policy presence is not a message authentication pass. Message body, links, attachments, sender reputation and gateway logs were not analyzed.'
    }
