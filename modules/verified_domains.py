"""Verified-domain registry. Verification is an analyst allow-list, not a safety guarantee."""
import ipaddress
from urllib.parse import urlsplit


def normalize_host(value):
    raw = (value or '').strip()
    if not raw or len(raw) > 2048:
        raise ValueError('Enter a valid domain or URL.')
    parsed = urlsplit(raw if '://' in raw else 'https://' + raw)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Enter a valid public HTTP/HTTPS domain or URL.')
    host = parsed.hostname.encode('idna').decode('ascii').lower().rstrip('.')
    try:
        ipaddress.ip_address(host)
        raise ValueError('IP addresses cannot be added as verified domains.')
    except ValueError as exc:
        if str(exc).startswith('IP addresses'):
            raise
    if not host or '.' not in host or any(not x or len(x) > 63 for x in host.split('.')):
        raise ValueError('Enter a valid fully-qualified domain name.')
    return host


def verified_match(host, rows):
    """Return matching active, unexpired registry row; no unsafe substring matching."""
    from datetime import date
    host = normalize_host(host)
    for row in rows:
        if row.get('status') != 'active':
            continue
        expiry = row.get('expires_at')
        if expiry:
            try:
                if date.fromisoformat(expiry[:10]) < date.today():
                    continue
            except ValueError:
                continue
        registered = row['domain'].lower().rstrip('.')
        if host == registered or (row.get('include_subdomains') and host.endswith('.' + registered)):
            return row
    return None
