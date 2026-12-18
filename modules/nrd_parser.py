import re
from urllib.parse import urlsplit

DOMAIN_RE = re.compile(r"(?i)^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

def normalize_domain(value):
    value = value.strip().strip('"\'<>(),;')
    if not value or value.startswith("#"):
        return None
    candidate = value if "://" in value else "//" + value
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        return None
    if not host:
        return None
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    return host if DOMAIN_RE.fullmatch(host) else None

def parse_nrd(path, progress_callback=None):
    """Parse a dump incrementally and report byte/line progress to the caller."""
    found = set()
    total_bytes = path.stat().st_size
    processed_bytes = 0
    lines = 0
    with open(path, "rb") as handle:
        for raw_line in handle:
            lines += 1
            processed_bytes += len(raw_line)
            line = raw_line.decode("utf-8", errors="ignore")
            for token in re.findall(r"(?i)(?:https?://)?[a-z0-9][a-z0-9.-]*\.[a-z]{2,63}", line):
                domain = normalize_domain(token)
                if domain:
                    found.add(domain)
            if progress_callback and (lines == 1 or lines % 10000 == 0):
                progress_callback(lines, processed_bytes, total_bytes, len(found))
    if progress_callback:
        progress_callback(lines, processed_bytes, total_bytes, len(found))
    return sorted(found)

def parse_brands(path):
    brands = []
    with open(path, "r", encoding="utf-8-sig") as handle:
        for line in handle:
            item = line.strip()
            if item and not item.startswith("#"):
                brands.append(item.lower())
    return sorted(set(brands))
