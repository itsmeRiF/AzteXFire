import re
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urldefrag
from bs4 import BeautifulSoup
from config import MAX_CRAWL_DEPTH, MAX_PAGES_PER_DOMAIN
from modules.domain_checker import request_checked

SKIP_EXTENSIONS = (".jpg",".jpeg",".png",".gif",".svg",".webp",".pdf",".zip",".gz",
                   ".mp4",".mp3",".css",".js",".ico",".woff",".woff2",".ttf")

def same_site(host, root):
    return host == root or host.endswith("." + root)

def crawl_domain(root, job_id):
    queue = deque([(f"https://{root}/", 0), (f"http://{root}/", 0)])
    seen, output = set(), []
    while queue and len(seen) < MAX_PAGES_PER_DOMAIN:
        url, depth = queue.popleft()
        url, _ = urldefrag(url)
        if url in seen or depth > MAX_CRAWL_DEPTH:
            continue
        parsed = urlparse(url)
        if not same_site((parsed.hostname or "").lower(), root):
            continue
        if parsed.path.lower().endswith(SKIP_EXTENSIONS):
            continue
        seen.add(url)
        try:
            response = request_checked(url, allow_redirects=False)
            # A public redirect target is not automatically in crawl scope.
            final_host = (urlparse(response.url).hostname or "").lower()
            if not same_site(final_host, root):
                response.close()
                continue
            content_type = response.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type and "application/xhtml" not in content_type:
                response.close()
                continue
            soup = BeautifulSoup(response.content, "html.parser")
            title = soup.title.get_text(" ", strip=True)[:500] if soup.title else ""
            output.append({"url":response.url, "depth":depth,
                           "status_code":response.status_code, "title":title})
            response.close()
            if depth < MAX_CRAWL_DEPTH:
                for anchor in soup.find_all("a", href=True):
                    target = urljoin(url, anchor["href"])
                    target, _ = urldefrag(target)
                    p = urlparse(target)
                    if p.scheme in ("http","https") and p.hostname and same_site(p.hostname.lower(), root):
                        queue.append((target, depth + 1))
        except Exception:
            continue
    return output
