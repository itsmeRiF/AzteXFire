"""Defensive, bounded website screenshot capture using Playwright Chromium.

Every browser network request is revalidated against public HTTP(S) destinations.
Screenshots are viewport captures and contain whatever public page content is visible.
"""
from pathlib import Path
from urllib.parse import urlparse
from config import REQUEST_TIMEOUT, USER_AGENT
from modules.domain_checker import public_addresses, safe_url

def capture_website_screenshot(domain: str, destination: Path) -> Path:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError("Playwright is not installed. Run: pip install playwright && python -m playwright install chromium") from exc

    raw = (domain or "").strip()
    if not raw:
        raise ValueError("A URL or domain is required for screenshot capture")
    target = raw if "://" in raw else "https://" + raw
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Only public HTTP/HTTPS URLs are supported")
    host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if not public_addresses(host):
        raise ValueError("Domain has no public IP address")

    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    last_error = None
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--disable-dev-shm-usage", "--no-sandbox"])
        try:
            context = browser.new_context(
                viewport={"width": 1440, "height": 1000},
                device_scale_factor=1,
                user_agent=USER_AGENT,
                java_script_enabled=True,
                accept_downloads=False,
                service_workers="block",
            )
            page = context.new_page()
            request_count = {"n": 0}
            def guard(route):
                request = route.request
                request_count["n"] += 1
                if request_count["n"] > 150:
                    return route.abort()
                target = request.url
                if target.startswith(("data:", "about:")):
                    return route.continue_()
                try:
                    safe_url(target)
                    return route.continue_()
                except Exception:
                    return route.abort()
            page.route("**/*", guard)
            candidates = [target] if "://" in raw else [f"https://{host}{parsed.path or '/'}", f"http://{host}{parsed.path or '/'}"]
            for candidate in candidates:
                try:
                    safe_url(candidate)
                    page.goto(candidate, wait_until="domcontentloaded", timeout=max(5000, REQUEST_TIMEOUT * 1000))
                    try:
                        page.wait_for_load_state("networkidle", timeout=3500)
                    except Exception:
                        pass
                    page.screenshot(path=str(destination), type="png", full_page=False, animations="disabled", timeout=15000)
                    return destination
                except Exception as exc:
                    last_error = str(exc)
            raise RuntimeError(last_error or "Could not load website for screenshot")
        finally:
            browser.close()
