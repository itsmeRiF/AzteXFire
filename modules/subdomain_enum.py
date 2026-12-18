import json, socket
from datetime import datetime, timezone
import requests
from modules.domain_checker import public_addresses
from config import REQUEST_TIMEOUT, USER_AGENT, CT_LOOKUP_ENABLED

def discover_subdomains(root):
    found = set()
    if CT_LOOKUP_ENABLED:
        try:
            response = requests.get("https://crt.sh/", params={"q":f"%.{root}", "output":"json"},
                                    timeout=REQUEST_TIMEOUT,
                                    headers={"User-Agent":USER_AGENT})
            if response.ok:
                for row in response.json():
                    for name in row.get("name_value", "").splitlines():
                        name = name.strip().lower().lstrip("*.")
                        if name == root or name.endswith("." + root):
                            found.add(name)
        except (requests.RequestException, ValueError, json.JSONDecodeError):
            pass
    found.discard(root)
    results = []
    for sub in sorted(found):
        try:
            addresses = public_addresses(sub)
            status = "resolved" if addresses else "unresolved"
        except Exception:
            addresses, status = [], "blocked_or_error"
        results.append({"subdomain":sub, "source":"crt.sh", "dns_status":status,
                        "addresses":",".join(addresses)})
    return results
