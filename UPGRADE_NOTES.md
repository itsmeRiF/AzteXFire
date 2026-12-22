# AzteXFire upgrade notes

## Included
- Targeted URL discovery replacing recursive domain crawling in the NRD workflow.
- Threat taxonomy catalogue (34 categories) and heuristic page/URL indicators.
- Threat investigation, threat findings and verified-domain dashboard pages.
- Verified-domain registry with expiry, revocation and explicit subdomain coverage.
- Threat findings and verified-domain data included in cumulative/per-scan export bundles.
- Corrected Flask static-file setup so dashboard CSS/logo assets resolve from `dashboard/static` and routes are not overwritten after registration.

## Start
Run `run_dashboard.bat` from the project directory. If the virtual environment is not present:

```cmd
py -m venv .venv
.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m playwright install chromium
run_dashboard.bat
```

## Important
- The included SQLite database is retained. The session secret is intentionally not shipped; the application generates a new one on first start, so existing browser sessions will be invalidated.
- Threat findings are heuristic indicators and require analyst validation.
- The taxonomy catalogue is broader than the currently automated detector coverage. QR decoding, phishkit archive attribution, brand/logo image matching and authoritative C2 confirmation need dedicated specialised data sources/detectors.
- Verified status is an analyst allow-list decision, not a guarantee that a website cannot be compromised.
