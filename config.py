import os
from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent
INPUT_DIR = BASE_DIR / "input"; OUTPUT_DIR = BASE_DIR / "output"
DATABASE_DIR = BASE_DIR / "database"; DB_PATH = DATABASE_DIR / "aztexfire.db"
INTEL_SCREENSHOT_DIR = OUTPUT_DIR / "intel_screenshots"
UPLOAD_DIR = INPUT_DIR / "uploads"
MAX_WORKERS = max(1, min(16, int(os.getenv("BW_MAX_WORKERS", "6"))))
REQUEST_TIMEOUT = max(3, min(30, int(os.getenv("BW_REQUEST_TIMEOUT", "10"))))
REQUEST_DELAY = max(0.0, float(os.getenv("BW_REQUEST_DELAY", "0.5")))
MAX_CRAWL_DEPTH = max(0, min(4, int(os.getenv("BW_MAX_CRAWL_DEPTH", "1"))))
MAX_PAGES_PER_DOMAIN = max(1, min(100, int(os.getenv("BW_MAX_PAGES_PER_DOMAIN", "20"))))
MAX_RESPONSE_BYTES = max(65536, min(5*1024*1024, int(os.getenv("BW_MAX_RESPONSE_BYTES", str(2*1024*1024)))))
USER_AGENT = "AzteXFire-Threat-Intel/2.0 (+authorized Threat Intel)"
CT_LOOKUP_ENABLED = os.getenv("BW_CT_LOOKUP", "1") == "1"
for d in (INPUT_DIR, OUTPUT_DIR, DATABASE_DIR, UPLOAD_DIR, INTEL_SCREENSHOT_DIR): d.mkdir(parents=True, exist_ok=True)
