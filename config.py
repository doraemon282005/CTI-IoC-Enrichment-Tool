"""Runtime configuration and API-key management (env / .env / web UI)."""
import contextvars
import os
import threading

from dotenv import load_dotenv, set_key

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")
IS_VERCEL = bool(os.getenv("VERCEL") or os.getenv("VERCEL_ENV"))
if not IS_VERCEL:
    load_dotenv(ENV_PATH)


def _bool(name, default="true"):
    return os.getenv(name, default).strip().lower() not in ("0", "false", "no", "off")


# --- TLS trust -------------------------------------------------------------------------------
# Corporate TLS inspection (Zscaler, Netskope, Palo Alto...) re-signs HTTPS traffic with a company
# root CA that Windows trusts but Python's bundled certifi does not. `truststore` makes Python use
# the operating-system certificate store, which fixes this with no manual certificate export.
TRUST_MODE = "certifi (Python default)"
if os.getenv("REQUESTS_CA_BUNDLE"):
    TRUST_MODE = f"custom CA bundle ({os.getenv('REQUESTS_CA_BUNDLE')})"
elif IS_VERCEL:
    TRUST_MODE = "certifi (Vercel serverless runtime)"
elif _bool("USE_SYSTEM_CERTS"):
    try:
        import truststore
        truststore.inject_into_ssl()
        TRUST_MODE = "Windows/OS certificate store (truststore)"
    except Exception as _e:  # noqa: BLE001
        TRUST_MODE = f"certifi - truststore unavailable ({_e.__class__.__name__}); run: pip install truststore"

VERIFY_SSL = _bool("VERIFY_SSL")
if not VERIFY_SSL:
    TRUST_MODE = "VERIFICATION DISABLED (VERIFY_SSL=false)"
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HOST = os.getenv("HOST", "127.0.0.1")
PORT = int(os.getenv("PORT", "5000"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "15"))
CONNECT_TIMEOUT = float(os.getenv("CONNECT_TIMEOUT", "5"))  # fail fast on unreachable hosts
MAX_IOCS = int(os.getenv("MAX_IOCS", "2000"))
CACHE_TTL = int(os.getenv("CACHE_TTL", "3600"))           # seconds (memory + SQLite cache)
MEM_CACHE_MAX = int(os.getenv("MEM_CACHE_MAX", "20000"))  # LRU entries kept in RAM
RF_API_BASE = os.getenv("RF_API_BASE", "https://api.recordedfuture.com").rstrip("/")
HUNT_OTX_MAX_PULSES = int(os.getenv("HUNT_OTX_MAX_PULSES", "15"))   # OTX pulses read per actor name / alias

# --- Recorded Future Detection Rules (Insikt Group YARA / Sigma / Snort) ------------------------
RF_RULES = _bool("RF_RULES")                                  # fetch rules in Recorded Future mode
RF_RULE_TYPES = [t.strip().lower() for t in os.getenv("RF_RULE_TYPES", "yara,sigma").split(",")
                 if t.strip().lower() in ("yara", "sigma", "snort")] or ["yara", "sigma"]
RF_RULES_RELATED = _bool("RF_RULES_RELATED")                  # also search rules for RF-linked malware
RF_RULES_MAX_MALWARE = int(os.getenv("RF_RULES_MAX_MALWARE", "3"))   # related malware families searched
RF_RULES_LIMIT = int(os.getenv("RF_RULES_LIMIT", "10"))       # rule sets per entity search

# --- Parallelism / resilience ------------------------------------------------------------------
PLATFORM_WORKERS = int(os.getenv("PLATFORM_WORKERS", "64"))  # global pool for all platform calls
IOC_WINDOW = int(os.getenv("IOC_WINDOW", "32"))              # IOCs in flight at once (streams results)
HOST_CONCURRENCY = int(os.getenv("HOST_CONCURRENCY", "16"))  # max parallel calls per platform host
BREAKER_FAILS = int(os.getenv("BREAKER_FAILS", "3"))         # consecutive failures before skipping a host
BREAKER_SECONDS = int(os.getenv("BREAKER_SECONDS", "60"))
MAX_RETRY_WAIT = float(os.getenv("MAX_RETRY_WAIT", "8"))     # max Retry-After honoured on HTTP 429
SERVER_THREADS = int(os.getenv("SERVER_THREADS", "16"))

# Optional per-host requests-per-minute caps, e.g. RATE_LIMITS=www.virustotal.com:4,api.abuseipdb.com:60
RATE_LIMITS = {}
for _part in os.getenv("RATE_LIMITS", "").split(","):
    if ":" in _part:
        _h, _r = _part.rsplit(":", 1)
        try:
            RATE_LIMITS[_h.strip()] = float(_r)
        except ValueError:
            pass
if os.getenv("VT_RPM", "").strip():
    RATE_LIMITS["www.virustotal.com"] = float(os.getenv("VT_RPM"))

_DEFAULT_DB = "/tmp/ioc_history.db" if IS_VERCEL else os.path.join(BASE_DIR, "data", "ioc_history.db")
DB_PATH = os.getenv("DB_PATH", _DEFAULT_DB)
DATABASE_URL = (os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL") or os.getenv("POSTGRES_PRISMA_URL") or "").strip()

# name -> (label, where to get a key)
KEY_NAMES = {
    "VT_API_KEY": ("VirusTotal v3", "https://www.virustotal.com/gui/my-apikey"),
    "RF_API_KEY": ("Recorded Future (Connect API token)", "https://app.recordedfuture.com/"),
    "ABUSEIPDB_API_KEY": ("AbuseIPDB v2", "https://www.abuseipdb.com/account/api"),
    "SHODAN_API_KEY": ("Shodan Full Host API", "https://account.shodan.io/"),
    "GREYNOISE_API_KEY": ("GreyNoise Community", "https://viz.greynoise.io/account/api-key"),
    "ABUSECH_AUTH_KEY": ("abuse.ch - URLhaus, ThreatFox, MalwareBazaar", "https://auth.abuse.ch/"),
    "OTX_API_KEY": ("AlienVault OTX (optional, higher limits)", "https://otx.alienvault.com/api"),
    "URLSCAN_API_KEY": ("URLScan.io (optional, higher limits)", "https://urlscan.io/user/profile/"),
}

_lock = threading.Lock()
_keys = {k: os.getenv(k, "").strip() for k in KEY_NAMES}
_rf_req_key = contextvars.ContextVar("_rf_req_key", default="")


def set_request_rf_key(val):
    return _rf_req_key.set((val or "").strip())


def reset_request_rf_key(token):
    _rf_req_key.reset(token)


def get_key(name):
    if name == "RF_API_KEY":
        req_k = _rf_req_key.get("")
        if req_k:
            return req_k
    return _keys.get(name, "") or os.getenv(name, "").strip()


def set_keys(updates, persist=False, clear=()):
    """Update keys in memory; optionally persist to .env. RF_API_KEY is never persisted."""
    with _lock:
        changes = {k: (v or "").strip() for k, v in (updates or {}).items()
                   if k in KEY_NAMES and (v or "").strip()}
        for k in clear or ():
            if k in KEY_NAMES:
                changes[k] = ""
        for k, v in changes.items():
            if k == "RF_API_KEY":
                continue   # RF_API_KEY is session-only and never stored on the server or .env
            _keys[k] = v
            if persist and not IS_VERCEL:
                try:
                    if not os.path.exists(ENV_PATH):
                        open(ENV_PATH, "a", encoding="utf-8").close()
                    set_key(ENV_PATH, k, v, quote_mode="never")
                except OSError:
                    pass
        return [k for k in changes if k != "RF_API_KEY"]


def _mask(v):
    if not v:
        return ""
    return ("*" * 6 + v[-4:]) if len(v) > 8 else "*" * len(v)


def key_status():
    return [{"name": k, "label": lbl, "url": url, "configured": bool(_keys[k]), "masked": _mask(_keys[k])}
            for k, (lbl, url) in KEY_NAMES.items()]
