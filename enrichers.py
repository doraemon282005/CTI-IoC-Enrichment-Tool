"""Threat-intel platform connectors + high-throughput enrichment pipeline.

Every connector returns a dict:
  {key, platform, status: ok|no_data|skipped|error, verdict: malicious|suspicious|clean|info|unknown,
   score: 0-100, summary, data, link}
Lookups are read-only searches; nothing is ever submitted for scanning.

Two enrichment modes, never mixed:
  * "osint" - free / open-source platforms only (Recorded Future is NOT called)
  * "rf"    - Recorded Future only (risk, evidence, related entities + Insikt YARA / Sigma rules)

Performance design
  * ONE global worker pool for every platform call (no per-IOC pools, no nested blocking).
  * Event-driven per-IOC pipeline: independent lookups start immediately; follow-up lookups (resolved IP
    context, RF detection rules) are chained from callbacks instead of blocking.
  * Sliding window of IOCs in flight -> bounded memory and results stream to the UI.
  * Two-level cache: in-RAM LRU in front of a persistent SQLite cache (survives restarts).
  * Single-flight de-duplication: identical lookups running concurrently share one HTTP request.
  * Per-host concurrency caps + circuit breaker: a host that is down / blocked / rate-limiting is
    skipped quickly instead of burning a timeout per IOC.
"""
import base64
import contextvars
import ipaddress
import json
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import requests

import config
import db

_session = requests.Session()
_session.headers.update({"User-Agent": "SOC-CTI-IOC-Hub/2.1", "Accept": "application/json"})
_adapter = requests.adapters.HTTPAdapter(pool_connections=64, pool_maxsize=max(64, config.PLATFORM_WORKERS),
                                         max_retries=0)
_session.mount("https://", _adapter)
_session.mount("http://", _adapter)

POOL = ThreadPoolExecutor(max_workers=config.PLATFORM_WORKERS, thread_name_prefix="ti")
_DNS_POOL = ThreadPoolExecutor(max_workers=48, thread_name_prefix="doh")   # sub-queries; separate => no deadlock

SEVERITY = {"malicious": 4, "suspicious": 3, "clean": 2, "info": 1, "unknown": 0}
BAD_TAGS = {"compromised", "malware", "c2", "botnet"}

SOURCES = [
    {"name": "Shodan InternetDB", "ioc_types": "IP", "key": None},
    {"name": "AlienVault OTX", "ioc_types": "IP / Domain / URL / Hash", "key": "OTX_API_KEY (optional)"},
    {"name": "URLScan.io (search)", "ioc_types": "IP / Domain / URL", "key": "URLSCAN_API_KEY (optional)"},
    {"name": "RDAP / WHOIS", "ioc_types": "IP / Domain", "key": None},
    {"name": "DNS-over-HTTPS", "ioc_types": "IP (PTR) / Domain", "key": None},
    {"name": "IP Geo & ASN (ipwho.is)", "ioc_types": "IP", "key": None},
    {"name": "crt.sh", "ioc_types": "Domain", "key": None},
    {"name": "CIRCL hashlookup (known files / NSRL)", "ioc_types": "Hash (MD5/SHA1/SHA256)", "key": None},
    {"name": "GreyNoise Community", "ioc_types": "IPv4", "key": "GREYNOISE_API_KEY (optional)"},
    {"name": "VirusTotal v3", "ioc_types": "IP / Domain / URL / Hash", "key": "VT_API_KEY"},
    {"name": "AbuseIPDB v2", "ioc_types": "IP", "key": "ABUSEIPDB_API_KEY"},
    {"name": "Shodan Host API", "ioc_types": "IP", "key": "SHODAN_API_KEY"},
    {"name": "MalwareBazaar", "ioc_types": "Hash (MD5/SHA1/SHA256/TLSH)", "key": "ABUSECH_AUTH_KEY"},
    {"name": "URLhaus", "ioc_types": "IP / Domain / URL / Hash", "key": "ABUSECH_AUTH_KEY"},
    {"name": "ThreatFox", "ioc_types": "IP / Domain / URL / Hash", "key": "ABUSECH_AUTH_KEY"},
    {"name": "Recorded Future (Connect API)", "ioc_types": "IP / Domain / URL / Hash", "key": "RF_API_KEY"},
    {"name": "Recorded Future Detection Rules (Insikt YARA / Sigma)", "ioc_types": "IP / Domain / URL / Hash",
     "key": "RF_API_KEY (Detection Rule API entitlement)"},
]

# Enrichment modes: "osint" = free / open-source platforms only, "rf" = Recorded Future only.
MODES = {"osint": "Open Source", "rf": "Recorded Future"}
for _s in SOURCES:
    _s["mode"] = "rf" if _s["name"].startswith("Recorded Future") else "osint"


class NoData(Exception):
    pass


class CircuitOpen(Exception):
    pass


# --------------------------------------------------------------------------- per-host control
_ctl_lock = threading.Lock()
_sems, _breakers, _last_call = {}, {}, {}


def _sem(host):
    with _ctl_lock:
        s = _sems.get(host)
        if s is None:
            s = _sems[host] = threading.BoundedSemaphore(config.HOST_CONCURRENCY)
        return s


def _breaker_check(host):
    with _ctl_lock:
        b = _breakers.get(host)
        if b and b.get("open_until", 0) > time.time():
            raise CircuitOpen(f"{host} temporarily skipped after repeated failures (circuit breaker)")


def _breaker_fail(host, hard=False):
    with _ctl_lock:
        b = _breakers.setdefault(host, {"fails": 0})
        b["fails"] = b.get("fails", 0) + (config.BREAKER_FAILS if hard else 1)
        if b["fails"] >= config.BREAKER_FAILS:
            b["open_until"] = time.time() + config.BREAKER_SECONDS
            b["fails"] = 0


def _breaker_ok(host):
    with _ctl_lock:
        _breakers.pop(host, None)


def _throttle(host):
    rpm = config.RATE_LIMITS.get(host)
    if not rpm:
        return
    gap = 60.0 / rpm
    with _ctl_lock:
        now = time.time()
        slot = max(now, _last_call.get(host, 0) + gap)
        _last_call[host] = slot
    if slot > now:
        time.sleep(slot - now)


def reset_breakers():
    with _ctl_lock:
        _breakers.clear()


def _req(method, url, **kw):
    host = urlparse(url).netloc
    _breaker_check(host)
    kw.setdefault("timeout", (config.CONNECT_TIMEOUT, config.HTTP_TIMEOUT))
    kw.setdefault("verify", config.VERIFY_SSL)
    for attempt in (0, 1):
        with _sem(host):
            _throttle(host)
            try:
                r = _session.request(method, url, **kw)
            except requests.exceptions.SSLError:
                _breaker_fail(host, hard=True)      # deterministic - don't hammer it
                raise
            except requests.exceptions.Timeout:
                _breaker_fail(host)
                raise
            except requests.exceptions.ConnectionError:
                _breaker_fail(host)
                if attempt == 0:
                    continue                        # one fast retry for dropped keep-alive sockets
                raise
        if r.status_code == 429:
            if attempt == 0:
                try:
                    wait = float(r.headers.get("Retry-After") or 2)
                except ValueError:
                    wait = 2.0
                if wait <= config.MAX_RETRY_WAIT:
                    time.sleep(wait)
                    continue
            _breaker_fail(host, hard=True)
        elif r.status_code >= 500:
            _breaker_fail(host)
        else:
            _breaker_ok(host)
        return r
    return r  # pragma: no cover


def _json(r):
    if r.status_code == 404:
        raise NoData("No record found")
    if r.status_code == 429:
        raise RuntimeError("Rate limited (HTTP 429) - retry later or add an API key")
    if r.status_code in (401, 403):
        raise RuntimeError(f"Access denied (HTTP {r.status_code}) - check API key / plan")
    if r.status_code >= 400:
        raise RuntimeError(f"HTTP {r.status_code}: {r.text[:150]}")
    try:
        return r.json()
    except ValueError:
        raise RuntimeError("Invalid (non-JSON) response - possibly blocked by proxy")


def _compact(d):
    """Drop empty values - smaller payloads, cleaner reports."""
    if isinstance(d, dict):
        return {k: _compact(v) for k, v in d.items() if v not in (None, "", [], {}, "None - None")}
    if isinstance(d, list):
        return [_compact(v) for v in d]
    return d


def _ok(verdict="info", summary="", data=None, score=0, link=None, status="ok"):
    return {"status": status, "verdict": verdict, "summary": summary, "data": _compact(data or {}),
            "score": score, "link": link}


def _skip(reason):
    return _ok("unknown", reason, status="skipped")


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _ts(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d") if epoch else None


def non_routable(ip):
    o = ipaddress.ip_address(ip)
    if o.is_global:
        return None
    for attr, label in (("is_loopback", "Loopback"), ("is_private", "Private (RFC1918/ULA)"),
                        ("is_link_local", "Link-local"), ("is_multicast", "Multicast"),
                        ("is_unspecified", "Unspecified"), ("is_reserved", "Reserved")):
        if getattr(o, attr):
            return label
    return "Non-global"


# --------------------------------------------------------------------------- cache + single-flight
_mem = OrderedDict()
_mem_lock = threading.Lock()
_inflight = {}


def _ck(fn, args):
    return fn.__name__ + "|" + json.dumps(args, separators=(",", ":"))


def _mem_put(ck, ts, val):
    with _mem_lock:
        _mem[ck] = (ts, val)
        _mem.move_to_end(ck)
        while len(_mem) > config.MEM_CACHE_MAX:
            _mem.popitem(last=False)


def _cache_get(ck):
    with _mem_lock:
        hit = _mem.get(ck)
        if hit:
            if time.time() - hit[0] < config.CACHE_TTL:
                _mem.move_to_end(ck)
                return hit[1]
            del _mem[ck]
    try:
        row = db.cache_get(ck, config.CACHE_TTL)
    except Exception:  # noqa: BLE001
        row = None
    if row:
        _mem_put(ck, row[0], row[1])
        return row[1]
    return None


def _cache_put(ck, val):
    ts = time.time()
    _mem_put(ck, ts, val)
    try:
        db.cache_set(ck, ts, val)
    except Exception:  # noqa: BLE001
        pass


def clear_cache():
    with _mem_lock:
        _mem.clear()
    db.cache_clear()
    reset_breakers()


def _call(fn, args):
    t0 = time.time()
    try:
        out = fn(*args)
    except NoData as e:
        out = _ok("info", str(e) or "No record found", status="no_data")
    except CircuitOpen as e:
        out = _ok("unknown", str(e), status="error")
    except requests.exceptions.SSLError as e:
        reason = re.search(r"(certificate verify failed[^'\")]*|CERTIFICATE_VERIFY_FAILED[^'\")]*|"
                           r"self[- ]signed[^'\")]*|unable to get local issuer[^'\")]*)", str(e), re.I)
        out = _ok("unknown", f"SSL error ({reason.group(1).strip() if reason else str(e)[:120]}). Corporate TLS "
                             f"inspection likely - see README 'Corporate network'. Trust mode: {config.TRUST_MODE}",
                  status="error")
    except requests.exceptions.Timeout:
        out = _ok("unknown", "Request timed out", status="error")
    except requests.exceptions.RequestException as e:
        out = _ok("unknown", f"Connection error ({e.__class__.__name__})", status="error")
    except Exception as e:  # noqa: BLE001
        out = _ok("unknown", str(e)[:220], status="error")
    out["elapsed_ms"] = int((time.time() - t0) * 1000)
    return out


def _run(fn, key, platform, args, fresh=False):
    ck = _ck(fn, args)
    if not fresh:
        hit = _cache_get(ck)
        if hit is not None:
            return {**hit, "key": key, "platform": platform, "cached": True}
    with _mem_lock:
        ev = _inflight.get(ck)
        leader = ev is None
        if leader:
            ev = _inflight[ck] = threading.Event()
            ev.result = None
    if not leader:                                    # identical lookup already running - share it
        ev.wait(config.CONNECT_TIMEOUT + config.HTTP_TIMEOUT * 3 + 30)
        if ev.result is not None:
            return {**ev.result, "key": key, "platform": platform}
    try:
        out = _call(fn, args)
        if out["status"] in ("ok", "no_data"):
            _cache_put(ck, out)
        ev.result = out
        return {**out, "key": key, "platform": platform}
    finally:
        if leader:
            with _mem_lock:
                _inflight.pop(ck, None)
            ev.set()


# --------------------------------------------------------------------------- zero-key sources
def internetdb(ip):
    r = _req("GET", f"https://internetdb.shodan.io/{ip}")
    if r.status_code == 404:
        raise NoData("No open ports / data in Shodan InternetDB")
    d = _json(r)
    tags = d.get("tags") or []
    vulns = d.get("vulns") or []
    data = {"ports": d.get("ports") or [], "hostnames": d.get("hostnames") or [], "tags": tags, "vulns": vulns,
            "cpes": (d.get("cpes") or [])[:10]}
    verdict = "suspicious" if BAD_TAGS & {t.lower() for t in tags} else "info"
    summary = f"Ports: {', '.join(map(str, data['ports'][:15])) or 'none'}"
    if tags:
        summary += f"; tags: {', '.join(tags)}"
    if vulns:
        summary += f"; {len(vulns)} CVE(s)"
    return _ok(verdict, summary, data, 40 if verdict == "suspicious" else 0, f"https://www.shodan.io/host/{ip}")


def otx(value, kind):
    sec = {"ip": "IPv6" if ":" in value else "IPv4", "domain": "domain", "url": "url", "hash": "file"}[kind]
    path_val = quote(value, safe="") if kind == "url" else value
    hdr = {"X-OTX-API-KEY": config.get_key("OTX_API_KEY")} if config.get_key("OTX_API_KEY") else {}
    d = _json(_req("GET", f"https://otx.alienvault.com/api/v1/indicators/{sec}/{path_val}/general", headers=hdr))
    pi = d.get("pulse_info") or {}
    pulses = pi.get("pulses") or []
    count = pi.get("count") or 0
    rel = pi.get("related") or {}
    malware = sorted({m.get("display_name") if isinstance(m, dict) else str(m)
                      for src in rel.values() for m in (src.get("malware_families") or [])} - {None})
    adversary = sorted({a for src in rel.values() for a in (src.get("adversary") or [])})
    tags = []
    for p in pulses[:20]:
        tags += [t for t in p.get("tags") or [] if t not in tags]
    allow = bool((d.get("validation") or []))
    data = {"pulse_count": count, "pulses": [p.get("name") for p in pulses[:10]], "malware_families": malware[:10],
            "adversary": adversary[:10], "tags": tags[:20], "reputation": d.get("reputation")}
    if allow and count == 0:
        return _ok("clean", "On OTX allow-list / validated benign", data, 0,
                   f"https://otx.alienvault.com/indicator/{sec.lower()}/{path_val}")
    verdict = "suspicious" if (count >= 3 or malware or adversary) else "info"
    summary = f"{count} pulse(s)"
    if malware:
        summary += f"; malware: {', '.join(malware[:3])}"
    if adversary:
        summary += f"; adversary: {', '.join(adversary[:3])}"
    return _ok(verdict, summary, data, min(60, count * 10) if verdict == "suspicious" else 0,
               f"https://otx.alienvault.com/indicator/{sec.lower()}/{path_val}")


def urlscan(value, kind):
    q = {"ip": f"ip:{value}", "domain": f"domain:{value}", "url": f'page.url:"{value}"'}[kind]
    hdr = {"API-Key": config.get_key("URLSCAN_API_KEY")} if config.get_key("URLSCAN_API_KEY") else {}
    d = _json(_req("GET", "https://urlscan.io/api/v1/search/", params={"q": q, "size": 20}, headers=hdr))
    res = d.get("results") or []
    total = d.get("total") or len(res)
    if not res:
        raise NoData("No URLScan.io scans")
    mal = [r for r in res if (r.get("verdicts") or {}).get("overall", {}).get("malicious")]
    data = {"total": total, "malicious_scans": len(mal),
            "recent": [{"date": (r.get("task") or {}).get("time", "")[:10], "url": (r.get("page") or {}).get("url"),
                        "result": r.get("result")} for r in res[:8]]}
    verdict = "suspicious" if mal else "info"
    return _ok(verdict, f"{total} scan(s)" + (f"; {len(mal)} flagged malicious" if mal else ""), data,
               50 if mal else 0, f"https://urlscan.io/search/#{quote(q)}")


def _vcard(ent):
    for item in (ent.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "fn":
            return item[3]
        if item and item[0] == "org":
            return item[3] if isinstance(item[3], str) else " ".join(item[3])
    return None


def _entities(ents, acc):
    for e in ents or []:
        for role in e.get("roles") or []:
            acc.setdefault(role, _vcard(e))
        _entities(e.get("entities"), acc)
    return acc


def _events(d):
    return {e.get("eventAction"): (e.get("eventDate") or "")[:10] for e in d.get("events") or []}


def _rdap(path):
    return _json(_req("GET", f"https://rdap.org/{path}", headers={"Accept": "application/rdap+json"}))


def rdap_domain(host):
    parts = host.split(".")
    d, last = None, None
    for i in range(len(parts) - 1):                     # walk up to the registrable domain
        try:
            d = _rdap("domain/" + ".".join(parts[i:]))
            break
        except NoData as e:
            last = e
            continue
    if d is None:
        raise last or NoData("No RDAP record")
    ev = _events(d)
    ents = _entities(d.get("entities"), {})
    created = ev.get("registration")
    age = None
    if created:
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(created).replace(tzinfo=timezone.utc)).days
        except ValueError:
            age = None
    data = {"domain": d.get("ldhName"), "registrar": ents.get("registrar"), "registrant": ents.get("registrant"),
            "created": created, "updated": ev.get("last changed"), "expires": ev.get("expiration"),
            "domain_age_days": age, "status": d.get("status") or [],
            "nameservers": [n.get("ldhName") for n in d.get("nameservers") or []][:6]}
    verdict = "suspicious" if age is not None and age < 30 else "info"
    summary = f"Registrar {data['registrar'] or 'n/a'}; created {created or 'n/a'}"
    if age is not None:
        summary += f" ({age} days old)"
    return _ok(verdict, summary, data, 30 if verdict == "suspicious" else 0,
               f"https://client.rdap.org/?type=domain&object={data['domain'] or host}")


def rdap_ip(ip):
    d = _rdap(f"ip/{ip}")
    ev = _events(d)
    ents = _entities(d.get("entities"), {})
    data = {"network_name": d.get("name"), "handle": d.get("handle"), "country": d.get("country"),
            "range": f"{d.get('startAddress')} - {d.get('endAddress')}", "organization": ents.get("registrant"),
            "abuse_contact": ents.get("abuse"), "registered": ev.get("registration"), "updated": ev.get("last changed")}
    return _ok("info", f"{data['network_name'] or ''} {data['organization'] or ''} ({data['country'] or '?'})".strip(),
               data, 0, f"https://client.rdap.org/?type=ip&object={ip}")


def _doh(name, rtype):
    for url in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            r = _req("GET", url, params={"name": name, "type": rtype}, headers={"Accept": "application/dns-json"})
            d = _json(r)
            return [a.get("data", "").rstrip(".") for a in d.get("Answer") or []]
        except Exception:  # noqa: BLE001
            continue
    return []


def dns_domain(host):
    futs = {t: _DNS_POOL.submit(_doh, host, t) for t in ("A", "AAAA", "CNAME", "MX", "NS", "TXT")}
    rec = {t: f.result() for t, f in futs.items()}
    ips = [x for x in rec["A"] + rec["AAAA"] if _is_ip(x)]
    if not any(rec.values()):
        raise NoData("Does not resolve (NXDOMAIN / no records)")
    data = {"resolved_ips": ips, "cname": rec["CNAME"], "mx": rec["MX"][:5], "ns": rec["NS"][:5],
            "txt": [t[:120] for t in rec["TXT"][:5]]}
    return _ok("info", f"Resolves to {', '.join(ips[:4]) or 'no A/AAAA'}" +
               (f" via {rec['CNAME'][0]}" if rec["CNAME"] else ""), data, 0)


def dns_ptr(ip):
    o = ipaddress.ip_address(ip)
    names = _doh(o.reverse_pointer, "PTR")
    if not names:
        raise NoData("No PTR record")
    return _ok("info", f"PTR: {', '.join(names[:3])}", {"ptr": names}, 0)


def ipgeo(ip):
    d = _json(_req("GET", f"https://ipwho.is/{ip}"))
    if not d.get("success", True):
        raise NoData(d.get("message") or "No geo data")
    c = d.get("connection") or {}
    data = {"country": d.get("country"), "country_code": d.get("country_code"), "region": d.get("region"),
            "city": d.get("city"), "asn": c.get("asn"), "org": c.get("org"), "isp": c.get("isp"),
            "domain": c.get("domain"), "type": d.get("type")}
    return _ok("info", f"{data['country'] or '?'} / AS{data['asn'] or '?'} {data['org'] or data['isp'] or ''}".strip(),
               data, 0)


def crtsh(domain):
    r = _req("GET", "https://crt.sh/", params={"q": domain, "output": "json"}, timeout=(config.CONNECT_TIMEOUT, 25))
    if r.status_code == 404 or not r.text.strip():
        raise NoData("No certificates")
    rows = _json(r)
    if not rows:
        raise NoData("No certificates in CT logs")
    names = set()
    for x in rows:
        names.update(n.strip().lower() for n in (x.get("name_value") or "").split("\n") if n.strip())
    first = min((x.get("not_before") or "9999") for x in rows)[:10]
    issuers = sorted({(x.get("issuer_name") or "").split("O=")[-1].split(",")[0] for x in rows[:50]} - {""})
    data = {"certificates": len(rows), "first_cert": first, "subdomains": sorted(names)[:30], "issuers": issuers[:5]}
    return _ok("info", f"{len(rows)} cert(s), first {first}, {len(names)} name(s)", data, 0,
               f"https://crt.sh/?q={quote(domain)}")


def greynoise(ip):
    if ":" in ip:
        return _skip("GreyNoise Community supports IPv4 only")
    hdr = {"key": config.get_key("GREYNOISE_API_KEY")} if config.get_key("GREYNOISE_API_KEY") else {}
    r = _req("GET", f"https://api.greynoise.io/v3/community/{ip}", headers=hdr)
    if r.status_code == 404:
        raise NoData("Not observed scanning the internet")
    d = _json(r)
    cls = d.get("classification")
    data = {"classification": cls, "noise": d.get("noise"), "riot": d.get("riot"), "name": d.get("name"),
            "last_seen": d.get("last_seen")}
    link = d.get("link") or f"https://viz.greynoise.io/ip/{ip}"
    if d.get("riot") or cls == "benign":
        return _ok("clean", f"Benign / RIOT: {d.get('name') or 'known service'}", data, 0, link)
    if cls == "malicious":
        return _ok("malicious", f"Malicious internet scanner ({d.get('name') or 'unknown'})", data, 80, link)
    if d.get("noise"):
        return _ok("suspicious", f"Internet background noise ({cls or 'unknown'})", data, 30, link)
    return _ok("info", d.get("message") or "No classification", data, 0, link)


# --------------------------------------------------------------------------- API-key sources
def recordedfuture(value, kind):
    """Recorded Future Connect API v2 - risk score (0-99), criticality, triggered risk rules, related entities."""
    key = config.get_key("RF_API_KEY")
    if not key:
        return _skip("No API key (RF_API_KEY)")
    ent = {"ip": "ip", "domain": "domain", "url": "url", "hash": "hash"}[kind]
    path_val = quote(value, safe="") if kind == "url" else value
    r = _req("GET", f"{config.RF_API_BASE}/v2/{ent}/{path_val}",
             params={"fields": "entity,risk,intelCard,timestamps,location,sightings,metrics,relatedEntities"},
             headers={"X-RFToken": key, "Accept": "application/json"})
    if r.status_code == 404:
        raise NoData("Not found in Recorded Future")
    d = _json(r).get("data") or {}
    related = {}
    for grp in d.get("relatedEntities") or []:
        lst = related.setdefault(grp.get("type") or "", [])
        for e in sorted(grp.get("entities") or [], key=lambda x: -(x.get("count") or 0)):
            ent_ = e.get("entity") or {}
            if ent_.get("id"):
                lst.append({"id": ent_["id"], "name": ent_.get("name"), "refs": e.get("count")})
    related_mw = related.get("RelatedMalware", [])

    def names(group, n=8):
        return [x["name"] for x in related.get(group, [])[:n] if x.get("name")]

    risk = d.get("risk") or {}
    score = risk.get("score") or 0
    crit = risk.get("criticality") or 0
    label = risk.get("criticalityLabel") or "None"
    rules = sorted(risk.get("evidenceDetails") or [], key=lambda e: -(e.get("criticality") or 0))
    # RF bands: 0 none | 1-24 Unusual | 25-64 Suspicious | 65-89 Malicious | 90-99 Very Malicious
    if score >= 65 or crit >= 3:
        verdict = "malicious"
    elif score >= 25 or crit == 2:
        verdict = "suspicious"
    elif score == 0 and crit == 0:
        verdict = "clean"
    else:
        verdict = "info"
    ts = d.get("timestamps") or {}
    loc = d.get("location") or {}
    data = {"risk_score": score, "criticality": label, "risk_rules": risk.get("riskString"),
            "summary": risk.get("riskSummary"),
            "first_seen": (ts.get("firstSeen") or "")[:10], "last_seen": (ts.get("lastSeen") or "")[:10],
            "asn": loc.get("asn"), "organization": loc.get("organization"),
            "country": (loc.get("location") or {}).get("country"),
            "evidence": [{"rule": e.get("rule"), "criticality": e.get("criticalityLabel"),
                          "evidence": (e.get("evidenceString") or "")[:300],
                          "date": (e.get("timestamp") or "")[:10]} for e in rules[:15]],
            "entity_id": (d.get("entity") or {}).get("id"),
            "related_malware": related_mw[:10],
            "threat_actors": names("RelatedThreatActor"),
            "malware_categories": names("RelatedMalwareCategory"),
            "attack_vectors": names("RelatedAttackVector"),
            "vulnerabilities": names("RelatedCyberVulnerability"),
            "mitre_techniques": names("RelatedMitreAttackIdentifier", 12) or names("MitreAttackIdentifier", 12),
            "intel_card": d.get("intelCard")}
    summary = f"Risk {score}/99 ({label})"
    if risk.get("riskString"):
        summary += f"; {risk['riskString']} rules triggered"
    if rules:
        summary += "; top: " + ", ".join(e.get("rule") or "" for e in rules[:3])
    link = d.get("intelCard") or f"https://app.recordedfuture.com/live/sc/entity/{quote(value, safe='')}"
    return _ok(verdict, summary, data, min(100, score), link)


# Recorded Future entity-ID prefixes for IOC entities (used by the Detection Rule API filter)
RF_ENTITY_PREFIX = {"ip": "ip:", "domain": "idn:", "url": "url:", "hash": "hash:"}
RF_NOTE_URL = "https://app.recordedfuture.com/portal/analyst-note/{}"
RF_RULES_PLATFORM = "Recorded Future - Detection Rules (YARA/Sigma)"


def _rf_rule_search(key, entity_id):
    """POST /detection-rule/search filtered to one RF entity ID (the entities filter is a logical AND)."""
    body = {"filter": {"types": config.RF_RULE_TYPES, "entities": [entity_id]}, "limit": config.RF_RULES_LIMIT}
    r = _req("POST", f"{config.RF_API_BASE}/detection-rule/search", json=body,
             headers={"X-RFToken": key, "Accept": "application/json", "Content-Type": "application/json"})
    if r.status_code in (400, 404, 422):          # entity ID unknown to the rule index -> simply no rules
        return []
    if r.status_code in (401, 403):
        raise RuntimeError(f"Detection Rule API access denied (HTTP {r.status_code}) - the RF token may not be "
                           f"entitled to the Detection Rule API")
    return _json(r).get("result") or []


def rf_detection_rules(ioc_eid, malware):
    """Insikt Group YARA / Sigma rules linked to the IOC itself and (optionally) to its RF-related malware.

    malware: [[rf_entity_id, name], ...]
    """
    key = config.get_key("RF_API_KEY")
    if not key:
        return _skip("No API key (RF_API_KEY)")
    targets = [(ioc_eid, "IOC (direct)")] + [(m[0], f"Related malware: {m[1]}") for m in malware or []]
    rules, index, warnings = [], {}, []
    for eid, basis in targets:
        try:
            docs = _rf_rule_search(key, eid)
        except Exception as e:  # noqa: BLE001
            if eid == ioc_eid:
                raise                               # surface auth / connectivity problems on the main lookup
            warnings.append(f"{basis}: {str(e)[:120]}")
            continue
        for doc in docs:
            doc_id = doc.get("id") or ""
            for n, rule in enumerate(doc.get("rules") or []):
                uid = (doc_id, rule.get("file_name") or rule.get("name") or n)
                if uid in index:                    # same rule reached through another entity
                    if basis not in rules[index[uid]]["matched_on"]:
                        rules[index[uid]]["matched_on"] += f"; {basis}"
                    continue
                index[uid] = len(rules)
                rules.append({
                    "type": (doc.get("type") or "").lower(),
                    "title": doc.get("title"),
                    "rule_name": rule.get("name"),
                    "file_name": rule.get("file_name"),
                    "matched_on": basis,
                    "doc_id": doc_id,
                    "created": (doc.get("created") or "")[:10],
                    "updated": (doc.get("updated") or "")[:10],
                    "description": (rule.get("description") or doc.get("description") or "")[:1500],
                    "entities": [x.get("display_name") or x.get("name") for x in rule.get("entities") or []
                                 if x.get("name")][:15],
                    "link": RF_NOTE_URL.format(doc_id) if doc_id else None,
                    "content": str(rule.get("content") or "")[:60000],
                })
    try:                                            # Sigma -> IBM QRadar AQL, ready to paste
        import aql
        for ru in rules:
            aql.annotate_rule(ru)
    except Exception:  # noqa: BLE001
        pass
    if not rules:
        raise NoData("No YARA/Sigma detection rules linked to this IOC" +
                     (" or its related malware" if malware else ""))
    counts = {t: sum(1 for x in rules if x["type"] == t) for t in ("yara", "sigma", "snort")}
    direct = sum(1 for x in rules if "IOC (direct)" in x["matched_on"])
    summary = ", ".join(f"{n} {t.upper() if t != 'sigma' else 'Sigma'}" for t, n in counts.items() if n)
    summary += f" rule(s) - {direct} linked directly to the IOC" if direct else " rule(s) via related malware"
    data = {"rule_count": len(rules), **{f"{t}_count": n for t, n in counts.items() if n},
            "searched_entities": [b for _, b in targets], "warnings": warnings, "rules": rules}
    return _ok("info", summary, data, 0, rules[0]["link"])


def virustotal(value, kind):
    key = config.get_key("VT_API_KEY")
    if not key:
        return _skip("No API key (VT_API_KEY)")
    if kind == "ip":
        path, gui = f"ip_addresses/{value}", f"ip-address/{value}"
    elif kind == "domain":
        path, gui = f"domains/{value}", f"domain/{value}"
    elif kind == "url":
        uid = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path, gui = f"urls/{uid}", f"url/{uid}"
    else:
        path, gui = f"files/{value}", f"file/{value}"
    r = _req("GET", f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    if r.status_code == 404:
        raise NoData("Not found in VirusTotal")
    a = (_json(r).get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
    total = sum(v for v in st.values() if isinstance(v, int))
    ptc = a.get("popular_threat_classification") or {}
    data = {"detections": f"{mal}/{total}", "malicious": mal, "suspicious": sus, "reputation": a.get("reputation"),
            "tags": (a.get("tags") or [])[:15], "threat_label": ptc.get("suggested_threat_label"),
            "country": a.get("country"), "asn": a.get("asn"), "as_owner": a.get("as_owner"),
            "categories": sorted(set((a.get("categories") or {}).values()))[:6],
            "meaningful_name": a.get("meaningful_name"), "type_description": a.get("type_description"),
            "size": a.get("size"), "first_submission": _ts(a.get("first_submission_date")),
            "last_analysis": _ts(a.get("last_analysis_date"))}
    if mal >= 3:
        verdict = "malicious"
    elif mal + sus >= 1:
        verdict = "suspicious"
    elif total:
        verdict = "clean"
    else:
        verdict = "info"
    summary = f"{mal}/{total} engines malicious" + (f", {sus} suspicious" if sus else "")
    if data["threat_label"]:
        summary += f"; label {data['threat_label']}"
    return _ok(verdict, summary, data, min(100, mal * 10), f"https://www.virustotal.com/gui/{gui}")


def abuseipdb(ip):
    key = config.get_key("ABUSEIPDB_API_KEY")
    if not key:
        return _skip("No API key (ABUSEIPDB_API_KEY)")
    d = _json(_req("GET", "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                   headers={"Key": key})).get("data") or {}
    s = d.get("abuseConfidenceScore") or 0
    data = {"abuseConfidenceScore": s, "totalReports": d.get("totalReports"), "countryCode": d.get("countryCode"),
            "isp": d.get("isp"), "usageType": d.get("usageType"), "domain": d.get("domain"),
            "isTor": d.get("isTor"), "lastReportedAt": (d.get("lastReportedAt") or "")[:10]}
    verdict = "malicious" if s >= 75 else "suspicious" if s >= 25 else "clean"
    return _ok(verdict, f"Abuse confidence {s}% ({d.get('totalReports') or 0} reports)", data, s,
               f"https://www.abuseipdb.com/check/{ip}")


def shodan_host(ip):
    key = config.get_key("SHODAN_API_KEY")
    if not key:
        return _skip("No API key (SHODAN_API_KEY)")
    r = _req("GET", f"https://api.shodan.io/shodan/host/{ip}", params={"key": key, "minify": "true"})
    if r.status_code == 404:
        raise NoData("No Shodan host record")
    d = _json(r)
    tags = d.get("tags") or []
    vulns = list(d.get("vulns") or [])
    data = {"ports": d.get("ports") or [], "org": d.get("org"), "os": d.get("os"), "tags": tags, "vulns": vulns[:20],
            "hostnames": (d.get("hostnames") or [])[:10], "last_update": (d.get("last_update") or "")[:10]}
    verdict = "suspicious" if BAD_TAGS & {t.lower() for t in tags} else "info"
    return _ok(verdict, f"Ports {', '.join(map(str, data['ports'][:15]))}; org {data['org'] or 'n/a'}", data,
               40 if verdict == "suspicious" else 0, f"https://www.shodan.io/host/{ip}")


def _abusech_headers():
    key = config.get_key("ABUSECH_AUTH_KEY")
    return {"Auth-Key": key} if key else None


def urlhaus(value, kind):
    hdr = _abusech_headers()
    if not hdr:
        return _skip("No API key (ABUSECH_AUTH_KEY)")
    if kind == "url":
        d = _json(_req("POST", "https://urlhaus-api.abuse.ch/v1/url/", data={"url": value}, headers=hdr))
        if d.get("query_status") != "ok":
            raise NoData("Not listed in URLhaus")
        online = d.get("url_status") == "online"
        data = {"threat": d.get("threat"), "url_status": d.get("url_status"), "tags": d.get("tags") or [],
                "date_added": (d.get("date_added") or "")[:10], "signature": None}
        return _ok("malicious" if online else "suspicious", f"Listed: {d.get('threat')} ({d.get('url_status')})",
                   data, 90 if online else 50, d.get("urlhaus_reference"))
    d = _json(_req("POST", "https://urlhaus-api.abuse.ch/v1/host/", data={"host": value}, headers=hdr))
    if d.get("query_status") != "ok":
        raise NoData("Host not listed in URLhaus")
    urls = d.get("urls") or []
    online = sum(1 for u in urls if u.get("url_status") == "online")
    data = {"url_count": d.get("url_count") or len(urls), "online": online,
            "recent": [{"url": u.get("url"), "status": u.get("url_status"), "threat": u.get("threat")} for u in urls[:8]]}
    return _ok("malicious" if online else "suspicious", f"{data['url_count']} malware URL(s), {online} online", data,
               90 if online else 50, d.get("urlhaus_reference"))


def threatfox(value):
    hdr = _abusech_headers()
    if not hdr:
        return _skip("No API key (ABUSECH_AUTH_KEY)")
    d = _json(_req("POST", "https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_ioc", "search_term": value},
                   headers=hdr))
    if d.get("query_status") != "ok" or not d.get("data"):
        raise NoData("No ThreatFox match")
    rows = d["data"]
    conf = max(r.get("confidence_level") or 0 for r in rows)
    data = {"malware": sorted({r.get("malware_printable") for r in rows if r.get("malware_printable")}),
            "threat_types": sorted({r.get("threat_type") for r in rows if r.get("threat_type")}),
            "confidence": conf, "first_seen": min((r.get("first_seen") or "9999") for r in rows)[:10],
            "matches": len(rows)}
    return _ok("malicious" if conf >= 50 else "suspicious",
               f"{', '.join(data['malware'][:3]) or 'IOC'} ({', '.join(data['threat_types'])}, confidence {conf}%)",
               data, conf, f"https://threatfox.abuse.ch/ioc/{rows[0].get('id')}/")


def malwarebazaar(h, htype):
    hdr = _abusech_headers()
    if not hdr:
        return _skip("No API key (ABUSECH_AUTH_KEY)")
    if htype == "tlsh":
        d = _json(_req("POST", "https://mb-api.abuse.ch/api/v1/", data={"query": "get_tlsh", "tlsh": h, "limit": 10},
                       headers=hdr))
        if d.get("query_status") != "ok":
            raise NoData("No similar samples (TLSH)")
        s = d.get("data") or []
        data = {"similar_samples": len(s), "signature": s[0].get("signature") if s else None,
                "samples": [{"sha256": x.get("sha256_hash"), "signature": x.get("signature")} for x in s[:8]]}
        return _ok("suspicious", f"{len(s)} similar sample(s) by TLSH", data, 50)
    d = _json(_req("POST", "https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": h}, headers=hdr))
    if d.get("query_status") != "ok":
        raise NoData("Not in MalwareBazaar")
    x = (d.get("data") or [{}])[0]
    data = {"signature": x.get("signature"), "file_name": x.get("file_name"), "file_type": x.get("file_type"),
            "file_size": x.get("file_size"), "first_seen": x.get("first_seen"), "tags": x.get("tags") or [],
            "sha256": x.get("sha256_hash")}
    return _ok("malicious", f"Known malware: {x.get('signature') or 'unknown family'} ({x.get('file_type')})", data, 100,
               f"https://bazaar.abuse.ch/sample/{x.get('sha256_hash')}/")


def urlhaus_payload(h, htype):
    hdr = _abusech_headers()
    if not hdr:
        return _skip("No API key (ABUSECH_AUTH_KEY)")
    d = _json(_req("POST", "https://urlhaus-api.abuse.ch/v1/payload/", data={f"{htype}_hash": h}, headers=hdr))
    if d.get("query_status") != "ok":
        raise NoData("Payload not seen by URLhaus")
    data = {"signature": d.get("signature"), "file_type": d.get("file_type"), "url_count": d.get("url_count"),
            "first_seen": d.get("firstseen")}
    return _ok("malicious", f"Delivered by {d.get('url_count')} malware URL(s); {d.get('signature') or ''}".strip(),
               data, 90, f"https://urlhaus.abuse.ch/browse.php?search={h}")


def threatfox_hash(h):
    hdr = _abusech_headers()
    if not hdr:
        return _skip("No API key (ABUSECH_AUTH_KEY)")
    d = _json(_req("POST", "https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_hash", "hash": h},
                   headers=hdr))
    if d.get("query_status") != "ok" or not d.get("data"):
        raise NoData("No ThreatFox match")
    rows = d["data"]
    data = {"malware": sorted({r.get("malware_printable") for r in rows if r.get("malware_printable")}),
            "iocs": [r.get("ioc") for r in rows[:10]], "matches": len(rows)}
    return _ok("malicious", f"Linked to {', '.join(data['malware'][:3])} ({len(rows)} IOC(s))", data, 80)


def circl_hashlookup(h, htype):
    r = _req("GET", f"https://hashlookup.circl.lu/lookup/{htype}/{h}")
    if r.status_code == 404:
        raise NoData("Not a known file in CIRCL hashlookup")
    d = _json(r)
    trust = d.get("hashlookup:trust")
    data = {"file_name": d.get("FileName"), "file_size": d.get("FileSize"), "trust": trust,
            "source": d.get("source"), "product": d.get("ProductCode", {}).get("ProductName")
            if isinstance(d.get("ProductCode"), dict) else None}
    link = f"https://hashlookup.circl.lu/lookup/{htype}/{h}"
    if trust is not None and trust >= 50:
        return _ok("clean", f"KNOWN-GOOD file ({d.get('FileName') or 'unnamed'}; source {d.get('source')}; "
                            f"trust {trust})", data, 0, link)
    return _ok("info", f"Known file ({d.get('FileName') or 'unnamed'}), trust {trust}", data, 0, link)


# --------------------------------------------------------------------------- planning
PLATFORM_ORDER = ["classification", "dns", "virustotal", "recordedfuture", "rf_rules", "malwarebazaar", "threatfox",
                  "urlhaus", "urlhaus_host", "otx", "abuseipdb", "greynoise", "circl", "urlscan", "internetdb",
                  "shodan", "ipgeo", "rdap", "crtsh"]
_ORDER_IX = {k: i for i, k in enumerate(PLATFORM_ORDER)}

HASH_TASKS = [  # fn, key, name, supported hash types, args-builder
    (virustotal, "virustotal", "VirusTotal", {"md5", "sha1", "sha256"}, lambda h, t: (h, "hash")),
    (recordedfuture, "recordedfuture", "Recorded Future", {"md5", "sha1", "sha256", "sha384", "sha512"},
     lambda h, t: (h, "hash")),
    (malwarebazaar, "malwarebazaar", "MalwareBazaar", {"md5", "sha1", "sha256", "tlsh"}, lambda h, t: (h, t)),
    (threatfox_hash, "threatfox", "ThreatFox", {"md5", "sha256"}, lambda h, t: (h,)),
    (urlhaus_payload, "urlhaus", "URLhaus (payload)", {"md5", "sha256"}, lambda h, t: (h, t)),
    (otx, "otx", "AlienVault OTX", {"md5", "sha1", "sha256"}, lambda h, t: (h, "hash")),
    (circl_hashlookup, "circl", "CIRCL hashlookup", {"md5", "sha1", "sha256"}, lambda h, t: (h, t)),
]


def _ip_tasks(ip):
    return [(internetdb, "internetdb", "Shodan InternetDB", (ip,)),
            (ipgeo, "ipgeo", "IP Geo & ASN (ipwho.is)", (ip,)),
            (rdap_ip, "rdap", "RDAP / WHOIS", (ip,)),
            (dns_ptr, "dns", "DNS-over-HTTPS (PTR)", (ip,)),
            (otx, "otx", "AlienVault OTX", (ip, "ip")),
            (urlscan, "urlscan", "URLScan.io", (ip, "ip")),
            (greynoise, "greynoise", "GreyNoise Community", (ip,)),
            (virustotal, "virustotal", "VirusTotal", (ip, "ip")),
            (recordedfuture, "recordedfuture", "Recorded Future", (ip, "ip")),
            (abuseipdb, "abuseipdb", "AbuseIPDB", (ip,)),
            (shodan_host, "shodan", "Shodan Host API", (ip,)),
            (urlhaus, "urlhaus", "URLhaus", (ip, "ip")),
            (threatfox, "threatfox", "ThreatFox", (ip,))]


def _info(key, platform, summary):
    return {**_ok("info", summary), "key": key, "platform": platform}


def _plan(item, out):
    """-> (tasks, dns_host). Fills out['platforms'] with any immediate (no-network) entries."""
    value, kind = item["ioc"], item["type"]
    if kind == "hash":
        ht = item.get("hash_type")
        tasks = [(fn, k, n, mk(value, ht)) for fn, k, n, sup, mk in HASH_TASKS if ht in sup]
        if not tasks:
            out["platforms"].append(_info("classification", "Hash Classification",
                                          f"{ht.upper()} hash - no connected platform supports exact {ht} lookups"))
        return tasks, None
    if kind == "ip":
        nr = non_routable(value)
        if nr:
            out["not_routable"] = True
            out["platforms"].append(_info("classification", "IP Classification",
                                          f"{nr} address - external lookups skipped"))
            return [], None
        return _ip_tasks(value), None
    host = (value if kind == "domain" else (urlparse(value).hostname or "")).strip(".").lower()
    out["host"] = host
    tasks = [(otx, "otx", "AlienVault OTX", (value, kind)),
             (urlscan, "urlscan", "URLScan.io", (value, kind)),
             (virustotal, "virustotal", "VirusTotal", (value, kind)),
             (recordedfuture, "recordedfuture", "Recorded Future", (value, kind)),
             (urlhaus, "urlhaus", "URLhaus", (value, kind) if kind == "url" else (host, "domain")),
             (threatfox, "threatfox", "ThreatFox", (value,))]
    if kind == "url" and host:
        tasks.append((urlhaus, "urlhaus_host", "URLhaus (host)", (host, "domain")))
    if host and _is_ip(host):
        out["resolved_ips"] = [host]
        if not non_routable(host):
            tasks += [(fn, k + "_resolved", f"{n} - host {host}", a) for fn, k, n, a in _ip_tasks(host)
                      if k in ("internetdb", "ipgeo", "rdap", "abuseipdb", "greynoise")]
        return tasks, None
    if not host:
        return tasks, None
    tasks += [(dns_domain, "dns", "DNS-over-HTTPS", (host,)),
              (rdap_domain, "rdap", "RDAP / WHOIS", (host,)),
              (crtsh, "crtsh", "crt.sh (Certificate Transparency)", (host,))]
    return tasks, host


def _after_dns(dns_res, out):
    ips = [i for i in (dns_res.get("data") or {}).get("resolved_ips", []) if _is_ip(i)]
    out["resolved_ips"] = ips
    pub = [i for i in ips if not non_routable(i)]
    if not pub:
        return []
    rip = pub[0]
    t = [(internetdb, "internetdb_resolved", f"Shodan InternetDB - resolved {rip}", (rip,)),
         (ipgeo, "ipgeo_resolved", f"IP Geo & ASN (ipwho.is) - resolved {rip}", (rip,))]
    if config.get_key("ABUSEIPDB_API_KEY"):
        t.append((abuseipdb, "abuseipdb_resolved", f"AbuseIPDB - resolved {rip}", (rip,)))
    return t


def _mode_ok(fn, mode):
    """Recorded Future connectors run only in 'rf' mode; every other connector only in 'osint' mode."""
    is_rf = fn in (recordedfuture, rf_detection_rules)
    return is_rf if mode == "rf" else not is_rf


def _after_rf(rf_res, item):
    """Chain the Detection Rule search once the RF lookup has given us the entity ID + related malware."""
    if not config.RF_RULES or rf_res.get("status") != "ok" or not config.get_key("RF_API_KEY"):
        return []
    d = rf_res.get("data") or {}
    eid = d.get("entity_id") or RF_ENTITY_PREFIX[item["type"]] + item["ioc"]
    malware = []
    if config.RF_RULES_RELATED:
        malware = [[m["id"], m.get("name") or m["id"]] for m in (d.get("related_malware") or [])
                   if m.get("id")][:max(0, config.RF_RULES_MAX_MALWARE)]
    return [(rf_detection_rules, "rf_rules", RF_RULES_PLATFORM, (eid, malware))]


# --------------------------------------------------------------------------- pipeline
class _IOCRun:
    """Event-driven enrichment of one IOC on the shared pool (no thread ever blocks waiting on siblings)."""
    __slots__ = ("item", "out", "pending", "lock", "on_done", "fresh", "t0", "_fired", "mode", "ctx")

    def __init__(self, item, on_done, fresh, mode="osint"):
        self.item, self.on_done, self.fresh, self.mode = item, on_done, fresh, mode
        self.ctx = contextvars.copy_context()
        self.out = {"ioc": item["ioc"], "type": item["type"], "platforms": [], "resolved_ips": [], "host": None}
        if item.get("hash_type"):
            self.out["hash_type"] = item["hash_type"]
        self.pending, self.lock, self.t0, self._fired = 0, threading.Lock(), time.time(), False

    def start(self):
        try:
            planned, _ = _plan(self.item, self.out)
            tasks = [t for t in planned if _mode_ok(t[0], self.mode)]
            if planned and not tasks:
                what = (self.item.get("hash_type") or self.item["type"]).upper()
                self.out["platforms"].append(_info("classification", "Mode",
                                                   f"{what} IOCs are not supported in {MODES[self.mode]} mode"))
        except Exception as e:  # noqa: BLE001
            tasks = []
            self.out["platforms"].append(_info("classification", "Planner", f"Could not plan lookups: {e}"))
        if not tasks:
            POOL.submit(self.ctx.copy().run, self._finish)   # async -> no recursion through the dispatcher
            return
        self._submit(tasks)

    def _submit(self, tasks):
        tasks = [t for t in tasks if _mode_ok(t[0], self.mode)]
        if not tasks:
            return
        with self.lock:
            self.pending += len(tasks)
        for fn, key, name, args in tasks:
            fut = POOL.submit(self.ctx.copy().run, _run, fn, key, name, args, self.fresh)
            fut.add_done_callback(lambda f, key=key, name=name: self.ctx.copy().run(self._done, f, key, name))

    def _done(self, fut, key, name):
        try:
            res = fut.result()
        except Exception as e:  # noqa: BLE001
            res = {**_ok("unknown", str(e)[:200], status="error"), "key": key, "platform": name}
        follow = []
        try:
            if key == "dns" and self.item["type"] != "ip":
                follow = _after_dns(res, self.out)
            elif key == "recordedfuture":
                follow = _after_rf(res, self.item)
        except Exception:  # noqa: BLE001
            follow = []
        with self.lock:
            self.out["platforms"].append(res)
        if follow:
            self._submit(follow)               # increments pending BEFORE we decrement below
        with self.lock:
            self.pending -= 1
            finished = self.pending == 0 and not self._fired
            if finished:
                self._fired = True
        if finished:
            self._finish()

    def _finish(self):
        try:
            self.out["platforms"].sort(key=lambda p: (_ORDER_IX.get(p["key"].replace("_resolved", ""), 99),
                                                      p["key"].endswith("_resolved")))
            res = _finalize(self.out, self.t0, self.out.pop("not_routable", False))
        except Exception as e:  # noqa: BLE001
            res = failed_result(self.item, e)
        if "_i" in self.item:
            res["index"] = self.item["_i"]
        try:
            self.on_done(res)
        except Exception as e:  # noqa: BLE001
            print(f"[pipeline] callback error: {e}")


def start_items(items, on_result, fresh=False, window=None, mode="osint"):
    """Non-blocking. Enrich `items` with at most `window` IOCs in flight; on_result(res) per IOC.

    mode: "osint" (open-source platforms) or "rf" (Recorded Future only).
    """
    mode = mode if mode in MODES else "osint"
    window = max(1, window or config.IOC_WINDOW)
    it, lock = iter(items), threading.Lock()

    def launch():
        with lock:
            item = next(it, None)
        if item is not None:
            _IOCRun(item, done, fresh, mode).start()

    def done(res):
        try:
            on_result(res)
        finally:
            launch()

    for _ in range(min(window, len(items))):
        launch()


def enrich_ioc(item, fresh=False, mode="osint"):
    """Blocking convenience wrapper for a single IOC."""
    ev, box = threading.Event(), {}

    def cb(res):
        box["r"] = res
        ev.set()
    start_items([item], cb, fresh, mode=mode)
    ev.wait()
    return box["r"]


def failed_result(item, err):
    return {"ioc": item["ioc"], "type": item["type"], "platforms": [], "resolved_ips": [], "verdict": "Error",
            "score": 0, "facts": {"findings": f"Enrichment failed: {err}"}, "elapsed_ms": 0}


def _context_only(p):
    """Resolved-IP lookups give context but don't drive a domain/URL verdict (shared hosting/CDNs)."""
    return p["key"].endswith("_resolved")


def _finalize(out, t0, not_routable=False):
    plats = out["platforms"]
    judged = [p for p in plats if p["status"] == "ok" and not _context_only(p)]
    verdicts = {p["verdict"] for p in judged}
    if not_routable:
        verdict = "Not Routable"
    elif "malicious" in verdicts:
        verdict = "Malicious"
    elif "suspicious" in verdicts:
        verdict = "Suspicious"
    elif "clean" in verdicts:
        verdict = "Clean"
    else:
        verdict = "No Hits"
    out["verdict"] = verdict
    out["score"] = max((p.get("score") or 0 for p in judged), default=0)
    out["facts"] = _facts(out)
    out["elapsed_ms"] = int((time.time() - t0) * 1000)
    return out


def _facts(out):
    by_key = {}
    for p in out["platforms"]:
        by_key.setdefault(p["key"], p)

    def get(key, ok_only=True):
        p = by_key.get(key)
        return p if p and (p["status"] == "ok" or not ok_only) else None

    def d(key, field, default=""):
        p = get(key)
        return (p["data"].get(field) if p else None) or default

    def state(key, ok_fn):
        p = get(key, ok_only=False)
        if not p:
            return ""
        if p["status"] == "ok":
            return ok_fn(p["data"])
        return {"no_data": "Not found", "skipped": "n/a (no key)" if "key" in p["summary"].lower() else "n/a",
                "error": "Error"}.get(p["status"], "")

    geo_key = "ipgeo" if get("ipgeo") else "ipgeo_resolved"
    cc, country = d(geo_key, "country_code"), d(geo_key, "country")
    asn, org = d(geo_key, "asn"), d(geo_key, "org") or d(geo_key, "isp")
    if not asn and get("virustotal") and out["type"] != "hash":
        asn, org = d("virustotal", "asn"), d("virustotal", "as_owner")
        cc = cc or d("virustotal", "country")
    if not asn and not org and get("recordedfuture"):
        asn, org = str(d("recordedfuture", "asn")).upper().replace("AS", ""), d("recordedfuture", "organization")
        country = country or d("recordedfuture", "country")
    ports = d("internetdb", "ports", []) or d("shodan", "ports", []) or d("internetdb_resolved", "ports", [])
    cves = sorted(set(d("internetdb", "vulns", [])) | set(d("shodan", "vulns", [])))
    tags = []
    for k, f in (("otx", "tags"), ("virustotal", "tags"), ("malwarebazaar", "tags"), ("internetdb", "tags"),
                 ("shodan", "tags")):
        tags += [t for t in d(k, f, []) if t not in tags]
    families = []
    for v in (d("malwarebazaar", "signature"), d("virustotal", "threat_label"), *d("threatfox", "malware", []),
              d("urlhaus", "signature")):
        if v and v not in families:
            families.append(v)
    findings = [f"{p['platform']}: {p['summary']}" for p in out["platforms"]
                if p["status"] == "ok" and p["verdict"] in ("malicious", "suspicious") and not _context_only(p)]
    if get("rf_rules"):
        findings.append(f"RF Detection Rules: {get('rf_rules')['summary']}")
    st = [p["status"] for p in out["platforms"]]
    return {
        "hash_type": (out.get("hash_type") or "").upper(),
        "country": f"{cc} ({country})" if cc and country else (cc or country),
        "asn_org": f"AS{asn} {org}".strip() if asn else (org or ""),
        "resolved_ips": ", ".join(out.get("resolved_ips", [])[:6]),
        "file_name": d("malwarebazaar", "file_name") or d("virustotal", "meaningful_name") or d("circl", "file_name"),
        "file_type": d("malwarebazaar", "file_type") or d("virustotal", "type_description") or d("urlhaus", "file_type"),
        "file_size": d("malwarebazaar", "file_size") or d("virustotal", "size") or d("circl", "file_size"),
        "malware_family": ", ".join(map(str, families[:5])),
        "vt": state("virustotal", lambda x: x.get("detections", "")),
        "rf": state("recordedfuture", lambda x: f"{x.get('risk_score', 0)} ({x.get('criticality')})"),
        "rf_rules_triggered": d("recordedfuture", "risk_rules"),
        "rf_top_rules": ", ".join(e.get("rule") or "" for e in d("recordedfuture", "evidence", [])[:5]),
        "rf_malware": ", ".join(m.get("name") or "" for m in d("recordedfuture", "related_malware", [])[:6]),
        "rf_actors": ", ".join(d("recordedfuture", "threat_actors", [])[:6]),
        "rf_first_seen": d("recordedfuture", "first_seen"),
        "rf_last_seen": d("recordedfuture", "last_seen"),
        "detection_rules": state("rf_rules", lambda x: ", ".join(
            f"{x[k]} {lbl}" for k, lbl in (("yara_count", "YARA"), ("sigma_count", "Sigma"),
                                           ("snort_count", "Snort")) if x.get(k))),
        "abuseipdb": state("abuseipdb", lambda x: x.get("abuseConfidenceScore", 0)),
        "otx_pulses": state("otx", lambda x: x.get("pulse_count", 0)),
        "greynoise": state("greynoise", lambda x: "RIOT (benign)" if x.get("riot") else (x.get("classification") or "noise")),
        "urlhaus": state("urlhaus", lambda x: f"Listed ({x.get('url_count') or x.get('threat')})"
                         if (x.get("url_count") or x.get("threat")) else "Listed"),
        "threatfox": state("threatfox", lambda x: ", ".join(x.get("malware") or []) or "Match"),
        "malwarebazaar": state("malwarebazaar", lambda x: x.get("signature") or "Known malware"),
        "circl": state("circl", lambda x: "Known-good" if (x.get("trust") or 0) >= 50 else "Known file"),
        "urlscan_hits": state("urlscan", lambda x: x.get("total", 0)),
        "open_ports": ", ".join(map(str, ports[:20])),
        "cves": f"{len(cves)}: {', '.join(cves[:5])}{' ...' if len(cves) > 5 else ''}" if cves else "",
        "registrar": d("rdap", "registrar") or d("rdap", "organization") or d("rdap", "network_name"),
        "created": d("rdap", "created") or d("rdap", "registered") or d("virustotal", "first_submission")
        or (d("malwarebazaar", "first_seen") or "")[:10],
        "domain_age_days": d("rdap", "domain_age_days"),
        "tags": ", ".join(map(str, tags[:10])),
        "findings": " | ".join(findings),
        "sources": f"{st.count('ok') + st.count('no_data')}/{st.count('error')}/{st.count('skipped')}",
        "sources_with_data": st.count("ok"),
    }
