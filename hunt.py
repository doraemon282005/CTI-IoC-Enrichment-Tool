"""Threat Actor Hunt - actor name(s) -> IOCs attributed to / associated with that actor.

Web port of the Excel workbook's 'Threat Actor Hunt' (same sources, same scoring, same merge rules):
  Open Source     : AlienVault OTX pulse search, ThreatFox tag, MalwareBazaar tag, URLhaus tag
  Recorded Future : Entity Match (actor name -> RF ID) + Links API (validated IOCs with RF risk score)

Verdict rules (identical to the workbook)
  Malicious  : RF risk >= 65, ThreatFox confidence >= 75, any MalwareBazaar sample, online URLhaus URL,
               active IOC from an OTX pulse whose 'adversary' is the hunted actor
  Suspicious : RF risk 25-64, keyword-only OTX matches, offline URLhaus URLs, low-confidence ThreatFox
  Ignored    : RF links with risk < 25 (counted, not listed)
An IOC found by several sources is merged: Malicious anywhere wins, highest score kept, families /
sources / references concatenated, earliest first-seen and latest last-seen kept.

All source calls run in parallel (aliases x sources, OTX pulse indicator pages, RF entity matches).
"""
import contextvars
import ipaddress
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

import config
import db
from enrichers import _json, _req

HUNT_POOL = ThreadPoolExecutor(max_workers=16, thread_name_prefix="hunt")
PLATFORMS = ["AlienVault OTX", "ThreatFox", "MalwareBazaar", "URLhaus", "Recorded Future"]
MODES = {"osint": "Open Source", "rf": "Recorded Future"}
_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}

HUNTS, HUNTS_LOCK = {}, threading.Lock()


def _cat(a, b, limit=1500):
    if not b:
        return a or ""
    if not a:
        return b
    if b.lower() in a.lower() or len(a) >= limit:
        return a
    return f"{a}; {b}"


def _hash_type(h):
    return _HASH_LEN.get(len(h or ""), "hash")


class Hunt:
    def __init__(self, actor, mode="osint", max_per=500, timeframe="-365d", rf_id=""):
        self.id = f"H{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"
        self.actor = actor.strip()
        self.names = [n.strip() for n in self.actor.split(",") if n.strip()]
        self.mode = mode if mode in MODES else "osint"
        self.max_per = max(1, min(int(max_per or 500), 5000))
        self.timeframe = (timeframe or "-365d").strip()
        self.rf_id = (rf_id or "").strip()
        self.created = datetime.now().isoformat(timespec="seconds")
        self.t0 = time.time()
        self.elapsed = None
        self.items = {}
        self.stats = {p: {"Malicious": 0, "Suspicious": 0} for p in PLATFORMS}
        self.info, self.errors = [], []
        self.low_risk = 0
        self.status = "running"
        self.tasks_total = self.tasks_done = 0
        self.lock = threading.Lock()
        self.ctx = contextvars.copy_context()

    # ------------------------------------------------------------------ result set
    def add(self, ioc, typ, verdict, score, family="", first="", last="", platform="", ref="", ctx="", hash_type=None):
        ioc = (ioc or "").strip()
        if not ioc or not typ:
            return
        if typ != "url":
            ioc = ioc.lower()
        if typ == "ip":
            try:
                ioc = str(ipaddress.ip_address(ioc))
            except ValueError:
                return
        k = db.ioc_key(ioc, typ)
        first, last = (first or "")[:10], (last or "")[:10]
        with self.lock:
            self.stats.setdefault(platform, {"Malicious": 0, "Suspicious": 0})[verdict] += 1
            a = self.items.get(k)
            if a is None:
                self.items[k] = {"ioc": ioc, "type": typ, "hash_type": hash_type, "verdict": verdict,
                                 "score": int(score or 0), "family": family or "", "first_seen": first,
                                 "last_seen": last, "found_by": platform, "reference": ref or "",
                                 "context": ctx or ""}
                return
            if verdict == "Malicious":
                a["verdict"] = "Malicious"
            a["score"] = max(a["score"], int(score or 0))
            a["family"] = _cat(a["family"], family)
            if first and (not a["first_seen"] or first < a["first_seen"]):
                a["first_seen"] = first
            if last and last > a["last_seen"]:
                a["last_seen"] = last
            a["found_by"] = _cat(a["found_by"], platform)
            a["reference"] = _cat(a["reference"], ref)
            a["context"] = _cat(a["context"], ctx)

    def err(self, msg):
        with self.lock:
            self.errors.append(msg)

    def note(self, msg):
        with self.lock:
            self.info.append(msg)

    # ------------------------------------------------------------------ Open Source
    def otx(self, nm):
        key = config.get_key("OTX_API_KEY")
        hdr = {"X-OTX-API-KEY": key} if key else {}
        max_pulses = int(config.HUNT_OTX_MAX_PULSES)
        r = _req("GET", "https://otx.alienvault.com/api/v1/search/pulses",
                 params={"q": nm, "limit": max_pulses, "page": 1, "sort": "-modified"}, headers=hdr)
        if r.status_code != 200:
            self.err(f"OTX search HTTP {r.status_code}" + (" (add OTX_API_KEY)" if r.status_code in (401, 403) else ""))
            return
        pulses = (r.json() or {}).get("results") or []
        nml = nm.lower()

        def indicators(p):
            rr = _req("GET", f"https://otx.alienvault.com/api/v1/pulses/{p.get('id')}/indicators",
                      params={"limit": min(self.max_per, 1000), "page": 1}, headers=hdr)
            return p, ((rr.json() or {}).get("results") or []) if rr.status_code == 200 else []

        tmap = {"IPv4": ("ip", None), "IPv6": ("ip", None), "domain": ("domain", None), "hostname": ("domain", None),
                "URL": ("url", None), "URI": ("url", None), "FileHash-MD5": ("hash", "md5"),
                "FileHash-SHA1": ("hash", "sha1"), "FileHash-SHA256": ("hash", "sha256")}
        n = 0
        for fut in as_completed([HUNT_POOL.submit(self.ctx.copy().run, indicators, p) for p in pulses]):
            try:
                p, inds = fut.result()
            except Exception as e:  # noqa: BLE001
                self.err(f"OTX pulse: {e}")
                continue
            adv = (p.get("adversary") or "").strip()
            attributed = len(adv) > 2 and (nml in adv.lower() or adv.lower() in nml)
            for ind in inds:
                if n >= self.max_per:
                    return
                typ, ht = tmap.get(ind.get("type"), (None, None))
                val = ind.get("indicator") or ""
                if not typ or (typ == "url" and not val.lower().startswith(("http://", "https://", "ftp://"))):
                    continue
                active = str(ind.get("is_active", 1)).lower() not in ("0", "false")
                self.add(val, typ, "Malicious" if attributed and active else "Suspicious", 75 if attributed else 50,
                         "", ind.get("created"), "", "AlienVault OTX", f"https://otx.alienvault.com/pulse/{p.get('id')}",
                         (f"Pulse attributed to {adv}: " if attributed else "Keyword match: ") + (p.get("name") or "")[:120],
                         ht)
                n += 1

    def threatfox(self, nm):
        r = _req("POST", "https://threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": config.get_key("ABUSECH_AUTH_KEY")},
                 json={"query": "taginfo", "tag": nm, "limit": min(self.max_per, 1000)})
        if r.status_code != 200:
            self.err(f"ThreatFox HTTP {r.status_code}")
            return
        j = r.json() or {}
        if j.get("query_status") != "ok" or not isinstance(j.get("data"), list):
            return
        tmap = {"domain": ("domain", None), "url": ("url", None), "md5_hash": ("hash", "md5"),
                "sha1_hash": ("hash", "sha1"), "sha256_hash": ("hash", "sha256")}
        for it in j["data"][:self.max_per]:
            ioc, itype = it.get("ioc") or "", it.get("ioc_type")
            if itype == "ip:port":
                typ, ht = "ip", None
                if "]:" in ioc:
                    ioc = ioc[1:ioc.index("]:")]
                elif ioc.count(":") == 1:
                    ioc = ioc.rsplit(":", 1)[0]
            else:
                typ, ht = tmap.get(itype, (None, None))
            if not typ:
                continue
            conf = int(it.get("confidence_level") or 0)
            self.add(ioc, typ, "Malicious" if conf >= 75 else "Suspicious", conf, it.get("malware_printable") or "",
                     it.get("first_seen"), it.get("last_seen"), "ThreatFox",
                     f"https://threatfox.abuse.ch/ioc/{it.get('id')}/", f"{it.get('threat_type')} (confidence {conf}%)", ht)

    def malwarebazaar(self, nm):
        r = _req("POST", "https://mb-api.abuse.ch/api/v1/", headers={"Auth-Key": config.get_key("ABUSECH_AUTH_KEY")},
                 data={"query": "get_taginfo", "tag": nm, "limit": min(self.max_per, 1000)})
        if r.status_code != 200:
            self.err(f"MalwareBazaar HTTP {r.status_code}")
            return
        j = r.json() or {}
        if j.get("query_status") != "ok" or not isinstance(j.get("data"), list):
            return
        for it in j["data"][:self.max_per]:
            h = it.get("sha256_hash")
            if h:
                self.add(h, "hash", "Malicious", 100, it.get("signature") or "", it.get("first_seen"), it.get("last_seen"),
                         "MalwareBazaar", f"https://bazaar.abuse.ch/sample/{h}/",
                         f"Malware sample: {it.get('file_name')} ({it.get('file_type')})", "sha256")

    def urlhaus(self, nm):
        r = _req("POST", "https://urlhaus-api.abuse.ch/v1/tag/", headers={"Auth-Key": config.get_key("ABUSECH_AUTH_KEY")},
                 data={"tag": nm})
        if r.status_code != 200:
            self.err(f"URLhaus HTTP {r.status_code}")
            return
        j = r.json() or {}
        if j.get("query_status") != "ok":
            return
        for it in (j.get("urls") or [])[:self.max_per]:
            online = it.get("url_status") == "online"
            self.add(it.get("url"), "url", "Malicious" if online else "Suspicious", 90 if online else 50,
                     it.get("threat") or "", it.get("dateadded"), it.get("last_online"), "URLhaus",
                     it.get("urlhaus_reference") or "", f"URL status: {it.get('url_status')}")

    # ------------------------------------------------------------------ Recorded Future
    def rf_match(self, nm):
        r = _req("POST", f"{config.RF_API_BASE}/entity-match/match",
                 headers={"X-RFToken": config.get_key("RF_API_KEY"), "Content-Type": "application/json"},
                 json={"name": nm, "type": ["Organization", "Person"], "limit": 5})
        if r.status_code != 200:
            self.err(f"RF entity match HTTP {r.status_code}" + (" (check RF_API_KEY)" if r.status_code in (401, 403) else ""))
            return None
        m = r.json()
        m = m if isinstance(m, list) else (m or {}).get("data") or []
        if not m or not m[0].get("id"):
            self.err(f"RF: no threat actor found for '{nm}' - try another alias or set the RF entity ID")
            return None
        top = m[0]
        self.note(f"RF matched '{nm}' -> {top.get('name')} ({top.get('type')}, id {top.get('id')})")
        return top.get("id"), top.get("name") or nm

    def rf_links(self, rid, actor_name):
        body = {"entities": [rid],
                "filters": {"entity_types": ["type:IpAddress", "type:InternetDomainName", "type:URL", "type:Hash"],
                            "sources": ["technical", "insikt"], "technical": {"timeframe": self.timeframe}},
                "limits": {"search_scope": "large", "per_entity_type": self.max_per}}
        r = _req("POST", f"{config.RF_API_BASE}/links/search",
                 headers={"X-RFToken": config.get_key("RF_API_KEY"), "Content-Type": "application/json"}, json=body)
        if r.status_code != 200:
            self.err(f"RF Links HTTP {r.status_code}" +
                     (" (token may lack the Links API entitlement)" if r.status_code in (401, 403) else ""))
            return
        data = (r.json() or {}).get("data")
        for res in (data if isinstance(data, list) else [data] if data else []):
            if (res.get("error") or {}).get("message"):
                self.err(f"RF Links: {res['error']['message']}")
            for lk in res.get("links") or []:
                atts = {a.get("id"): a.get("value") for a in lk.get("attributes") or []}
                try:
                    risk = int(float(atts.get("risk_score") or 0))
                except (TypeError, ValueError):
                    risk = 0
                crit, ioc, lt = atts.get("criticality") or "", lk.get("name") or "", lk.get("type")
                typ, ht = {"type:IpAddress": ("ip", None), "type:InternetDomainName": ("domain", None),
                           "type:URL": ("url", None), "type:Hash": ("hash", _hash_type(ioc))}.get(lt, (None, None))
                if not typ:
                    continue
                if risk < 25:
                    with self.lock:
                        self.low_risk += 1
                    continue
                self.add(ioc, typ, "Malicious" if risk >= 65 else "Suspicious", risk, "", "", "", "Recorded Future",
                         f"https://app.recordedfuture.com/live/sc/entity/{lk.get('id')}",
                         f"{crit + ' - ' if crit else ''}{lk.get('source') or ''} link to {actor_name}".strip(), ht)

    # ------------------------------------------------------------------ orchestration
    def _wrap(self, label, fn, *a):
        try:
            return fn(*a)
        except Exception as e:  # noqa: BLE001
            self.err(f"{label}: {str(e)[:160]}")
        finally:
            with self.lock:
                self.tasks_done += 1

    def run(self):
        try:
            jobs = []
            if self.mode == "rf":
                ids = []
                if self.rf_id:
                    ids = [(self.rf_id, f"RF entity {self.rf_id}")]
                    self.note(f"Using RF entity ID {self.rf_id}")
                else:
                    self.tasks_total = len(self.names)
                    futs = [HUNT_POOL.submit(self.ctx.copy().run, self._wrap, f"RF match '{n}'", self.rf_match, n) for n in self.names]
                    ids = [f.result() for f in futs]
                    ids = list(dict.fromkeys(i for i in ids if i))
                self.tasks_total += len(ids)
                jobs = [HUNT_POOL.submit(self.ctx.copy().run, self._wrap, "Recorded Future", self.rf_links, rid, nm) for rid, nm in ids]
            else:
                abuse = bool(config.get_key("ABUSECH_AUTH_KEY"))
                if not abuse:
                    self.note("ThreatFox / MalwareBazaar / URLhaus skipped - no ABUSECH_AUTH_KEY")
                srcs = [("AlienVault OTX", self.otx)] + ([("ThreatFox", self.threatfox), ("MalwareBazaar", self.malwarebazaar),
                                                          ("URLhaus", self.urlhaus)] if abuse else [])
                self.tasks_total = len(self.names) * len(srcs)
                jobs = [HUNT_POOL.submit(self._wrap, f"{lbl} '{n}'", fn, n) for n in self.names for lbl, fn in srcs]
            for f in jobs:
                f.result()
            self._annotate()
        except Exception as e:  # noqa: BLE001
            self.err(f"Hunt failed: {e}")
        self.elapsed = round(time.time() - self.t0, 1)
        if self.low_risk:
            self.note(f"{self.low_risk} low-risk RF links ignored (risk < 25)")
        self.status = "complete"
        try:
            db.save_hunt(self.meta(), self.results())
        except Exception as e:  # noqa: BLE001
            self.err(f"Could not save hunt to master DB: {e}")

    def _annotate(self):
        """Add 'checked before' + block status from the master DB (two batched queries)."""
        keys = list(self.items)
        hist, blocks = db.ioc_history(keys), db.block_status(keys)
        for k, it in self.items.items():
            it["history"], it["block"] = hist.get(k), blocks.get(k)

    def results(self):
        with self.lock:
            rows = list(self.items.values())
        rows.sort(key=lambda x: (x["verdict"] != "Malicious", -x["score"], x["ioc"]))
        return rows

    def meta(self):
        rows = list(self.items.values())
        return {"hunt_id": self.id, "actor": self.actor, "mode": self.mode, "mode_label": MODES[self.mode],
                "created": self.created, "elapsed_s": self.elapsed if self.elapsed is not None else round(time.time() - self.t0, 1),
                "status": self.status, "n_mal": sum(r["verdict"] == "Malicious" for r in rows),
                "n_sus": sum(r["verdict"] == "Suspicious" for r in rows), "info": list(self.info),
                "errors": list(self.errors), "stats": self.stats, "low_risk": self.low_risk,
                "tasks_total": self.tasks_total, "tasks_done": self.tasks_done, "max_per": self.max_per,
                "timeframe": self.timeframe if self.mode == "rf" else None}


def start(actor, mode, max_per, timeframe, rf_id, sync=False):
    h = Hunt(actor, mode, max_per, timeframe, rf_id)
    with HUNTS_LOCK:
        HUNTS[h.id] = h
        for old in list(HUNTS)[:-10]:          # keep a few recent hunts in memory; all are in the DB
            if HUNTS[old].status == "complete":
                HUNTS.pop(old, None)
    if sync:
        h.run()
    else:
        threading.Thread(target=h.ctx.run, args=(h.run,), daemon=True, name=f"hunt-{h.id}").start()
    return h


def get(hunt_id):
    h = HUNTS.get(hunt_id)
    if h:
        return h.meta(), (h.results() if h.status == "complete" else [])
    return db.get_hunt(hunt_id)
