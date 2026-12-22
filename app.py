"""SOC CTI - Multi-Platform IOC Threat Intelligence Hub (Flask)."""
import gzip
import io
import re
import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urlparse

from flask import Flask, Response, abort, g, jsonify, render_template, request, send_file

import aql
import config
import db
import enrichers
import hunt
import ioc_parser
import reports
import rulepack

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
app.json.sort_keys = False
db.init()

JOBS, JOBS_LOCK = OrderedDict(), threading.Lock()
MAX_JOBS = 20  # in-memory jobs; everything is also persisted in the master DB


# --------------------------------------------------------------------------- middleware
@app.before_request
def _same_origin_only():
    """Block cross-site POSTs and bind per-request session RF API key (never stored)."""
    g._rf_tok = config.set_request_rf_key(request.headers.get("X-RF-Key", ""))
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin:
            allowed = {request.host}
            xfh = request.headers.get("X-Forwarded-Host")
            if xfh:
                allowed.add(xfh.split(",")[0].strip())
            if urlparse(origin).netloc not in allowed:
                abort(403)


@app.teardown_request
def _clear_rf_ctx(_exc=None):
    tok = getattr(g, "_rf_tok", None)
    if tok is not None:
        config.reset_request_rf_key(tok)
        g._rf_tok = None


@app.after_request
def _gzip(resp):
    """Compress JSON/HTML responses (poll payloads shrink ~80-90%)."""
    if (config.IS_VERCEL or resp.direct_passthrough or resp.status_code != 200 or resp.headers.get("Content-Encoding")
            or "gzip" not in request.headers.get("Accept-Encoding", "")
            or resp.mimetype not in ("application/json", "text/html")):
        return resp
    data = resp.get_data()
    if len(data) < 1400:
        return resp
    resp.set_data(gzip.compress(data, compresslevel=5))
    resp.headers["Content-Encoding"] = "gzip"
    resp.headers["Vary"] = "Accept-Encoding"
    resp.headers["Content-Length"] = str(len(resp.get_data()))
    return resp


# --------------------------------------------------------------------------- pages / parsing
@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/parse")
def api_parse():
    iocs = ioc_parser.extract_iocs((request.get_json(silent=True) or {}).get("text", ""))
    return jsonify({"counts": ioc_parser.count_types(iocs), "total": len(iocs)})


@app.post("/api/upload")
def api_upload():
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "No file uploaded"}), 400
    try:
        text = ioc_parser.read_file(f.filename, f.read())
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": f"Could not read file: {e}"}), 400
    iocs = ioc_parser.extract_iocs(text)
    return jsonify({"filename": f.filename, "count": len(iocs), "counts": ioc_parser.count_types(iocs),
                    "text": "\n".join(i["ioc"] for i in iocs)})


# --------------------------------------------------------------------------- scanning
def _remember(job):
    with JOBS_LOCK:
        JOBS[job["id"]] = job
        JOBS.move_to_end(job["id"])
        while len(JOBS) > MAX_JOBS:
            JOBS.popitem(last=False)


def _enrich_chunk(job_id, items, fresh=False, mode="osint"):
    """Synchronously enrich a slice of IOCs and persist results to the DB (used on Vercel/serverless)."""
    keys = [db.ioc_key(i["ioc"], i["type"]) for i in items]
    prior = db.ioc_history(keys)
    blocks = db.block_status(keys)
    out_lock = threading.Lock()
    results = []
    done_ev = threading.Event()

    def on_result(res):
        aql.annotate_result(res)
        k = db.ioc_key(res["ioc"], res["type"])
        res["history"] = prior.get(k)
        res["block"] = blocks.get(k)
        with out_lock:
            results.append(res)
            if len(results) >= len(items):
                done_ev.set()

    enrichers.start_items(items, on_result, fresh=fresh, mode=mode)
    done_ev.wait(timeout=55)
    results.sort(key=lambda r: r.get("index", 0))
    db.save_results_batch(job_id, results, datetime.now().isoformat(timespec="seconds"))
    return results


@app.post("/api/scan")
def api_scan():
    body = request.get_json(silent=True) or {}
    mode = body.get("mode") if body.get("mode") in enrichers.MODES else "osint"
    if mode == "rf" and not config.get_key("RF_API_KEY"):
        return jsonify({"error": "Recorded Future mode needs an RF API key - add RF_API_KEY under "
                                 "'API Keys & Sources', or switch to Open Source mode"}), 400
    iocs = ioc_parser.extract_iocs(body.get("text", ""))
    if not iocs:
        return jsonify({"error": "No valid IPs, domains, URLs or hashes found"}), 400
    truncated = len(iocs) > config.MAX_IOCS
    iocs = iocs[:config.MAX_IOCS]
    for n, it in enumerate(iocs):
        it["_i"] = n
    job = {"id": uuid.uuid4().hex[:12], "status": "running", "created": datetime.now().isoformat(timespec="seconds"),
           "t0": time.time(), "total": len(iocs), "done": 0, "results": [None] * len(iocs), "order": [],
           "truncated": truncated, "label": (body.get("label") or "").strip()[:120], "mode": mode,
           "lock": threading.Lock()}
    keys = [db.ioc_key(i["ioc"], i["type"]) for i in iocs]
    prior = db.ioc_history(keys)          # one batched query: was this IOC checked before?
    blocks = db.block_status(keys)        # ... and has it been confirmed blocked?
    job["prior_seen"] = sum(1 for k in keys if k in prior)
    job["prior_blocked"] = sum(1 for k in keys if (blocks.get(k) or {}).get("status") == "Blocked")
    db.save_scan_start(job)

    if body.get("defer"):
        return jsonify({
            "job_id": job["id"], "total": job["total"], "truncated": truncated, "max": config.MAX_IOCS,
            "mode": mode, "defer": True, "prior_seen": job["prior_seen"], "prior_blocked": job["prior_blocked"],
            "items": [{"ioc": it["ioc"], "type": it["type"],
                       **({"hash_type": it["hash_type"]} if it.get("hash_type") else {}),
                       "_i": it["_i"]} for it in iocs],
        })

    if config.IS_VERCEL or body.get("sync"):
        results = _enrich_chunk(job["id"], iocs, fresh=bool(body.get("fresh")), mode=mode)
        elapsed = time.time() - job["t0"]
        finished = datetime.now().isoformat(timespec="seconds")
        vc = [r.get("verdict") for r in results]
        db.finish_scan(job["id"], finished, elapsed, vc.count("Malicious"), vc.count("Suspicious"))
        return jsonify({"job_id": job["id"], "total": job["total"], "truncated": truncated, "max": config.MAX_IOCS,
                        "mode": mode, "status": "complete"})

    _remember(job)

    def on_result(res):
        aql.annotate_result(res)              # Sigma rules -> QRadar AQL (also for cached lookups)
        k = db.ioc_key(res["ioc"], res["type"])
        res["history"] = prior.get(k)
        res["block"] = blocks.get(k)
        n = res.get("index", 0)
        with job["lock"]:
            job["results"][n] = res
            job["order"].append(n)
            job["done"] += 1
            complete = job["done"] == job["total"]
        db.save_result(job["id"], res, datetime.now().isoformat(timespec="seconds"))
        if complete:
            job["elapsed"] = time.time() - job["t0"]
            job["finished"] = datetime.now().isoformat(timespec="seconds")
            vc = [r.get("verdict") for r in job["results"]]
            db.finish_scan(job["id"], job["finished"], job["elapsed"], vc.count("Malicious"), vc.count("Suspicious"))
            job["status"] = "complete"

    enrichers.start_items(iocs, on_result, fresh=bool(body.get("fresh")), mode=mode)
    return jsonify({"job_id": job["id"], "total": job["total"], "truncated": truncated, "max": config.MAX_IOCS,
                    "mode": mode})


@app.post("/api/scan/<job_id>/batch")
def api_scan_batch(job_id):
    meta = db.get_scan(job_id)
    if not meta:
        abort(404)
    body = request.get_json(silent=True) or {}
    items = body.get("items") or []
    mode = body.get("mode") if body.get("mode") in enrichers.MODES else (meta.get("mode") or "osint")
    if not items:
        return jsonify({"results": []})
    results = _enrich_chunk(job_id, items, fresh=bool(body.get("fresh")), mode=mode)
    return jsonify({"results": results})


@app.post("/api/scan/<job_id>/finish")
def api_scan_finish(job_id):
    meta = db.get_scan(job_id)
    if not meta:
        abort(404)
    body = request.get_json(silent=True) or {}
    elapsed = float(body.get("elapsed") or 0)
    finished = datetime.now().isoformat(timespec="seconds")
    mal, sus = db.scan_verdict_counts(job_id)
    db.finish_scan(job_id, finished, elapsed, mal, sus)
    with JOBS_LOCK:
        JOBS.pop(job_id, None)
    return jsonify({"ok": True, "finished": finished, "elapsed": round(elapsed, 2),
                    "malicious": mal, "suspicious": sus})


def _job(job_id):
    job = JOBS.get(job_id)
    if job:
        return job
    meta = db.get_scan(job_id)          # fall back to the master database
    if not meta:
        abort(404)
    results = db.get_scan_results(job_id)
    job = {"id": job_id, "status": "complete", "created": meta["created"], "finished": meta["finished"],
           "elapsed": meta["elapsed_s"] or 0, "total": len(results), "done": len(results), "results": results,
           "order": list(range(len(results))), "truncated": False, "label": meta["label"], "from_history": True,
           "mode": meta.get("mode") or "osint"}
    blocks = db.block_status([db.ioc_key(r["ioc"], r["type"]) for r in results])   # current block status
    for i, r in enumerate(results):
        r["index"] = i
        r["block"] = blocks.get(db.ioc_key(r["ioc"], r["type"]))
        aql.annotate_result(r)                # older scans get their AQL too
    _remember(job)
    return job


@app.get("/api/scan/<job_id>")
def api_status(job_id):
    job = _job(job_id)
    since = max(0, request.args.get("since", 0, type=int))
    order = job["order"][:]
    elapsed = job.get("elapsed") or (time.time() - job.get("t0", time.time()))
    return jsonify({"status": job["status"], "total": job["total"], "done": job["done"], "next": len(order),
                    "results": [job["results"][n] for n in order[since:]], "truncated": job["truncated"],
                    "elapsed": round(elapsed, 1), "label": job.get("label"), "created": job.get("created"),
                    "from_history": job.get("from_history", False), "mode": job.get("mode", "osint"),
                    "prior_seen": job.get("prior_seen"), "prior_blocked": job.get("prior_blocked")})


@app.get("/api/report/<job_id>/<fmt>")
def api_report(job_id, fmt):
    job = _job(job_id)
    builders = {"xlsx": (reports.to_xlsx, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
                "pdf": (reports.to_pdf, "application/pdf"), "csv": (reports.to_csv, "text/csv"),
                "json": (reports.to_json, "application/json"),
                "rules": (reports.to_rules_zip, "application/zip")}
    if fmt not in builders:
        abort(404)
    results = [r for r in job["results"] if r]
    mode = job.get("mode", "osint")
    meta = {"job_id": job["id"], "label": job.get("label"), "mode": mode,
            "mode_label": enrichers.MODES.get(mode, mode), "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "scan_started": job.get("created"), "scan_finished": job.get("finished"), "ioc_count": len(results)}
    fn, mime = builders[fmt]
    data = fn(results, meta, request.args.get("defang", "1") == "1")
    tag = "".join(c if c.isalnum() else "_" for c in (job.get("label") or ""))[:40]
    if fmt == "rules":
        name = f"SOC_CTI_Detection_Pack_{tag + '_' if tag else ''}{datetime.now():%Y%m%d_%H%M%S}.zip"
    else:
        src = "RF" if mode == "rf" else "OSINT"
        name = f"SOC_CTI_IOC_Report_{src}_{tag + '_' if tag else ''}{datetime.now():%Y%m%d_%H%M%S}.{fmt}"
    return send_file(io.BytesIO(data), mimetype=mime, as_attachment=True, download_name=name)


# --------------------------------------------------------------------------- master database
@app.get("/api/history")
def api_history():
    return jsonify({"scans": db.list_scans(request.args.get("limit", 50, type=int),
                                           request.args.get("offset", 0, type=int)), "stats": db.stats()})


@app.get("/api/history/search")
def api_history_search():
    return jsonify({"results": db.search(request.args.get("q", ""), request.args.get("limit", 200, type=int))})


@app.post("/api/history/<job_id>/delete")
def api_history_delete(job_id):
    with JOBS_LOCK:
        JOBS.pop(job_id, None)
    db.delete_scan(job_id)
    return jsonify({"ok": True})


@app.post("/api/history/clear")
def api_history_clear():
    with JOBS_LOCK:
        JOBS.clear()
    db.clear_history()
    return jsonify({"ok": True})


@app.get("/api/history/export")
def api_history_export():
    return Response(reports.history_csv_stream(db.export_rows()), mimetype="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=SOC_CTI_Master_History_{datetime.now():%Y%m%d_%H%M%S}.csv"})


# --------------------------------------------------------------------------- block register
# BMC Remedy IDs: 2-5 letter prefix (INC incident, CRQ change, WO work order, TAS task, PBI/PKE problem,
# REQ/SRQ/RLM...) followed by digits, usually zero-padded to 15 characters.
REMEDY_RE = re.compile(r"^[A-Z]{2,5}\d{5,15}$")


def normalize_remedy(t):
    return re.sub(r"\s+", "", str(t or "")).upper()[:40]


@app.post("/api/block")
def api_block():
    """Mark IOCs as Blocked (confirmed by the blocking team) or Unblocked. Kept forever, with an audit log."""
    body = request.get_json(silent=True) or {}
    action = "unblock" if body.get("action") == "unblock" else "block"
    iocs = ioc_parser.extract_iocs(body.get("text", ""))
    if not iocs:
        return jsonify({"error": "No valid IPs, domains, URLs or hashes found"}), 400
    ticket = normalize_remedy(body.get("ticket"))
    if not ticket:
        return jsonify({"error": "A BMC Remedy ticket number is required (e.g. INC000012345678 or CRQ000000123456)",
                        "field": "ticket"}), 400
    if not REMEDY_RE.match(ticket) and not body.get("allow_nonstandard"):
        return jsonify({"error": f"'{ticket}' does not look like a BMC Remedy ticket (expected e.g. INC000012345678, "
                                 f"CRQ000000123456, WO0000001234567)", "field": "ticket", "nonstandard": True}), 400
    res = db.set_block(iocs, action, ticket,
                       (body.get("blocked_by") or "").strip()[:120], (body.get("note") or "").strip()[:500])
    summary = {"total": len(res), "action": action, "ticket": ticket,
               "newly_changed": sum(1 for r in res if r["result"] in ("Blocked", "Unblocked")),
               "already": sum(1 for r in res if r["result"].startswith(("Already", "Was not"))),
               "not_in_master": sum(1 for r in res if not r["in_master"])}
    return jsonify({"summary": summary, "results": res, "counts": db.block_counts()})


@app.get("/api/blocklist")
def api_blocklist():
    return jsonify({"items": db.list_blocklist(request.args.get("q", ""), request.args.get("status", ""),
                                               request.args.get("limit", 500, type=int),
                                               request.args.get("offset", 0, type=int)),
                    "counts": db.block_counts()})


@app.get("/api/blocklist/tickets")
def api_block_tickets():
    t = request.args.get("ticket", "").strip()
    if t:
        return jsonify({"ticket": normalize_remedy(t), "iocs": db.ticket_iocs(normalize_remedy(t))})
    return jsonify({"tickets": db.list_tickets(request.args.get("q", ""), request.args.get("limit", 200, type=int))})


@app.get("/api/blocklist/events")
def api_block_events():
    ioc = request.args.get("ioc", "")
    found = ioc_parser.extract_iocs(ioc)
    if not found:
        return jsonify({"events": []})
    return jsonify({"events": db.block_events(db.ioc_key(found[0]["ioc"], found[0]["type"]))})


@app.get("/api/blocklist/export")
def api_blocklist_export():
    return Response(reports.blocklist_csv_stream(db.export_blocklist()), mimetype="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=SOC_CTI_Block_Register_{datetime.now():%Y%m%d_%H%M%S}.csv"})


# --------------------------------------------------------------------------- threat actor hunt
@app.post("/api/hunt")
def api_hunt_start():
    body = request.get_json(silent=True) or {}
    actor = (body.get("actor") or "").strip()[:300]
    if not actor:
        return jsonify({"error": "Enter a threat actor name (e.g. APT29, Lazarus Group, FIN7). Separate aliases with commas."}), 400
    mode = body.get("mode") if body.get("mode") in hunt.MODES else "osint"
    if mode == "rf" and not config.get_key("RF_API_KEY"):
        return jsonify({"error": "Recorded Future hunts need RF_API_KEY - add it under 'API Keys & Sources', "
                                 "or switch to Open Source"}), 400
    try:
        max_per = int(body.get("max_per") or 500)
    except (TypeError, ValueError):
        max_per = 500
    sync = config.IS_VERCEL or bool(body.get("sync"))
    h = hunt.start(actor, mode, max_per, body.get("timeframe") or "-365d", body.get("rf_id") or "", sync=sync)
    if sync:
        return jsonify({"hunt_id": h.id, "status": h.status, "meta": h.meta(), "items": h.results()})
    return jsonify({"hunt_id": h.id})


@app.get("/api/hunt/<hunt_id>")
def api_hunt_status(hunt_id):
    found = hunt.get(hunt_id)
    if not found:
        abort(404)
    meta, items = found
    return jsonify({"meta": meta, "items": items})


@app.get("/api/hunts")
def api_hunts():
    return jsonify({"hunts": db.list_hunts(request.args.get("limit", 50, type=int),
                                           request.args.get("offset", 0, type=int))})


@app.post("/api/hunt/<hunt_id>/delete")
def api_hunt_delete(hunt_id):
    with hunt.HUNTS_LOCK:
        hunt.HUNTS.pop(hunt_id, None)
    db.delete_hunt(hunt_id)
    return jsonify({"ok": True})


@app.get("/api/hunt/<hunt_id>/export/<fmt>")
def api_hunt_export(hunt_id, fmt):
    found = hunt.get(hunt_id)
    if not found or fmt not in ("xlsx", "csv"):
        abort(404)
    meta, items = found
    dfg = request.args.get("defang", "1") == "1"
    verdict = request.args.get("verdict")
    if verdict in ("Malicious", "Suspicious"):
        items = [i for i in items if i["verdict"] == verdict]
    data = reports.hunt_xlsx(meta, items, dfg) if fmt == "xlsx" else reports.hunt_csv(meta, items, dfg)
    mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" if fmt == "xlsx" else "text/csv"
    tag = "".join(c if c.isalnum() else "_" for c in meta["actor"])[:40]
    return send_file(io.BytesIO(data), mimetype=mime, as_attachment=True,
                     download_name=f"SOC_CTI_Actor_Hunt_{tag}_{datetime.now():%Y%m%d_%H%M%S}.{fmt}")


# --------------------------------------------------------------------------- consolidated Detection Pack
def _pack_from_request():
    """source=scan&job=<id>  or  source=history&days=<n|all>;  scope=all|direct"""
    src = request.args.get("source", "scan")
    scope = "direct" if request.args.get("scope") == "direct" else "all"
    if src == "history":
        days = request.args.get("days", "all")
        days = int(days) if str(days).isdigit() and int(days) > 0 else None
        db.flush()
        pk = rulepack.build(db.iter_rule_entries(days), scope=scope)
        label = "master DB - " + (f"last {days} day(s)" if days else "all scans")
    else:
        job = _job(request.args.get("job", ""))
        pk = rulepack.build(rulepack.entries_from_results([r for r in job["results"] if r]), scope=scope)
        label = f"scan {job['id']}" + (f" ({job['label']})" if job.get("label") else "")
    if scope == "direct":
        label += ", rules linked directly to the IOCs only"
    return pk, {"generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "source": label}


@app.get("/api/pack")
def api_pack():
    pk, meta = _pack_from_request()
    return jsonify({**rulepack.summary(pk), "meta": meta})


@app.get("/api/pack/download/<fmt>")
def api_pack_download(fmt):
    pk, meta = _pack_from_request()
    stamp = f"{datetime.now():%Y%m%d_%H%M%S}"
    files = {"zip": (lambda: rulepack.to_zip(pk, meta), "application/zip", f"SOC_CTI_Detection_Pack_{stamp}.zip"),
             "yar": (lambda: rulepack.yara_text(pk, meta).encode("utf-8"), "text/plain", f"SOC_CTI_Detection_Pack_{stamp}.yar"),
             "yml": (lambda: rulepack.sigma_text(pk, meta).encode("utf-8"), "text/yaml", f"SOC_CTI_Detection_Pack_sigma_{stamp}.yml"),
             "aql": (lambda: rulepack.aql_text(pk, meta).encode("utf-8"), "text/plain", f"SOC_CTI_Detection_Pack_QRadar_{stamp}.aql"),
             "csv": (lambda: rulepack.index_csv(pk).encode("utf-8"), "text/csv", f"SOC_CTI_Detection_Pack_index_{stamp}.csv")}
    if fmt not in files:
        abort(404)
    fn, mime, name = files[fmt]
    return send_file(io.BytesIO(fn()), mimetype=mime, as_attachment=True, download_name=name)


# --------------------------------------------------------------------------- Sigma -> QRadar AQL
@app.post("/api/aql")
def api_aql():
    body = request.get_json(silent=True) or {}
    sigma = body.get("sigma") or ""
    if not sigma.strip():
        return jsonify({"error": "Paste a Sigma rule (YAML)"}), 400
    window = (body.get("window") or "").strip().upper() or None
    if window and not window.startswith(("LAST ", "START ")):
        window = None
    try:
        return jsonify(aql.convert(sigma, window))
    except aql.SigmaError as e:
        return jsonify({"error": str(e)}), 400


@app.get("/api/aql/map")
def api_aql_map():
    m = aql.load_map()
    return jsonify({"path": aql.MAP_PATH, "fields": len(m["fields"]), "logsources": len(m["logsources"]),
                    "defaults": {k: v for k, v in m["defaults"].items() if not k.startswith("_")}})


@app.post("/api/cache/clear")
def api_cache_clear():
    enrichers.clear_cache()
    return jsonify({"ok": True})


# --------------------------------------------------------------------------- keys / diagnostics
@app.get("/api/keys")
def api_keys():
    return jsonify({"keys": config.key_status(), "sources": enrichers.SOURCES, "modes": enrichers.MODES,
                    "rf_ready": bool(config.get_key("RF_API_KEY")), "serverless": config.IS_VERCEL,
                    "db": db.backend_info()})


@app.post("/api/keys")
def api_keys_save():
    body = request.get_json(silent=True) or {}
    changed = config.set_keys(body.get("keys") or {}, bool(body.get("persist")), body.get("clear") or [])
    if changed:
        enrichers.reset_breakers()   # cached data stays valid; just let previously failing hosts retry
    return jsonify({"changed": changed, "keys": config.key_status(), "rf_ready": bool(config.get_key("RF_API_KEY"))})


DIAG_HOSTS = ["https://internetdb.shodan.io/8.8.8.8", "https://dns.google/resolve?name=example.com",
              "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=1", "https://www.virustotal.com",
              "https://api.recordedfuture.com", "https://api.abuseipdb.com", "https://urlhaus-api.abuse.ch",
              "https://mb-api.abuse.ch", "https://hashlookup.circl.lu/info", "https://ipwho.is/8.8.8.8",
              "https://rdap.org", "https://crt.sh", "https://urlscan.io", "https://api.greynoise.io",
              "https://api.shodan.io"]


def network_diagnostics():
    import requests

    def check(url):
        host = urlparse(url).netloc
        try:
            enrichers._session.get(url, timeout=(config.CONNECT_TIMEOUT, 8), verify=config.VERIFY_SSL)
            return {"host": host, "ok": True, "detail": "reachable"}
        except requests.exceptions.SSLError as e:
            return {"host": host, "ok": False, "detail": "SSL: " + str(e)[:160]}
        except requests.exceptions.ProxyError:
            return {"host": host, "ok": False, "detail": "Proxy error - check HTTPS_PROXY"}
        except Exception as e:  # noqa: BLE001
            return {"host": host, "ok": False, "detail": f"{e.__class__.__name__}: {str(e)[:120]}"}

    with ThreadPoolExecutor(len(DIAG_HOSTS)) as ex:
        return list(ex.map(check, DIAG_HOSTS))


@app.get("/api/diag")
def api_diag():
    enrichers.reset_breakers()
    return jsonify({"trust_mode": config.TRUST_MODE, "verify_ssl": config.VERIFY_SSL,
                    "results": network_diagnostics()})


if __name__ == "__main__":
    print(f"\n  TLS trust: {config.TRUST_MODE}\n  Master DB: {config.DB_PATH}\n  Checking connectivity to platforms...")
    for r in network_diagnostics():
        print(f"   [{'OK ' if r['ok'] else 'ERR'}] {r['host']:<28} {r['detail'] if not r['ok'] else ''}")
    print(f"\n  SOC CTI IOC Hub running at http://{config.HOST}:{config.PORT}  "
          f"(workers={config.PLATFORM_WORKERS}, window={config.IOC_WINDOW})\n")
    try:
        from waitress import serve   # production-grade multi-threaded server, much faster than the dev server
        serve(app, host=config.HOST, port=config.PORT, threads=config.SERVER_THREADS)
    except ImportError:
        app.run(host=config.HOST, port=config.PORT, debug=False, threaded=True)
