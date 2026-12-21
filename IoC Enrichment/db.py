"""Local master database (SQLite) - scan history, per-IOC results and a persistent lookup cache.

Design for speed:
  * WAL journal -> readers never block the writer.
  * One background writer thread batches all INSERT/UPDATEs into single transactions, so enrichment
    threads never wait on disk I/O.
  * Thread-local read connections (sqlite3 connections are not shareable across threads).
  * Full results stored zlib-compressed (~5-10x smaller); indexed columns kept separate for fast lookup.
"""
import json
import os
import queue
import sqlite3
import threading
import time
import zlib

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
    job_id TEXT PRIMARY KEY, label TEXT, created TEXT, finished TEXT, elapsed_s REAL,
    ioc_count INTEGER, malicious INTEGER DEFAULT 0, suspicious INTEGER DEFAULT 0, status TEXT,
    mode TEXT DEFAULT 'osint');
CREATE TABLE IF NOT EXISTS results(
    id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT, idx INTEGER, ioc TEXT, ioc_key TEXT, type TEXT,
    subtype TEXT, verdict TEXT, score INTEGER, scanned_at TEXT, facts TEXT, blob BLOB);
CREATE INDEX IF NOT EXISTS ix_results_key ON results(ioc_key);
CREATE INDEX IF NOT EXISTS ix_results_job ON results(job_id, idx);
CREATE TABLE IF NOT EXISTS cache(k TEXT PRIMARY KEY, ts REAL, v BLOB);
CREATE TABLE IF NOT EXISTS blocklist(
    ioc_key TEXT PRIMARY KEY, ioc TEXT, type TEXT, status TEXT, first_blocked TEXT, updated_at TEXT,
    ticket TEXT, blocked_by TEXT, note TEXT, remedy_tickets TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS block_events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, ioc_key TEXT, ioc TEXT, action TEXT, at TEXT, ticket TEXT,
    blocked_by TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS ix_block_events ON block_events(ioc_key);
CREATE INDEX IF NOT EXISTS ix_block_events_ticket ON block_events(ticket);
CREATE TABLE IF NOT EXISTS hunts(
    hunt_id TEXT PRIMARY KEY, actor TEXT, mode TEXT, created TEXT, elapsed_s REAL,
    n_mal INTEGER, n_sus INTEGER, meta TEXT);
CREATE TABLE IF NOT EXISTS hunt_iocs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, hunt_id TEXT, ioc TEXT, ioc_key TEXT, type TEXT, subtype TEXT,
    verdict TEXT, score INTEGER, family TEXT, first_seen TEXT, last_seen TEXT, found_by TEXT,
    reference TEXT, context TEXT);
CREATE INDEX IF NOT EXISTS ix_hunt_iocs ON hunt_iocs(hunt_id);
CREATE INDEX IF NOT EXISTS ix_hunt_iocs_key ON hunt_iocs(ioc_key);
"""

_local = threading.local()
_q = queue.Queue()
_started = threading.Event()


def _connect():
    os.makedirs(os.path.dirname(config.DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("PRAGMA temp_store=MEMORY")
    c.execute("PRAGMA cache_size=-16000")  # 16 MB page cache
    return c


def _conn():
    c = getattr(_local, "c", None)
    if c is None:
        c = _local.c = _connect()
    return c


def pack(obj):
    return zlib.compress(json.dumps(obj, separators=(",", ":"), default=str).encode("utf-8"), 6)


def unpack(blob):
    return json.loads(zlib.decompress(blob).decode("utf-8"))


def ioc_key(ioc, typ):
    return ioc if typ == "url" else ioc.lower()


# --------------------------------------------------------------------------- writer
def _writer():
    c = _connect()
    while True:
        batch = [_q.get()]
        while len(batch) < 2000:
            try:
                batch.append(_q.get_nowait())
            except queue.Empty:
                break
        try:
            with c:
                for sql, params in batch:
                    c.execute(sql, params)
        except Exception as e:  # noqa: BLE001
            print(f"[db] write error: {e}")
        finally:
            for _ in batch:
                _q.task_done()


def _put(sql, params=()):
    _q.put((sql, params))


def flush():
    _q.join()


def init():
    if _started.is_set():
        return
    c = _connect()
    c.executescript(SCHEMA)
    if "mode" not in {r[1] for r in c.execute("PRAGMA table_info(scans)")}:
        c.execute("ALTER TABLE scans ADD COLUMN mode TEXT DEFAULT 'osint'")   # migrate pre-mode databases
    if "remedy_tickets" not in {r[1] for r in c.execute("PRAGMA table_info(blocklist)")}:
        # migrate pre-Remedy databases: back-fill the ticket history from the audit trail
        c.execute("ALTER TABLE blocklist ADD COLUMN remedy_tickets TEXT DEFAULT ''")
        c.execute("UPDATE blocklist SET remedy_tickets = COALESCE((SELECT GROUP_CONCAT(t, '; ') FROM "
                  "(SELECT DISTINCT e.ticket AS t FROM block_events e WHERE e.ioc_key = blocklist.ioc_key "
                  "AND COALESCE(e.ticket,'') <> '' ORDER BY e.id)), '')")
    c.execute("CREATE INDEX IF NOT EXISTS ix_block_events_ticket ON block_events(ticket)")
    c.execute("DELETE FROM cache WHERE ts < ?", (time.time() - config.CACHE_TTL,))
    c.commit()
    c.close()
    threading.Thread(target=_writer, daemon=True, name="db-writer").start()
    _started.set()


# --------------------------------------------------------------------------- scans / results
def save_scan_start(job):
    _put("INSERT OR REPLACE INTO scans(job_id,label,created,ioc_count,status,mode) VALUES(?,?,?,?,?,?)",
         (job["id"], job.get("label") or "", job["created"], job["total"], "running", job.get("mode") or "osint"))


def save_result(job_id, res, scanned_at):
    # Only persist sources that returned something - errors/skips are noise and waste space.
    slim = {**res, "platforms": [p for p in res.get("platforms", []) if p.get("status") in ("ok", "no_data")]}
    _put("INSERT INTO results(job_id,idx,ioc,ioc_key,type,subtype,verdict,score,scanned_at,facts,blob) "
         "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
         (job_id, res.get("index", 0), res["ioc"], ioc_key(res["ioc"], res["type"]), res["type"],
          (res.get("facts") or {}).get("hash_type") or "", res.get("verdict"), res.get("score", 0), scanned_at,
          json.dumps(res.get("facts") or {}, default=str), pack(slim)))


def finish_scan(job_id, finished, elapsed, malicious, suspicious):
    _put("UPDATE scans SET finished=?, elapsed_s=?, malicious=?, suspicious=?, status='complete' WHERE job_id=?",
         (finished, round(elapsed, 2), malicious, suspicious, job_id))
    flush()


def ioc_history(keys):
    """Batch 'seen before' lookup -> {ioc_key: {times_seen, first_seen, last_seen, last_verdict, last_score}}."""
    out, keys = {}, list(dict.fromkeys(keys))
    c = _conn()
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        ph = ",".join("?" * len(chunk))
        rows = c.execute(
            f"SELECT r.ioc_key, g.c, g.f, r.scanned_at, r.verdict, r.score FROM results r JOIN "
            f"(SELECT ioc_key, MAX(id) mid, COUNT(*) c, MIN(scanned_at) f FROM results "
            f"WHERE ioc_key IN ({ph}) GROUP BY ioc_key) g ON r.id = g.mid", chunk).fetchall()
        for k, cnt, first, last, verdict, score in rows:
            out[k] = {"times_seen": cnt, "first_seen": first, "last_seen": last, "last_verdict": verdict,
                      "last_score": score}
    return out


def list_scans(limit=50, offset=0):
    rows = _conn().execute("SELECT job_id,label,created,finished,elapsed_s,ioc_count,malicious,suspicious,status,"
                           "COALESCE(mode,'osint') FROM scans ORDER BY created DESC LIMIT ? OFFSET ?",
                           (limit, offset)).fetchall()
    cols = ["job_id", "label", "created", "finished", "elapsed_s", "ioc_count", "malicious", "suspicious", "status",
            "mode"]
    return [dict(zip(cols, r)) for r in rows]


def get_scan(job_id):
    r = _conn().execute("SELECT job_id,label,created,finished,elapsed_s,ioc_count,COALESCE(mode,'osint') "
                        "FROM scans WHERE job_id=?", (job_id,)).fetchone()
    if not r:
        return None
    return dict(zip(["job_id", "label", "created", "finished", "elapsed_s", "ioc_count", "mode"], r))


def get_scan_results(job_id):
    return [unpack(b) for (b,) in _conn().execute("SELECT blob FROM results WHERE job_id=? ORDER BY idx",
                                                  (job_id,))]


def search(q, limit=200):
    q = (q or "").strip()
    if not q:
        return []
    rows = _conn().execute(
        "SELECT r.job_id, s.label, r.ioc, r.type, r.subtype, r.verdict, r.score, r.scanned_at, "
        "COALESCE(s.mode,'osint'), COALESCE(b.status,''), COALESCE(b.first_blocked,''), COALESCE(b.ticket,'') "
        "FROM results r LEFT JOIN scans s ON s.job_id = r.job_id LEFT JOIN blocklist b ON b.ioc_key = r.ioc_key "
        "WHERE r.ioc_key LIKE ? ORDER BY r.id DESC LIMIT ?",
        (f"%{q.lower()}%", limit)).fetchall()
    cols = ["job_id", "label", "ioc", "type", "subtype", "verdict", "score", "scanned_at", "mode", "block_status",
            "blocked_at", "block_ticket"]
    return [dict(zip(cols, r)) for r in rows]


def delete_scan(job_id):
    _put("DELETE FROM results WHERE job_id=?", (job_id,))
    _put("DELETE FROM scans WHERE job_id=?", (job_id,))
    flush()


def clear_history():
    _put("DELETE FROM results")
    _put("DELETE FROM scans")
    flush()
    c = _connect()
    c.execute("VACUUM")
    c.close()


def export_rows():
    """Generator over every stored result (streamed - constant memory), with the current block status."""
    cur = _connect().execute(
        "SELECT r.scanned_at, r.job_id, s.label, COALESCE(s.mode,'osint'), r.ioc, r.type, r.subtype, r.verdict, "
        "r.score, COALESCE(b.status,''), COALESCE(b.first_blocked,''), COALESCE(b.ticket,''), r.facts "
        "FROM results r LEFT JOIN scans s ON s.job_id = r.job_id "
        "LEFT JOIN blocklist b ON b.ioc_key = r.ioc_key ORDER BY r.id")
    for row in cur:
        yield row[:-1], json.loads(row[-1] or "{}")


def stats():
    c = _conn()
    scans = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    results, uniq = c.execute("SELECT COUNT(*), COUNT(DISTINCT ioc_key) FROM results").fetchone()
    cache = c.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
    blocked = c.execute("SELECT COUNT(*) FROM blocklist WHERE status='Blocked'").fetchone()[0]
    size = os.path.getsize(config.DB_PATH) if os.path.exists(config.DB_PATH) else 0
    return {"scans": scans, "results": results, "unique_iocs": uniq, "cache_entries": cache, "blocked": blocked,
            "size_mb": round(size / 1048576, 2)}


# --------------------------------------------------------------------------- block register
def block_status(keys):
    """{ioc_key: {status, first_blocked, updated_at, ticket, blocked_by, note, remedy_tickets}} for the given keys.
    `ticket` is the BMC Remedy ticket of the latest action; `remedy_tickets` every Remedy ticket ever used."""
    out, keys = {}, list(dict.fromkeys(keys))
    c = _conn()
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        ph = ",".join("?" * len(chunk))
        for k, st, fb, up, tk, by, nt, rt in c.execute(
                f"SELECT ioc_key,status,first_blocked,updated_at,ticket,blocked_by,note,remedy_tickets FROM blocklist "
                f"WHERE ioc_key IN ({ph})", chunk):
            out[k] = {"status": st, "first_blocked": fb, "updated_at": up, "ticket": tk, "blocked_by": by, "note": nt,
                      "remedy_tickets": rt or tk or ""}
    return out


def merge_tickets(existing, ticket):
    """'INC1; CRQ2' + 'INC3' -> 'INC1; CRQ2; INC3' (de-duplicated, order kept)."""
    items = [t.strip() for t in (existing or "").split(";") if t.strip()]
    if ticket and ticket.upper() not in {t.upper() for t in items}:
        items.append(ticket)
    return "; ".join(items)


def set_block(iocs, action, ticket="", blocked_by="", note="", when=None):
    """Mark IOCs Blocked / Unblocked. iocs: [{"ioc","type"}]. Returns one result dict per IOC."""
    when = when or time.strftime("%Y-%m-%dT%H:%M:%S")
    status = "Blocked" if action == "block" else "Unblocked"
    keys = [ioc_key(i["ioc"], i["type"]) for i in iocs]
    before = block_status(keys)
    hist = ioc_history(keys)
    out = []
    for it, k in zip(iocs, keys):
        prev = before.get(k)
        h = hist.get(k)
        first = (prev or {}).get("first_blocked") if prev and prev.get("status") == "Blocked" else None
        if status == "Blocked":
            first = first or when
            result = "Already blocked - details updated" if prev and prev.get("status") == "Blocked" else "Blocked"
        else:
            first = (prev or {}).get("first_blocked")
            result = "Unblocked" if prev and prev.get("status") == "Blocked" else "Was not blocked - recorded as Unblocked"
        tickets = merge_tickets((prev or {}).get("remedy_tickets"), ticket)
        _put("INSERT INTO blocklist(ioc_key,ioc,type,status,first_blocked,updated_at,ticket,blocked_by,note,remedy_tickets) "
             "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ioc_key) DO UPDATE SET status=excluded.status, "
             "first_blocked=excluded.first_blocked, updated_at=excluded.updated_at, ticket=excluded.ticket, "
             "blocked_by=excluded.blocked_by, note=excluded.note, remedy_tickets=excluded.remedy_tickets",
             (k, it["ioc"], it["type"], status, first, when, ticket, blocked_by, note, tickets))
        _put("INSERT INTO block_events(ioc_key,ioc,action,at,ticket,blocked_by,note) VALUES(?,?,?,?,?,?,?)",
             (k, it["ioc"], status, when, ticket, blocked_by, note))
        out.append({"ioc": it["ioc"], "type": it["type"], "result": result,
                    "previous_status": (prev or {}).get("status") or "", "status": status,
                    "previous_ticket": (prev or {}).get("ticket") or "", "remedy_tickets": tickets,
                    "in_master": bool(h), "times_seen": (h or {}).get("times_seen", 0),
                    "last_verdict": (h or {}).get("last_verdict") or "", "last_seen": (h or {}).get("last_seen") or ""})
    flush()
    return out


def list_blocklist(q="", status="", limit=500, offset=0):
    sql = ("SELECT b.ioc, b.type, b.status, b.first_blocked, b.updated_at, b.ticket, b.blocked_by, b.note, "
           "(SELECT r.verdict FROM results r WHERE r.ioc_key=b.ioc_key ORDER BY r.id DESC LIMIT 1), "
           "(SELECT COUNT(*) FROM results r WHERE r.ioc_key=b.ioc_key), b.remedy_tickets FROM blocklist b WHERE 1=1")
    args = []
    if q:   # IOC or any BMC Remedy ticket the IOC was ever blocked / unblocked under
        sql += (" AND (b.ioc_key LIKE ? OR UPPER(COALESCE(b.remedy_tickets,'')) LIKE ? OR UPPER(COALESCE(b.ticket,'')) LIKE ?"
                " OR b.ioc_key IN (SELECT e.ioc_key FROM block_events e WHERE UPPER(COALESCE(e.ticket,'')) LIKE ?))")
        qq = q.strip()
        args += [f"%{qq.lower()}%"] + [f"%{qq.upper()}%"] * 3
    if status:
        sql += " AND b.status=?"
        args.append(status)
    sql += " ORDER BY b.updated_at DESC LIMIT ? OFFSET ?"
    args += [limit, offset]
    cols = ["ioc", "type", "status", "first_blocked", "updated_at", "ticket", "blocked_by", "note", "last_verdict",
            "times_seen", "remedy_tickets"]
    return [dict(zip(cols, r)) for r in _conn().execute(sql, args)]


def list_tickets(q="", limit=200):
    """One row per BMC Remedy ticket: IOC count, blocked / unblocked counts, first / last use, who."""
    sql = ("SELECT ticket, COUNT(DISTINCT ioc_key), SUM(action='Blocked'), SUM(action='Unblocked'), MIN(at), MAX(at), "
           "GROUP_CONCAT(DISTINCT NULLIF(blocked_by,'')) FROM block_events WHERE COALESCE(ticket,'') <> ''")
    args = []
    if q:
        sql += " AND UPPER(ticket) LIKE ?"
        args.append(f"%{q.strip().upper()}%")
    sql += " GROUP BY ticket ORDER BY MAX(at) DESC LIMIT ?"
    args.append(limit)
    cols = ["ticket", "iocs", "blocked", "unblocked", "first_at", "last_at", "blocked_by"]
    return [dict(zip(cols, r)) for r in _conn().execute(sql, args)]


def ticket_iocs(ticket):
    """Every IOC actioned under one BMC Remedy ticket, with its current status."""
    rows = _conn().execute(
        "SELECT e.ioc, b.type, e.action, e.at, e.blocked_by, e.note, b.status, b.ticket FROM block_events e "
        "LEFT JOIN blocklist b ON b.ioc_key = e.ioc_key WHERE UPPER(e.ticket) = ? ORDER BY e.id", (ticket.strip().upper(),))
    cols = ["ioc", "type", "action", "at", "blocked_by", "note", "current_status", "current_ticket"]
    return [dict(zip(cols, r)) for r in rows]


def block_counts():
    c = _conn()
    return dict(c.execute("SELECT status, COUNT(*) FROM blocklist GROUP BY status").fetchall())


def block_events(ioc_k):
    return [dict(zip(["action", "at", "ticket", "blocked_by", "note"], r)) for r in _conn().execute(
        "SELECT action, at, ticket, blocked_by, note FROM block_events WHERE ioc_key=? ORDER BY id", (ioc_k,))]


def export_blocklist():
    cur = _connect().execute(
        "SELECT b.ioc, b.type, b.status, b.first_blocked, b.updated_at, b.ticket, b.blocked_by, b.note, "
        "(SELECT r.verdict FROM results r WHERE r.ioc_key=b.ioc_key ORDER BY r.id DESC LIMIT 1), "
        "(SELECT COUNT(*) FROM results r WHERE r.ioc_key=b.ioc_key), "
        "(SELECT GROUP_CONCAT(e.at || ' ' || e.action || COALESCE(' (Remedy ' || NULLIF(e.ticket,'') || ')',''), ' | ') "
        " FROM block_events e WHERE e.ioc_key=b.ioc_key), b.remedy_tickets FROM blocklist b ORDER BY b.updated_at DESC")
    yield from cur


# --------------------------------------------------------------------------- persistent lookup cache
def cache_get(k, ttl):
    r = _conn().execute("SELECT ts, v FROM cache WHERE k=?", (k,)).fetchone()
    if not r or time.time() - r[0] > ttl:
        return None
    return r[0], unpack(r[1])


def cache_set(k, ts, value):
    _put("INSERT OR REPLACE INTO cache(k,ts,v) VALUES(?,?,?)", (k, ts, pack(value)))


def cache_clear():
    _put("DELETE FROM cache")
    flush()


# --------------------------------------------------------------------------- threat actor hunts
_HUNT_COLS = ["ioc", "type", "hash_type", "verdict", "score", "family", "first_seen", "last_seen", "found_by",
              "reference", "context"]


def save_hunt(meta, items):
    """Persist one hunt + its IOCs (single batched transaction via the writer thread)."""
    slim = {k: v for k, v in meta.items() if k not in ("tasks_total", "tasks_done")}
    _put("INSERT OR REPLACE INTO hunts(hunt_id,actor,mode,created,elapsed_s,n_mal,n_sus,meta) VALUES(?,?,?,?,?,?,?,?)",
         (meta["hunt_id"], meta["actor"], meta["mode"], meta["created"], meta["elapsed_s"], meta["n_mal"],
          meta["n_sus"], json.dumps(slim, default=str)))
    _put("DELETE FROM hunt_iocs WHERE hunt_id=?", (meta["hunt_id"],))
    for it in items:
        _put("INSERT INTO hunt_iocs(hunt_id,ioc,ioc_key,type,subtype,verdict,score,family,first_seen,last_seen,"
             "found_by,reference,context) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (meta["hunt_id"], it["ioc"], ioc_key(it["ioc"], it["type"]), it["type"], it.get("hash_type") or "",
              it["verdict"], it["score"], it.get("family"), it.get("first_seen"), it.get("last_seen"),
              it.get("found_by"), it.get("reference"), it.get("context")))
    flush()


def list_hunts(limit=50, offset=0):
    rows = _conn().execute("SELECT hunt_id, actor, mode, created, elapsed_s, n_mal, n_sus FROM hunts "
                           "ORDER BY created DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return [dict(zip(["hunt_id", "actor", "mode", "created", "elapsed_s", "n_mal", "n_sus"], r)) for r in rows]


def get_hunt(hunt_id):
    c = _conn()
    r = c.execute("SELECT meta FROM hunts WHERE hunt_id=?", (hunt_id,)).fetchone()
    if not r:
        return None
    meta = json.loads(r[0] or "{}")
    meta["status"] = "complete"
    rows = c.execute("SELECT ioc, type, subtype, verdict, score, family, first_seen, last_seen, found_by, reference, "
                     "context, ioc_key FROM hunt_iocs WHERE hunt_id=? ORDER BY verdict='Malicious' DESC, score DESC, ioc",
                     (hunt_id,)).fetchall()
    items = [dict(zip(_HUNT_COLS, row[:-1])) for row in rows]
    keys = [row[-1] for row in rows]
    hist, blocks = ioc_history(keys), block_status(keys)      # always current, not as-of-hunt
    for it, k in zip(items, keys):
        it["hash_type"] = it["hash_type"] or None
        it["history"], it["block"] = hist.get(k), blocks.get(k)
    return meta, items


def delete_hunt(hunt_id):
    _put("DELETE FROM hunt_iocs WHERE hunt_id=?", (hunt_id,))
    _put("DELETE FROM hunts WHERE hunt_id=?", (hunt_id,))
    flush()


# --------------------------------------------------------------------------- detection pack across history
def iter_rule_entries(days=None):
    """(ioc, rule) for every RF detection rule stored in the master DB (optionally only the last N days).
    Streams result blobs one at a time - constant memory even for large histories."""
    sql = "SELECT r.ioc, r.blob FROM results r WHERE r.blob IS NOT NULL"
    args = []
    if days:
        import datetime as _dt
        sql += " AND r.scanned_at >= ?"
        args.append((_dt.datetime.now() - _dt.timedelta(days=int(days))).isoformat(timespec="seconds"))
    for ioc, blob in _connect().execute(sql + " ORDER BY r.id", args):
        try:
            res = unpack(blob)
        except Exception:  # noqa: BLE001
            continue
        for p in res.get("platforms") or []:
            if p.get("key") == "rf_rules" and p.get("status") == "ok":
                for ru in (p.get("data") or {}).get("rules") or []:
                    yield ioc, ru
