"""Master database (SQLite locally, or PostgreSQL via DATABASE_URL on Vercel/cloud).

Design for speed & serverless compatibility:
  * Local SQLite: WAL journal + background writer thread batching INSERT/UPDATEs.
  * Vercel / Serverless: synchronous transactional writes (no background queue lost on freeze).
  * PostgreSQL (pg8000): bounded connection pool + automatic reconnect for Neon / Supabase / Vercel Postgres.
  * Full results stored zlib-compressed (~5-10x smaller); indexed columns kept separate for fast lookup.
"""
from contextlib import contextmanager
import json
import os
import queue
import sqlite3
import ssl
import threading
import time
from urllib.parse import parse_qs, unquote, urlparse
import zlib

import config

IS_POSTGRES = bool(config.DATABASE_URL)
SYNC_WRITES = IS_POSTGRES or config.IS_VERCEL
PG_POOL_SIZE = max(2, int(os.getenv("PG_POOL_SIZE", "8")))

SCHEMA_SQLITE = """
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

SCHEMA_PG = [
    """CREATE TABLE IF NOT EXISTS scans(
        job_id TEXT PRIMARY KEY, label TEXT, created TEXT, finished TEXT, elapsed_s DOUBLE PRECISION,
        ioc_count INTEGER, malicious INTEGER DEFAULT 0, suspicious INTEGER DEFAULT 0, status TEXT,
        mode TEXT DEFAULT 'osint')""",
    """CREATE TABLE IF NOT EXISTS results(
        id SERIAL PRIMARY KEY, job_id TEXT, idx INTEGER, ioc TEXT, ioc_key TEXT, type TEXT,
        subtype TEXT, verdict TEXT, score INTEGER, scanned_at TEXT, facts TEXT, blob BYTEA)""",
    "CREATE INDEX IF NOT EXISTS ix_results_key ON results(ioc_key)",
    "CREATE INDEX IF NOT EXISTS ix_results_job ON results(job_id, idx)",
    "CREATE TABLE IF NOT EXISTS cache(k TEXT PRIMARY KEY, ts DOUBLE PRECISION, v BYTEA)",
    """CREATE TABLE IF NOT EXISTS blocklist(
        ioc_key TEXT PRIMARY KEY, ioc TEXT, type TEXT, status TEXT, first_blocked TEXT, updated_at TEXT,
        ticket TEXT, blocked_by TEXT, note TEXT, remedy_tickets TEXT DEFAULT '')""",
    """CREATE TABLE IF NOT EXISTS block_events(
        id SERIAL PRIMARY KEY, ioc_key TEXT, ioc TEXT, action TEXT, at TEXT, ticket TEXT,
        blocked_by TEXT, note TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_block_events ON block_events(ioc_key)",
    "CREATE INDEX IF NOT EXISTS ix_block_events_ticket ON block_events(ticket)",
    """CREATE TABLE IF NOT EXISTS hunts(
        hunt_id TEXT PRIMARY KEY, actor TEXT, mode TEXT, created TEXT, elapsed_s DOUBLE PRECISION,
        n_mal INTEGER, n_sus INTEGER, meta TEXT)""",
    """CREATE TABLE IF NOT EXISTS hunt_iocs(
        id SERIAL PRIMARY KEY, hunt_id TEXT, ioc TEXT, ioc_key TEXT, type TEXT, subtype TEXT,
        verdict TEXT, score INTEGER, family TEXT, first_seen TEXT, last_seen TEXT, found_by TEXT,
        reference TEXT, context TEXT)""",
    "CREATE INDEX IF NOT EXISTS ix_hunt_iocs ON hunt_iocs(hunt_id)",
    "CREATE INDEX IF NOT EXISTS ix_hunt_iocs_key ON hunt_iocs(ioc_key)",
]

_local = threading.local()
_q = queue.Queue()
_started = threading.Event()
_init_lock = threading.Lock()
_sqlite_write_lock = threading.Lock()
_pg_pool = queue.Queue(maxsize=PG_POOL_SIZE)
_pg_slots = threading.BoundedSemaphore(PG_POOL_SIZE)


def _pg_connect():
    import pg8000.dbapi

    u = urlparse(config.DATABASE_URL)
    qs = parse_qs(u.query or "")
    sslmode = (qs.get("sslmode", [""])[0] or "").lower()
    host = u.hostname or "localhost"
    if sslmode == "disable" or (not sslmode and host in ("localhost", "127.0.0.1")):
        ssl_ctx = None
    else:
        try:
            import certifi
            ssl_ctx = ssl.create_default_context(cafile=certifi.where())
        except ImportError:
            ssl_ctx = ssl.create_default_context()
        if sslmode in ("allow", "prefer") or os.getenv("PG_SSL_NO_VERIFY", "").lower() in ("1", "true"):
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
    return pg8000.dbapi.connect(
        user=unquote(u.username or ""),
        password=unquote(u.password or ""),
        host=host,
        port=u.port or 5432,
        database=(u.path or "").lstrip("/") or "postgres",
        ssl_context=ssl_ctx,
        timeout=15,
    )


def _close_quiet(c):
    try:
        c.close()
    except Exception:  # noqa: BLE001
        pass


@contextmanager
def _pg_conn():
    _pg_slots.acquire()
    c = None
    try:
        try:
            c = _pg_pool.get_nowait()
        except queue.Empty:
            c = _pg_connect()
        yield c
    except Exception:
        _close_quiet(c)
        c = None
        raise
    finally:
        if c is not None:
            try:
                _pg_pool.put_nowait(c)
            except queue.Full:
                _close_quiet(c)
        _pg_slots.release()


def _is_conn_err(exc):
    name = exc.__class__.__name__.lower()
    return isinstance(exc, (OSError, BrokenPipeError, EOFError, ssl.SSLError)) or "interface" in name or "operational" in name


def _pg_run(fn):
    for attempt in (0, 1):
        try:
            with _pg_conn() as c:
                return fn(c)
        except Exception as e:  # noqa: BLE001
            if attempt == 0 and _is_conn_err(e):
                continue
            raise


def _qsql(sql):
    return sql.replace("?", "%s") if IS_POSTGRES else sql


def _connect_sqlite():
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
        c = _local.c = _connect_sqlite()
    return c


def _query_all(sql, params=()):
    if IS_POSTGRES:
        q = _qsql(sql)

        def fn(c):
            cur = c.cursor()
            cur.execute(q, tuple(params))
            rows = cur.fetchall()
            cur.close()
            c.commit()
            return rows

        return _pg_run(fn)
    return _conn().execute(sql, params).fetchall()


def _query_one(sql, params=()):
    rows = _query_all(sql, params)
    return rows[0] if rows else None


def _exec_sync(ops):
    if not ops:
        return
    if IS_POSTGRES:
        def fn(c):
            cur = c.cursor()
            try:
                for sql, params in ops:
                    cur.execute(_qsql(sql), tuple(params))
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                cur.close()

        _pg_run(fn)
        return
    with _sqlite_write_lock:
        c = _conn()
        with c:
            for sql, params in ops:
                c.execute(sql, params)


def _exec_many(sql, rows):
    if not rows:
        return
    if IS_POSTGRES:
        q = _qsql(sql)

        def fn(c):
            cur = c.cursor()
            try:
                cur.executemany(q, [tuple(r) for r in rows])
                c.commit()
            except Exception:
                c.rollback()
                raise
            finally:
                cur.close()

        _pg_run(fn)
        return
    if SYNC_WRITES:
        with _sqlite_write_lock:
            c = _conn()
            with c:
                c.executemany(sql, rows)
        return
    for r in rows:
        _q.put((sql, r))


def pack(obj):
    return zlib.compress(json.dumps(obj, separators=(",", ":"), default=str).encode("utf-8"), 6)


def unpack(blob):
    return json.loads(zlib.decompress(bytes(blob)).decode("utf-8"))


def ioc_key(ioc, typ):
    return ioc if typ == "url" else ioc.lower()


# --------------------------------------------------------------------------- writer
def _writer():
    c = _connect_sqlite()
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
    if SYNC_WRITES:
        _exec_sync([(sql, params)])
    else:
        _q.put((sql, params))


def flush():
    if not SYNC_WRITES:
        _q.join()


def backend_info():
    if IS_POSTGRES:
        return {"backend": "postgres", "persistent": True, "detail": "PostgreSQL (DATABASE_URL)"}
    if config.IS_VERCEL:
        return {"backend": "sqlite", "persistent": False,
                "detail": "Ephemeral /tmp SQLite (add DATABASE_URL in Vercel env for persistence)"}
    return {"backend": "sqlite", "persistent": True, "detail": f"SQLite ({config.DB_PATH})"}


def init():
    if _started.is_set():
        return
    with _init_lock:
        if _started.is_set():
            return
        if IS_POSTGRES:
            def fn(c):
                cur = c.cursor()
                cur.execute("SELECT to_regclass('public.hunt_iocs')")
                exists = cur.fetchone()[0] is not None
                if not exists:
                    for stmt in SCHEMA_PG:
                        cur.execute(stmt)
                cur.execute("DELETE FROM cache WHERE ts < %s", (time.time() - config.CACHE_TTL,))
                c.commit()
                cur.close()

            try:
                _pg_run(fn)
            except Exception:  # noqa: BLE001
                _pg_run(fn)
            _started.set()
            return
        c = _connect_sqlite()
        c.executescript(SCHEMA_SQLITE)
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
        if not SYNC_WRITES:
            threading.Thread(target=_writer, daemon=True, name="db-writer").start()
        _started.set()


# --------------------------------------------------------------------------- scans / results
def save_scan_start(job):
    _put("INSERT INTO scans(job_id,label,created,ioc_count,status,mode) VALUES(?,?,?,?,?,?) "
         "ON CONFLICT(job_id) DO UPDATE SET label=excluded.label, created=excluded.created, "
         "ioc_count=excluded.ioc_count, status=excluded.status, mode=excluded.mode",
         (job["id"], job.get("label") or "", job["created"], job["total"], "running", job.get("mode") or "osint"))


def _result_row(job_id, res, scanned_at):
    slim = {**res, "platforms": [p for p in res.get("platforms", []) if p.get("status") in ("ok", "no_data")]}
    return (job_id, res.get("index", 0), res["ioc"], ioc_key(res["ioc"], res["type"]), res["type"],
            (res.get("facts") or {}).get("hash_type") or "", res.get("verdict"), res.get("score", 0), scanned_at,
            json.dumps(res.get("facts") or {}, default=str), pack(slim))


def save_result(job_id, res, scanned_at):
    # Only persist sources that returned something - errors/skips are noise and waste space.
    _put("INSERT INTO results(job_id,idx,ioc,ioc_key,type,subtype,verdict,score,scanned_at,facts,blob) "
         "VALUES(?,?,?,?,?,?,?,?,?,?,?)", _result_row(job_id, res, scanned_at))


def save_results_batch(job_id, results, scanned_at):
    rows = [_result_row(job_id, res, scanned_at) for res in results if res]
    _exec_many("INSERT INTO results(job_id,idx,ioc,ioc_key,type,subtype,verdict,score,scanned_at,facts,blob) "
               "VALUES(?,?,?,?,?,?,?,?,?,?,?)", rows)


def scan_verdict_counts(job_id):
    rows = _query_all("SELECT verdict, COUNT(*) FROM results WHERE job_id=? GROUP BY verdict", (job_id,))
    counts = dict(rows)
    return counts.get("Malicious", 0), counts.get("Suspicious", 0)


def finish_scan(job_id, finished, elapsed, malicious, suspicious):
    _put("UPDATE scans SET finished=?, elapsed_s=?, malicious=?, suspicious=?, status='complete' WHERE job_id=?",
         (finished, round(elapsed, 2), malicious, suspicious, job_id))
    flush()


def ioc_history(keys):
    """Batch 'seen before' lookup -> {ioc_key: {times_seen, first_seen, last_seen, last_verdict, last_score}}."""
    out, keys = {}, list(dict.fromkeys(keys))
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        ph = ",".join("?" * len(chunk))
        rows = _query_all(
            f"SELECT r.ioc_key, g.c, g.f, r.scanned_at, r.verdict, r.score FROM results r JOIN "
            f"(SELECT ioc_key, MAX(id) mid, COUNT(*) c, MIN(scanned_at) f FROM results "
            f"WHERE ioc_key IN ({ph}) GROUP BY ioc_key) g ON r.id = g.mid", chunk)
        for k, cnt, first, last, verdict, score in rows:
            out[k] = {"times_seen": cnt, "first_seen": first, "last_seen": last, "last_verdict": verdict,
                      "last_score": score}
    return out


def list_scans(limit=50, offset=0):
    rows = _query_all("SELECT job_id,label,created,finished,elapsed_s,ioc_count,malicious,suspicious,status,"
                      "COALESCE(mode,'osint') FROM scans ORDER BY created DESC LIMIT ? OFFSET ?",
                      (limit, offset))
    cols = ["job_id", "label", "created", "finished", "elapsed_s", "ioc_count", "malicious", "suspicious", "status",
            "mode"]
    return [dict(zip(cols, r)) for r in rows]


def get_scan(job_id):
    r = _query_one("SELECT job_id,label,created,finished,elapsed_s,ioc_count,COALESCE(mode,'osint') "
                   "FROM scans WHERE job_id=?", (job_id,))
    if not r:
        return None
    return dict(zip(["job_id", "label", "created", "finished", "elapsed_s", "ioc_count", "mode"], r))


def get_scan_results(job_id):
    return [unpack(b) for (b,) in _query_all("SELECT blob FROM results WHERE job_id=? ORDER BY idx", (job_id,))]


def search(q, limit=200):
    q = (q or "").strip()
    if not q:
        return []
    rows = _query_all(
        "SELECT r.job_id, s.label, r.ioc, r.type, r.subtype, r.verdict, r.score, r.scanned_at, "
        "COALESCE(s.mode,'osint'), COALESCE(b.status,''), COALESCE(b.first_blocked,''), COALESCE(b.ticket,'') "
        "FROM results r LEFT JOIN scans s ON s.job_id = r.job_id LEFT JOIN blocklist b ON b.ioc_key = r.ioc_key "
        "WHERE r.ioc_key LIKE ? ORDER BY r.id DESC LIMIT ?",
        (f"%{q.lower()}%", limit))
    cols = ["job_id", "label", "ioc", "type", "subtype", "verdict", "score", "scanned_at", "mode", "block_status",
            "blocked_at", "block_ticket"]
    return [dict(zip(cols, r)) for r in rows]


def delete_scan(job_id):
    if SYNC_WRITES:
        _exec_sync([("DELETE FROM results WHERE job_id=?", (job_id,)),
                    ("DELETE FROM scans WHERE job_id=?", (job_id,))])
        return
    _put("DELETE FROM results WHERE job_id=?", (job_id,))
    _put("DELETE FROM scans WHERE job_id=?", (job_id,))
    flush()


def clear_history():
    if SYNC_WRITES:
        _exec_sync([("DELETE FROM results", ()), ("DELETE FROM scans", ())])
        if not IS_POSTGRES:
            c = _connect_sqlite()
            c.execute("VACUUM")
            c.close()
        return
    _put("DELETE FROM results")
    _put("DELETE FROM scans")
    flush()
    c = _connect_sqlite()
    c.execute("VACUUM")
    c.close()


def export_rows():
    """Generator over every stored result, with the current block status."""
    sql = ("SELECT r.scanned_at, r.job_id, s.label, COALESCE(s.mode,'osint'), r.ioc, r.type, r.subtype, r.verdict, "
           "r.score, COALESCE(b.status,''), COALESCE(b.first_blocked,''), COALESCE(b.ticket,''), r.facts "
           "FROM results r LEFT JOIN scans s ON s.job_id = r.job_id "
           "LEFT JOIN blocklist b ON b.ioc_key = r.ioc_key ORDER BY r.id")
    if IS_POSTGRES:
        for row in _query_all(sql):
            yield row[:-1], json.loads(row[-1] or "{}")
        return
    c = _connect_sqlite()
    try:
        for row in c.execute(sql):
            yield row[:-1], json.loads(row[-1] or "{}")
    finally:
        c.close()


def stats():
    scans = _query_one("SELECT COUNT(*) FROM scans")[0]
    results, uniq = _query_one("SELECT COUNT(*), COUNT(DISTINCT ioc_key) FROM results")
    cache = _query_one("SELECT COUNT(*) FROM cache")[0]
    blocked = _query_one("SELECT COUNT(*) FROM blocklist WHERE status='Blocked'")[0]
    if IS_POSTGRES:
        try:
            size = _query_one("SELECT pg_database_size(current_database())")[0] or 0
        except Exception:  # noqa: BLE001
            size = 0
    else:
        size = os.path.getsize(config.DB_PATH) if os.path.exists(config.DB_PATH) else 0
    return {"scans": scans, "results": results, "unique_iocs": uniq, "cache_entries": cache, "blocked": blocked,
            "size_mb": round(size / 1048576, 2)}


# --------------------------------------------------------------------------- block register
def block_status(keys):
    """{ioc_key: {status, first_blocked, updated_at, ticket, blocked_by, note, remedy_tickets}} for the given keys.
    `ticket` is the BMC Remedy ticket of the latest action; `remedy_tickets` every Remedy ticket ever used."""
    out, keys = {}, list(dict.fromkeys(keys))
    for i in range(0, len(keys), 500):
        chunk = keys[i:i + 500]
        ph = ",".join("?" * len(chunk))
        for k, st, fb, up, tk, by, nt, rt in _query_all(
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
    out, ops = [], []
    sql_bl = ("INSERT INTO blocklist(ioc_key,ioc,type,status,first_blocked,updated_at,ticket,blocked_by,note,remedy_tickets) "
              "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ioc_key) DO UPDATE SET status=excluded.status, "
              "first_blocked=excluded.first_blocked, updated_at=excluded.updated_at, ticket=excluded.ticket, "
              "blocked_by=excluded.blocked_by, note=excluded.note, remedy_tickets=excluded.remedy_tickets")
    sql_ev = "INSERT INTO block_events(ioc_key,ioc,action,at,ticket,blocked_by,note) VALUES(?,?,?,?,?,?,?)"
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
        p_bl = (k, it["ioc"], it["type"], status, first, when, ticket, blocked_by, note, tickets)
        p_ev = (k, it["ioc"], status, when, ticket, blocked_by, note)
        if SYNC_WRITES:
            ops.append((sql_bl, p_bl))
            ops.append((sql_ev, p_ev))
        else:
            _put(sql_bl, p_bl)
            _put(sql_ev, p_ev)
        out.append({"ioc": it["ioc"], "type": it["type"], "result": result,
                    "previous_status": (prev or {}).get("status") or "", "status": status,
                    "previous_ticket": (prev or {}).get("ticket") or "", "remedy_tickets": tickets,
                    "in_master": bool(h), "times_seen": (h or {}).get("times_seen", 0),
                    "last_verdict": (h or {}).get("last_verdict") or "", "last_seen": (h or {}).get("last_seen") or ""})
    if SYNC_WRITES:
        _exec_sync(ops)
    else:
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
    return [dict(zip(cols, r)) for r in _query_all(sql, args)]


def list_tickets(q="", limit=200):
    """One row per BMC Remedy ticket: IOC count, blocked / unblocked counts, first / last use, who."""
    agg = "STRING_AGG(DISTINCT NULLIF(blocked_by,''), ',')" if IS_POSTGRES else "GROUP_CONCAT(DISTINCT NULLIF(blocked_by,''))"
    sql = ("SELECT ticket, COUNT(DISTINCT ioc_key), SUM(CASE WHEN action='Blocked' THEN 1 ELSE 0 END), "
           f"SUM(CASE WHEN action='Unblocked' THEN 1 ELSE 0 END), MIN(at), MAX(at), {agg} "
           "FROM block_events WHERE COALESCE(ticket,'') <> ''")
    args = []
    if q:
        sql += " AND UPPER(ticket) LIKE ?"
        args.append(f"%{q.strip().upper()}%")
    sql += " GROUP BY ticket ORDER BY MAX(at) DESC LIMIT ?"
    args.append(limit)
    cols = ["ticket", "iocs", "blocked", "unblocked", "first_at", "last_at", "blocked_by"]
    return [dict(zip(cols, r)) for r in _query_all(sql, args)]


def ticket_iocs(ticket):
    """Every IOC actioned under one BMC Remedy ticket, with its current status."""
    rows = _query_all(
        "SELECT e.ioc, b.type, e.action, e.at, e.blocked_by, e.note, b.status, b.ticket FROM block_events e "
        "LEFT JOIN blocklist b ON b.ioc_key = e.ioc_key WHERE UPPER(e.ticket) = ? ORDER BY e.id", (ticket.strip().upper(),))
    cols = ["ioc", "type", "action", "at", "blocked_by", "note", "current_status", "current_ticket"]
    return [dict(zip(cols, r)) for r in rows]


def block_counts():
    return dict(_query_all("SELECT status, COUNT(*) FROM blocklist GROUP BY status"))


def block_events(ioc_k):
    return [dict(zip(["action", "at", "ticket", "blocked_by", "note"], r)) for r in _query_all(
        "SELECT action, at, ticket, blocked_by, note FROM block_events WHERE ioc_key=? ORDER BY id", (ioc_k,))]


def export_blocklist():
    hist_expr = (
        "(SELECT STRING_AGG(e.at || ' ' || e.action || COALESCE(' (Remedy ' || NULLIF(e.ticket,'') || ')',''), ' | ' ORDER BY e.id) "
        "FROM block_events e WHERE e.ioc_key=b.ioc_key)"
        if IS_POSTGRES else
        "(SELECT GROUP_CONCAT(e.at || ' ' || e.action || COALESCE(' (Remedy ' || NULLIF(e.ticket,'') || ')',''), ' | ') "
        "FROM block_events e WHERE e.ioc_key=b.ioc_key)"
    )
    sql = (
        "SELECT b.ioc, b.type, b.status, b.first_blocked, b.updated_at, b.ticket, b.blocked_by, b.note, "
        "(SELECT r.verdict FROM results r WHERE r.ioc_key=b.ioc_key ORDER BY r.id DESC LIMIT 1), "
        "(SELECT COUNT(*) FROM results r WHERE r.ioc_key=b.ioc_key), "
        f"{hist_expr}, b.remedy_tickets FROM blocklist b ORDER BY b.updated_at DESC"
    )
    if IS_POSTGRES:
        yield from _query_all(sql)
        return
    c = _connect_sqlite()
    try:
        yield from c.execute(sql)
    finally:
        c.close()


# --------------------------------------------------------------------------- persistent lookup cache
def cache_get(k, ttl):
    r = _query_one("SELECT ts, v FROM cache WHERE k=?", (k,))
    if not r or time.time() - r[0] > ttl:
        return None
    return r[0], unpack(r[1])


def cache_set(k, ts, value):
    _put("INSERT INTO cache(k,ts,v) VALUES(?,?,?) ON CONFLICT(k) DO UPDATE SET ts=excluded.ts, v=excluded.v",
         (k, ts, pack(value)))


def cache_clear():
    _put("DELETE FROM cache")
    flush()


# --------------------------------------------------------------------------- threat actor hunts
_HUNT_COLS = ["ioc", "type", "hash_type", "verdict", "score", "family", "first_seen", "last_seen", "found_by",
              "reference", "context"]


def save_hunt(meta, items):
    """Persist one hunt + its IOCs (single batched transaction)."""
    slim = {k: v for k, v in meta.items() if k not in ("tasks_total", "tasks_done")}
    sql_h = ("INSERT INTO hunts(hunt_id,actor,mode,created,elapsed_s,n_mal,n_sus,meta) VALUES(?,?,?,?,?,?,?,?) "
             "ON CONFLICT(hunt_id) DO UPDATE SET actor=excluded.actor, mode=excluded.mode, created=excluded.created, "
             "elapsed_s=excluded.elapsed_s, n_mal=excluded.n_mal, n_sus=excluded.n_sus, meta=excluded.meta")
    p_h = (meta["hunt_id"], meta["actor"], meta["mode"], meta["created"], meta["elapsed_s"], meta["n_mal"],
           meta["n_sus"], json.dumps(slim, default=str))
    sql_del = "DELETE FROM hunt_iocs WHERE hunt_id=?"
    sql_ins = ("INSERT INTO hunt_iocs(hunt_id,ioc,ioc_key,type,subtype,verdict,score,family,first_seen,last_seen,"
               "found_by,reference,context) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
    item_rows = [
        (meta["hunt_id"], it["ioc"], ioc_key(it["ioc"], it["type"]), it["type"], it.get("hash_type") or "",
         it["verdict"], it["score"], it.get("family"), it.get("first_seen"), it.get("last_seen"),
         it.get("found_by"), it.get("reference"), it.get("context"))
        for it in items
    ]
    if SYNC_WRITES:
        if IS_POSTGRES:
            def fn(c):
                cur = c.cursor()
                try:
                    cur.execute(_qsql(sql_h), p_h)
                    cur.execute(_qsql(sql_del), (meta["hunt_id"],))
                    if item_rows:
                        cur.executemany(_qsql(sql_ins), item_rows)
                    c.commit()
                except Exception:
                    c.rollback()
                    raise
                finally:
                    cur.close()

            _pg_run(fn)
        else:
            with _sqlite_write_lock:
                c = _conn()
                with c:
                    c.execute(sql_h, p_h)
                    c.execute(sql_del, (meta["hunt_id"],))
                    if item_rows:
                        c.executemany(sql_ins, item_rows)
        return
    _put(sql_h, p_h)
    _put(sql_del, (meta["hunt_id"],))
    for p in item_rows:
        _put(sql_ins, p)
    flush()


def list_hunts(limit=50, offset=0):
    rows = _query_all("SELECT hunt_id, actor, mode, created, elapsed_s, n_mal, n_sus FROM hunts "
                      "ORDER BY created DESC LIMIT ? OFFSET ?", (limit, offset))
    return [dict(zip(["hunt_id", "actor", "mode", "created", "elapsed_s", "n_mal", "n_sus"], r)) for r in rows]


def get_hunt(hunt_id):
    r = _query_one("SELECT meta FROM hunts WHERE hunt_id=?", (hunt_id,))
    if not r:
        return None
    meta = json.loads(r[0] or "{}")
    meta["status"] = "complete"
    rows = _query_all(
        "SELECT ioc, type, subtype, verdict, score, family, first_seen, last_seen, found_by, reference, "
        "context, ioc_key FROM hunt_iocs WHERE hunt_id=? "
        "ORDER BY CASE WHEN verdict='Malicious' THEN 0 ELSE 1 END, score DESC, ioc",
        (hunt_id,))
    items = [dict(zip(_HUNT_COLS, row[:-1])) for row in rows]
    keys = [row[-1] for row in rows]
    hist, blocks = ioc_history(keys), block_status(keys)      # always current, not as-of-hunt
    for it, k in zip(items, keys):
        it["hash_type"] = it["hash_type"] or None
        it["history"], it["block"] = hist.get(k), blocks.get(k)
    return meta, items


def delete_hunt(hunt_id):
    if SYNC_WRITES:
        _exec_sync([("DELETE FROM hunt_iocs WHERE hunt_id=?", (hunt_id,)),
                    ("DELETE FROM hunts WHERE hunt_id=?", (hunt_id,))])
        return
    _put("DELETE FROM hunt_iocs WHERE hunt_id=?", (hunt_id,))
    _put("DELETE FROM hunts WHERE hunt_id=?", (hunt_id,))
    flush()


# --------------------------------------------------------------------------- detection pack across history
def iter_rule_entries(days=None):
    """(ioc, rule) for every RF detection rule stored in the master DB (optionally only the last N days)."""
    sql = "SELECT r.ioc, r.blob FROM results r WHERE r.blob IS NOT NULL"
    args = []
    if days:
        import datetime as _dt
        sql += " AND r.scanned_at >= ?"
        args.append((_dt.datetime.now() - _dt.timedelta(days=int(days))).isoformat(timespec="seconds"))
    if IS_POSTGRES:
        rows = _query_all(sql + " ORDER BY r.id", args)
        for ioc, blob in rows:
            try:
                res = unpack(blob)
            except Exception:  # noqa: BLE001
                continue
            for p in res.get("platforms") or []:
                if p.get("key") == "rf_rules" and p.get("status") == "ok":
                    for ru in (p.get("data") or {}).get("rules") or []:
                        yield ioc, ru
        return
    c = _connect_sqlite()
    try:
        for ioc, blob in c.execute(sql + " ORDER BY r.id", args):
            try:
                res = unpack(blob)
            except Exception:  # noqa: BLE001
                continue
            for p in res.get("platforms") or []:
                if p.get("key") == "rf_rules" and p.get("status") == "ok":
                    for ru in (p.get("data") or {}).get("rules") or []:
                        yield ioc, ru
    finally:
        c.close()
