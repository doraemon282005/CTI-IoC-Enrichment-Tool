"""One-time migration helper: copy local SQLite master DB (data/ioc_history.db) to PostgreSQL.

Usage (PowerShell):
  $env:DATABASE_URL="postgresql://..."
  python migrate_to_postgres.py
"""
import os
import sqlite3
import sys

import config
import db


def main():
    if not config.DATABASE_URL:
        print("Error: set DATABASE_URL (or POSTGRES_URL) environment variable first.")
        sys.exit(1)
    sqlite_path = os.path.join(config.BASE_DIR, "data", "ioc_history.db")
    if not os.path.exists(sqlite_path):
        print(f"No local SQLite DB found at {sqlite_path}; nothing to migrate.")
        return

    db.init()
    src = sqlite3.connect(sqlite_path)

    def copy_table(select_sql, insert_sql, transform=None):
        rows = src.execute(select_sql).fetchall()
        if not rows:
            return 0
        if transform:
            rows = [transform(r) for r in rows]
        db._exec_many(insert_sql, rows)
        return len(rows)

    existing_jobs = {r[0] for r in db._query_all("SELECT job_id FROM scans")}
    existing_hunts = {r[0] for r in db._query_all("SELECT hunt_id FROM hunts")}
    existing_events = db._query_one("SELECT COUNT(*) FROM block_events")[0]

    n_scans = copy_table(
        "SELECT job_id,label,created,finished,elapsed_s,ioc_count,malicious,suspicious,status,COALESCE(mode,'osint') FROM scans",
        "INSERT INTO scans(job_id,label,created,finished,elapsed_s,ioc_count,malicious,suspicious,status,mode) "
        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(job_id) DO NOTHING",
    )
    res_rows = [
        (*r[:-1], bytes(r[-1]) if r[-1] is not None else None)
        for r in src.execute("SELECT job_id,idx,ioc,ioc_key,type,subtype,verdict,score,scanned_at,facts,blob FROM results ORDER BY id")
        if r[0] not in existing_jobs
    ]
    if res_rows:
        db._exec_many(
            "INSERT INTO results(job_id,idx,ioc,ioc_key,type,subtype,verdict,score,scanned_at,facts,blob) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)", res_rows,
        )
    n_res = len(res_rows)
    n_blk = copy_table(
        "SELECT ioc_key,ioc,type,status,first_blocked,updated_at,ticket,blocked_by,note,COALESCE(remedy_tickets,'') FROM blocklist",
        "INSERT INTO blocklist(ioc_key,ioc,type,status,first_blocked,updated_at,ticket,blocked_by,note,remedy_tickets) "
        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ioc_key) DO NOTHING",
    )
    n_bev = 0
    if existing_events == 0:
        n_bev = copy_table(
            "SELECT ioc_key,ioc,action,at,ticket,blocked_by,note FROM block_events ORDER BY id",
            "INSERT INTO block_events(ioc_key,ioc,action,at,ticket,blocked_by,note) VALUES(?,?,?,?,?,?,?)",
        )
    n_hunts = copy_table(
        "SELECT hunt_id,actor,mode,created,elapsed_s,n_mal,n_sus,meta FROM hunts",
        "INSERT INTO hunts(hunt_id,actor,mode,created,elapsed_s,n_mal,n_sus,meta) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(hunt_id) DO NOTHING",
    )
    hioc_rows = [
        r for r in src.execute(
            "SELECT hunt_id,ioc,ioc_key,type,subtype,verdict,score,family,first_seen,last_seen,found_by,reference,context "
            "FROM hunt_iocs ORDER BY id")
        if r[0] not in existing_hunts
    ]
    if hioc_rows:
        db._exec_many(
            "INSERT INTO hunt_iocs(hunt_id,ioc,ioc_key,type,subtype,verdict,score,family,first_seen,last_seen,"
            "found_by,reference,context) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", hioc_rows,
        )
    n_hiocs = len(hioc_rows)
    src.close()
    print(f"Migrated: {n_scans} scans, {n_res} results, {n_blk} blocklist items, "
          f"{n_bev} block events, {n_hunts} hunts, {n_hiocs} hunt IOCs.")


if __name__ == "__main__":
    main()
