#!/usr/bin/env python3
"""Backup restore drill: the server's hourly snapshot, the file restic backs up, end to end.

    cargo build -p myapp-server
    python3 -I scripts/restore-drill.py

1. Starts the server on a fresh database with snapshots every second, and writes a few MB of rows
   from a second connection meanwhile.
2. Checks that the snapshot passes `integrity_check` and holds exactly what the live file holds.
3. Restores it as docs/deployment.md says (stop, move the live files away, copy the snapshot in),
   starts the server on it, and checks that it's ready, lost nothing, and takes snapshots again.
"""
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "debug", "myapp")
PORT = 18097
FAILED = []


def check(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what)
    if not cond:
        FAILED.append(what)


def read(path, query):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return conn.execute(query).fetchall()
    finally:
        conn.close()


def dump(path):
    """The database's statements, sorted: VACUUM INTO may store the schema in another order."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return sorted(conn.iterdump())
    finally:
        conn.close()


def start(db, backup):
    env = dict(os.environ, DATABASE_PATH=db, SNAPSHOT_DIR=backup, SNAPSHOT_INTERVAL_SECS="1",
               AUTH_MODE="none", BIND=f"127.0.0.1:{PORT}", RUST_LOG="warn")
    env.pop("INTERNAL_BIND", None)
    server = subprocess.Popen([BIN, "serve"], env=env)
    for _ in range(100):
        if server.poll() is not None:
            sys.exit("server exited at startup")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/readyz", timeout=1)
            return server
        except OSError:
            time.sleep(0.1)
    server.kill()
    sys.exit("server did not start")


def stop(server):
    server.terminate()
    server.wait(timeout=10)


def write(db, prefix, count):
    conn = sqlite3.connect(db, timeout=5)
    conn.executemany("INSERT INTO users (id, email, name) VALUES (?, ?, ?)",
                     [(f"{prefix}-{i}", f"{prefix}-{i}@example.test", "x" * 1200) for i in range(count)])
    conn.commit()
    conn.close()


def main():
    if not os.path.exists(BIN):
        sys.exit("build first: cargo build -p myapp-server")
    tmp = tempfile.mkdtemp(prefix="myapp-drill-")
    db = os.path.join(tmp, "myapp.db")
    backup = os.path.join(tmp, "backup")
    snap = os.path.join(backup, "myapp.db")
    server = None
    try:
        print("snapshot: ~6 MB of rows written while the server takes snapshots")
        server = start(db, backup)
        for batch in range(10):
            write(db, f"drill-{batch}", 500)
            time.sleep(0.2)
        time.sleep(3)  # a snapshot taken after the last write
        stop(server)
        live = dump(db)
        drilled = "SELECT count(*) FROM users WHERE id LIKE 'drill-%'"
        check(read(db, drilled) == [(5000,)], "live database has the drill's rows")
        check(read(snap, "PRAGMA integrity_check") == [("ok",)], "snapshot: integrity_check ok")
        check(dump(snap) == live, "snapshot matches the live file")

        print("restore: the snapshot in place of the live file")
        restic = os.path.join(tmp, "restic.db")  # what restic would hand back
        shutil.copy(snap, restic)
        old = os.path.join(tmp, "old")
        os.mkdir(old)
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(db + suffix):
                shutil.move(db + suffix, old)
        shutil.copy(restic, db)
        server = start(db, backup)
        check(True, "the server is ready on the restored file")
        check(dump(db) == live, "nothing is missing")
        write(db, "after", 50)
        time.sleep(3)
        stop(server)
        check(read(db, "PRAGMA integrity_check") == [("ok",)], "restored database: integrity_check ok")
        check(read(snap, "SELECT count(*) FROM users WHERE id LIKE 'after-%'") == [(50,)],
              "new writes are in the next snapshot")
    finally:
        if server:
            server.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    if FAILED:
        sys.exit(f"{len(FAILED)} failed")
    print("\nall passed")


if __name__ == "__main__":
    main()
