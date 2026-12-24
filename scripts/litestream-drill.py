#!/usr/bin/env python3
"""Backup restore drill: Litestream replica and the server's snapshot, end to end.

    cargo build -p myapp-server
    python3 -I scripts/litestream-drill.py

Needs Docker (Litestream runs as its container image) and nothing else.

1. Starts the server on a fresh database with snapshots every 2 s, and Litestream
   replicating that file to a local file:// replica (instead of S3) every second.
2. Writes a few MB of rows from a second connection, enough to make SQLite checkpoint the
   WAL while Litestream runs.
3. Stops both, restores the replica with `litestream restore`, and checks that the restored
   database and the snapshot pass `integrity_check` and hold exactly what the live file holds.
4. Puts the snapshot back as the live file (a restic restore: older than the replica), runs
   Litestream against the same replica again, writes, and checks that a second restore
   matches. This is "restore, then keep going".
5. Checks that deploy/litestream.yml parses, and that infra/compose.yaml inlines the same config.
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
IMAGE = "litestream/litestream:0.5.21"
PORT = 18097
CONTAINER = f"myapp-restore-drill-{os.getpid()}"
FAILED = []


def check(cond, what):
    print(("  ok   " if cond else "  FAIL ") + what)
    if not cond:
        FAILED.append(what)


def docker(*args, **kw):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, **kw)


def user():
    return f"{os.getuid()}:{os.getgid()}"


SCHEMA_EXTRAS = ("CREATE INDEX", "CREATE UNIQUE INDEX", "CREATE TRIGGER", "CREATE VIEW")


def dump(path):
    """The database as SQL statements. Tables come by name and rows by rowid, but iterdump lists
    indexes, triggers and views in sqlite_schema storage order, and VACUUM INTO (the snapshot)
    rewrites that order: it recreates tables and indexes, then appends triggers and views. An
    index added after a trigger therefore moves ahead of it in an exact copy, so those statements
    are compared sorted."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        stmts = list(conn.iterdump())
    finally:
        conn.close()
    extras = sorted(s for s in stmts if s.startswith(SCHEMA_EXTRAS))
    return [s for s in stmts if not s.startswith(SCHEMA_EXTRAS)] + extras


def integrity(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return conn.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        conn.close()


def config_lines(text):
    """YAML lines without comments and blank lines, for comparing two copies of a config."""
    out = []
    for line in text.splitlines():
        line = line.split(" #")[0].rstrip()
        if line.strip() and not line.lstrip().startswith("#"):
            out.append(line)
    return out


def compose_litestream_config():
    """The `configs.litestream.content` block of infra/compose.yaml, dedented, `$$` → `$`."""
    lines = open(os.path.join(ROOT, "infra", "compose.yaml")).read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "litestream:" and lines[i - 1].strip() == "configs:")
    assert lines[start + 1].strip() == "content: |"
    block = []
    for line in lines[start + 2:]:
        if line.strip() and not line.startswith("      "):
            break
        block.append(line[6:])
    return "\n".join(block).replace("$$", "$")


def main():
    if not os.path.exists(BIN):
        sys.exit("build first: cargo build -p myapp-server")
    tmp = tempfile.mkdtemp(prefix="myapp-drill-")
    data, replica, restored = (os.path.join(tmp, d) for d in ("data", "replica", "restored"))
    for d in (data, replica, restored):
        os.makedirs(d)
    db = os.path.join(data, "myapp.db")
    snap = os.path.join(data, "backup", "myapp.db")
    cfg = os.path.join(tmp, "litestream.yml")
    with open(cfg, "w") as f:
        f.write("dbs:\n  - path: /data/myapp.db\n    replica:\n      type: file\n"
                "      path: /replica\n      sync-interval: 1s\n")
    server = None
    try:
        print("start: server + Litestream")
        env = dict(os.environ, DATABASE_PATH=db, SNAPSHOT_DIR=os.path.join(data, "backup"),
                   SNAPSHOT_INTERVAL_SECS="2", AUTH_MODE="none", BIND=f"127.0.0.1:{PORT}",
                   RUST_LOG="warn")
        env.pop("INTERNAL_BIND", None)
        server = subprocess.Popen([BIN, "serve"], env=env)
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/healthz", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        else:
            sys.exit("server did not start")
        docker("run", "-d", "--name", CONTAINER, "--user", user(), "-v", f"{data}:/data",
               "-v", f"{replica}:/replica", "-v", f"{cfg}:/etc/litestream.yml:ro", IMAGE, "replicate")

        print("write: ~6 MB of rows while Litestream replicates")
        conn = sqlite3.connect(db, timeout=5)
        conn.execute("PRAGMA busy_timeout = 5000")
        pad = "x" * 1200
        for batch in range(10):
            conn.executemany("INSERT INTO users (id, email, name) VALUES (?, ?, ?)",
                             [(f"drill-{batch}-{i}", f"d{batch}-{i}@example.test", pad) for i in range(500)])
            conn.commit()
            time.sleep(0.2)
        conn.close()
        wal = os.path.join(data, "myapp.db-wal")
        print(f"  wal file {os.path.getsize(wal) // 1024} KiB")

        time.sleep(5)  # > one sync interval, and a snapshot taken after the last write
        server.terminate()
        server.wait(timeout=10)
        server = None
        docker("stop", "-t", "20", CONTAINER)  # a graceful stop syncs what's left
        logs = docker("logs", CONTAINER).stderr + docker("logs", CONTAINER).stdout
        check("level=ERROR" not in logs, "Litestream logged no errors")

        print("restore: litestream restore from the file replica")
        docker("run", "--rm", "--user", user(), "-v", f"{replica}:/replica", "-v", f"{restored}:/restored",
               "-v", f"{cfg}:/etc/litestream.yml:ro", IMAGE,
               "restore", "-o", "/restored/myapp.db", "/data/myapp.db")
        out = os.path.join(restored, "myapp.db")
        live = dump(db)
        users = sum(1 for line in live if line.startswith('INSERT INTO "users"'))
        check(users == 5001, f"live database has the drill's rows ({users} users)")
        check(integrity(out) == "ok", "restored database: integrity_check ok")
        check(dump(out) == live, "restored database matches the live file")

        print("snapshot: the server's VACUUM INTO copy")
        check(os.path.exists(snap), "snapshot exists")
        check(integrity(snap) == "ok", "snapshot: integrity_check ok")
        check(dump(snap) == live, "snapshot matches the live file")

        print("resume: an older file (the snapshot) back in place, Litestream on the same replica")
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(db + suffix):
                os.remove(db + suffix)
        shutil.copy(snap, db)
        conn = sqlite3.connect(db, timeout=5)
        conn.execute("DELETE FROM users WHERE id LIKE 'drill-9-%'")  # now older than the replica
        conn.commit()
        conn.close()
        docker("rm", CONTAINER)
        docker("run", "-d", "--name", CONTAINER, "--user", user(), "-v", f"{data}:/data",
               "-v", f"{replica}:/replica", "-v", f"{cfg}:/etc/litestream.yml:ro", IMAGE, "replicate")
        time.sleep(2)
        conn = sqlite3.connect(db, timeout=5)
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.executemany("INSERT INTO users (id, email) VALUES (?, ?)",
                         [(f"after-{i}", f"a{i}@example.test") for i in range(50)])
        conn.commit()
        conn.close()
        time.sleep(3)
        docker("stop", "-t", "20", CONTAINER)
        out2 = os.path.join(restored, "again.db")
        docker("run", "--rm", "--user", user(), "-v", f"{replica}:/replica", "-v", f"{restored}:/restored",
               "-v", f"{cfg}:/etc/litestream.yml:ro", IMAGE,
               "restore", "-o", "/restored/again.db", "/data/myapp.db")
        live2 = dump(db)
        check(integrity(out2) == "ok", "second restore: integrity_check ok")
        check(dump(out2) == live2, "second restore matches the resumed file (old rows gone, new rows in)")

        print("config: deploy/litestream.yml parses")
        r = subprocess.run(["docker", "run", "--rm", "-e", "LITESTREAM_BUCKET=drill-bucket",
                            "-v", f"{os.path.join(ROOT, 'deploy', 'litestream.yml')}:/etc/litestream.yml:ro",
                            IMAGE, "databases"], capture_output=True, text=True)
        check(r.returncode == 0 and "/data/myapp.db" in r.stdout,
              "litestream databases lists /data/myapp.db" + ("" if r.returncode == 0 else f": {r.stderr.strip()}"))
        deployed = config_lines(open(os.path.join(ROOT, "deploy", "litestream.yml")).read())
        check(config_lines(compose_litestream_config()) == deployed,
              "infra/compose.yaml inlines the same Litestream config")
    finally:
        if server:
            server.kill()
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
    if FAILED:
        sys.exit(f"{len(FAILED)} failed")
    print("\nall passed")


if __name__ == "__main__":
    main()
