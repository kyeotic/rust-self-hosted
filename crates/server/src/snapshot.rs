//! Hourly consistent snapshots of the database file for restic.
//!
//! Copying a live SQLite file can capture a torn database, so the server writes its own copy:
//! `VACUUM INTO` a temp file in `SNAPSHOT_DIR` (a read on its own connection, so it never
//! blocks the store), fsync, then rename over `<dir>/<db file name>`, so that file is always complete.

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Writes one snapshot of `db_path` into `dir` and returns its path.
pub fn snapshot(db_path: &Path, dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let name = db_path
        .file_name()
        .context("DATABASE_PATH must name a file")?;
    let dest = dir.join(name);
    // Never overwrite the live database (SNAPSHOT_DIR set to the database's own directory).
    if let (Ok(a), Ok(b)) = (db_path.canonicalize(), dir.canonicalize()) {
        ensure!(
            a != b.join(name),
            "SNAPSHOT_DIR {} would overwrite the database itself",
            dir.display()
        );
    }
    let tmp = dir.join(format!(".{}.snapshot-tmp", name.to_string_lossy()));
    let _ = std::fs::remove_file(&tmp); // VACUUM INTO refuses an existing file

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("opening {} for a snapshot", db_path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let tmp_str = tmp.to_str().context("SNAPSHOT_DIR must be valid UTF-8")?;
    let result = conn
        .execute("VACUUM INTO ?1", [tmp_str])
        .context("VACUUM INTO");
    drop(conn);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, &dest).with_context(|| format!("replacing {}", dest.display()))?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?; // make the rename itself durable
    Ok(dest)
}

/// Snapshots now and then every `every`, in the background. Failures are logged, never fatal.
pub fn spawn(db_path: PathBuf, dir: PathBuf, every: Duration) {
    tracing::info!(dir = %dir.display(), every_secs = every.as_secs(), "snapshots on");
    tokio::spawn(async move {
        loop {
            let (db, d) = (db_path.clone(), dir.clone());
            let started = Instant::now();
            match tokio::task::spawn_blocking(move || snapshot(&db, &d)).await {
                Ok(Ok(path)) => tracing::info!(
                    path = %path.display(),
                    ms = started.elapsed().as_millis() as u64,
                    "snapshot written"
                ),
                Ok(Err(e)) => tracing::error!(error = %format!("{e:#}"), "snapshot failed"),
                Err(e) => tracing::error!(error = %e, "snapshot task panicked"),
            }
            tokio::time::sleep(every).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlexec::Db;
    use crate::store::Database;
    use myapp_sql::{Sql, Stmt, params};

    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("myapp-snapshot-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn snapshot_opens_and_has_the_rows() {
        let dir = temp_dir();
        let db_path = dir.join("myapp.db");
        let db = Db::open(&db_path).unwrap();
        let _database = Database::open(db.clone()).await.unwrap(); // migrations
        let inserts = (0..25)
            .map(|i| {
                Stmt::new(
                    "INSERT INTO users (id, email) VALUES (?, ?)",
                    params![format!("u{i}"), format!("u{i}@example.test")],
                )
            })
            .collect();
        db.batch(inserts).await.unwrap();

        let backup = dir.join("backup");
        let path = snapshot(&db_path, &backup).unwrap();
        assert_eq!(path, backup.join("myapp.db"));
        // A second run replaces the first.
        db.batch(vec![Stmt::new(
            "INSERT INTO users (id, email) VALUES ('late', 'late@example.test')",
            vec![],
        )])
        .await
        .unwrap();
        snapshot(&db_path, &backup).unwrap();

        let snap = Connection::open(&path).unwrap();
        let ok: String = snap
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
        let users: i64 = snap
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .unwrap();
        assert_eq!(users, 26);
        let migrations: i64 = snap
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert!(migrations >= 1);
        let leftovers: Vec<_> = std::fs::read_dir(&backup)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("myapp.db")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_to_overwrite_the_database() {
        let dir = temp_dir();
        let db_path = dir.join("myapp.db");
        Connection::open(&db_path)
            .unwrap()
            .execute_batch("CREATE TABLE t (x)")
            .unwrap();
        let err = snapshot(&db_path, &dir).unwrap_err();
        assert!(err.to_string().contains("overwrite the database"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
