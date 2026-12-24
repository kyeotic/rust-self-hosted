//! The database: migrations, users and login sessions. Add your app's queries here, or in modules
//! of their own with an `impl Database` block.

use crate::sqlexec::Db;
use myapp_sql::{Row, Sql, SqlError, Stmt, params, split_statements};

/// Applied in order at startup. Append-only: never edit one a database has already applied.
const MIGRATIONS: &[(i64, &str)] = &[(1, include_str!("../../../migrations/0001_init.sql"))];

const NOW: &str = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";
/// Expired sessions are deleted at the user's next login after this long.
const KEEP_SESSIONS_SECS: i64 = 30 * 24 * 3600;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Sql(#[from] SqlError),
    #[error("not found")]
    NotFound,
}

type Res<T> = Result<T, StoreError>;

#[derive(Clone)]
pub struct Database {
    db: Db,
}

impl Database {
    /// Connect and apply pending migrations.
    pub async fn open(db: Db) -> Res<Self> {
        let s = Self { db };
        s.migrate().await?;
        Ok(s)
    }

    #[cfg(test)]
    pub async fn in_memory() -> Self {
        Self::open(Db::in_memory().unwrap()).await.unwrap()
    }

    async fn q1(&self, stmt: Stmt) -> Res<Option<Row>> {
        Ok(self.db.query(stmt).await?.into_iter().next())
    }

    async fn exec(&self, stmts: Vec<Stmt>) -> Res<Vec<u64>> {
        Ok(self.db.batch(stmts).await?)
    }

    async fn migrate(&self) -> Res<()> {
        self.exec(vec![Stmt::new(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
            vec![],
        )])
        .await?;
        let current = self
            .q1(Stmt::new(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                vec![],
            ))
            .await?
            .map(|r| r.i64(0))
            .transpose()?
            .unwrap_or(0);
        for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > current) {
            let mut stmts: Vec<Stmt> = split_statements(sql)
                .into_iter()
                .map(|s| Stmt::new(s, vec![]))
                .collect();
            stmts.push(Stmt::new(
                format!("INSERT INTO schema_migrations (version, applied_at) VALUES (?, {NOW})"),
                params![*version],
            ));
            self.exec(stmts).await?;
            tracing::info!(version, "applied migration");
        }
        Ok(())
    }

    /// Whether the database answers (`/readyz`).
    pub async fn ping(&self) -> Res<()> {
        self.q1(Stmt::new("SELECT 1", vec![])).await.map(|_| ())
    }

    // ---- users ------------------------------------------------------------------------------

    /// The user with this OIDC subject, created on their first login. The first login of all
    /// claims the placeholder [`Database::local_user`] made, if there is one, so the owner and the
    /// internal API stay the same user.
    pub async fn upsert_oidc_user(
        &self,
        sub: &str,
        email: Option<&str>,
        name: Option<&str>,
    ) -> Res<String> {
        let by_sub = Stmt::new("SELECT id FROM users WHERE oidc_sub = ?", params![sub]);
        self.exec(vec![
            Stmt::new(
                "UPDATE users SET oidc_sub = ? WHERE id = \
                 (SELECT id FROM users WHERE oidc_sub IS NULL ORDER BY created_at, rowid LIMIT 1) \
                 AND NOT EXISTS (SELECT 1 FROM users WHERE oidc_sub = ?)",
                params![sub, sub],
            ),
            Stmt::new(
                "INSERT INTO users (id, oidc_sub) VALUES (?, ?) ON CONFLICT DO NOTHING",
                params![ulid::Ulid::new().to_string(), sub],
            ),
            Stmt::new(
                format!(
                    "UPDATE users SET email = COALESCE(?, email), name = COALESCE(?, name), last_login_at = {NOW} WHERE oidc_sub = ?"
                ),
                params![email, name, sub],
            ),
        ])
        .await?;
        let r = self.q1(by_sub).await?.ok_or(StoreError::NotFound)?;
        Ok(r.str(0)?)
    }

    /// The owner: the oldest user, created if there is none. Who `AUTH_MODE=none` and the
    /// internal API act as.
    pub async fn local_user(&self) -> Res<String> {
        self.exec(vec![Stmt::new(
            "INSERT INTO users (id, email) SELECT ?, 'local' WHERE NOT EXISTS (SELECT 1 FROM users)",
            params![ulid::Ulid::new().to_string()],
        )])
        .await?;
        let r = self
            .q1(Stmt::new(
                "SELECT id FROM users ORDER BY created_at, rowid LIMIT 1",
                vec![],
            ))
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(r.str(0)?)
    }

    // ---- sessions ---------------------------------------------------------------------------

    /// A new session for `user_id`, ending `replaces` (the browser's previous one, if any).
    pub async fn start_session(
        &self,
        user_id: &str,
        expires_at: i64,
        replaces: Option<&str>,
        now: i64,
    ) -> Res<String> {
        let id = ulid::Ulid::new().to_string();
        self.exec(vec![
            Stmt::new(
                "INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)",
                params![id.as_str(), user_id, expires_at],
            ),
            Stmt::new(
                "DELETE FROM sessions WHERE user_id = ? AND expires_at < ?",
                params![user_id, now - KEEP_SESSIONS_SECS],
            ),
            Stmt::new(
                format!(
                    "UPDATE sessions SET revoked_at = {NOW} WHERE id = ? AND user_id = ? AND revoked_at IS NULL"
                ),
                params![replaces, user_id],
            ),
        ])
        .await?;
        Ok(id)
    }

    /// Whether the session `id` of `user_id` hasn't ended or expired by `now`.
    pub async fn live_session(&self, user_id: &str, id: &str, now: i64) -> Res<bool> {
        Ok(self
            .q1(Stmt::new(
                "SELECT 1 FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?",
                params![id, user_id, now],
            ))
            .await?
            .is_some())
    }

    /// End one of the user's sessions.
    pub async fn end_session(&self, user_id: &str, id: &str) -> Res<()> {
        let changed = self
            .exec(vec![Stmt::new(
                format!(
                    "UPDATE sessions SET revoked_at = {NOW} WHERE id = ? AND user_id = ? AND revoked_at IS NULL"
                ),
                params![id, user_id],
            )])
            .await?;
        if changed == [0] {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrations_apply_once() {
        let db = Db::in_memory().unwrap();
        Database::open(db.clone()).await.unwrap();
        Database::open(db.clone()).await.unwrap();
        let rows = db
            .query(Stmt::new("SELECT COUNT(*) FROM schema_migrations", vec![]))
            .await
            .unwrap();
        assert_eq!(rows[0].i64(0).unwrap(), MIGRATIONS.len() as i64);
    }

    #[tokio::test]
    async fn the_first_login_claims_the_local_user() {
        let db = Database::in_memory().await;
        let local = db.local_user().await.unwrap();
        assert_eq!(db.local_user().await.unwrap(), local, "made once");

        let me = db
            .upsert_oidc_user("sub-1", Some("me@x.test"), Some("Me"))
            .await
            .unwrap();
        assert_eq!(me, local);
        let other = db.upsert_oidc_user("sub-2", None, None).await.unwrap();
        assert_ne!(other, local, "only the first one does");
        let again = db.upsert_oidc_user("sub-1", None, None).await.unwrap();
        assert_eq!(again, local, "same subject, same user");
        assert_eq!(db.local_user().await.unwrap(), local, "still the owner");
    }

    #[tokio::test]
    async fn sessions_end_and_belong_to_their_user() {
        let db = Database::in_memory().await;
        let a = db.upsert_oidc_user("a", None, None).await.unwrap();
        let b = db.upsert_oidc_user("b", None, None).await.unwrap();
        let now = 1_000_000;
        let s1 = db.start_session(&a, now + 100, None, now).await.unwrap();
        assert!(db.live_session(&a, &s1, now).await.unwrap());
        assert!(
            !db.live_session(&a, &s1, now + 100).await.unwrap(),
            "expired"
        );
        assert!(!db.live_session(&b, &s1, now).await.unwrap(), "not b's");
        assert!(db.end_session(&b, &s1).await.is_err(), "b can't end it");

        let s2 = db
            .start_session(&a, now + 100, Some(&s1), now)
            .await
            .unwrap();
        assert!(!db.live_session(&a, &s1, now).await.unwrap(), "replaced");
        db.end_session(&a, &s2).await.unwrap();
        assert!(!db.live_session(&a, &s2, now).await.unwrap(), "ended");
    }
}
