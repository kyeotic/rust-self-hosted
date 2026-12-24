-- SQLite dialect. Append-only: once a database has applied a migration, never edit it; add
-- 000N_*.sql and register it in MIGRATIONS (crates/server/src/store.rs).

CREATE TABLE users (
    id              TEXT PRIMARY KEY,               -- ULID
    oidc_sub        TEXT UNIQUE,                    -- NULL until the first OIDC login (local user)
    email           TEXT,
    name            TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_login_at   TEXT
);

-- Login sessions. The session cookie carries a sealed session id; every request checks its row, so
-- a session can be ended before its cookie expires.
CREATE TABLE sessions (
    id          TEXT PRIMARY KEY,                   -- ULID, sealed in the cookie
    user_id     TEXT NOT NULL REFERENCES users (id),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at  INTEGER NOT NULL,                   -- Unix seconds
    revoked_at  TEXT
);
CREATE INDEX sessions_user ON sessions (user_id, id);
