# AGENTS.md

Guidance for agents working in this repository.

A self-hosted Rust web app: an axum server (`crates/server`) serves a JSON API and a Leptos UI
(`crates/ui`), keeps all state in one SQLite file, and runs as a Compose stack in the homelab behind
a Cloudflare tunnel, Cloudflare Access and its own OIDC login. The layout is in `README.md`;
deployment, configuration and backups are in `docs/deployment.md`. Update both when you change what
they describe.

## Commands

- `just check`: fmt, clippy with `-D warnings`, tests, wasm build. There is no CI, so run it before
  calling a change done.
- `just dev`: http://127.0.0.1:18080 on `target/local/myapp.db`. It rebuilds and restarts itself on
  changes, so never stop it, or tell the user to, to pick one up: they refresh the browser.
  `just dev-status` lists what's running. If the user's is running, use it. If you start one, do it in
  the background and stop it by its PID before your turn ends: `just stop` stops the user's too.
- Don't run `just ui` or `trunk build` next to `just dev`: its page goes blank until the next change.
- `just drill` after touching `snapshot.rs` or SQLite pragmas.
- `just infra-validate` after touching `infra/*.tf`; it needs no credentials.
- `scripts/api prod|dev METHOD PATH [JSON-FILE|-]` calls the internal API as the owner. Against
  `prod`, anything but a GET changes production: only when asked to.
- trunk is pinned to 0.21.14, the version the Docker image builds with (`just tools` installs it).

## Rules

- **Never read or print a secret.** Not `.env`, not `infra/stack.env`, not a container's environment.
  List names with `sed 's/=.*//' FILE`.
- **Never put another app's secret id in `.vault-sync.toml`**, and run `vault-sync push` only when
  asked: it replaces the whole Bitwarden secret with the local `.env`.
- **Migrations are append-only.** Never edit one a database has applied; add
  `migrations/000N_*.sql` and register it in `MIGRATIONS` (`crates/server/src/store.rs`). Finish the
  SQL before you register it: a running `just dev` applies it to the local database seconds later.
- **No interactive transactions.** The `Sql` trait has reads and atomic batches: read first, then
  write one guarded batch. Inserts use ULIDs made by the server.
- **`AUTH_MODE` defaults to `oidc`.** Local runs need `AUTH_MODE=none` and a loopback `BIND`; the
  server refuses anything else.
- **Mutating `/api` calls need `X-Requested-With: myapp-ui`**, the CSRF check. The helpers in
  `crates/ui/src/api.rs` and `scripts/api` send it.
- **The CSP hashes `index.html`'s inline scripts at startup**, so a rebuilt UI needs a server
  restart (`just dev` does it). Nothing loads from another origin.
- **Shared crates (`api`, `crypto`, `sql`) must build for wasm32**: no tokio, no reqwest, no RNG.
- **A new workspace crate the UI uses needs a `COPY` line** in the `ui` stage of
  `deploy/docker/Dockerfile`.
- **A new variable in `infra/compose.yaml` needs an entry in the allowlist in `infra/deploy`.** Never
  allowlist the admin credentials (Cloudflare, AWS): stack-sync copies the file to the host.
- **The Auth0 application is shared with other apps** and not managed here. A valid login there isn't
  permission to use this app: keep the `AUTH_ALLOWED_EMAILS` check.
- **Litestream is off by default** (`TF_VAR_litestream`); the backup is the hourly snapshot plus the
  homelab's restic. Don't turn it on unless asked. After changing its config, keep the copy inlined
  in `infra/compose.yaml` equal to `deploy/litestream.yml` and run `just drill-litestream`.
