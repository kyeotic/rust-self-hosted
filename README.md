# myapp

<!-- template:start -->
A template for self-hosted Rust web apps: one server binary that serves a JSON API and a Leptos UI,
keeps its state in one SQLite file, and runs as a Docker Compose stack in a homelab behind a
Cloudflare tunnel.

## Using the template

1. Create a repository from it (**Use this template** on GitHub) and clone it.
2. Rename it: `just init NAME [INTERNAL_PORT]`. `NAME` becomes the crate prefix, binary, image,
   database, Terraform state key and subdomain. `INTERNAL_PORT` is the host port of the internal
   API (default 8082); every app on the same Docker host needs its own.
3. Create a Bitwarden secret for the app and put its id in `.vault-sync.toml`. The template's id is
   a placeholder that vault-sync can't use, so nothing reaches another app's secret.
4. Check the homelab settings below, then review `git diff`, run `just check` and commit.
5. Build your app, and deploy it by following [`docs/deployment.md`](docs/deployment.md).

These defaults are for one particular homelab. If yours differs, change them:

| What | Default | Where |
|---|---|---|
| Domain | `kye.dev` | `infra/vars.tf` (and the comment in `infra/compose.yaml`) |
| Cloudflare Zero Trust team | `kyeotek.cloudflareaccess.com` | `infra/vars.tf` |
| Login (Auth0 domain and application, Access's identity provider) | the shared application behind `kyeotek-auth0.kye.dev` | `infra/vars.tf` |
| Terraform state bucket | `terraform-remote-902498034412` | `infra/main.tf` |
| AWS region | `us-west-2` | `infra/main.tf`, and for Litestream `infra/litestream.tf`, `infra/compose.yaml`, `deploy/litestream.yml` |
| Docker registry | `docker.local.kye.dev` | `justfile`, `infra/compose.yaml`, `infra/preflight` |
| Docker host (internal API) | `192.168.0.20` | `scripts/api` |
| Data directory on the host | `/mnt/app_config/NAME` | `infra/compose.yaml`, `scripts/prod-sync`, `scripts/prod-backup` |

<!-- template:end -->

## Getting started

You'll need Rust (stable), [just](https://github.com/casey/just), and Docker for the deploy image.

```sh
just tools   # the wasm target and the pinned trunk
just dev     # http://127.0.0.1:18080, local database, no login
```

`just` lists every task. The everyday ones:

- `just check`: fmt, clippy, tests and the wasm build. Run it before committing: there is no CI.
- `just dev`: leave it running. It rebuilds and restarts itself when the UI, the server, a migration
  or `.env` changes; refresh the browser to see it. A failed build leaves the last good one running.
- `just dev-ui`, next to `just dev`: the UI on http://127.0.0.1:8080, where the browser refreshes itself
- `just stop`: stop this repo's local servers, in every worktree
- `just drill`: snapshot a database and restore it, end to end
- `just deploy`: build the image, push it to the homelab registry and redeploy the stack

## Layout

| Path | What |
|---|---|
| `crates/ui` | the UI (Leptos, client-side rendered, built by trunk) |
| `crates/server` | the server: `http.rs` (routes), `auth.rs` (login), `store.rs` (database) |
| `crates/api` | JSON types shared by the server and the UI |
| `crates/sql`, `crates/crypto` | a small SQL layer; authenticated encryption |
| `migrations/` | SQLite migrations, applied at startup |
| `infra/` | Terraform (Cloudflare tunnel and Access), the Compose stack, deploy scripts |
| `deploy/` | the Dockerfile, and the config for Litestream (optional S3 replication, off by default) |
| `scripts/` | local development, backups, the internal API client |

## Adding a feature

1. Put the request and response types in `crates/api`.
2. Add a migration in `migrations/`, register it in `MIGRATIONS` and write the queries in
   `crates/server/src/store.rs`.
3. Add a route in `api_routes()` in `crates/server/src/http.rs`. Taking `Sess` makes it need a login.
4. Call it from the UI with the helpers in `crates/ui/src/api.rs`, and add pages as routes in
   `crates/ui/src/main.rs`.

A new variable or secret for the server also needs an entry in `infra/compose.yaml` and in the
allowlist in `infra/deploy`; see [`docs/deployment.md`](docs/deployment.md#secrets).
