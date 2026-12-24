# Deployment

One Docker image holds the server binary and the built UI. It runs as a Compose stack on the homelab
Docker host, public at `https://myapp.kye.dev` through a Cloudflare tunnel:

```
browser → Cloudflare Access (Auth0) → tunnel → myapp:8080 (its own Auth0 login) → SQLite
                                      LAN scripts → host port 8082 (internal API, TLS + key)
SQLite → hourly snapshot → the homelab's restic run
```

The server checks Cloudflare Access's token on every request, so reaching port 8080 some other way
gets nothing but the health checks.

## Before the first deploy

1. **Auth0, once for all apps.** Every app logs in through one shared Auth0 application, which gives
   single sign-on across them. In the dashboard, its **Allowed Callback URLs** must include
   `https://*.kye.dev/auth/callback`. Nothing else is needed per app.
2. **The admin `.env`.** `cp .env.example .env`, fill in who may use the app, then
   `just secrets .env` to generate its secrets. Then store it in Bitwarden: see [Secrets](#secrets).
3. **Other credentials.** `CLOUDFLARE_API_TOKEN` (Tunnel, Access and DNS: Edit) and
   `CLOUDFLARE_ACCOUNT_ID` in your shell, an AWS session for the Terraform state
   (`aws-login`), the registry password in `~/.registry-push`, and the Docker host in `~/.stack-sync.toml`.
4. **Infrastructure.** `just infra-plan`, then `just infra-deploy`. It applies the Terraform and
   writes the stack's env file, `infra/stack.env`.
5. **The Docker host** needs the external network `monitoring` (homelab's uptime-kuma stack creates
   it) and host port 8082 free.
6. **Deploy.** `just deploy`.
7. **Log in** at `https://myapp.kye.dev`. Access sends you to Auth0 if you aren't signed in, and the
   app's own login then goes through silently.

The first person to log in becomes the owner, whom the internal API acts as.

After that, `just deploy` is all a release takes. `just redeploy` skips the image build.

## Secrets

```
Bitwarden ⇄ vault-sync ⇄ .env ─┐
                               ├→ infra/deploy → infra/stack.env → stack-sync → /run/secrets in the containers
Terraform outputs ─────────────┘
```

- **`.env`** (gitignored) is the admin file: the app's own secrets and the Terraform
  inputs. Bitwarden Secrets Manager holds the shared copy, and `.vault-sync.toml` maps
  the two.
- **`infra/stack.env`** (gitignored) is what the stack gets. `infra/deploy` derives it from the
  Terraform outputs and an allowlist of names from `.env`; never edit it by hand.
- **In the containers**, Compose turns the secrets into files in `/run/secrets`, which the server
  reads at startup, so `docker inspect` doesn't show them.

**Setting up Bitwarden.** The id in `.vault-sync.toml` starts as a placeholder that isn't a valid
Bitwarden id, so `vault-sync` fails instead of touching another app's secret.

1. Create a new secret for this app in Bitwarden Secrets Manager (any value), and give the machine
   account behind your `~/.bws` token read and write access to it.
2. Put its id in `.vault-sync.toml`. Never reuse another repo's id: a push replaces the whole secret.
3. `vault-sync push --dry-run`, then `vault-sync push`.

After that, `vault-sync sync` fetches `.env` on another machine (it replaces the local file), and
`vault-sync push` uploads it after an edit.

**Adding a secret for the server:** add it to `.env` and push it, add a `secrets:` entry in
`infra/compose.yaml` (in the service and at the top level), and add its name to `from_env` in
`infra/deploy`. The server sees it as an environment variable, `my_key` as `MY_KEY`.

## Who gets in

The Auth0 application is shared, so being able to sign in there isn't enough.
`TF_VAR_access_allowed_emails` lists who may use this app. Cloudflare Access checks it, and so does
the server, which also requires Auth0 to have verified the email. After changing it, run
`just infra-deploy` and `just redeploy`. The server only checks its list at login: to cut off a live
session at once, rotate `SESSION_KEY`.

An app that needs its own login rules, such as passkeys only, should have an Auth0 tenant of its own.

## Configuration

Environment variables, or files in `/run/secrets` named after them in lower case.

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_PATH` | `/data/myapp.db` in the image | the SQLite file |
| `SNAPSHOT_DIR` | `/data/backup` in the image | where the snapshot for restic goes; empty: off |
| `SNAPSHOT_INTERVAL_SECS` | `3600` | how often; the first is taken at startup |
| `BIND` | `0.0.0.0:8080` | the public listener |
| `UI_DIR` | `/usr/share/myapp/ui` in the image | the built UI; unset: API only |
| `AUTH_MODE` | `oidc` | `none`: no login, loopback `BIND` only, for development |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID` | required (oidc) | the login provider |
| `OIDC_CLIENT_SECRET` | optional | unset: a public client (PKCE only) |
| `AUTH_ALLOWED_EMAILS` | required (oidc) | who may log in, comma-separated; only verified emails count |
| `PUBLIC_URL` | required (oidc) | the callback is `${PUBLIC_URL}/auth/callback` |
| `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` | required (oidc) | whose Cloudflare Access tokens to accept |
| `SESSION_KEY` | required (oidc) | seals the session cookie |
| `INTERNAL_BIND` | unset (off) | the internal API's listener |
| `INTERNAL_API_KEY` | required with `INTERNAL_BIND` | its bearer key |
| `INTERNAL_TLS_KEY` | required unless `INTERNAL_BIND` is loopback | its TLS key, which clients pin |
| `LOG_FORMAT`, `RUST_LOG` | `json`, `info` in the image | |

To rotate a generated secret:
`cargo run -p myapp-server -- secrets init --env-file .env --rotate NAME`, then `vault-sync push`,
`just deploy-env` and `just redeploy`. Rotating `SESSION_KEY` logs everyone out.

## The stack

`infra/compose.yaml`: `init-data` (makes the data directory writable by the image's user), `myapp`
and `tunnel` (and `litestream`, if it's on). `just redeploy` checks that the image and the network are there, then
stack-sync copies the compose and env files to the host and restarts what changed.

The admin `.env` never reaches the host. `infra/deploy` refuses to write `infra/stack.env` unless its
allowlist matches the variables the compose file uses, so nothing gets there by accident. A setting
that isn't secret goes straight in the compose file's `environment:`.

`just deploy` rebuilds `infra/stack.env` only when it's older than its inputs, so a routine deploy
needs no AWS session.

Uptime Kuma can watch `http://myapp:8080/readyz` over the `monitoring` network.

## Backups and restore

The server writes a consistent copy of the database to `/mnt/app_config/myapp/backup/myapp.db` every
hour. The homelab's restic run (`infra/restic/profiles.yaml` in the homelab repo) picks it up at
04:00 with the rest of `/tank/apps`. If the disk is lost, so is everything since that run: up to
about a day. Restic keeps the latest daily copy and the last two weekly ones, so a mistake noticed
later than that can't be undone in detail.

Never back up or restore the live file itself: a copy taken mid-write can be corrupt. Restic has one
too, since it copies the whole directory; ignore it. `just drill` tests the snapshot and the restore.

**Restoring.** Get `/tank/apps/myapp/backup/myapp.db` from restic on the Proxmox host, or use the
snapshot on the disk if it's still good. Then on the Docker host, in the stack's directory:

1. Copy the snapshot somewhere outside `backup/`: a running server overwrites it.
2. `docker compose stop`
3. Move `myapp.db`, `myapp.db-wal` and `myapp.db-shm` out of `/mnt/app_config/myapp`.
4. Copy the snapshot to `/mnt/app_config/myapp/myapp.db`.
5. `docker compose up -d`

**Before a risky change**, `just prod-backup NAME` keeps a copy in `/mnt/app_config/myapp/named` and
one in `target/local/backups`. Restore it like a snapshot.

`just prod-sync` replaces the local development database with a copy of production's.

### Litestream

Off by default. For an app that can't afford to lose a day, it replicates the database to S3
continuously: about a minute is lost at most, and any point in the last 30 days can be restored. It
adds an S3 bucket, an IAM user and a sidecar container.

**Turning it on:** set `TF_VAR_litestream=true` in `.env`, then `vault-sync push`,
`just infra-deploy` and `just redeploy`. Its S3 keys are environment variables in the sidecar, so
`docker inspect` shows them.

**Turning it off:**

1. On the host, in the stack's directory: `docker compose rm -sf litestream`. Compose leaves a
   disabled service running otherwise.
2. Decide about the bucket, since Terraform refuses to delete one that still holds data. Either empty
   it, old versions included, or keep it by making Terraform forget it:
   `terraform -chdir=infra state list | grep '^aws_s3_bucket' | xargs -d '\n' terraform -chdir=infra state rm`
3. Remove the setting and run the same three commands.

**Restoring** works like the steps above, but instead of copying a snapshot in, run
`docker compose run --rm --no-deps litestream restore -o /data/myapp.db /data/myapp.db`
(add `-timestamp 2026-01-31T12:00:00Z` for a point in time).

`just drill-litestream` tests it against a local folder. `just check` doesn't run it.
