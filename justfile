# Tasks. `just` lists them.
default:
    @just --list

# template:start
# Rename the template to your app: just init NAME [INTERNAL_PORT]
init name port="8082":
    scripts/init {{name}} {{port}}
# template:end

# fmt, clippy, tests, and the wasm build of the shared crates and the UI
check:
    cargo fmt --all
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo build --target wasm32-unknown-unknown -p myapp-api -p myapp-crypto -p myapp-sql -p myapp-ui

# Install the wasm target and the pinned trunk (prebuilt; `cargo install trunk` doesn't compile with GCC 16)
tools:
    rustup target add wasm32-unknown-unknown
    scripts/install-trunk

# Build the UI into crates/ui/dist
ui:
    cd crates/ui && trunk build --release

# Run locally on http://127.0.0.1:18080 (local database, no login), rebuilding and restarting on changes
dev:
    scripts/dev-run

# The UI on http://127.0.0.1:8080, next to `just dev`: the browser refreshes itself on changes
dev-ui:
    mkdir -p target/dev-ui
    cd crates/ui && trunk serve --dist ../../target/dev-ui

# List this repo's local servers, in any worktree
dev-status:
    scripts/dev-stop --status

# Stop this repo's local servers, in any worktree
stop:
    scripts/dev-stop

# Snapshot and restore drill
drill:
    cargo build -p myapp-server
    python3 -I scripts/restore-drill.py

# The same for Litestream, which is off by default (Docker)
drill-litestream:
    cargo build -p myapp-server
    python3 -I scripts/litestream-drill.py

# Replace the local database with a copy of production's current one (over SSH)
prod-sync:
    scripts/prod-sync

# A named backup of production's database, kept until deleted (on the host and in target/local/backups)
prod-backup name:
    scripts/prod-backup {{name}}

# Call the internal API as the owner: just api prod|dev METHOD PATH [JSON-FILE|-] (non-GET on prod changes production)
api target method path *body:
    scripts/api {{target}} {{method}} {{path}} {{body}}

# Fill in SESSION_KEY, INTERNAL_API_KEY and INTERNAL_TLS_KEY in an env file
secrets env_file:
    cargo run -q -p myapp-server -- secrets init --env-file {{env_file}}

# terraform plan for infra/ (credentials from .env)
infra-plan:
    infra/deploy plan

# terraform apply, then rebuild the stack's env file (infra/stack.env)
infra-deploy:
    infra/deploy apply

# Check infra/*.tf without credentials (Terraform in Docker)
infra-validate:
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/infra:/w" -w /w -e HOME=/tmp hashicorp/terraform:1.13.4 init -backend=false -input=false >/dev/null
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/infra:/w" -w /w -e HOME=/tmp hashicorp/terraform:1.13.4 validate
    docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/infra:/w" -w /w -e HOME=/tmp hashicorp/terraform:1.13.4 fmt -check

# Rebuild infra/stack.env (or another env file) from .env and the Terraform outputs (no apply)
deploy-env file="":
    infra/deploy env {{file}}

image_repo := "docker.local.kye.dev/myapp"
image_tag := `t="$(git rev-parse --short=12 HEAD)"; if [ -n "$(git status --porcelain)" ]; then t="$t-dirty"; fi; echo "$t"`

# Build the deploy image (linux/amd64) as :latest and :<commit>, without pushing it
build:
    docker build --platform linux/amd64 -f deploy/docker/Dockerfile -t "{{image_repo}}:latest" -t "{{image_repo}}:{{image_tag}}" .

# Log docker in to the homelab registry before a build, so a wrong password fails fast. The password
# is in ~/.registry-push, synced from Bitwarden by vault-sync in the homelab repo.
[private]
registry-login:
    #!/usr/bin/env bash
    set -euo pipefail
    file="$HOME/.registry-push"
    [[ -s "$file" ]] || { echo "$file is missing: run vault-sync sync in the homelab repo." >&2; exit 1; }
    docker login -u push --password-stdin docker.local.kye.dev < "$file" >/dev/null

# Build the image and push it to the homelab registry as :latest and :<commit>
image: registry-login build
    docker push "{{image_repo}}:{{image_tag}}"
    docker push "{{image_repo}}:latest"

# Check the image is in the homelab registry and the host has the monitoring network (read-only)
deploy-preflight:
    infra/preflight

# Terraform outputs change only through `just infra-deploy`, which rebuilds the env file anyway,
# so a routine deploy needs no AWS session. After changing infra outside Terraform (e.g. a rotated
# tunnel token), run `just deploy-env`.
# Rebuild infra/stack.env only if it's missing or older than .env, the compose file or infra/deploy
deploy-env-if-stale:
    #!/usr/bin/env bash
    set -euo pipefail
    env=infra/stack.env
    for input in .env infra/compose.yaml infra/deploy; do
      if [[ ! -f "$env" || "$input" -nt "$env" ]]; then
        echo "${env} is missing or older than ${input}: rebuilding it"
        exec infra/deploy env
      fi
    done
    echo "ok   ${env} is up to date (just deploy-env to force a rebuild)"

# Deploy: build and push the image, then redeploy the homelab stack with it
deploy: image redeploy

# Runs the preflight, rebuilds infra/stack.env if stale, then stack-sync pulls :latest.
# Redeploy the homelab stack without building an image (e.g. after an env-only change)
redeploy: deploy-preflight deploy-env-if-stale
    stack-sync sync --redeploy myapp
