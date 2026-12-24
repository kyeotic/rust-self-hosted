# syntax=docker/dockerfile:1
# Build from the repo root: docker build -f deploy/docker/Dockerfile -t myapp .
#
# trunk comes prebuilt (its release tarball): compiling it from source cost ~9 minutes on every
# cold build.
#
# Each side compiles incrementally (CARGO_INCREMENTAL=1) into a target dir kept in a BuildKit
# cache mount, so a commit recompiles only what changed, dependencies included. Cargo
# decides freshness by mtime, and the target dir outlives the context it was built from (another
# worktree, an older checkout), so each build first stamps the copied sources with the current
# time; incremental compilation then reuses whatever didn't change. A build after BuildKit's GC
# has dropped the cache mounts is cold. Two builds at once wait for each other.
#
# The server and the UI each see only their own crates (the workspace is `crates/*`, so a crate
# that isn't copied isn't a member): the server everything but crates/ui, the UI crates/ui and
# crates/api, so a UI-only change doesn't rebuild the server and a server-only change skips the
# UI. A new workspace crate the UI depends on needs a COPY line in the ui stage.

# trixie: trunk's prebuilt wasm-bindgen needs glibc >= 2.38 (bookworm has 2.36). The server
# itself stays on bookworm to match the distroless runtime's glibc.
# The UI is wasm, the same on every platform, so it builds natively on the build machine
# (BUILDPLATFORM) instead of under amd64 emulation on an Apple Silicon Mac.
FROM --platform=$BUILDPLATFORM rust:1.93-trixie AS ui
ARG BUILDARCH
ARG TRUNK_VERSION=0.21.14
WORKDIR /src
# The same release tarball scripts/install-trunk installs, checksum pinned here.
RUN set -eu; \
    case "${BUILDARCH}" in \
      amd64) arch=x86_64;  sum=f2b4680cd239693a646a2795e4633c625328d7b2a044fbe749fa3a2fe9e7036b ;; \
      arm64) arch=aarch64; sum=b1d8e60e454f7fc182d9a4d95d1506ffbae947d8ba90f8f6f02da93b60f980f9 ;; \
      *) echo "no prebuilt trunk for ${BUILDARCH}" >&2; exit 1 ;; \
    esac; \
    asset="trunk-${arch}-unknown-linux-gnu.tar.gz"; \
    curl -fsSL -o "/tmp/${asset}" "https://github.com/trunk-rs/trunk/releases/download/v${TRUNK_VERSION}/${asset}"; \
    echo "${sum}  /tmp/${asset}" | sha256sum -c -; \
    tar -xzf "/tmp/${asset}" -C /usr/local/cargo/bin trunk; \
    rm "/tmp/${asset}"; \
    rustup target add wasm32-unknown-unknown; \
    trunk --version
COPY Cargo.toml Cargo.lock ./
COPY crates/api crates/api
COPY crates/ui crates/ui
# trunk downloads wasm-bindgen and wasm-opt (~100 MB from GitHub) into its cache dir on first use;
# a cache mount keeps them across builds instead of fetching them on every commit. Each side has
# its own registry mount so the two compiles don't wait on each other's lock.
RUN --mount=type=cache,target=/root/.cache/trunk,sharing=locked \
    --mount=type=cache,id=myapp-ui-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=myapp-ui-target,target=/src/target,sharing=locked \
    find crates -type f -exec touch {} + && \
    cd crates/ui && CARGO_INCREMENTAL=1 trunk build --release

FROM rust:1.93-bookworm AS builder
WORKDIR /src
COPY --exclude=crates/ui . .
# The binary is copied out of the target dir: a cache mount isn't part of the stage's layers.
RUN --mount=type=cache,id=myapp-server-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=myapp-server-target,target=/src/target,sharing=locked \
    find crates migrations -type f -exec touch {} + && \
    CARGO_INCREMENTAL=1 cargo build --release -p myapp-server && \
    cp target/release/myapp /myapp && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /myapp /usr/local/bin/myapp
COPY --from=ui /src/crates/ui/dist /usr/share/myapp/ui
COPY --from=builder --chown=65532:65532 /data /data
# State is one SQLite file on the /data volume. A bind mount must be writable by the
# image's nonroot user (uid 65532); a named volume inherits the ownership set above.
ENV BIND=0.0.0.0:8080 \
    DATABASE_PATH=/data/myapp.db \
    SNAPSHOT_DIR=/data/backup \
    UI_DIR=/usr/share/myapp/ui \
    LOG_FORMAT=json \
    RUST_LOG=info
VOLUME /data
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["myapp", "healthcheck"]
ENTRYPOINT ["myapp"]
CMD ["serve"]
