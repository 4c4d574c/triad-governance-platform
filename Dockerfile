# syntax=docker/dockerfile:1

ARG RUST_IMAGE=rust:1-bookworm
ARG POSTGRES_IMAGE=postgres:16.9
ARG APT_MIRROR=mirrors.tuna.tsinghua.edu.cn

FROM ${RUST_IMAGE} AS build
WORKDIR /src
ENV CARGO_NET_RETRY=5 \
    CARGO_HTTP_TIMEOUT=120
COPY Cargo.toml Cargo.lock ./
COPY .cargo ./.cargo
# Compile dependency artifacts in a separate layer so changes to src/ only
# rebuild the application crate instead of every dependency.
RUN mkdir -p src/bin \
    && printf 'pub fn _dummy() {}\n' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf 'fn main() {}\n' > src/bin/triad-prepare.rs \
    && printf 'fn main() {}\n' > src/bin/triad-bench.rs \
    && cargo build --release --locked \
    && rm -rf src
COPY src ./src
COPY migrations ./migrations
# COPY preserves host mtimes; drop the stub app artifacts so Cargo always
# rebuilds this crate against the real sources even when dependencies are cached.
RUN cargo clean -p triad-governance --release && cargo build --release --locked

FROM ${POSTGRES_IMAGE} AS runtime
ARG APT_MIRROR
RUN if [ -f /etc/apt/sources.list.d/debian.sources ]; then \
        sed -i \
            -e "s|deb.debian.org|${APT_MIRROR}|g" \
            -e "s|security.debian.org|${APT_MIRROR}|g" \
            /etc/apt/sources.list.d/debian.sources; \
    fi \
    && if [ -f /etc/apt/sources.list ]; then \
        sed -i \
            -e "s|deb.debian.org|${APT_MIRROR}|g" \
            -e "s|security.debian.org|${APT_MIRROR}|g" \
            /etc/apt/sources.list; \
    fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o postgres -g postgres /backup
COPY --from=build /src/target/release/triad-governance /usr/local/bin/triad-governance
COPY scripts/restore.sh /usr/local/bin/triad-restore
RUN chmod 755 /usr/local/bin/triad-restore
USER postgres
ENV TRIAD_HTTP_ADDR=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8080/livez >/dev/null || exit 1
# The postgres base image has an entrypoint for starting PostgreSQL; this
# image only runs the governance binary (and pg_dump for the backup command).
ENTRYPOINT []
CMD ["triad-governance", "serve"]
