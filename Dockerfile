# syntax=docker/dockerfile:1
# The web administration UI, embedded in the binary.
FROM node:24-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ .
RUN npm run build

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
COPY --from=web /web/dist web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/dienes /dienes
# Where [storage] path points in deploy/: a new volume mounted there takes this owner.
RUN mkdir /data

# glibc, root certificates (for DoH, the feed and the proxy health check) and a non-root user.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /dienes /usr/local/bin/dienes
COPY --from=build --chown=nonroot:nonroot /data /data
# Ports below 1024 as a non-root user need the net.ipv4.ip_unprivileged_port_start=0 sysctl,
# set by the deployment (see deploy/).
EXPOSE 53/udp 53/tcp 80/tcp 443/tcp 9153/tcp
ENTRYPOINT ["/usr/local/bin/dienes"]
CMD ["--config", "/etc/dienes/config.toml"]
