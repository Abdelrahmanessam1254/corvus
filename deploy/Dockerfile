# Corvus (Corvus) — single image: OpenResty data plane + corvus-control (PID 1).
# Build from the repository root:  docker build -f deploy/Dockerfile -t corvus .
#
# OpenResty is compiled from verified sources (deploy/openresty/build.sh): OpenResty 1.31.9.1
# (nginx 1.31.9), OpenSSL 3.5.10, PCRE2 10.50, zlib 1.4, Brotli 1.2.1 and Zstandard 1.6.0 (with the
# ngx_brotli and zstd-nginx-module filters) on Alpine 3.24 — the official image links an older
# OpenSSL. Unused nginx modules (mp4, flv, dav, mail, ssi …) are not compiled in; HTTP/3 is, but
# no UDP socket is opened unless a proxy host switches it on.
#
# Toolchain options are build arguments; what the caller passes is added to the project's own
# flags, not used instead of them (docs/assurance/reproducible-build.md has examples):
#   CC, CFLAGS, CPPFLAGS, LDFLAGS   C compiler and linker options for nginx, LuaJIT, OpenSSL,
#                                   PCRE2, zlib, Brotli and Zstandard, after the hardening flags
#                                   in build.sh
#   GOFLAGS, GO_GCFLAGS             Go toolchain options for corvus-control
#   GO_LDFLAGS                      Go linker flags; the default "-s -w" drops the symbol table
#                                   and DWARF data, --build-arg GO_LDFLAGS= keeps them
#   JOBS                            parallel make jobs for the OpenResty build (default: all CPUs)
# The Go program is built with CGO_ENABLED=0, so the C variables do not apply to it; the web
# stage produces JavaScript and CSS only and has no compiler or linker flags to honour.

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS openresty
ARG CC=""
ARG CFLAGS=""
ARG CPPFLAGS=""
ARG LDFLAGS=""
ARG JOBS=""
COPY deploy/openresty/build.sh /build.sh
COPY deploy/openresty/patches/ /patches/
RUN JOBS="${JOBS:-$(nproc)}" sh /build.sh

FROM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npx tsc -b && npx vite build --outDir /out/dist --emptyOutDir

FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS control
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY control/ control/
COPY --from=web /out/dist/ control/internal/webui/dist/
ARG VERSION=dev
ARG GOFLAGS=""
ARG GO_GCFLAGS=""
ARG GO_LDFLAGS="-s -w"
RUN CGO_ENABLED=0 GOAMD64=v1 go build -trimpath -gcflags "${GO_GCFLAGS}" -ldflags "${GO_LDFLAGS} -X main.version=${VERSION}" -o /out/corvus-control ./control/cmd/corvus-control

# The three build outputs on their own, for inspection and for the repeatable-build check
# (deploy/dev/repro-check.sh):  docker buildx build -f deploy/Dockerfile --target artifacts -o out .
FROM scratch AS artifacts
COPY --from=openresty /usr/local/openresty /openresty
COPY --from=web /out/dist /web
COPY --from=control /out/corvus-control /corvus-control

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# Latest Alpine security updates + minimal runtime (OpenSSL/PCRE2/zlib are linked statically).
# apk's log has the time of every transaction; it is removed so the layer does not depend on
# when it was built. The installed versions stay in the package database (/lib/apk/db).
# valkey-lua: Alpine ships the Lua scripting engine of Valkey 9.2 as a separate module
# (/usr/lib/valkey/modules/lua.so, Lua linked in statically). The access queue is a Lua script
# (EVAL/EVALSHA): without the module no queue queues. corvus-control loads it (--loadmodule);
# the test -x fails the build should the package ever stop shipping the file there.
RUN apk upgrade --no-cache && apk add --no-cache libgcc ca-certificates tzdata su-exec setpriv valkey valkey-lua \
 && test -x /usr/lib/valkey/modules/lua.so \
 && rm -f /var/log/apk.log
COPY --from=openresty /usr/local/openresty /usr/local/openresty
COPY gateway/lua/   /opt/corvus/lua/
COPY gateway/redis/ /opt/corvus/redis/
COPY gateway/html/  /opt/corvus/html/
COPY --chmod=0755 deploy/entrypoint.sh /usr/local/bin/corvus-entrypoint
COPY --from=control /out/corvus-control /usr/local/bin/corvus-control
ENV PATH=/usr/local/openresty/bin:/usr/local/openresty/nginx/sbin:$PATH CORVUS_DATA_DIR=/data
# Unprivileged runtime user (H9): control plane, nginx and the embedded Valkey all run as
# uid 10001. The entrypoint starts as root only to fix the owner of a bind-mounted /data,
# then drops privileges (or runs directly under `user: "10001:10001"`).
# adduser and the valkey package write the build day as "last password change" to /etc/shadow;
# the sed clears that field so the image does not depend on the date it was built.
RUN addgroup -S -g 10001 corvus && adduser -S -D -H -u 10001 -G corvus -s /sbin/nologin corvus  && mkdir -p /data /redis-auth && chown corvus:corvus /data /redis-auth \
 && sed -i -E 's/^(corvus|valkey):([^:]*):[0-9]+:/\1:\2::/' /etc/shadow
VOLUME ["/data"]
EXPOSE 80 443 443/udp 9443
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s \
  CMD wget -q -O /dev/null http://127.0.0.1:9180/healthz || exit 1
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/corvus-entrypoint"]
