#!/bin/sh
# Builds OpenResty from verified sources into /usr/local/openresty (run inside alpine:3.24).
# Why not the official image: as of 2026-11-03 `openresty:1.31.8.1-alpine` links OpenSSL 3.5.8
# (missing the 2026-09-29 OpenSSL fixes) and the `-alpine-apk` variant is based on EOL Alpine 3.18.
#
# Supply chain: every tarball is checked against a pinned SHA-256 (values verified against
# upstream: OpenResty PGP signature by Yichun Zhang 2545 1EB0 8846 0026 195B D62C B550 E09E A0E9 8066,
# OpenSSL's published .sha256, PCRE2 GitHub release digest, zlib.net SHA-256, zstd's published
# .sha256). The two compression modules have no signed releases: they are pinned by commit, and
# the SHA-256 of the GitHub archive of that commit was recorded when the pin was set.
#
# Attack surface: only the modules Corvus needs. mp4, flv, dav, mail, image_filter, xslt, geoip,
# ssi-related extras are NOT compiled in. HTTP/3 (QUIC) is compiled in, but nginx opens no UDP
# socket unless a proxy host has HTTP/3 switched on (off by default) and CORVUS_HTTP3 is not
# "off": the configuration Corvus renders without such a host is the same as before.
# Response compression: gzip (nginx), Brotli (google/ngx_brotli, encoder only) and Zstandard
# (tokers/zstd-nginx-module, compression only), each library linked statically from the
# verified sources below.
set -eu

OPENRESTY_VERSION=1.31.9.1
OPENRESTY_SHA256=71d49935bdc186dafc1f4b0a8ba44dba1bf4abc8ca52d4621f2039ec8fdcc95f
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
PCRE2_VERSION=10.50
PCRE2_SHA256=6b82c13aec938cc8187e31d067277160ebd2262524c3ecd2dbf392511d623e4d
ZLIB_VERSION=1.4
ZLIB_SHA256=02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584
NGX_BROTLI_COMMIT=53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1
NGX_BROTLI_SHA256=27a4352dae4ba4922f9f013f3f0d02359aceeef2701872efa42849c3ba05457a
BROTLI_VERSION=1.2.1
BROTLI_SHA256=98d35d11a78dc453aebb7d10c3748f3f73ff78c8267c0dc697b8631f67bf7e8f
ZSTD_NGINX_COMMIT=057a7d339af1111d04b5a9ac5ae9b0250d17cd94
ZSTD_NGINX_SHA256=6f03d047cb5b2045d5622e37eb9ce4f67b9880214d5781e8656e4b8b33e25465
ZSTD_VERSION=1.6.0
ZSTD_SHA256=2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8
JOBS=${JOBS:-1}

# Toolchain variables from the caller (docker build --build-arg CC=… CFLAGS=… LDFLAGS=…, or the
# environment when this script is run by hand). They are added after the project's own flags,
# never instead of them: CFLAGS/CPPFLAGS reach nginx and its modules, OpenSSL, PCRE2, zlib and
# LuaJIT, Brotli and Zstandard; LDFLAGS reaches the nginx and LuaJIT link steps (the three libraries are static).
# The variables are then removed from the environment: nginx's Makefile assigns CFLAGS itself,
# and make would export that value (with -Werror and nginx's include paths) to the OpenSSL,
# PCRE2 and zlib builds it starts.
USER_CC=${CC:-}
USER_CFLAGS=$(echo "${CPPFLAGS:-} ${CFLAGS:-}" | sed 's/^ *//; s/ *$//')
USER_LDFLAGS=${LDFLAGS:-}
unset CC CFLAGS CPPFLAGS LDFLAGS
[ -z "$USER_CC" ] || export CC="$USER_CC"      # OpenSSL's ./config reads CC from the environment
# Hardening flags of the project. PCRE2 and zlib get them too: OpenResty's configure would
# otherwise compile both with "-g" only (no optimisation, so no _FORTIFY_SOURCE either).
BASE_CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC"
BASE_LDFLAGS="-Wl,-z,relro -Wl,-z,now -pie"

apk add --no-cache build-base perl linux-headers curl ca-certificates >/dev/null

mkdir -p /build && cd /build
fetch() { # url sha256 file
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c -
}
fetch "https://openresty.org/download/openresty-${OPENRESTY_VERSION}.tar.gz" "$OPENRESTY_SHA256" openresty.tar.gz
fetch "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" "$OPENSSL_SHA256" openssl.tar.gz
fetch "https://github.com/PCRE2Project/pcre2/releases/download/pcre2-${PCRE2_VERSION}/pcre2-${PCRE2_VERSION}.tar.gz" "$PCRE2_SHA256" pcre2.tar.gz
fetch "https://github.com/madler/zlib/releases/download/v${ZLIB_VERSION}/zlib-${ZLIB_VERSION}.tar.gz" "$ZLIB_SHA256" zlib.tar.gz
fetch "https://codeload.github.com/google/ngx_brotli/tar.gz/${NGX_BROTLI_COMMIT}" "$NGX_BROTLI_SHA256" ngx_brotli.tar.gz
fetch "https://github.com/google/brotli/archive/refs/tags/v${BROTLI_VERSION}.tar.gz" "$BROTLI_SHA256" brotli.tar.gz
fetch "https://codeload.github.com/tokers/zstd-nginx-module/tar.gz/${ZSTD_NGINX_COMMIT}" "$ZSTD_NGINX_SHA256" zstd-nginx-module.tar.gz
fetch "https://github.com/facebook/zstd/releases/download/v${ZSTD_VERSION}/zstd-${ZSTD_VERSION}.tar.gz" "$ZSTD_SHA256" zstd.tar.gz
for f in *.tar.gz; do tar xzf "$f"; done

# Repeatable output: OpenSSL embeds a build date ("built on") taken from SOURCE_DATE_EPOCH.
# Use the date of the verified OpenSSL source unless the caller sets one, so the same inputs
# give the same bits whenever and wherever they are built (deploy/dev/repro-check.sh).
: "${SOURCE_DATE_EPOCH:=$(stat -c %Y "openssl-${OPENSSL_VERSION}/VERSION.dat")}"
export SOURCE_DATE_EPOCH
# The compiler, linker and C library come from Alpine's package repository, which is updated
# in place. Record exactly what was used; the file is installed next to the binaries.
{
  echo "alpine $(cat /etc/alpine-release) $(uname -m)"
  echo "openresty ${OPENRESTY_VERSION} ${OPENRESTY_SHA256}"
  echo "openssl ${OPENSSL_VERSION} ${OPENSSL_SHA256}"
  echo "pcre2 ${PCRE2_VERSION} ${PCRE2_SHA256}"
  echo "zlib ${ZLIB_VERSION} ${ZLIB_SHA256}"
  echo "ngx_brotli ${NGX_BROTLI_COMMIT} ${NGX_BROTLI_SHA256}"
  echo "brotli ${BROTLI_VERSION} ${BROTLI_SHA256}"
  echo "zstd-nginx-module ${ZSTD_NGINX_COMMIT} ${ZSTD_NGINX_SHA256}"
  echo "zstd ${ZSTD_VERSION} ${ZSTD_SHA256}"
  echo "source-date-epoch ${SOURCE_DATE_EPOCH}"
  echo "cc ${USER_CC:-cc}"
  echo "cflags ${BASE_CFLAGS}${USER_CFLAGS:+ $USER_CFLAGS}"
  echo "ldflags ${BASE_LDFLAGS}${USER_LDFLAGS:+ $USER_LDFLAGS}"
  apk info -v 2>/dev/null | LC_ALL=C sort | sed 's/^/apk /'
} > /build/BUILD-ENV

# Brotli encoder for ngx_brotli: the module's archive has an empty deps/brotli (a git submodule),
# so the verified brotli release goes there. The static libraries are built directly (no cmake),
# with the project's flags, and archived with `ar D` so they carry no timestamps or owners.
BROTLI_DIR="/build/ngx_brotli-${NGX_BROTLI_COMMIT}/deps/brotli"
rm -rf "$BROTLI_DIR" && mv "/build/brotli-${BROTLI_VERSION}" "$BROTLI_DIR"
mkdir -p "$BROTLI_DIR/out"
for part in common enc; do
  for src in "$BROTLI_DIR"/c/"$part"/*.c; do
    # shellcheck disable=SC2086 # the flag lists are meant to be split into words
    ${USER_CC:-cc} $BASE_CFLAGS $USER_CFLAGS -g -I"$BROTLI_DIR/c/include" -c "$src" -o "${src%.c}.o"
  done
  ar rcsD "$BROTLI_DIR/out/libbrotli${part}.a" "$BROTLI_DIR"/c/"$part"/*.o
done
# Zstandard, compression only: no decoder, no legacy formats, no dictionary builder, no threads
# (the module only uses the streaming compressor). ZSTD_INC/ZSTD_LIB make the module's configure
# link this static library instead of looking for a system one.
ZSTD_DIR="/build/zstd-${ZSTD_VERSION}"
# shellcheck disable=SC2086
make -C "$ZSTD_DIR/lib" -j"$JOBS" libzstd.a ARFLAGS=rcsD ${USER_CC:+CC="$USER_CC"} \
  CFLAGS="$BASE_CFLAGS -g${USER_CFLAGS:+ $USER_CFLAGS}" \
  ZSTD_LIB_DECOMPRESSION=0 ZSTD_LIB_DICTBUILDER=0 ZSTD_LEGACY_SUPPORT=0 >/dev/null
export ZSTD_INC="$ZSTD_DIR/lib" ZSTD_LIB="$ZSTD_DIR/lib"

cd "openresty-${OPENRESTY_VERSION}"
# OpenResty 1.31.9.1 bundles nginx 1.31.9 (the 2026-11-18 security fixes). No temporary patches
# right now; see deploy/openresty/patches/README.md for how to apply one when needed.
# OpenSSL, PCRE2 and zlib are compiled in statically from the verified sources above.
# Options that are only passed when the caller asked for them.
set --
[ -z "$USER_CC" ] || set -- "$@" "--with-cc=$USER_CC"
[ -z "$USER_LDFLAGS" ] || set -- "$@" "--with-luajit-ldflags=$USER_LDFLAGS"
# HTTP/3: nginx 1.31 uses the QUIC TLS API of OpenSSL >= 3.5 (NGX_QUIC_OPENSSL_API in
# src/event/quic/ngx_event_quic.h), not the compat layer. OpenSSL builds that API even with
# no-quic (ssl/quic/build.info), so no-quic stays: OpenSSL's own QUIC client and server stack is
# left out of the binary, only nginx's QUIC implementation is used.
# Filter order: each module puts itself right behind gzip in the filter list, so the module added
# first ends up last in the list, which is the first filter to run. zstd-nginx-module is added
# before ngx_brotli: when a client accepts several encodings the response gets zstd, then br,
# then gzip (the first filter that compresses sets Content-Encoding and the others skip).
# Both modules also bring a *_static module (pre-compressed files); Corvus never switches it on.
# Nothing here strips: nginx's install copies the binary as linked, and OpenResty builds LuaJIT
# with TARGET_STRIP=@: CCDEBUG=-g. nginx, LuaJIT, OpenSSL, PCRE2 and zlib are all compiled with
# -g, so the installed binaries keep their symbols and DWARF data.
./configure -j"$JOBS" "$@" \
  --prefix=/usr/local/openresty \
  --with-cc-opt="${BASE_CFLAGS}${USER_CFLAGS:+ $USER_CFLAGS}" \
  --with-ld-opt="${BASE_LDFLAGS}${USER_LDFLAGS:+ $USER_LDFLAGS}" \
  --with-openssl="/build/openssl-${OPENSSL_VERSION}" \
  --with-openssl-opt="no-weak-ssl-ciphers no-ssl3 no-tls1 no-tls1_1 no-dtls no-quic no-comp no-legacy${USER_CFLAGS:+ $USER_CFLAGS}" \
  --with-pcre="/build/pcre2-${PCRE2_VERSION}" --with-pcre-jit \
  --with-pcre-opt="${BASE_CFLAGS}${USER_CFLAGS:+ $USER_CFLAGS}" \
  --with-zlib="/build/zlib-${ZLIB_VERSION}" \
  --with-zlib-opt="${BASE_CFLAGS}${USER_CFLAGS:+ $USER_CFLAGS}" \
  --with-compat --with-threads --with-file-aio \
  --with-http_ssl_module --with-http_v2_module --with-http_v3_module --with-http_realip_module \
  --with-http_stub_status_module --with-http_gzip_static_module --with-http_gunzip_module \
  --with-http_auth_request_module --with-http_secure_link_module \
  --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module --with-stream_realip_module \
  --without-mail_pop3_module --without-mail_imap_module --without-mail_smtp_module \
  --without-http_ssi_module --without-http_autoindex_module --without-http_userid_module \
  --without-http_memcached_module --without-http_empty_gif_module --without-http_browser_module \
  --without-http_uwsgi_module --without-http_scgi_module --without-http_fastcgi_module \
  --without-http_redis2_module --without-http_memc_module --without-http_rds_json_module \
  --without-http_rds_csv_module --without-lua_rds_parser --without-http_xss_module \
  --without-http_coolkit_module --without-http_form_input_module --without-http_echo_module \
  --without-lua_resty_mysql --without-lua_resty_memcached --without-lua_resty_upload \
  --without-lua_resty_websocket \
  --add-module="/build/zstd-nginx-module-${ZSTD_NGINX_COMMIT}" \
  --add-module="/build/ngx_brotli-${NGX_BROTLI_COMMIT}" \
  --with-luajit-xcflags="-DLUAJIT_NUMMODE=2 -DLUAJIT_ENABLE_LUA52COMPAT${USER_CFLAGS:+ $USER_CFLAGS}"
make -j"$JOBS"
make install
rm -rf /usr/local/openresty/nginx/html /usr/local/openresty/pod
install -m 0644 /build/BUILD-ENV /usr/local/openresty/BUILD-ENV
# Licences of the statically linked third-party code that OpenResty's tree does not ship.
install -d /usr/local/openresty/licenses
install -m 0644 "/build/ngx_brotli-${NGX_BROTLI_COMMIT}/LICENSE" /usr/local/openresty/licenses/ngx_brotli.LICENSE
install -m 0644 "$BROTLI_DIR/LICENSE" /usr/local/openresty/licenses/brotli.LICENSE
install -m 0644 "/build/zstd-nginx-module-${ZSTD_NGINX_COMMIT}/LICENSE" /usr/local/openresty/licenses/zstd-nginx-module.LICENSE
install -m 0644 "$ZSTD_DIR/LICENSE" /usr/local/openresty/licenses/zstd.LICENSE
# Prove what was built.
/usr/local/openresty/bin/openresty -V
