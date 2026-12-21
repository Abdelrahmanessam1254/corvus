# Build: inputs, toolchain options, debugging information, repeatability

This page describes how the Corvus image is built, which toolchain options a builder can pass,
how to keep debugging information, and how the project checks that building the same source
twice gives the same bits.

The whole build is one file, [`deploy/Dockerfile`](../../deploy/Dockerfile):

| Stage | Input | Output |
|---|---|---|
| `openresty` | [`deploy/openresty/build.sh`](../../deploy/openresty/build.sh), `deploy/openresty/patches/`, the source tarballs it downloads | `/usr/local/openresty` (nginx, LuaJIT, Lua libraries; OpenSSL, PCRE2, zlib, Brotli and Zstandard linked statically) |
| `web` | `web/` | the admin console bundle (JavaScript, CSS, fonts) |
| `control` | `go.mod`, `go.sum`, `control/`, the bundle from `web` | `corvus-control` (Go, static, the bundle is embedded) |
| `artifacts` | the three outputs above | the same three outputs in an empty image, for inspection |
| final image | `gateway/`, `deploy/entrypoint.sh`, the outputs of `openresty` and `control`, Alpine packages | the image that is published |

```sh
docker build -f deploy/Dockerfile -t corvus .                                # the image
docker buildx build -f deploy/Dockerfile --target artifacts -o out .         # only the build outputs, into ./out
```

## Toolchain options

Options are passed as build arguments. They are **added** to the flags the project needs; they
never replace them.

| Build argument | Applies to | How it is used |
|---|---|---|
| `CC` | nginx and its modules, LuaJIT, OpenSSL, PCRE2, zlib, Brotli, Zstandard | the C compiler (`--with-cc`, and `CC` for OpenSSL's `./config`) |
| `CFLAGS`, `CPPFLAGS` | the same seven | appended after the project's `-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC` for nginx, PCRE2, zlib, Brotli and Zstandard; appended to OpenSSL's own flags and to LuaJIT's `XCFLAGS` |
| `LDFLAGS` | nginx, LuaJIT | appended after the project's `-Wl,-z,relro -Wl,-z,now -pie` for nginx; passed to LuaJIT's link steps. OpenSSL, PCRE2 and zlib are static libraries inside nginx, so they have no link step of their own that ends up in the image |
| `GOFLAGS` | `corvus-control` | the Go toolchain reads it from the environment (for example `-tags=…`) |
| `GO_GCFLAGS` | `corvus-control` | `go build -gcflags` |
| `GO_LDFLAGS` | `corvus-control` | `go build -ldflags`, before the project's `-X main.version=…`. Default `-s -w` |
| `JOBS` | `openresty` stage | parallel `make` jobs (default: all CPUs); does not change the output |

Why not the same variables everywhere:

- `corvus-control` is pure Go built with `CGO_ENABLED=0`. No C compiler or linker runs, so `CC`,
  `CFLAGS` and `LDFLAGS` have nothing to apply to; the Go toolchain's own variables are honoured
  instead.
- The `web` stage runs the TypeScript compiler and Vite. Its output is JavaScript and CSS, not a
  native binary, so there are no compiler or linker flags to honour.
- `build.sh` takes the caller's `CFLAGS`/`LDFLAGS` and passes them on through the options of
  OpenResty's `configure` (`--with-cc-opt`, `--with-ld-opt`, `--with-openssl-opt`,
  `--with-pcre-opt`, `--with-zlib-opt`, `--with-luajit-xcflags`, `--with-luajit-ldflags`). It
  does not leave them in the environment, because nginx's Makefile assigns `CFLAGS` itself and
  `make` would then hand nginx's complete flag set (including `-Werror`) to the OpenSSL build.

Outside Docker the same holds: `deploy/openresty/build.sh` reads `CC`, `CFLAGS`, `CPPFLAGS` and
`LDFLAGS` from its environment, and `go build` reads `GOFLAGS`.

Example: an AddressSanitizer build of the data plane, and a Go build with an extra tag:

```sh
docker build -f deploy/Dockerfile \
  --build-arg CFLAGS="-fsanitize=address -fno-omit-frame-pointer" \
  --build-arg LDFLAGS="-fsanitize=address" \
  --build-arg GOFLAGS="-tags=mytag" -t corvus:asan .
```

## Debugging information

- **C code.** nginx, LuaJIT, OpenSSL, PCRE2, zlib, Brotli and Zstandard are always compiled with `-g`, and nothing
  strips them: nginx's `make install` copies the binary as it was linked, and OpenResty builds
  LuaJIT with `TARGET_STRIP=@:`. The published image therefore already contains the symbol table
  and DWARF data of `nginx` and `libluajit`. Pass more with `--build-arg CFLAGS="-g3 -O0"`.
- **Go code.** The default `GO_LDFLAGS` is `-s -w`, which leaves out the symbol table and DWARF
  data (stack traces still have function names and line numbers). To keep everything:

  ```sh
  docker build -f deploy/Dockerfile --build-arg GO_LDFLAGS= -t corvus:debug .
  # also without optimisation and inlining, for a debugger:
  docker build -f deploy/Dockerfile --build-arg GO_LDFLAGS= --build-arg GO_GCFLAGS="all=-N -l" -t corvus:debug .
  ```

There is no separate install step that could strip: the final image copies the files from the
build stages unchanged.

## Dependencies between directories

The build does not build directories independently of each other where they depend on one
another:

- The stages of the Dockerfile form a graph that BuildKit evaluates. Every stage names its
  inputs (`COPY web/`, `COPY control/`, `COPY --from=web …`), and a stage is rebuilt when the
  content of any input changes. The one dependency that crosses directories — the console
  bundle from `web/` is embedded into the Go binary in `control/internal/webui/dist` — is an
  explicit edge: the `control` stage copies the bundle from the `web` stage before `go build`.
- `go build` works on the whole module: it resolves the import graph of
  `./control/cmd/corvus-control` and the embedded files itself and rebuilds what changed. There
  is no per-directory build.
- `web/` is one npm package built by one Vite run.
- OpenResty, OpenSSL, PCRE2, zlib, LuaJIT, Brotli and Zstandard are third-party sources with their own build
  systems. `build.sh` always builds them from freshly unpacked, checksum-verified tarballs in an
  empty container, in one invocation; there is no incremental state that could be out of date.

Outside Docker (the commands in [CONTRIBUTING.md](../../CONTRIBUTING.md)) the same order is
written out: `npm --prefix web run build` writes the bundle into `control/internal/webui/dist`,
then `go build` embeds it. Go's build cache keys on the content of embedded files, so a changed
bundle is always picked up.

## Repeatable build

**Claim.** Building the same source revision twice with the same inputs produces bit-for-bit
identical results: the `corvus-control` binary, the console bundle, every file under
`/usr/local/openresty`, and the complete image (the digest of the OCI manifest, which covers the
image configuration and every layer).

**Inputs and how they are fixed.**

| Input | Fixed by |
|---|---|
| Source | the Git commit |
| Base and toolchain images (Alpine, Go, Node.js) | `@sha256:` digests in `deploy/Dockerfile` |
| OpenResty, OpenSSL, PCRE2, zlib, Brotli, Zstandard, ngx_brotli and zstd-nginx-module sources | SHA-256 values in `deploy/openresty/build.sh`, checked before unpacking (the two modules are pinned by commit) |
| Go modules | `go.sum` |
| npm packages | `web/package-lock.json` (`npm ci`, integrity hashes) |
| Timestamps | OpenSSL's "built on" date comes from `SOURCE_DATE_EPOCH`, which `build.sh` sets to the date of the OpenSSL source; file times in the image are set to `SOURCE_DATE_EPOCH` of the build (the commit time in the release workflow) with BuildKit's `rewrite-timestamp` |
| Paths | the build always runs in the same paths inside the container (`/build`, `/src`); Go is built with `-trimpath` |
| Alpine packages (`build-base`, `perl`, `linux-headers` for the C build; `libgcc`, `ca-certificates`, `tzdata`, `su-exec`, `setpriv`, `valkey`, `valkey-lua` and `apk upgrade` in the final image) | **not pinned** — see below |

**Alpine packages.** Alpine's repository for a release branch is updated in place and keeps only
the newest revision of each package. Pinning package versions in the Dockerfile would therefore
not make old builds repeatable — it would make them fail as soon as Alpine publishes a fix — and
it would work against `apk upgrade`, which is there so that every release ships the current
security fixes. Instead the versions that were used are recorded: the C toolchain packages in
`/usr/local/openresty/BUILD-ENV` inside the image, the runtime packages in the image's package
database and in the SBOM attached to every release. Two builds are bit-for-bit identical as long
as the repository has not changed between them; when it has, `BUILD-ENV` or the package list
shows which input changed. A weekly run of the check makes such a change visible.

**What is not part of the claim.** Signatures, SLSA provenance and SBOM attestations describe
one build run (they contain timestamps, run IDs and transparency-log entries) and are different
for every run by design. They are stored next to the image, not inside it.

**The check.** [`deploy/dev/repro-check.sh`](../../deploy/dev/repro-check.sh) builds the image
twice with `--no-cache`, each time from a separate copy of the source and in a separate, newly
created BuildKit instance, then compares the four results above and fails on any difference.

```sh
deploy/dev/repro-check.sh                 # needs Docker with buildx; writes results/repro/SUMMARY.md
JOBS1=4 JOBS2=1 deploy/dev/repro-check.sh # different parallelism for the two builds
```

The [`repro` workflow](../../.github/workflows/repro.yml) runs the check on GitHub-hosted
runners for every change to the build inputs, once a week, and on demand; the hashes of both
builds are in the summary of each run:
<https://github.com/corvus-gateway/corvus/actions/workflows/repro.yml>.

**Result (2026-12-03, commit `a5f0552`, linux/arm64, Docker 29.1.3, buildx 0.39.1).** Both
builds identical; the first three values were also identical in an earlier run with one and two
`make` jobs:

| Output | SHA-256 (both builds) |
|---|---|
| `corvus-control` | `a99df3d10b78df57c7f8d0bff989a8e7922c9903afd03c0f057e1f40db440b11` |
| console bundle (168 files, hash of the file list) | `fd96684548470dd8ca656806ebb549ce1ebc92360cf0111a3870aa72d13ca621` |
| `/usr/local/openresty` (200 files, hash of the file list) | `9a1c17855d32b76af984dd613cbfc561c25740e1dc88daf3edbbaa2ba186f7ff` |
| `nginx` | `bc41f1ff12680e94f81f71ca41da510ee54771a2ff860962a186e83f9b8f7d33` |
| image manifest | `18e3ce3c2798f4fb6f863b0c45d8b204703fe0623cc747466075fc6335edfd10` |

Getting there needed four changes, all in the build files: OpenSSL's build date now comes from
the source date instead of the clock; apk's timestamped log (`/var/log/apk.log`) is removed from
the image; the "last password change" day that `adduser` and the valkey package write to
`/etc/shadow` is cleared; and file times in the layers are rewritten to `SOURCE_DATE_EPOCH`.

**Checking toolchain options and debugging information.** A build with
`CC=gcc CFLAGS="-frecord-gcc-switches -DCORVUS_PROBE=1" LDFLAGS="-Wl,--build-id=md5"
GOFLAGS=-tags=corvusprobe GO_LDFLAGS= GO_GCFLAGS="all=-N -l"` was compared with the default
build: `nginx -V` lists the extra flags after the project's flags in `--with-cc-opt`,
`--with-ld-opt`, `--with-openssl-opt`, `--with-pcre-opt` and `--with-zlib-opt`; `nginx` and
`libluajit` gain a `.GCC.command.line` section and a 16-byte (MD5) build ID instead of the
default 20-byte one, so the flags reached the compiler and the linker; `go version -m` on
`corvus-control` shows `-gcflags="all=-N -l"` and `-tags=corvusprobe`, and the binary has
`.symtab`, `.debug_info` and `.debug_line` (57,690 symbols in `go tool nm`) where the default
binary has none. In the default build `nginx` and `libluajit` already contain `.symtab` and
`.debug_info`.

**Scope.** This shows that the project can repeat its own build. It does not yet claim that a
third party gets the same bits as the published release image at any later time: that depends on
the state of the Alpine repository at build time, as explained above.
