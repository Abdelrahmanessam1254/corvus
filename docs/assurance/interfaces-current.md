# Deprecated and obsolete interfaces

Review of 2 December 2026 (source at `886ccbe` plus the pull requests prepared with this review). "Up to date dependencies" is a
separate matter (Dependabot); this is about the functions, commands and directives Corvus calls.

## How it was checked

| Area | Method | Result |
|---|---|---|
| Go (control plane, tools) | `staticcheck -checks SA1019 ./...` (2025.1.1), which reports every use of an identifier marked `Deprecated:` in the standard library and in dependencies | one finding, kept on purpose (below) |
| Generated nginx configuration | templates in `control/internal/compiler/templates/` read against the nginx 1.31 documentation | none: `http2 on;` and `http3 on;` (not the deprecated `listen … http2`), `listen … quic` (not the removed `listen … http3`), no `ssl on;`, no SPDY, `*_by_lua_block` forms only |
| Lua (OpenResty/LuaJIT) | search for interfaces that the Lua 5.1 → 5.2 change and lua-nginx-module deprecate (`table.getn`, `setfenv`, `module()`, `loadstring`, `math.pow`, quoted `*_by_lua` strings) | none |
| Redis/Valkey commands | commands in `gateway/redis/waitroom.lua` and the ACL list against the "deprecated since" notes of the command reference | `ZRANGEBYSCORE` (deprecated since Redis 6.2) replaced by `ZRANGE … BYSCORE` together with this review |
| Console (browser and React APIs) | `@typescript-eslint/no-deprecated` (typescript-eslint 8.74.0, type-aware) over `web/src`, which reports every use of an API marked `@deprecated` in the DOM, React and library type definitions; plus a search for React APIs removed in React 19 (`ReactDOM.render`, `findDOMNode`, `defaultProps` on function components, legacy lifecycles, string refs) and for deprecated DOM APIs (`keyCode`, `which`, `onKeyPress`, `substr`, `execCommand`, `unload`) | one use, kept on purpose (below) |
| Docker Compose files | obsolete top-level `version:` key | none |
| GitHub Actions | `set-output` / `save-state` commands, actions pinned to current major versions | none |

## Kept on purpose

| Use | Why it stays | Plan |
|---|---|---|
| `document.execCommand("copy")` in `web/src/lib/clipboard.ts` | It is only the fallback after `navigator.clipboard.writeText` fails. The Clipboard API exists only in secure contexts; a console opened over plain HTTP on a LAN address (`CORVUS_ADMIN_TLS=0`) has no other way to copy. | Remove when browsers remove it or when the console is no longer reachable over plain HTTP. |
| lego `hetzner.Config.APIKey` in `control/internal/acme/providers.go` | The token of Hetzner's legacy DNS Console, which certificates imported from Nginx Proxy Manager (`dns_hetzner_api_token`) use. The current interface, a Hetzner Cloud token (`dns_hetzner_cloud_token`, lego `APIToken`), is supported and is the one the console offers first. | Remove together with lego once Hetzner turns the legacy API off. |
