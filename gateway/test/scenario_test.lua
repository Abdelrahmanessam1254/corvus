-- Unit tests for corvus/scenario.lua (behaviour scenarios, ADR-007 M1): the built-in
-- http-probing and sensitive-files scenarios in simulation and enforcement, the requests
-- that never count, the memory bound, the per-minute cap, fail-open on errors and full
-- dicts, the status-port report, and the error of the sliding-window estimate.
-- Run with plain LuaJIT from the repository root (CI lua job):
--   luajit gateway/test/scenario_test.lua
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq

-- ---------------------------------------------------------------- stand-ins

-- JSON: texts are tokens for prepared tables; encoding a table makes a new token
local JSON, json_n = {}, 0
package.loaded["cjson.safe"] = {
  decode = function(s) return JSON[s] end,
  encode = function(v)
    json_n = json_n + 1
    local tok = "json#" .. json_n
    JSON[tok] = v
    return tok
  end,
}

-- verified bots: the verdict the test sets (corvus/goodbot.lua cached_check is tested in
-- goodbot_test.lua)
local BOT = { v = nil, calls = 0 }
package.loaded["corvus.goodbot"] = {
  cached_check = function()
    BOT.calls = BOT.calls + 1
    return BOT.v
  end,
}

local warned, errors = 0, 0
ngx.log = function(level)
  if level == ngx.WARN then
    warned = warned + 1
  else
    errors = errors + 1
  end
end
ngx.re = { find = function() return nil end }
local said
ngx.say = function(...) said = table.concat({ ... }) end
ngx.header = {}

local clock = 1800000000 -- a multiple of 30 and 60: buckets start here
local function at(t)
  clock = t
  T.set_time(math.floor(t))
end
ngx.now = function() return clock end
at(clock)
local T0 = clock

local scn = require("corvus.scenario")

local ctl, d, sim, bans, q
local function fresh(opts)
  ctl, d, sim, bans, q = T.dict(), T.dict(opts), T.dict(), T.dict(), T.dict()
  ngx.shared = { corvus_ctl = ctl, corvus_scn = d, corvus_scn_sim = sim, corvus_bans = bans, corvus_bb_q = q }
end
fresh()

local EXEMPT = { "7f000000/8", "c6336400/24" } -- loopback and 198.51.100.0/24
local function P(m, o)
  local s = { k = "p", id = "corvus/http-probing", m = m or "sim", t = 15, w = 30, d = 900, b = 900 }
  for k, v in pairs(o or {}) do
    s[k] = v
  end
  return s
end
local function F(m, o)
  local s = { k = "f", id = "corvus/sensitive-files", m = m or "sim", t = 3, w = 60, d = 14400, b = 14400 }
  for k, v in pairs(o or {}) do
    s[k] = v
  end
  return s
end
-- configure: a push of these scenarios, seen by this worker at once
local function configure(list, exempt)
  scn.store(ctl, { v = 1, exempt = exempt or EXEMPT, s = list })
  scn._reset()
end

local function v4bin(s) return string.char(s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")) end
local function v6bin(hex32)
  return (hex32:gsub("..", function(x) return string.char(tonumber(x, 16)) end))
end

-- req: one request reaching the log phase. o: ip, bin, status, uri, up ($upstream_status,
-- default "404"; false: none), cat ($corvus_exploit_log), vars, ctx, room, st (the status
-- as the caller read it, passed to observe: corvus/rules.lua _M.log)
local function req(o)
  o = o or {}
  local ip = o.ip or "203.0.113.7"
  ngx.var = {
    status = tostring(o.status or 404),
    uri = o.uri or "/x",
    upstream_status = o.up == nil and tostring(o.status or 404) or o.up or "",
    corvus_exploit_log = o.cat or "",
    corvus_ban = "",
    corvus_skip = "",
    corvus_exc = "",
    corvus_scnx = "",
    corvus_host = "example.com",
    remote_addr = ip,
    binary_remote_addr = o.bin or (ip:find(":", 1, true) == nil and v4bin(ip) or nil),
  }
  for k, v in pairs(o.vars or {}) do
    ngx.var[k] = v
  end
  ngx.ctx = o.ctx or {}
  scn.observe(1, o.room, o.st)
end

-- sweep: n distinct paths ("/<prefix><i>") from one client, one per step seconds
local function sweep(n, o, prefix, step)
  for i = 1, n do
    local r = {}
    for k, v in pairs(o or {}) do
      r[k] = v
    end
    r.uri = "/" .. (prefix or "p") .. i
    req(r)
    if step then at(clock + step) end
  end
end

local function keys(dict, pat)
  local n = 0
  for _, k in ipairs(dict:get_keys(0)) do
    if k:find(pat, 1, true) then n = n + 1 end
  end
  return n
end
-- counted: whether the client has values counted (they outlive a hit)
local function counted(key, k) return keys(d, "d|" .. (k or "p") .. "|" .. key .. "|") > 0 end

-- ---------------------------------------------------------------- off without settings

sweep(30, {})
eq(#d:get_keys(0), 0, "no settings pushed: nothing counted")
scn.store(ctl, nil)
eq(ctl:get("scn_v"), nil, "a push without scenarios before any: nothing stored")

-- ---------------------------------------------------------------- 1. probing, simulated

configure({ P() })
eq(ctl:get("scn_v"), 1, "settings stored for the workers")
sweep(14, { ip = "203.0.113.7" })
eq(sim:get("n|p"), nil, "14 distinct missing paths: no hit")
local writes_bans, writes_q = bans.writes, q.writes
req({ ip = "203.0.113.7", uri = "/p15" })
eq(sim:get("n|p"), 1, "15 distinct missing paths in 30 s: one would-ban")
local s1 = JSON[sim:get("s|p|203.0.113.7")]
eq(s1 and s1.scn, "corvus/http-probing", "sample kept for corvus-control")
eq(s1 and s1.n, 15, "sample: distinct count")
eq(s1 and s1.m, "sim", "sample: mode")
eq(s1 and s1.dec, "ban", "sample: the decision it would have made")
eq(s1 and #s1.paths, 5, "sample: at most five paths")
eq(s1 and s1.paths[1], "404 /p1", "sample: status and path")
eq(s1 and s1.window, 30, "sample: window")
eq(bans.writes .. ":" .. q.writes, writes_bans .. ":" .. writes_q, "simulation never bans nor queues a record")
sweep(20, { ip = "203.0.113.7" }, "again")
eq(sim:get("n|p"), 1, "one would-ban per blackhole period")
eq(warned, 0, "simulation logs nothing per hit")

-- ---------------------------------------------------------------- 2. repeated paths (D5)

-- a single-page app that asks for the same ten missing paths every 20 s
for _ = 1, 15 do
  sweep(10, { ip = "203.0.113.8" }, "asset")
  at(clock + 20)
end
eq(sim:get("n|p"), 1, "the same ten missing paths every 20 s for 5 min: no would-ban")

-- ---------------------------------------------------------------- 3. never counted by probing

at(clock + 100)
BOT.calls = 0
for i = 1, 20 do
  req({ ip = "203.0.113.9", uri = "/static/app" .. i .. ".js.map" })
  req({ ip = "203.0.113.9", uri = "/static/chunk" .. i .. ".JS" })
  req({ ip = "203.0.113.9", uri = "/img/" .. i .. ".webp" })
  req({ ip = "203.0.113.9", uri = "/auth" .. i, status = 401 })
  req({ ip = "203.0.113.9", uri = "/gw" .. i, status = 403, up = false })
  req({ ip = "203.0.113.9", uri = "/gw" .. i, status = 404, up = "" })
  req({ ip = "203.0.113.9", uri = "/ok" .. i, status = 200 })
end
eq(counted("203.0.113.9"), false, "static assets, 401, gateway answers and 200 are not counted")
eq(BOT.calls, 0, "the bot verdict is looked up only for a matching request")
sweep(15, { ip = "203.0.113.10", status = 400 })
eq(sim:get("n|p"), 2, "400 from the upstream counts")
sweep(15, { ip = "203.0.113.11", status = 403 })
eq(sim:get("n|p"), 3, "403 from the upstream counts")
-- the status the caller passes is the one used ($status is then not read again)
sweep(15, { ip = "203.0.113.12", status = 200, st = 404 })
eq(sim:get("n|p"), 4, "status passed by the caller: 404 counts")
sweep(15, { ip = "203.0.113.13", status = 404, st = 200 })
eq(sim:get("n|p"), 4, "status passed by the caller: 200 does not count")
sim:delete("n|p")
sim:set("n|p", 3)

-- ---------------------------------------------------------------- 4. probing, enforced

at(clock + 100)
configure({ P("on") })
local order = {}
local real_safe_set = bans.safe_set
bans.safe_set = function(self, k, v, ttl)
  order[#order + 1] = q:get("p:" .. k) and "record-first" or "ban-first"
  return real_safe_set(self, k, v, ttl)
end
warned = 0
sweep(15, { ip = "203.0.113.20" })
eq(table.concat(order, ","), "record-first", "the pending record is written before the ban")
eq(bans:get("203.0.113.20"), "scn", "banned at once")
eq(bans.exp["203.0.113.20"], math.floor(clock) + 900, "for the first ban duration")
local rec = JSON[q:get("p:203.0.113.20")]
eq(rec and rec.scn, "corvus/http-probing", "record: scenario")
eq(rec and rec.ip, "203.0.113.20", "record: client key")
eq(rec and rec.host, "example.com", "record: host")
eq(rec and rec.n, 15, "record: distinct count")
eq(rec and #rec.paths, 5, "record: five paths")
eq(rec and rec.window, 30, "record: window")
eq(rec and rec.m, "on", "record: mode")
eq(type(rec and rec.counts), "table", "record: counts (as bad behaviour)")
eq(q.exp["p:203.0.113.20"], math.floor(clock) + 900, "record lasts as long as the ban")
eq(warned, 1, "the ban is logged")
bans.safe_set = real_safe_set
-- a second worker that also reached the threshold: the overflow marker stops it
bans:delete("203.0.113.20")
q:delete("p:203.0.113.20")
sweep(15, { ip = "203.0.113.20" }, "more")
eq(q:get("p:203.0.113.20"), nil, "the overflow marker keeps a second hit from banning again")
-- already banned: not counted
bans:set("203.0.113.22", "0")
sweep(20, { ip = "203.0.113.22" })
eq(counted("203.0.113.22"), false, "a banned client is not counted")
eq(q:get("p:203.0.113.22"), nil, "nor queued")
-- the ban store is full: no local ban, the record waits
bans.nomem, errors = true, 0
sweep(15, { ip = "203.0.113.23" })
eq(bans:get("203.0.113.23"), nil, "ban store full: no ban")
eq(errors, 1, "the missing ban is logged")
bans.nomem = nil
q.nomem, errors = true, 0
sweep(15, { ip = "203.0.113.24" })
eq(bans:get("203.0.113.24"), "scn", "record queue full: banned locally all the same")
eq(errors, 1, "the missing record is logged")
q.nomem = nil

-- ---------------------------------------------------------------- 5. sensitive files

at(clock + 100)
configure({ P(), F() })
req({ ip = "203.0.113.30", uri = "/.env", status = 404, cat = "dotfile" })
req({ ip = "203.0.113.30", uri = "/.git/config", status = 403, up = false, cat = "dotfile" })
eq(sim:get("n|f"), nil, "two sensitive paths: no hit")
req({ ip = "203.0.113.30", uri = "/wp-config.php", status = 200, cat = "scanner" })
eq(sim:get("n|f"), 1, "three sensitive paths in 60 s, any status: a would-ban")
local sf = JSON[sim:get("s|f|203.0.113.30")]
eq(sf and table.concat(sf.paths, ";"), "404 /.env;403 /.git/config;200 /wp-config.php", "sample: the paths")
eq(sf and sf.scn, "corvus/sensitive-files", "sample: scenario")
for _, c in ipairs({ "exempt:dotfile", "", "sqli", "exempt:scanner" }) do
  for i = 1, 5 do
    req({ ip = "203.0.113.31", uri = "/.env" .. i, status = 404, up = false, cat = c })
  end
end
eq(counted("203.0.113.31", "f"), false, "exempt and other categories do not count")
-- probing and sensitive files on the same request: both count, once each
req({ ip = "203.0.113.32", uri = "/.aws/credentials", status = 404, cat = "dotfile" })
eq(counted("203.0.113.32", "p") and counted("203.0.113.32", "f"), true, "a request can count for both")

-- ---------------------------------------------------------------- 6. requests that never count

at(clock + 100)
configure({ P(nil, { t = 2 }), F(nil, { t = 2 }) })
local function never(what, o)
  local ip = o.ip or "203.0.113.40"
  o.ip = ip
  sweep(3, o, "n")
  eq(counted(o.key or ip), false, what .. ": not counted")
  d:flush_all()
end
never("challenge and login answers", { ctx = { corvus_no_bb = true } })
never("allowed by a security rule", { vars = { corvus_skip = "1" } })
never("banned before", { vars = { corvus_ban = "1" } })
never("held by the access queue", { room = true, ctx = { corvus_wr = "queue" } })
never("access queue cookie check", { room = true, ctx = { corvus_wr = "cookie-check" } })
for _, u in ipairs({ "/__corvus/wr/x", "/.well-known/acme-challenge/x" }) do
  for i = 1, 3 do
    req({ ip = "203.0.113.41", uri = u .. i })
  end
  eq(counted("203.0.113.41"), false, u .. ": gateway endpoints are not counted")
end
never("exception autoban (flag a)", { vars = { corvus_exc = "a:7>autoban" } })
never("exception scenario:http-probing", { vars = { corvus_scnx = ",http-probing," } })
never("exception scenario (all)", { vars = { corvus_scnx = ",*," } })
never("exempt network", { ip = "198.51.100.9" })
never("loopback", { ip = "127.0.0.1" })
BOT.v = "v"
never("verified bot", {})
BOT.v = "f"
sweep(3, { ip = "203.0.113.42" }, "n")
eq(sim:get("s|p|203.0.113.42") ~= nil, true, "a fake bot claim is counted")
BOT.v = nil
for i = 1, 3 do
  req({ ip = "203.0.113.43", uri = "/.env" .. i, cat = "dotfile", vars = { corvus_scnx = ",sensitive-files," } })
end
eq(counted("203.0.113.43"), true, "an exception for another scenario does not stop this one")
eq(counted("203.0.113.43", "f"), false, "(and that one is out)")
-- the queue let the request through: counted
sweep(3, { ip = "203.0.113.44", room = true, ctx = { corvus_wr = "pass" } }, "n")
eq(sim:get("s|p|203.0.113.44") ~= nil, true, "a request the access queue passed counts")

-- ---------------------------------------------------------------- 7. memory per client

at(clock + 100)
fresh()
configure({ P() })
local t = 15
sweep(1000, { ip = "203.0.113.50" }, "burst")
eq(keys(d, "|203.0.113.50") <= 2 * t + 4, true, "1000 distinct paths at once: at most 2t+4 entries")
-- just below the threshold for ten minutes: the set never outgrows two windows
local most = 0
for i = 1, 300 do
  req({ ip = "203.0.113.51", uri = "/slow" .. i })
  at(clock + 2.5)
  most = math.max(most, keys(d, "|203.0.113.51"))
end
eq(most <= 2 * t + 4, true, "a client just below the threshold: at most 2t+4 entries")
eq(sim:get("s|p|203.0.113.51"), nil, "(and no hit)")

-- ---------------------------------------------------------------- 8. hits per minute

at(clock + 100 - (clock % 60)) -- the start of a minute
fresh()
configure({ P(nil, { t = 2 }) })
for i = 1, 2001 do
  local ip = "10." .. math.floor(i / 65536) % 256 .. "." .. math.floor(i / 256) % 256 .. "." .. i % 256
  req({ ip = ip, uri = "/a" })
  req({ ip = ip, uri = "/b" })
end
eq(sim:get("n|p"), 2000, "at most 2000 hits per scenario and minute on a node")
eq(sim:get("drop|p"), 1, "the hit over the cap is counted as dropped")

-- ---------------------------------------------------------------- 9. errors fail open

at(clock + 100)
fresh()
configure({ P(), F() })
local real_match = scn._defs.p.match
scn._defs.p.match = function() error("broken predicate") end
errors = 0
local ok = pcall(req, { ip = "203.0.113.60", uri = "/.env", cat = "dotfile" })
eq(ok, true, "observe never raises")
eq(ctl:get("scn_err|p"), 1, "the error is counted for the scenario")
eq(errors, 1, "and logged")
eq(counted("203.0.113.60", "f"), true, "the other scenario still runs")
req({ ip = "203.0.113.60", uri = "/.git/config", cat = "dotfile" })
eq(ctl:get("scn_err|p"), 1, "the failed scenario is off in this worker")
scn._defs.p.match = real_match
configure({ P(), F() })
req({ ip = "203.0.113.61", uri = "/x1" })
eq(counted("203.0.113.61"), true, "new settings switch it on again")
-- a shared dict that fails
ngx.shared.corvus_scn = { get = function() error("dict gone") end }
ok = pcall(req, { ip = "203.0.113.62", uri = "/x2" })
eq(ok, true, "a dict error never raises")
eq(ctl:get("scn_err|p"), 2, "and is counted")
ngx.shared.corvus_bans = { get = function() error("dict gone") end }
ok = pcall(req, { ip = "203.0.113.63", uri = "/x3" })
eq(ok, true, "an error outside the scenarios never raises")
eq(ctl:get("scn_err|_"), 1, "and is counted for the engine")
ngx.shared.corvus_scn, ngx.shared.corvus_bans = d, bans

-- ---------------------------------------------------------------- 10. a full dict

at(clock + 100)
fresh({ cap = 40 })
configure({ P() })
for i = 1, 200 do
  sweep(10, { ip = "192.0.2." .. i }, "full")
end
eq((ctl:get("evict|corvus_scn") or 0) > 0, true, "entries pushed out are counted")
eq(sim:get("n|p"), nil, "and cause no hit")
-- a client repeating one path under pressure is never counted twice for it
for i = 1, 100 do
  req({ ip = "192.0.2.250", uri = "/same" })
  req({ ip = "192.0.2." .. i, uri = "/other" .. i })
end
eq(sim:get("n|p"), nil, "a repeated path stays counted once")

-- ---------------------------------------------------------------- 11. report

at(clock + 100)
fresh()
configure({ P(nil, { t = 2 }), F(nil, { t = 2 }) })
sweep(2, { ip = "203.0.113.70" })
sweep(2, { ip = "203.0.113.71" })
ctl:incr("scn_err|f", 1, 0)
scn.report("e1")
local r = JSON[said]
eq(r.epoch, "e1", "report: epoch")
eq(r.n.p.sim, 2, "report: would-bans per scenario")
eq(r.n.f.sim, 0, "report: every scenario listed")
eq(r.err.f, 1, "report: errors")
eq(r.evict.corvus_scn, 0, "report: evictions")
eq(#r.samples, 2, "report: samples")
scn.report("e1")
r = JSON[said]
eq(#r.samples, 0, "samples are read once")
eq(r.n.p.sim, 2, "counters are not reset by reading")
_G.ngx.shared.corvus_scn_sim = nil
scn.report("e1")
eq(JSON[said].n.p.sim, 0, "no simulation dict: zero")
ngx.shared.corvus_scn_sim = sim
scn.REPORT_MAX = 3
for i = 1, 5 do
  sweep(2, { ip = "203.0.113." .. (80 + i) })
end
scn.report("e1")
eq(#JSON[said].samples, 3, "at most REPORT_MAX samples per report")
scn.report("e1")
eq(#JSON[said].samples, 2, "the rest next time")
scn.REPORT_MAX = 200
-- a full simulation dict: the lost sample is counted
sim.nomem = true
sweep(2, { ip = "203.0.113.90" })
sim.nomem = nil
eq(sim:get("sfull|p") == nil and sim:get("n|p") == 7, true, "(no room for the counter either)")
local small = T.dict({ cap = 3 })
ngx.shared.corvus_scn_sim = small
small:set("x1", 1)
small:set("x2", 1)
sweep(2, { ip = "203.0.113.91" })
eq(small:get("s|p|203.0.113.91"), nil, "no room for a sample: not stored")
eq(small:get("sfull|p"), 1, "the lost sample is counted")
eq(ctl:get("evict|corvus_scn_sim"), 1, "and the entry its counter pushed out")
ngx.shared.corvus_scn_sim = sim

-- ---------------------------------------------------------------- 12. estimate error

-- Random (Poisson) arrivals of distinct paths against the exact count of the last w
-- seconds. With prev the previous bucket's count and f the share of the current bucket
-- gone, the estimate prev * (1 - f) + cur differs from the exact count by the expected
-- share of the previous bucket's arrivals still in the window minus the actual number:
-- never more than prev. For random arrivals that number is binomial, so the error has a
-- standard deviation of sqrt(prev * f * (1 - f)) <= sqrt(prev) / 2, and on average
-- (over f) |error| is about 0.4 * sqrt(prev): about 5 at 150 requests per window.
at(T0 + 100000)
fresh()
configure({ P(nil, { t = 500, w = 60 }) })
math.randomseed(7)
local W = 60
local arrivals, worst, sum, points = {}, 0, 0, 0
local x = clock
for i = 1, 3000 do
  x = x - math.log(1 - math.random()) / 2.5 -- 2.5 per second on average
  at(x)
  req({ ip = "203.0.113.99", uri = "/r" .. i })
  arrivals[#arrivals + 1] = x
  local exact = 0
  for j = #arrivals, 1, -1 do
    if arrivals[j] > x - W then
      exact = exact + 1
    else
      break
    end
  end
  local b = math.floor(x / W)
  local prev = d:get("c|p|203.0.113.99|" .. (b - 1)) or 0
  if prev > 0 then
    local err = math.abs(scn._estimate(d, "p|203.0.113.99", W, x) - exact)
    worst = math.max(worst, err - prev)
    sum = sum + err / math.sqrt(prev)
    points = points + 1
  end
end
eq(points > 2500, true, "(enough points with a previous bucket)")
eq(worst <= 0, true, "the estimate is never further off than the previous bucket's count")
eq(sum / points < 0.5, true, "random arrivals: the mean error stays below sqrt(prev) / 2")

-- ---------------------------------------------------------------- 13. client keys

at(clock + 1000)
fresh()
configure({ P(nil, { t = 3 }) }, { "7f000000/8" })
for i = 1, 3 do
  req({ ip = "::ffff:192.0.2.77", bin = string.rep("\0", 10) .. "\255\255" .. v4bin("192.0.2.77"), uri = "/m" .. i })
end
eq(sim:get("s|p|192.0.2.77") ~= nil, true, "IPv4-mapped clients are keyed by their IPv4 address")
for i = 1, 3 do
  req({ ip = "2001:db8:1:2::" .. i, bin = v6bin("20010db8000100020000000000000" .. string.format("%03x", i)), uri = "/v" .. i })
end
eq(sim:get("s|p|2001:0db8:0001:0002") ~= nil, true, "IPv6 clients are keyed by their /64")
configure({ P(nil, { t = 3 }) }, { "20010db8000100030000000000000005/128" })
for i = 1, 3 do
  req({ ip = "2001:db8:1:3::" .. i, bin = v6bin("20010db8000100030000000000000" .. string.format("%03x", i)), uri = "/v" .. i })
end
eq(counted("2001:0db8:0001:0003"), false, "an exempt IPv6 address keeps its /64 from being counted")
req({ ip = "unix:", uri = "/nobin" })
eq(counted("unix:"), false, "no binary address: not counted")

-- ---------------------------------------------------------------- 14. pages, queries, exclusions

-- a page (another site's, or a comment on this one) with three <img> tags for /.env,
-- /.git/config and /.htaccess must not get its visitors banned
at(clock + 1000)
fresh()
configure({ F("on", { b = 300 }), P("on", { t = 3 }) })
local page_paths = { "/.env", "/.git/config", "/.htaccess" }
local function from_page(ip, vars)
  for _, u in ipairs(page_paths) do
    req({ ip = ip, uri = u, cat = "dotfile", vars = vars })
  end
end
from_page(
  "198.18.0.9",
  { http_sec_fetch_site = "cross-site", http_sec_fetch_dest = "image", http_referer = "https://evil.example/" }
)
eq(bans:get("198.18.0.9"), nil, "requests a cross-site page made: not counted")
from_page("198.18.0.10", { http_sec_fetch_site = "same-origin", http_sec_fetch_dest = "image" })
eq(bans:get("198.18.0.10"), nil, "requests a page on the site made: not counted")
from_page("198.18.0.11", { http_referer = "https://evil.example/" })
eq(bans:get("198.18.0.11"), nil, "a browser without Fetch Metadata, with a Referer: not counted")
from_page("198.18.0.12", { http_sec_fetch_site = "None" })
eq(bans:get("198.18.0.12"), "scn", "typed in (Sec-Fetch-Site none): counted")
from_page("198.18.0.13", {})
eq(bans:get("198.18.0.13"), "scn", "no browser headers (a scanner): counted")

-- the attack-pattern map also matches the query string: /a?x=/.env names "dotfile",
-- but the path /a is not a sensitive file
local real_re = ngx.re
ngx.re = { find = function(subject, re) return string.find(subject, re) end } -- Lua patterns stand in
scn.patterns({ { "traversal", "%.%./" }, { "dotfile", "/%.env" }, { "dotfile", "/%.git" }, { "scanner", "/wp%-config" } })
configure({ F("on") })
for _, u in ipairs({ "/a", "/b", "/c" }) do
  req({ ip = "198.18.0.20", uri = u, status = 200, cat = "dotfile", vars = { request_uri = u .. "?x=/.env" } })
end
eq(bans:get("198.18.0.20"), nil, "a sensitive path in the query string only: not counted")
eq(counted("198.18.0.20", "f"), false, "(nothing counted)")
req({ ip = "198.18.0.21", uri = "/.env", cat = "dotfile", vars = { request_uri = "/.env?v=1" } })
req({ ip = "198.18.0.21", uri = "/.git/HEAD", cat = "dotfile", vars = { request_uri = "/.git/HEAD?x" } })
req({ ip = "198.18.0.21", uri = "/wp-config.php", cat = "scanner", vars = { request_uri = "/wp-config.php" } })
eq(bans:get("198.18.0.21"), "scn", "a sensitive path with a query string still counts")
scn.patterns({})
req({ ip = "198.18.0.22", uri = "/.env", cat = "dotfile", vars = { request_uri = "/.env?v=1" } })
eq(counted("198.18.0.22", "f"), false, "no patterns known: a request with a query string is not counted")
ngx.re = real_re

-- the hosts and paths left out of bad behaviour are left out of the scenarios too
fresh()
scn.store(ctl, { v = 1, exempt = EXEMPT, exclude = { "ha.example.com/api/", "*.int.example" }, s = { P("on") } })
scn._reset()
sweep(20, { ip = "198.18.0.30", vars = { host = "ha.example.com" } }, "api/x")
eq(bans:get("198.18.0.30"), nil, "an excluded path prefix: not counted")
sweep(20, { ip = "198.18.0.31", vars = { host = "a.b.INT.example" } }, "x")
eq(bans:get("198.18.0.31"), nil, "an excluded wildcard domain: not counted")
sweep(15, { ip = "198.18.0.32", vars = { host = "ha.example.com" } }, "other")
eq(bans:get("198.18.0.32"), "scn", "other paths of the host count")

-- ---------------------------------------------------------------- 15. simulation, then on

at(clock + 1000)
fresh()
configure({ F("sim") })
sweep(3, { ip = "203.0.113.150", cat = "dotfile" }, ".env", 1)
eq(sim:get("n|f"), 1, "a would-ban in simulation")
at(clock + 120)
configure({ F("on") })
sweep(3, { ip = "203.0.113.150", cat = "dotfile" }, ".git")
eq(bans:get("203.0.113.150"), "scn", "switched on: the client the simulation sampled is banned")
eq(q:get("p:203.0.113.150") ~= nil, true, "(and queued for corvus-control)")

-- ---------------------------------------------------------------- 16. the cap does not blackhole

at(clock + 1000)
at(clock - (clock % 60)) -- the start of a minute
fresh()
configure({ F("on") })
scn.CAP = 3
for i = 1, 3 do
  local hex = "20010db80000000" .. i .. "0000000000000001"
  sweep(3, { ip = "2001:db8:0:" .. i .. "::1", bin = v6bin(hex), cat = "dotfile" }, ".env")
end
eq(q:get("p:2001:0db8:0000:0003") ~= nil, true, "three hits use the cap")
sweep(3, { ip = "203.0.113.160", cat = "dotfile" }, ".env")
eq(bans:get("203.0.113.160"), nil, "over the cap: not banned this minute")
eq(sim:get("drop|f"), 1, "(counted as dropped)")
at(clock + 70)
sweep(1, { ip = "203.0.113.160", cat = "dotfile" }, ".git")
eq(bans:get("203.0.113.160"), "scn", "the next minute, its next new path bans it")
scn.CAP = 2000

-- ---------------------------------------------------------------- 17. evictions never count twice

-- a full dict can push out a client's older distinct-path marker while its bucket stays:
-- the path asked for again must not make a hit below the threshold
at(clock + 1000)
fresh({ cap = 6 })
configure({ F() })
req({ ip = "203.0.113.170", uri = "/.env", cat = "dotfile" })
req({ ip = "203.0.113.170", uri = "/.git/config", cat = "dotfile" })
req({ ip = "203.0.113.179", uri = "/.aws/config", cat = "dotfile" }) -- another client's entries
eq(d:get("d|f|203.0.113.170|" .. ngx.crc32_short("/.env")), nil, "(the first marker was pushed out)")
eq(d:get("c|f|203.0.113.170|" .. math.floor(clock / 60)), 2, "(the bucket was not)")
req({ ip = "203.0.113.170", uri = "/.env", cat = "dotfile" })
eq(sim:get("n|f"), nil, "an evicted marker does not make a hit with two distinct paths")
eq(sim:get("drop|f"), 1, "(the hit is counted as dropped)")
-- once no entry has been pushed out for two windows, hits are made again
fresh()
configure({ F() })
ctl:set("evict_at|corvus_scn", clock - 121)
sweep(3, { ip = "203.0.113.171", cat = "dotfile" }, ".env")
eq(sim:get("n|f"), 1, "evictions longer than two windows ago: hits as usual")
-- settings that do not compile switch the scenarios off without failing the request
local real_host_paths = require("corvus.cond").host_paths
require("corvus.cond").host_paths = function() error("broken") end
configure({ F() })
ok = pcall(req, { ip = "203.0.113.172", uri = "/.env", cat = "dotfile" })
eq(ok, true, "settings that fail to compile never raise")
eq(ctl:get("scn_err|_"), 1, "(counted for the engine)")
require("corvus.cond").host_paths = real_host_paths

-- ---------------------------------------------------------------- settings

eq(scn._static("/a/b.CSS"), true, "static: case-insensitive extension")
eq(scn._static("/a/b.php"), false, "static: other extensions")
eq(scn._static("/a/css"), false, "static: no extension")
fresh()
configure({ { k = "z", m = "on" }, P("off"), 7 })
eq(ctl:get("scn_v") ~= nil, true, "stored")
sweep(20, { ip = "203.0.113.110" })
eq(#d:get_keys(0), 0, "unknown and switched-off scenarios do not run")
scn.store(ctl, nil)
scn._reset()
sweep(20, { ip = "203.0.113.110" })
eq(#d:get_keys(0), 0, "a push without scenarios (older corvus-control) switches them off")
configure({ P() })
JSON[ctl:get("scn")] = nil -- an unreadable stored value
scn._reset()
sweep(20, { ip = "203.0.113.111" })
eq(#d:get_keys(0), 0, "unreadable settings: off")
-- workers look for new settings at most once a second
configure({ P(nil, { t = 2 }) })
req({ ip = "203.0.113.112", uri = "/1" })
scn.store(ctl, { v = 1, s = {} })
req({ ip = "203.0.113.112", uri = "/2" })
eq(sim:get("s|p|203.0.113.112") ~= nil, true, "the old settings hold for up to a second")
at(clock + 1.5)
sweep(3, { ip = "203.0.113.113" })
eq(counted("203.0.113.113"), false, "then the new ones apply")
-- clamped numbers
configure({ P(nil, { t = 1, w = 1, d = 1, b = 0 }) })
sweep(1, { ip = "203.0.113.114" })
eq(sim:get("s|p|203.0.113.114"), nil, "threshold at least 2")
sweep(2, { ip = "203.0.113.114" }, "z")
eq(sim:get("s|p|203.0.113.114") ~= nil, true, "(2 reached)")
eq(d.exp["o|p|203.0.113.114"] - math.floor(clock) >= 20, true, "the blackhole lasts at least two windows")
-- no dicts at all
ngx.shared = { corvus_ctl = ctl }
ok = pcall(sweep, 3, { ip = "203.0.113.115" })
eq(ok, true, "missing dicts: nothing happens")

T.done("scenario_test")
