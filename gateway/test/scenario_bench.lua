-- Micro-benchmark for the behaviour scenario engine (corvus/scenario.lua, ADR-007 §11); not
-- run by CI. Inside OpenResty, from the repository root (gateway/test/scenario_bench.sh):
--   docker run --rm --entrypoint sh -v "$PWD:/src" -w /src ghcr.io/corvus-gateway/gateway:<v> \
--     gateway/test/scenario_bench.sh
-- Measures observe() per request on three paths and fails when a median is over its budget
-- by more than half (see the end for budgets on slower machines):
--   no match   a 200 response without an attack category           budget  1 us
--   match      a counted 404 (window, distinct value, evidence)    budget  4 us per scenario
--   overflow   the request that makes a hit (record, sample)       budget 50 us
-- ngx.var is a plain table here (nginx variables cost more, the same for every path), and
-- the match case is the costly one: a new client whose sample is kept.
-- Inside OpenResty (real shared dicts, cjson and ngx.crc32_short) the budgets are checked;
-- under plain LuaJIT the dicts are the Lua stand-ins of gateway/test/stub.lua, several
-- times slower than the C ones, and the numbers are only printed.
local real = ngx ~= nil and ngx.config ~= nil and ngx.config.ngx_lua_version ~= nil
local function dict() return nil end
if not real then
  package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
  local T = require("stub")
  dict = T.dict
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
  ngx.re = { find = function() return nil end }
  ngx.log = function() end
end
package.loaded["corvus.goodbot"] = { cached_check = function() return nil end }

local clock = 1800000000
ngx.now = function() return clock end
local scn = require("corvus.scenario")
local sh = ngx.shared or {}
local ctl, d = sh.corvus_ctl or dict(), sh.corvus_scn or dict()
local sim, bans, q = sh.corvus_scn_sim or dict(), sh.corvus_bans or dict(), sh.corvus_bb_q or dict()
ngx.shared = { corvus_ctl = ctl, corvus_scn = d, corvus_scn_sim = sim, corvus_bans = bans, corvus_bb_q = q }
scn.store(ctl, {
  v = 1,
  exempt = { "7f000000/8" },
  s = {
    { k = "p", id = "corvus/http-probing", m = "sim", t = 500, w = 3600, d = 900, b = 900 },
    { k = "f", id = "corvus/sensitive-files", m = "sim", t = 3, w = 60, d = 14400, b = 14400 },
  },
})
scn.CAP = 1e9

local function var(status, uri, ip, cat)
  local a, b, c, e = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  return {
    status = status,
    uri = uri,
    upstream_status = status,
    corvus_exploit_log = cat or "",
    corvus_ban = "",
    corvus_skip = "",
    corvus_exc = "",
    corvus_scnx = "",
    corvus_host = "example.com",
    remote_addr = ip,
    binary_remote_addr = string.char(tonumber(a), tonumber(b), tonumber(c), tonumber(e)),
  }
end

local function median(t)
  table.sort(t)
  return t[math.floor(#t / 2) + 1]
end

-- time(n, prepare, label): microseconds per observe() over n calls, median of 7 rounds
local function time(n, prepare, label)
  local rounds = {}
  for r = 1, 7 do
    local vars = prepare(n, r)
    local t0 = os.clock()
    for i = 1, n do
      ngx.var = vars[i]
      ngx.ctx = {}
      scn.observe(1)
    end
    rounds[r] = (os.clock() - t0) * 1e6 / n
  end
  local m = median(rounds)
  io.stdout:write(string.format("%-9s %8.3f us per request\n", label, m))
  return m
end

ngx.var = var("200", "/", "203.0.113.1")
scn.observe(1) -- compiles the settings

-- 20,000 clients per round: their entries fit in the dict (no eviction)
local N = 20000
local none = time(N, function(n)
  local v = var("200", "/index.html", "203.0.113.1")
  local out = {}
  for i = 1, n do
    out[i] = v
  end
  return out
end, "no match")

local match = time(N, function(n, r)
  d:flush_all()
  local out = {}
  for i = 1, n do
    -- distinct paths over many clients, none reaching t = 500
    out[i] = var("404", "/missing/" .. r .. "/" .. i, "10." .. r .. "." .. (i % 256) .. "." .. (math.floor(i / 256) % 200))
  end
  return out
end, "match")

local M = 2000
local over = time(M, function(n, r)
  d:flush_all()
  sim:flush_all()
  local out = {}
  -- every measured request makes a hit: two sensitive paths of its client counted before
  for i = 1, n do
    local ip = "172." .. (16 + r) .. "." .. math.floor(i / 250) .. "." .. (i % 250)
    ngx.var = var("404", "/.env", ip, "dotfile")
    scn.observe(1)
    ngx.var = var("404", "/.git/config", ip, "dotfile")
    scn.observe(1)
    out[i] = var("404", "/.aws/credentials", ip, "dotfile")
  end
  return out
end, "overflow")

if not real then
  io.stdout:write("scenario_bench: Lua stand-in dicts, not compared with the budgets (scenario_bench.sh)\n")
  return
end
-- The budgets assume a shared-dict read of REF_GET us (a current x86 server). A slower
-- machine scales them by its own cost of a read (a miss on a fresh key), never down.
local REF_GET = 0.15
local rounds = {}
for r = 1, 5 do
  local t0 = os.clock()
  for i = 1, N do
    d:get("o|p|10." .. r .. "." .. (i % 256) .. "." .. (math.floor(i / 256) % 200))
  end
  rounds[r] = (os.clock() - t0) * 1e6 / N
end
local get = median(rounds)
local scale = math.max(1, get / REF_GET)
io.stdout:write(string.format("dict read  %8.3f us (budgets x %.2f)\n", get, scale))
local fail = false
for _, c in ipairs({ { none, 1, "no match" }, { match, 4, "match" }, { over, 50, "overflow" } }) do
  if c[1] > c[2] * scale * 1.5 then
    io.stderr:write(string.format("over budget: %s %.3f us (budget %g us x %.2f)\n", c[3], c[1], c[2], scale))
    fail = true
  end
end
if fail then os.exit(1) end
io.stdout:write("scenario_bench: within budget\n")
