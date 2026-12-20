-- Unit tests for corvus/exceptions.lua (security exceptions and the per-request skip set)
-- and the exception conditions of corvus/cond.lua. Run with plain LuaJIT from the
-- repository root (CI lua job):  luajit gateway/test/exceptions_test.lua
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq

-- regular expressions: "ERR" cannot be evaluated, "(" does not compile, others are
-- Lua patterns
local warned = 0
ngx.log = function(level)
  if level == ngx.WARN then warned = warned + 1 end
end
ngx.re = {
  find = function(s, p)
    if p == "(" then return nil, nil, "missing )" end
    if p == "ERR" then
      if s == "" then return nil end
      return nil, nil, "pcre_exec() failed: -8"
    end
    return s:find(p)
  end,
}

local cond = require("corvus.cond")
local exc = require("corvus.exceptions")
local args = require("corvus.args")

-- request fields, as corvus/rules.lua reads them
local REQ
cond.hooks(function(_, c)
  if c.f == "http.path_normalized" then return args.path(REQ.uri) end
  if c.f == "http.method" then return REQ.method or "GET" end
  if c.f == "http.host" then return REQ.host or "app.example" end
  if c.f == "ip.src" then return REQ.bin end
  if c.f == "ip.country" then return REQ.cc end
  if c.f == "http.header" then return REQ.headers and REQ.headers[c.var:lower()] end
end, function() return false end)

local function v4(s)
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  return string.char(tonumber(a), tonumber(b), tonumber(c), tonumber(d))
end

local function req(o)
  REQ = o
  o.bin = o.ip and v4(o.ip) or v4("203.0.113.7")
  ngx.var = { request_uri = o.raw or o.uri, corvus_exc = "" }
  return {}
end

local function c(f, op, v, extra)
  local x = { f = f, op = op, v = v }
  for k, y in pairs(extra or {}) do
    x[k] = y
  end
  return x
end

local now = 1800000000
T.set_time(now)
local LIST = exc.compile({
  -- 1: /api below, GET or POST: no challenge
  {
    id = 11,
    m = { { c("http.path_normalized", "under", { "/api" }), c("http.method", "in", { "GET", "POST" }) } },
    skip = { "challenge" },
  },
  -- 2: exact path, from 192.0.2.0/24: SQL injection patterns and autoban
  {
    id = 12,
    m = { { c("http.path_normalized", "eq", { "/search" }), c("ip.src", "in", { "c0000200/24" }) } },
    skip = { "exploits:sqli", "autoban" },
  },
  -- 3: expired
  { id = 13, m = { { c("http.method", "in", { "GET" }) } }, skip = { "waitroom" }, exp = now - 1 },
  -- 4: regex that cannot be evaluated: never applies
  { id = 14, m = { { c("http.path_normalized", "matches", { "ERR" }) } }, skip = { "ratelimit" } },
  -- 5: two groups (OR); host name and header; evasion ids are ignored
  {
    id = 15,
    m = { { c("http.host", "eq", { "hooks.example" }) }, { c("http.header", "exists", {}, { n = "X-Hook" }) } },
    skip = { "waitroom", "body:regex-error", "body:multipart-anomaly", "body:php-object", "nope", "det:x" },
  },
  -- 6: country, regex path; expires later
  {
    id = 16,
    m = { { c("ip.country", "in", { "KR" }), c("http.path_normalized", "matches", { "^/v%d/" }) } },
    skip = { "body" },
    exp = now + 60,
  },
  -- 7: no conditions: never applies
  { id = 17, m = {}, skip = { "autoban" } },
  "not a table",
})

local function eval(o, list)
  local ctx = req(o)
  exc.pending(ctx, list or LIST, {})
  exc.eval(ctx)
  return ctx
end

-- ---------------------------------------------------------------- operators and union
local ctx = eval({ uri = "/api/orders", method = "POST" })
eq(exc.has(ctx, "challenge"), true, "under: below the prefix")
eq(exc.has(ctx, "under_attack"), true, "challenge also covers the under-attack challenge")
eq(ctx.__skip_src.challenge, "11", "source remembered")
eq(exc.has(eval({ uri = "/api" }), "challenge"), true, "under: the prefix itself")
eq(exc.has(eval({ uri = "/apix" }), "challenge"), false, "under: segment-aware (/apix is not under /api)")
eq(exc.has(eval({ uri = "/api/x", method = "DELETE" }), "challenge"), false, "every condition of a group must hold")
eq(cond.under("/api/x", "/api/"), true, "trailing slash prefix")
eq(cond.under("/api", "/api/"), false, "trailing slash prefix: not the bare path")
eq(cond.under("/x", "/"), true, "root covers everything")

ctx = eval({ uri = "/search", ip = "192.0.2.9" })
eq(exc.has(ctx, "exploits", "sqli") and exc.has(ctx, "autoban"), true, "eq path and address")
eq(exc.has(ctx, "exploits", "xss"), false, "other categories are not skipped")
eq(exc.has(eval({ uri = "/search/x", ip = "192.0.2.9" }), "autoban"), false, "eq is exact")
eq(exc.has(eval({ uri = "/search", ip = "198.51.100.9" }), "autoban"), false, "other addresses")

-- union: two exceptions apply to the same request
ctx = eval({ uri = "/v1/x", cc = "KR", host = "hooks.example" })
eq(exc.has(ctx, "body") and exc.has(ctx, "waitroom"), true, "skips of several exceptions are unioned")
eq(exc.has(ctx, "body", "regex-error"), true, "whole body skipped (body)")
ctx = eval({ uri = "/x", headers = { http_x_hook = "1" } })
eq(exc.has(ctx, "waitroom") and exc.has(ctx, "body", "php-object"), true, "second group of conditions")
eq(exc.has(ctx, "body", "regex-error") or exc.has(ctx, "body", "multipart-anomaly"), false, "NEVER_SKIP ids are ignored")
eq(ctx.__skip_src["det:x"] == nil and ctx.__skip_src.nope == nil, true, "unknown ids are ignored")

-- expiry and regex errors
ctx = eval({ uri = "/x" })
eq(exc.has(ctx, "waitroom"), false, "expired exception does not apply")
eq(exc.has(ctx, "ratelimit"), false, "a regex that cannot be evaluated: the exception does not apply")
eq(warned, 1, "regex error logged")
eval({ uri = "/y" })
eq(warned, 1, "logged at most once a minute")
T.set_time(now + 61)
eq(exc.has(eval({ uri = "/v1/x", cc = "KR" }), "body"), false, "expired after its time")
T.set_time(now)
eq(exc.has(eval({ uri = "/" }), "autoban"), false, "an exception without conditions never applies")

-- ---------------------------------------------------------------- raw and normalised paths
-- the normalised path is under /api, the raw request hides a separator or a dot segment
for _, raw in ipairs({ "/api%2f..%2fadmin", "/api%2F..%2Fadmin", "/api/..;/admin", "/api\\..\\admin", "/api/%2e%2e/admin" }) do
  eq(exc.has(eval({ uri = "/api/admin", raw = raw }), "challenge"), false, "raw path " .. raw .. ": not applied")
end
eq(exc.has(eval({ uri = "/api/x", raw = "/api/x?a=%2f" }), "challenge"), true, "the query is not part of the path")
eq(exc.has(eval({ uri = "/api/x", raw = "//api/x" }), "challenge"), false, "raw path must start with the prefix")
eq(exc.has(eval({ uri = "/v1/x", raw = "/v1/%2e%2e/x", cc = "KR" }), "body"), false, "regex path condition guarded too")
-- the raw path is compared percent-decoded: clients send non-ASCII paths and spaces
-- encoded, the value is the decoded path
do
  local enc = exc.compile({
    { id = 21, m = { { c("http.path_normalized", "under", { "/게시판" }) } }, skip = { "exploits:sqli" } },
    { id = 22, m = { { c("http.path_normalized", "eq", { "/search results" }) } }, skip = { "exploits:xss" } },
    { id = 23, m = { { c("http.path_normalized", "under", { "/Docs" }, { ci = true }) } }, skip = { "autoban" } },
  })
  local function enc_eval(o)
    local x = req(o)
    exc.pending(x, enc, {})
    exc.eval(x)
    return x
  end
  local k = enc_eval({ uri = "/게시판/list", raw = "/%EA%B2%8C%EC%8B%9C%ED%8C%90/list?q=x" })
  eq(exc.has(k, "exploits", "sqli"), true, "percent-encoded non-ASCII raw path")
  eq(
    exc.has(enc_eval({ uri = "/게시판/list", raw = "/%ea%b2%8c%ec%8b%9c%ed%8c%90/list" }), "exploits", "sqli"),
    true,
    "lower-case escapes"
  )
  eq(exc.has(enc_eval({ uri = "/search results", raw = "/search%20results?q=x" }), "exploits", "xss"), true, "encoded space")
  eq(
    exc.has(enc_eval({ uri = "/search results", raw = "/search+results" }), "exploits", "xss"),
    false,
    "+ is not a space in a path"
  )
  eq(
    exc.has(enc_eval({ uri = "/docs/a", raw = "/DOCS/a" }), "autoban"),
    true,
    "case-insensitive condition: raw path compared the same way"
  )
  eq(
    exc.has(enc_eval({ uri = "/게시판/x", raw = "/%EA%B2%8C%EC%8B%9C%ED%8C%90%2f..%2fx" }), "exploits", "sqli"),
    false,
    "hidden separators still refused"
  )
end
ctx = req({ uri = "/api/x" })
ngx.var.request_uri = nil
exc.pending(ctx, LIST, {})
exc.eval(ctx)
eq(exc.has(ctx, "challenge"), false, "no raw path: not applied")

-- ---------------------------------------------------------------- lazy evaluation
ctx = req({ uri = "/api/x" })
exc.pending(ctx, LIST, {})
eq(ctx.__skip, nil, "nothing evaluated before a check asks")
eq(exc.skipped(ctx, "challenge"), true, "evaluated at the first check")
eq(ctx.__exc, nil, "evaluated once")
exc.pending(ctx, {}, {})
eq(ctx.__exc, nil, "a host without exceptions has nothing pending")
eq(exc.skipped({}, "challenge"), false, "no skip set")

-- ---------------------------------------------------------------- skip rules and sources
local rule =
  exc.compile_skip({ "challenge", "exploits", "exploits:sqli", "body:x", "ratelimit", "waitroom", "body:unreadable" }, true)
eq(
  rule.challenge and rule.exploits == true and rule.ratelimit == nil and rule.waitroom == nil,
  true,
  "skip rules: challenge, exploits, body only"
)
eq(table.concat(rule.ids, ","), "challenge,exploits,exploits:sqli,body:x", "ids kept for the log")
eq(next(exc.compile_skip(nil).ids), nil, "no list")
-- bot (fake-bot handling, ADR-011): exceptions only, a whole check
local bot = exc.compile_skip({ "bot", "bot:googlebot" })
eq(tostring(bot.bot) .. ":" .. table.concat(bot.ids, ","), "true:bot", "exceptions: bot is compiled, bot:<id> is not (reserved)")
eq(exc.compile_skip({ "bot" }, true).bot, nil, "skip rules: no bot")
local bctx = {}
exc.merge(bctx, bot, "7")
eq(
  tostring(exc.has(bctx, "bot")) .. ":" .. tostring(exc.has(bctx, "challenge")),
  "true:false",
  "bot skips only fake-bot handling"
)
ctx = {}
exc.merge(ctx, rule, "r4")
exc.merge(ctx, exc.compile_skip({ "challenge", "body" }), "9")
eq(ctx.__skip_src.challenge .. ":" .. ctx.__skip_src.body, "r4:9", "the first source of an id is kept")
eq(exc.has(ctx, "body", "anything") and exc.has(ctx, "exploits", "xss"), true, "whole checks")
exc.merge(ctx, exc.compile_skip({ "body:y" }), "10")
eq(ctx.__skip.body, true, "a part does not narrow a whole check")
local partial = {}
exc.merge(partial, exc.compile_skip({ "exploits:sqli" }), "1")
exc.merge(partial, exc.compile_skip({ "exploits:xss" }), "2")
eq(exc.has(partial, "exploits", "sqli") and exc.has(partial, "exploits", "xss"), true, "parts are unioned")

-- ---------------------------------------------------------------- $corvus_exc
ngx.var = { corvus_exc = "" }
exc.used({}, { "challenge" }, "c")
eq(ngx.var.corvus_exc, "", "nothing skipped: nothing logged")
exc.used(ctx, { "exploits:sqli", "exploits" }, nil)
eq(ngx.var.corvus_exc, ":r4>exploits:sqli", "entry: the most specific id a source named")
exc.used(ctx, { "challenge" }, "c")
exc.used(ctx, { "challenge" }, "c")
exc.used(ctx, { "body" }, "b")
exc.used(ctx, { "nope" }, "a")
eq(ngx.var.corvus_exc, "abc:r4>exploits:sqli;r4>challenge;9>body", "flags sorted, entries once each")
local many = {}
for i = 1, 20 do
  exc.merge(many, exc.compile_skip({ "exploits:c" .. i }), "exception-" .. i)
  exc.used(many, { "exploits:c" .. i }, "w")
end
local v = ngx.var.corvus_exc
eq(#v <= 2 + 128 + 4, true, "entries capped (" .. #v .. " bytes)")
eq(v:match("%+(%d+)$"), "15", "entries left out are counted")
eq(exc.flag(v, "w") and not exc.flag(v, "a"), true, "flags read back")
eq(exc.flag("", "a") or exc.flag(nil, "a") or exc.flag("garbage", "a"), false, "no flags")
eq(exc._render({ flags = {}, entries = { string.rep("x", 200) } }), ":+1", "a single entry too long")

-- behaviour scenarios (ADR-007): a whole skip or one scenario, never from a skip rule
local sc = exc.compile_skip({ "scenario:http-probing", "scenario:sensitive-files", "scenario:http-probing" })
eq(sc.scenario["http-probing"] and sc.scenario["sensitive-files"], true, "scenario:<name> skips that scenario")
eq(#sc.ids, 3, "scenario ids recorded")
eq(exc.compile_skip({ "scenario" }).scenario, true, "scenario skips them all")
eq(exc.compile_skip({ "scenario:http-probing" }, true).scenario, nil, "skip rules: no scenarios")
local sctx = {}
eq(exc.scenarios(sctx), nil, "no skips: no scenarios left out")
exc.merge(sctx, exc.compile_skip({ "challenge" }), "1")
eq(exc.scenarios(sctx), nil, "other skips: no scenarios left out")
exc.merge(sctx, exc.compile_skip({ "scenario:sensitive-files" }), "2")
exc.merge(sctx, exc.compile_skip({ "scenario:http-probing" }), "3")
eq(exc.scenarios(sctx), ",http-probing,sensitive-files,", "$corvus_scnx: the names, sorted")
eq(exc.has(sctx, "scenario", "http-probing"), true, "has scenario:<name>")
exc.merge(sctx, exc.compile_skip({ "scenario" }), "4")
eq(exc.scenarios(sctx), ",*,", "$corvus_scnx: all")

-- shared vectors with the impact preview of corvus-control (control/internal/exceptions,
-- match_test.go): the normalised path and segment-wise "under"
do
  local n = 0
  for line in io.lines("gateway/test/testdata/exceptions.tsv") do
    if line ~= "" and line:sub(1, 1) ~= "#" then
      local f = {}
      for x in (line .. "\t"):gmatch("([^\t]*)\t") do
        f[#f + 1] = x == "-" and "" or x
      end
      if f[1] == "norm" then
        eq(args.path(f[2]), f[3], "vector: path " .. f[2])
      elseif f[1] == "under" then
        eq(cond.under(f[2], f[3]), f[4] == "true", "vector: " .. f[2] .. " under " .. f[3])
      else
        error("unknown vector kind " .. tostring(f[1]))
      end
      n = n + 1
    end
  end
  eq(n > 20, true, "vectors read")
end

T.done("exceptions_test")
