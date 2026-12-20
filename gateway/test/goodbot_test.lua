-- Unit tests for corvus/goodbot.lua (verified bots, ADR-011): User-Agent claims, the
-- range check, staleness, unusable lists, and the bounded reverse DNS check with a
-- stand-in resolver. Run with plain LuaJIT from the repository root (CI lua job):
--   luajit gateway/test/goodbot_test.lua
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq

-- ---------------------------------------------------------------- stand-ins

-- ngx.re.match for the claim expression: "(?:a|b\.c)" with "joi" → the earliest literal
local function re_match(s, p, opt)
  eq(opt, "joi", "claim regex options")
  local body = p:match("^%(%?:(.*)%)$")
  local best, bs
  for alt in (body .. "|"):gmatch("(.-)|") do
    local lit = alt:gsub("\\(.)", "%1")
    local a = s:lower():find(lit, 1, true)
    if a and (not best or a < best) then
      best, bs = a, s:sub(a, a + #lit - 1)
    end
  end
  if best then return { [0] = bs } end
  return nil
end
ngx.re = { match = re_match }

local function dict()
  local d = { data = {}, exp = {} }
  function d:get(k)
    local e = self.exp[k]
    if e and e <= ngx.time() then
      self.data[k], self.exp[k] = nil, nil
    end
    return self.data[k]
  end
  function d:set(k, v, ttl)
    self.data[k], self.exp[k] = v, ttl and ttl > 0 and (ngx.time() + ttl) or nil
    return true
  end
  function d:add(k, v, ttl)
    if self:get(k) ~= nil then return false, "exists" end
    return self:set(k, v, ttl)
  end
  -- safe_add never pushes out other entries: a full store refuses the write
  function d:safe_add(k, v, ttl)
    if self.full then return nil, "no memory" end
    return self:add(k, v, ttl)
  end
  function d:expire(k, ttl)
    if self:get(k) == nil then return nil, "not found" end
    self.exp[k] = ngx.time() + ttl
    return true
  end
  function d:delete(k)
    self.data[k], self.exp[k] = nil, nil
  end
  function d:incr(k, by, init, ttl)
    local cur = self:get(k)
    if cur == nil then
      if init == nil then return nil, "not found" end
      self:set(k, init, ttl)
      cur = init
    end
    self.data[k] = cur + by
    return cur + by
  end
  function d:ttl(k)
    local e = self.exp[k]
    return e and (e - ngx.time()) or 0
  end
  return d
end
local D = dict()
ngx.shared = { corvus_bot_dns = D }
ngx.now = function() return ngx.time() + 0.5 end
local warned = 0
ngx.log = function(level)
  if level == ngx.WARN then warned = warned + 1 end
end

-- timers run when the test says so
local timers, timer_fail = {}, nil
ngx.timer = {
  at = function(delay, fn, ...)
    eq(delay, 0, "timer delay")
    if timer_fail then return nil, timer_fail end
    timers[#timers + 1] = { fn = fn, args = { ... } }
    return true
  end,
}
local function run_timers(premature)
  local list = timers
  timers = {}
  for _, t in ipairs(list) do
    t.fn(premature or false, unpack(t.args))
  end
end

-- resty.dns.resolver: answers from DNS (name → { answers } | { errcode = n } | "timeout")
local DNS, QUERIES, NEW = {}, {}, {}
package.preload["resty.dns.resolver"] = function()
  local R = { TYPE_A = 1, TYPE_AAAA = 28, TYPE_PTR = 12 }
  R.__index = R
  function R.new(_, opts)
    NEW[#NEW + 1] = opts
    if opts.fail then return nil, "no resolver" end
    return setmetatable({}, R)
  end
  function R.query(_, name, o)
    QUERIES[#QUERIES + 1] = name .. "/" .. o.qtype
    local a = DNS[name .. "/" .. o.qtype]
    if a == "timeout" or a == nil then return nil, "timeout" end
    if a == "error" then error("resolver blew up") end
    return a
  end
  return R
end

-- ---------------------------------------------------------------- range files

local function u32(n)
  return string.char(n % 256, math.floor(n / 256) % 256, math.floor(n / 65536) % 256, math.floor(n / 16777216) % 256)
end
local function u64(n) return u32(n % 4294967296) .. u32(math.floor(n / 4294967296)) end
local function ip4(s)
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end
local function tohex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
-- v4: { {first, last}, … } as dotted quads; v6: { {hi_first, lo_first, hi_last, lo_last} }
-- as 64-bit halves given as two 32-bit numbers each ({hh, hl})
local function rangefile(v4, v6)
  local p = {}
  for _, r in ipairs(v4) do
    p[#p + 1] = u32(ip4(r[1])) .. u32(ip4(r[2]))
  end
  for _, r in ipairs(v6 or {}) do
    for _, h in ipairs(r) do
      p[#p + 1] = u32(h[2]) .. u32(h[1])
    end
  end
  local payload = table.concat(p)
  local data = "CVIPSET\0" .. u32(1) .. u32(0) .. u64(#v4) .. u64(#(v6 or {})) .. T.sha256(payload) .. payload
  local path = os.tmpname()
  local f = assert(io.open(path, "wb"))
  f:write(data)
  f:close()
  return path, tohex(T.sha256(data))
end

-- Googlebot: 66.249.64.0/19 and 2001:4860:4801::/48
local gpath, gsha = rangefile({ { "66.249.64.0", "66.249.95.255" } }, {
  { { 0x20014860, 0x48010000 }, { 0, 0 }, { 0x20014860, 0x4801ffff }, { 0xffffffff, 0xffffffff } },
})
local upath, usha = rangefile({ { "3.12.251.153", "3.12.251.153" } })

local NOW = 1800000000
T.set_time(NOW)
local function cfg(over)
  local c = {
    generated = NOW - 86400,
    max_age = 30 * 86400,
    list = {
      {
        id = "googlebot",
        tokens = { "googlebot", "storebot-google", "google-inspectiontool" },
        l = { p = gpath, h = gsha },
        rdns = { "googlebot.com" },
      },
      { id = "bingbot", tokens = { "bingbot" }, l = { p = "/nonexistent/bing.bin", h = gsha } },
      { id = "uptimerobot", tokens = { "uptimerobot/" }, l = { p = upath, h = string.rep("0", 64) } },
      { id = "pingdom", tokens = { "pingdom.com_bot" }, l = { p = upath, h = usha } },
    },
  }
  for k, v in pairs(over or {}) do
    c[k] = v
  end
  return c
end

local gb = require("corvus.goodbot")
local ipkey = require("corvus.ipkey")

local function v4bin(s) return string.char(s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")) end
local function req(ip, ua, bin)
  if not bin and ip:find(":", 1, true) then
    local full = ipkey.v6_prefix(ip, 8)
    bin = (full:gsub(":", ""):gsub("..", function(x) return string.char(tonumber(x, 16)) end))
  elseif not bin then
    bin = v4bin(ip)
  end
  ngx.var = { remote_addr = ip, binary_remote_addr = bin, http_user_agent = ua, corvus_bot = "" }
  return {}
end
local function v4mapped(ip) return string.rep("\0", 10) .. "\255\255" .. v4bin(ip) end

-- ---------------------------------------------------------------- init and claims

gb.init(nil)
eq(gb.in_use(), false, "no bots block: not in use")
eq(gb.claim(req("66.249.66.1", "Googlebot/2.1")), nil, "no bots block: no claim")
gb.init({ list = "x" })
eq(gb.in_use(), false, "damaged bots block: not in use")
gb.init({ list = { { id = "x", tokens = { "abc" }, l = {} } } })
eq(gb.in_use(), false, "tokens shorter than 6 bytes are ignored")

warned = 0
gb.init(cfg())
eq(gb.in_use(), true, "in use")
eq(warned, 2, "a missing and a damaged list are reported, the configuration loads")

local GOOGLE = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
local CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
eq(gb.claim(req("1.2.3.4", GOOGLE)).id, "googlebot", "claim: Googlebot")
eq(gb.claim(req("1.2.3.4", "GOOGLEBOT")).id, "googlebot", "claim: upper case")
eq(gb.claim(req("1.2.3.4", "Googlebot-Image/1.0")).id, "googlebot", "claim: Googlebot-Image")
eq(gb.claim(req("1.2.3.4", "Mozilla/5.0 (compatible; Google-InspectionTool/1.0)")).id, "googlebot", "claim: inspection tool")
eq(gb.claim(req("1.2.3.4", "Pingdom.com_bot_version_1.4")).id, "pingdom", "claim: escaped dot")
eq(gb.claim(req("1.2.3.4", "Mozilla/5.0+(compatible; UptimeRobot/2.0)")).id, "uptimerobot", "claim: escaped slash")
eq(gb.claim(req("1.2.3.4", "PingdomXcom_bot")), nil, "claim: the dot is literal")
eq(gb.claim(req("1.2.3.4", CHROME)), nil, "claim: a browser claims nothing")
eq(gb.claim(req("1.2.3.4", nil)), nil, "claim: no User-Agent")
local ctx = req("1.2.3.4", GOOGLE)
local calls = 0
ngx.re.match = function(...)
  calls = calls + 1
  return re_match(...)
end
gb.claim(ctx)
gb.claim(ctx)
eq(calls, 1, "claim: matched once per request")
ctx = req("1.2.3.4", CHROME)
gb.claim(ctx)
gb.claim(ctx)
eq(calls, 2, "claim: a non-claim is cached too")
ngx.re.match = re_match

-- ---------------------------------------------------------------- verdicts

local function verdict(ip, ua, bin)
  local c = req(ip, ua, bin)
  return gb.check(c), ngx.var.corvus_bot
end
eq(select(2, verdict("66.249.66.1", CHROME)), "", "no claim: no verdict logged")
eq(verdict("66.249.66.1", CHROME), nil, "no claim: nil")
local v, log = verdict("66.249.66.1", GOOGLE)
eq(v .. " " .. log, "v v:googlebot", "range hit: verified")
eq(verdict("::ffff:66.249.66.1", GOOGLE, v4mapped("66.249.66.1")), "v", "range hit: IPv4-mapped address")
eq(verdict("2001:4860:4801:10::1", GOOGLE), "v", "range hit: IPv6")
v, log = verdict("192.0.2.1", GOOGLE)
eq(v .. " " .. log, "f f:googlebot", "range miss, fresh snapshot: fake")
eq(verdict("2001:db8::1", GOOGLE), "f", "range miss IPv6: fake")
eq(verdict("66.249.66.1", "bingbot/2.0"), "u", "missing list: unknown")
eq(verdict("3.12.251.153", "UptimeRobot/2.0"), "u", "damaged list: unknown")
eq(verdict("3.12.251.153", "Pingdom.com_bot"), "v", "the same file under its right hash works")
ctx = req("192.0.2.1", GOOGLE)
eq(gb.check(ctx), "f", "verdict once")
ngx.var.binary_remote_addr = v4bin("66.249.66.1")
eq(gb.check(ctx), "f", "verdict cached per request")

gb.init(cfg({ generated = NOW - 30 * 86400 - 1 }))
eq(verdict("192.0.2.1", GOOGLE), "u", "stale snapshot: unknown, not fake")
eq(verdict("66.249.66.1", GOOGLE), "v", "stale snapshot: a range hit is still verified")
gb.init(cfg({ generated = NOW - 30 * 86400 }))
eq(verdict("192.0.2.1", GOOGLE), "f", "snapshot at the limit: fake")
gb.init(cfg({ generated = false }))
eq(verdict("192.0.2.1", GOOGLE), "u", "no generation time: unknown")
gb.init(cfg({ rdns = true }))
eq(verdict("192.0.2.1", GOOGLE), "f", "reverse DNS without a name server: ranges only")

-- ---------------------------------------------------------------- reverse DNS helpers

eq(gb.arpa("192.0.2.1"), "1.2.0.192.in-addr.arpa", "arpa IPv4")
eq(gb.arpa("2001:db8::1"), "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", "arpa IPv6")
eq(gb.arpa("nope"), nil, "arpa: not an address")
eq(gb.arpa("2001:::1"), nil, "arpa: bad IPv6")
local S = { "googlebot.com" }
eq(gb.suffix_ok("crawl-66-249-66-1.googlebot.com", S), true, "suffix: under the domain")
eq(gb.suffix_ok("crawl-66-249-66-1.googlebot.com.", S), true, "suffix: trailing dot")
eq(gb.suffix_ok("CRAWL.GoogleBot.com", S), true, "suffix: case")
eq(gb.suffix_ok("googlebot.com", S), true, "suffix: the domain itself")
eq(gb.suffix_ok("evilgooglebot.com", S), false, "suffix: not on a label boundary")
eq(gb.suffix_ok("googlebot.com.evil.net", S), false, "suffix: the domain inside another")
eq(gb.suffix_ok(".googlebot.com", S), false, "suffix: empty label")
eq(gb.suffix_ok(string.rep("a", 250) .. ".googlebot.com", S), false, "suffix: name too long")
eq(gb.suffix_ok(nil, S), false, "suffix: no name")
eq(gb.suffix_ok("", S), false, "suffix: empty name")

-- ---------------------------------------------------------------- reverse DNS check

local R = require("resty.dns.resolver")
local r = R:new({})
local function ptr(...)
  local out = {}
  for _, n in ipairs({ ... }) do
    out[#out + 1] = { type = 12, ptrdname = n }
  end
  return out
end
local IP = "192.0.2.10"
local ARPA = "10.2.0.192.in-addr.arpa/12"
DNS[ARPA] = ptr("crawl-192-0-2-10.googlebot.com")
DNS["crawl-192-0-2-10.googlebot.com/1"] = { { type = 5, cname = "x" }, { type = 1, address = "192.0.2.10" } }
eq(gb.fcrdns(r, IP, S), "v", "fcrdns: name in the domain resolving back")
DNS["crawl-192-0-2-10.googlebot.com/1"] = { { type = 1, address = "192.0.2.11" } }
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: forward lookup without the address")
DNS["crawl-192-0-2-10.googlebot.com/1"] = { errcode = 3, errstr = "name error" }
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: forward NXDOMAIN")
DNS["crawl-192-0-2-10.googlebot.com/1"] = "timeout"
eq(gb.fcrdns(r, IP, S), "u", "fcrdns: forward timeout")
DNS[ARPA] = { errcode = 3, errstr = "name error" }
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: NXDOMAIN")
DNS[ARPA] = { errcode = 2, errstr = "server failure" }
eq(gb.fcrdns(r, IP, S), "u", "fcrdns: SERVFAIL")
DNS[ARPA] = { errcode = 5 }
eq(gb.fcrdns(r, IP, S), "u", "fcrdns: REFUSED")
DNS[ARPA] = "timeout"
eq(gb.fcrdns(r, IP, S), "u", "fcrdns: timeout")
DNS[ARPA] = {}
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: no name")
DNS[ARPA] = ptr("evilgooglebot.com")
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: another domain")
DNS[ARPA] = ptr("googlebot.com.evil.net")
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: the domain inside another")
-- at most 2 PTR names are looked at; at most 8 forward answers
DNS[ARPA] = ptr("a.example.net", "b.example.net", "crawl-192-0-2-10.googlebot.com")
DNS["crawl-192-0-2-10.googlebot.com/1"] = { { type = 1, address = "192.0.2.10" } }
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: the third name is not looked at")
DNS[ARPA] = ptr("a.example.net", "crawl-192-0-2-10.googlebot.com.")
DNS["crawl-192-0-2-10.googlebot.com./1"] = { { type = 1, address = "192.0.2.10" } }
eq(gb.fcrdns(r, IP, S), "v", "fcrdns: the second name, with a trailing dot")
local many = {}
for i = 1, 9 do
  many[i] = { type = 1, address = i < 9 and ("192.0.2." .. (100 + i)) or IP }
end
DNS["crawl-192-0-2-10.googlebot.com./1"] = many
eq(gb.fcrdns(r, IP, S), "f", "fcrdns: the ninth forward answer is not looked at")
-- IPv6: AAAA, written differently by the resolver
local IP6 = "2001:4860:4801:99::7"
DNS[gb.arpa(IP6) .. "/12"] = ptr("crawl.googlebot.com")
DNS["crawl.googlebot.com/28"] = { { type = 28, address = "2001:4860:4801:0099:0000:0000:0000:0007" } }
eq(gb.fcrdns(r, IP6, S), "v", "fcrdns: IPv6")
eq(gb.fcrdns(r, "nope", S), "u", "fcrdns: not an address")

-- the request path: pending, cached verdicts, budgets
gb.init(cfg({ rdns = true, ns = { host = "127.0.0.11", port = 53 } }))
DNS[ARPA] = ptr("crawl-192-0-2-10.googlebot.com")
DNS["crawl-192-0-2-10.googlebot.com/1"] = { { type = 1, address = IP } }
QUERIES, NEW = {}, {}
v, log = verdict(IP, GOOGLE)
eq(v .. " " .. log, "p p:googlebot", "rdns: pending while the check runs")
eq(#timers, 1, "rdns: one timer")
eq(verdict(IP, GOOGLE), "p", "rdns: a repeat request waits for the running check")
eq(#timers, 1, "rdns: no second lookup for the same address")
run_timers()
eq(NEW[1].nameservers[1][1] .. ":" .. NEW[1].nameservers[1][2], "127.0.0.11:53", "rdns: the rendered name server")
eq(NEW[1].timeout .. "/" .. NEW[1].retrans, "2000/2", "rdns: 2 s, one retransmission")
eq(verdict(IP, GOOGLE), "v", "rdns: verified from the cache")
eq(D:ttl("c:googlebot|" .. IP), 86400, "rdns: verified kept 24 h")
eq(verdict(IP, CHROME), nil, "rdns: a browser from the address claims nothing")
eq(D:get("n"), 0, "rdns: nothing in flight")
eq(verdict("66.249.66.1", GOOGLE), "v", "rdns: a range hit needs no lookup")
eq(verdict("192.0.2.20", "UptimeRobot/2.0"), "u", "rdns: a bot without suffixes with a damaged list")
eq(verdict("3.12.251.1", "Pingdom.com_bot"), "f", "rdns: a bot without suffixes: ranges only")

-- fake (6 h) and unknown (5 min) verdicts
DNS["20.2.0.192.in-addr.arpa/12"] = { errcode = 3 }
eq(verdict("192.0.2.20", GOOGLE), "p", "rdns: pending")
run_timers()
eq(verdict("192.0.2.20", GOOGLE), "f", "rdns: NXDOMAIN is fake")
eq(D:ttl("c:googlebot|192.0.2.20"), 21600, "rdns: fake kept 6 h")
eq(verdict("192.0.2.30", GOOGLE), "p", "rdns: pending")
run_timers()
eq(verdict("192.0.2.30", GOOGLE), "f", "rdns: a timeout is no answer: the verdict without reverse DNS")
eq(D:get("c:googlebot|192.0.2.30") .. D:ttl("c:googlebot|192.0.2.30"), "u300", "rdns: no answer kept 5 min")
DNS["40.2.0.192.in-addr.arpa/12"] = "error"
warned = 0
eq(verdict("192.0.2.40", GOOGLE), "p", "rdns: pending")
run_timers()
eq(verdict("192.0.2.40", GOOGLE) .. warned, "f1", "rdns: a failing resolver is no answer and reported")
eq(verdict("192.0.3.41", GOOGLE), "p", "rdns: pending")
run_timers(true)
eq(verdict("192.0.3.41", GOOGLE), "f", "rdns: a timer cut short (reload) is no answer")
eq(D:get("n"), 0, "rdns: in-flight count back to 0")

-- per client key: one lookup per 5 minutes (IPv6: per /64)
eq(verdict("192.0.2.40", GOOGLE), "f", "rdns: cached")
D:delete("c:googlebot|192.0.2.40")
eq(verdict("192.0.2.40", GOOGLE), "f", "rdns: the same client within 5 minutes gets no new lookup")
eq(#timers, 0, "rdns: no timer for it")
eq(verdict("2001:db8:1:1::1", GOOGLE), "p", "rdns: an IPv6 client")
eq(verdict("2001:db8:1:1::2", GOOGLE), "p", "rdns: the same /64 waits for the same check")
eq(#timers, 1, "rdns: one check per /64")
run_timers()

-- An IPv6 client cannot leave a fake verdict by changing the address in its /64: the
-- verdict is kept per client key, like the lookup budget.
DNS[gb.arpa("2001:db8:aa:bb::1") .. "/12"] = { errcode = 3 }
eq(verdict("2001:db8:aa:bb::1", GOOGLE), "p", "rdns /64: pending")
run_timers()
eq(verdict("2001:db8:aa:bb::1", GOOGLE), "f", "rdns /64: fake")
for i = 2, 5 do
  eq(verdict("2001:db8:aa:bb::" .. i, GOOGLE), "f", "rdns /64: another address of the /64 is fake too (" .. i .. ")")
end
eq(#timers, 0, "rdns /64: no new lookup")
T.set_time(NOW + 301)
eq(verdict("2001:db8:aa:bb::9", GOOGLE), "f", "rdns /64: still fake after the per-client 5 minutes")
eq(verdict("2001:db8:aa:bb::a", GOOGLE), "f", "rdns /64: and for the next address")
T.set_time(NOW)
-- A reverse zone that does not answer (the address owner's choice) is no answer, not a
-- way past fake-bot handling: the verdict without reverse DNS.
DNS[gb.arpa("2001:db8:cc:dd::1") .. "/12"] = "timeout"
eq(verdict("2001:db8:cc:dd::1", GOOGLE), "p", "rdns no answer: pending")
run_timers()
eq(verdict("2001:db8:cc:dd::1", GOOGLE), "f", "rdns no answer: fake while the snapshot is fresh")
eq(verdict("2001:db8:cc:dd::2", GOOGLE), "f", "rdns no answer: the whole /64")
gb.init(cfg({ rdns = true, ns = { host = "127.0.0.11", port = 53 }, generated = NOW - 31 * 86400 }))
eq(verdict("2001:db8:cc:dd::3", GOOGLE), "u", "rdns no answer, stale snapshot: unknown")
eq(verdict("2001:db8:aa:bb::3", GOOGLE), "f", "rdns fake, stale snapshot: still fake (definite answer)")
gb.init(cfg({ rdns = true, ns = { host = "127.0.0.11", port = 53 } }))

-- the node's rate: 20 new lookups per second
D.data, D.exp = {}, {}
local n = 0
for i = 1, 25 do
  if verdict("198.51.100." .. i, GOOGLE) == "p" then n = n + 1 end
end
eq(n, 4, "rdns: at most 4 new lookups at once from one /24")
n = 0
for i = 1, 25 do
  if verdict("198.51." .. i .. ".1", GOOGLE) == "p" then n = n + 1 end
end
eq(n, 16, "rdns: at most 20 new lookups per second per node")
eq(verdict("198.51.100.30", GOOGLE), "f", "rdns: over the rate: the verdict without reverse DNS")
eq(D:get("c:googlebot|198.51.100.30"), nil, "rdns: an over-budget verdict is not cached")
eq(verdict("198.51.30.1", GOOGLE), "f", "rdns: over the node's rate")
eq(D:get("k:198.51.30.1"), nil, "rdns: a client turned away by the node's budget keeps its own")
T.set_time(NOW + 2)
eq(verdict("198.51.30.1", GOOGLE), "p", "rdns: and is checked once the rate allows")
T.set_time(NOW)
timers = {}
D.data, D.exp = {}, {}
-- an IPv6 /48 has its own budget: other networks still get lookups
n = 0
for i = 1, 10 do
  if verdict("2001:db8:77:" .. i .. "::1", GOOGLE) == "p" then n = n + 1 end
end
eq(n, 4, "rdns: at most 4 new lookups at once from one /48")
eq(verdict("2001:db8:78:1::1", GOOGLE), "p", "rdns: another /48 is not held up")
timers = {}
D.data, D.exp = {}, {}
-- a full dict: no lookup, nothing pushed out
D.full = true
eq(verdict("198.51.100.40", GOOGLE), "f", "rdns: a full dict starts no lookup")
eq(D:get("n"), 0, "rdns: nothing left in flight")
D.full = nil
timers = {}
D.data, D.exp = {}, {}

-- in flight: at most 32
D:set("n", 32)
eq(verdict("198.51.100.200", GOOGLE), "f", "rdns: 32 lookups in flight: no lookup")
eq(D:get("n"), 32, "rdns: the refused lookup is not counted")
D:set("n", 31)
eq(verdict("198.51.100.201", GOOGLE), "p", "rdns: room for one more")
eq(D:get("n"), 32, "rdns: counted")
timers = {}
D.data, D.exp = {}, {}
-- the in-flight count lives as long as lookups keep starting: it never lapses under
-- running lookups (which would let more than 32 run)
eq(verdict("198.51.101.1", GOOGLE), "p", "in flight: first lookup")
T.set_time(NOW + 50)
eq(verdict("198.51.102.1", GOOGLE), "p", "in flight: a second one 50 s later")
T.set_time(NOW + 70)
eq(D:get("n"), 2, "in flight: both counted 70 s after the first started")
run_timers()
eq(D:get("n"), 0, "in flight: both done")
T.set_time(NOW)
timers = {}
D.data, D.exp = {}, {}

-- a timer that cannot start
timer_fail = "too many pending timers"
eq(verdict("198.51.100.210", GOOGLE), "f", "rdns: no timer: no lookup")
eq(D:get("n"), 0, "rdns: in flight not counted")
eq(D:get("q:googlebot|198.51.100.210"), nil, "rdns: no pending marker left")
timer_fail = nil
-- no shared dict (a configuration without it)
ngx.shared = {}
eq(verdict("198.51.100.211", GOOGLE), "f", "rdns: no shared dict: ranges only")
ngx.shared = { corvus_bot_dns = D }

-- an IPv6 name server goes to the cosocket in brackets
gb.init(cfg({ rdns = true, ns = { host = "2001:db8::53", port = 5353 } }))
D.data, D.exp = {}, {}
NEW = {}
eq(verdict("198.51.100.220", GOOGLE), "p", "rdns v6 ns: pending")
run_timers()
eq(NEW[1].nameservers[1][1] .. " " .. NEW[1].nameservers[1][2], "[2001:db8::53] 5353", "rdns: IPv6 name server in brackets")
gb.init(cfg({ rdns = true, ns = { host = "[2001:db8::53]", port = 53 } }))
D.data, D.exp = {}, {}
NEW = {}
verdict("198.51.100.221", GOOGLE)
run_timers()
eq(NEW[1].nameservers[1][1], "[2001:db8::53]", "rdns: already bracketed is kept")

-- the first lookup of a worker seeds math.random (resty.dns.resolver's transaction IDs)
-- from the random source, once
local seeds, rs = {}, math.randomseed
math.randomseed = function(x) seeds[#seeds + 1] = x end -- luacheck: ignore 122
package.loaded["corvus.goodbot"] = nil
gb = require("corvus.goodbot")
gb.init(cfg({ rdns = true, ns = { host = "127.0.0.11", port = 53 } }))
D.data, D.exp = {}, {}
verdict("198.51.100.230", GOOGLE)
verdict("198.51.100.231", GOOGLE)
eq(#seeds, 0, "seed: not before a lookup runs")
run_timers()
eq(#seeds, 1, "seed: once per worker")
eq(type(seeds[1]) == "number" and seeds[1] > 0, true, "seed: a number from the random source")
package.loaded["corvus.goodbot"] = nil
package.preload["resty.random"] = function() error("not here") end
package.loaded["resty.random"] = nil
gb = require("corvus.goodbot")
gb.init(cfg({ rdns = true, ns = { host = "127.0.0.11", port = 53 } }))
D.data, D.exp = {}, {}
verdict("198.51.100.232", GOOGLE)
run_timers()
eq(#seeds, 2, "seed: without resty.random, from the clock and the worker")
math.randomseed = rs -- luacheck: ignore 122

-- cached_check: the log phase (behaviour scenarios) never starts a lookup
gb.init(cfg({ rdns = true, ns = { host = "127.0.0.11", port = 53 } }))
D.data, D.exp = {}, {}
timers = {}
local function cached(ip, ua, ctx_v, logged)
  local c = req(ip, ua)
  c.__botv = ctx_v
  if logged then ngx.var.corvus_bot = logged end
  return gb.cached_check(c)
end
eq(cached("198.51.100.240", GOOGLE), "f", "cached_check: no cached verdict: the one without reverse DNS")
eq(#timers, 0, "cached_check: never starts a reverse DNS lookup")
eq(D:get("k:198.51.100.240"), nil, "cached_check: spends no lookup budget")
eq(cached("66.249.66.1", GOOGLE), "v", "cached_check: published networks")
eq(cached("198.51.100.240", CHROME), nil, "cached_check: no claim")
D:set("c:googlebot|198.51.100.241", "v", 600)
eq(cached("198.51.100.241", GOOGLE), "v", "cached_check: a cached reverse DNS verdict")
eq(cached("198.51.100.242", GOOGLE, "v"), "v", "cached_check: the verdict of this request (ctx)")
eq(cached("198.51.100.242", GOOGLE, nil, "v:googlebot"), "v", "cached_check: the verdict of this request ($corvus_bot)")
eq(cached("198.51.100.243", GOOGLE, "p", "p:googlebot"), "f", "cached_check: a pending verdict is looked up again")
eq(cached("66.249.66.1", "bingbot/2.0"), "u", "cached_check: a missing list is unknown")
eq(#timers, 0, "cached_check: still no lookup")
gb.init(cfg({ generated = NOW - 31 * 86400 }))
eq(cached("198.51.100.244", GOOGLE), "u", "cached_check: an old snapshot is unknown")
gb.init(nil)
eq(cached("198.51.100.244", GOOGLE), nil, "cached_check: verified bots not configured")

os.remove(gpath)
os.remove(upath)
T.done("goodbot_test")
