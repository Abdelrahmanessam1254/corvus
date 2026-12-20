-- Corvus verified bots (ADR-011): is a request whose User-Agent claims a search engine
-- crawler or uptime monitor of the catalogue really that bot?
--
-- corvus-control renders the catalogue into rules.json "bots" (control/internal/bots):
-- every bot's User-Agent tokens and its published networks as a range file
-- (corvus/iplist.lua). Nothing is downloaded at run time.
--
-- Verdicts ($corvus_bot "<verdict>:<bot id>", set only when a check asked for one):
--   v  verified  the client address is in the bot's published networks, or (reverse DNS
--               on) its reverse DNS name ends in one of the bot's domains and that name
--               resolves back to the address (FCrDNS)
--   f  fake      outside the networks of a snapshot younger than its limit (30 days), or
--               reverse DNS answered no name, a name of another domain, or a name that
--               does not resolve back
--   u  unknown   the bot's list is unusable, or the snapshot is too old (and reverse DNS
--               gave no definite answer)
--   p  pending   the reverse DNS check runs in the background; ask again shortly
-- A request whose User-Agent claims no catalogue bot gets no verdict.
--
-- Reverse DNS (opt-in, rules.json "rdns" with a name server "ns") can only add to the
-- published networks: when it gives no definite answer (the PTR or forward query timed
-- out or failed, or a budget below was used up) the verdict is the one without reverse
-- DNS. The owner of an address controls its reverse zone, so a failing PTR query must not
-- turn a fake claim into an unknown one. It runs in a timer (ngx.timer.at,
-- resty.dns.resolver) and is bounded, because the client chooses which name servers the
-- PTR lookup reaches:
--   - 2 s per query, one retransmission; at most 2 PTR names of at most 253 bytes, at
--     most 8 forward answers
--   - verdicts cached per bot and client key (IPv4 address, IPv6 /64: corvus/ipkey.lua)
--     in lua_shared_dict corvus_bot_dns: verified 24 h, fake 6 h, no answer 5 min
--   - at most RDNS_NET_RATE new lookups per second per network (IPv4 /24, IPv6 /48),
--     RDNS_RATE per node and RDNS_INFLIGHT running per node, and one lookup per client
--     key every 5 minutes (spent only when a lookup starts)
--   - requests of a client key whose lookup is running get "pending" without a new one
--   - transaction IDs from a math.random seeded per worker from the system's random
--     source, so they cannot be predicted from a fresh worker's fixed sequence

local iplist = require("corvus.iplist")
local ipkey = require("corvus.ipkey")
local limiter = require("corvus.limiter")

local byte, sub, lower, find, gsub = string.byte, string.sub, string.lower, string.find, string.gsub
local type, ipairs, tonumber, tostring, concat = type, ipairs, tonumber, tostring, table.concat

local _M = {}

-- Reverse DNS budgets and cache lifetimes (seconds).
_M.RDNS_RATE = { name = "rdns", rate = 20, burst = 20 } -- new lookups per node (corvus/limiter.lua)
_M.RDNS_NET_RATE = { name = "rdnsn", rate = 1, burst = 4 } -- new lookups per /24 or /48
_M.RDNS_INFLIGHT = 32
_M.RDNS_PER_KEY = 300
_M.TTL = { v = 86400, f = 21600, u = 300 }
_M.TIMEOUT_MS = 2000
_M.MAX_PTR, _M.MAX_NAME, _M.MAX_FWD = 2, 253, 8
local PENDING_TTL = 15 -- longer than the slowest lookup (3 queries × 2 tries × 2 s)
-- The in-flight count's safety (a worker that died mid-lookup): renewed by every lookup
-- that starts, so it outlives every running lookup and only lapses once none started for
-- this long.
local INFLIGHT_TTL = 60

local B -- rules.json "bots", compiled (see init); nil: verified bots are not in use

-- PCRE alternation of the tokens: lower-case literals, everything but letters and
-- digits escaped.
local function token_re(tokens)
  local parts = {}
  for i, t in ipairs(tokens) do
    parts[i] = gsub(t, "[^%w]", "\\%0")
  end
  return "(?:" .. concat(parts, "|") .. ")"
end

-- init(cfg): rules.json "bots" (or nil). Opens every bot's range file; one that cannot be
-- opened disables that bot only (its claims get "unknown"), with a warning.
function _M.init(cfg)
  B = nil
  if type(cfg) ~= "table" or type(cfg.list) ~= "table" then return end
  local by_token, tokens, bots = {}, {}, {}
  for _, b in ipairs(cfg.list) do
    if type(b) == "table" and type(b.id) == "string" and type(b.tokens) == "table" then
      local bot = { id = b.id, rdns = {} }
      local l = type(b.l) == "table" and b.l or {}
      local list, err = nil, "no file"
      if type(l.p) == "string" then
        list, err = iplist.open(l.p, l.h)
      end
      if list then
        bot.list = list
      else
        ngx.log(
          ngx.WARN,
          "corvus verified bots: the networks of ",
          b.id,
          " are unusable (",
          tostring(err),
          "); its claims are not verified"
        )
      end
      for _, s in ipairs(type(b.rdns) == "table" and b.rdns or {}) do
        if type(s) == "string" and s ~= "" then bot.rdns[#bot.rdns + 1] = lower(s) end
      end
      for _, t in ipairs(b.tokens) do
        if type(t) == "string" and #t >= 6 then
          t = lower(t)
          by_token[t] = bot
          tokens[#tokens + 1] = t
        end
      end
      bots[#bots + 1] = bot
    end
  end
  if #tokens == 0 then return end
  local ns = type(cfg.ns) == "table" and cfg.ns or nil
  local host = ns and type(ns.host) == "string" and ns.host or nil
  -- The cosocket takes an IPv6 address only in brackets ("::1" reads as a port).
  if host and host:find(":", 1, true) and host:sub(1, 1) ~= "[" then host = "[" .. host .. "]" end
  B = {
    re = token_re(tokens),
    by_token = by_token,
    bots = bots,
    generated = tonumber(cfg.generated) or 0,
    max_age = tonumber(cfg.max_age) or 0,
    rdns = cfg.rdns == true and host ~= nil,
    ns = host and { host, tonumber(ns.port) or 53 } or nil,
  }
end

-- in_use: whether verified bots are configured.
function _M.in_use() return B ~= nil end

-- claim(ctx): the catalogue bot the request's User-Agent claims, or nil (one regular
-- expression over every token, once per request: cached in ctx).
function _M.claim(ctx)
  local c = ctx.__bot
  if c ~= nil then return c or nil end
  c = false
  local ua = B and ngx.var.http_user_agent
  if ua then
    local m = ngx.re.match(ua, B.re, "joi")
    if m then c = B.by_token[lower(m[0])] or false end
  end
  ctx.__bot = c
  return c or nil
end

-- fresh: the snapshot is young enough to call a claim from outside its networks fake.
local function fresh(now) return B.generated > 0 and now - B.generated <= B.max_age end

-- ------------------------------------------------------------------ reverse DNS

-- arpa(ip): the PTR name of an address ("192.0.2.1" → "1.2.0.192.in-addr.arpa").
function _M.arpa(ip)
  if find(ip, ":", 1, true) then
    local full = ipkey.v6_prefix(ip, 8)
    if not full then return nil end
    local nib = {}
    local hex = gsub(full, ":", "")
    for i = #hex, 1, -1 do
      nib[#nib + 1] = sub(hex, i, i)
    end
    return concat(nib, ".") .. ".ip6.arpa"
  end
  local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then return nil end
  return d .. "." .. c .. "." .. b .. "." .. a .. ".in-addr.arpa"
end

-- suffix_ok(name, suffixes): the name (a trailing dot is ignored) is one of the domains
-- or a name under one, on a label boundary ("crawl-1.googlebot.com" for googlebot.com,
-- not "evilgooglebot.com" or "googlebot.com.evil.net").
function _M.suffix_ok(name, suffixes)
  if type(name) ~= "string" or #name == 0 or #name > _M.MAX_NAME + 1 then return false end
  name = lower(name)
  if byte(name, #name) == 46 then name = sub(name, 1, #name - 1) end
  for _, s in ipairs(suffixes) do
    if name == s then return true end
    local n = #name - #s
    if n > 1 and byte(name, n) == 46 and sub(name, n + 1) == s then return true end
  end
  return false
end

-- same address: canonical forms compared (IPv6 written differently by the resolver).
local function same_ip(a, b)
  if a == b then return true end
  if find(a, ":", 1, true) and find(b, ":", 1, true) then
    local x, y = ipkey.v6_prefix(a, 8), ipkey.v6_prefix(b, 8)
    return x ~= nil and x == y
  end
  return false
end

-- query(r, name, qtype): the answers of type qtype (up to max), or nil and the verdict
-- for a failure: "f" for a name that does not exist, "u" for anything else.
local function query(r, name, qtype, max)
  local ans, err = r:query(name, { qtype = qtype })
  if not ans then return nil, "u", err end
  if ans.errcode then
    if ans.errcode == 3 then return nil, "f", "NXDOMAIN" end
    return nil, "u", ans.errstr or ("rcode " .. tostring(ans.errcode))
  end
  local out = {}
  for _, a in ipairs(ans) do
    if a.type == qtype then
      out[#out + 1] = a
      if #out >= max then break end
    end
  end
  return out
end

-- fcrdns(r, ip, suffixes) → "v" | "f" | "u": forward-confirmed reverse DNS with the
-- resolver r (resty.dns.resolver).
function _M.fcrdns(r, ip, suffixes)
  local name = _M.arpa(ip)
  if not name then return "u" end
  local ptrs, why = query(r, name, r.TYPE_PTR, _M.MAX_PTR)
  if not ptrs then return why end
  local v6 = find(ip, ":", 1, true) ~= nil
  local result = "f" -- no name, or no name in the bot's domains
  for _, p in ipairs(ptrs) do
    local host = p.ptrdname
    if _M.suffix_ok(host, suffixes) then
      local addrs, fwhy = query(r, host, v6 and r.TYPE_AAAA or r.TYPE_A, _M.MAX_FWD)
      if addrs then
        for _, a in ipairs(addrs) do
          if type(a.address) == "string" and same_ip(a.address, ip) then return "v" end
        end
      elseif fwhy == "u" then
        result = "u"
      end
    end
  end
  return result
end

local function dict() return ngx.shared.corvus_bot_dns end

-- seed: once per worker, before its first lookup. resty.dns.resolver takes transaction
-- IDs from math.random, which every worker starts with the same sequence of; without a
-- seed the IDs a remote resolver's answers must carry would be predictable.
local seeded = false
local function seed()
  if seeded then return end
  seeded = true
  local ok, rnd = pcall(require, "resty.random")
  local b = ok and rnd.bytes(4, true) or nil
  local n
  if b and #b == 4 then
    n = ((byte(b, 1) * 256 + byte(b, 2)) * 256 + byte(b, 3)) * 256 + byte(b, 4)
  else
    n = math.floor(ngx.now() * 1000) + ngx.worker.pid()
  end
  math.randomseed(n % 2147483647)
end

-- lookup: the timer that runs one check of the address ip and stores its verdict under
-- the bot and client key (key).
local function lookup(premature, key, ip, suffixes, ns)
  local d = dict()
  local v = "u"
  if not premature then
    seed()
    local ok, res = pcall(function()
      local resolver = require("resty.dns.resolver")
      local r, err = resolver:new({ nameservers = { ns }, retrans = 2, timeout = _M.TIMEOUT_MS, no_random = true })
      if not r then error(err) end
      return _M.fcrdns(r, ip, suffixes)
    end)
    if ok then
      v = res
    else
      ngx.log(ngx.WARN, "corvus verified bots: reverse DNS check of ", ip, " failed: ", tostring(res))
    end
  end
  d:set("c:" .. key, v, _M.TTL[v])
  d:delete("q:" .. key)
  d:incr("n", -1)
end

-- network: the key of the per-network lookup budget (IPv4 /24, IPv6 /48).
local function network(ip, client)
  if find(client, ":", 1, true) then return ipkey.v6_prefix(ip, 3) or client end
  return (client:match("^(%d+%.%d+%.%d+)%.") or client)
end

-- rdns(bot, ip, now): the cached verdict of the client key ("u": no definite answer),
-- "p" when a check runs (started now if the budgets allow), or "u" over a budget.
local function rdns(bot, ip, now)
  local d = dict()
  if not d then return "u" end
  local client = ipkey.client(ip)
  local key = bot.id .. "|" .. client
  local v = d:get("c:" .. key)
  if v then return v end
  if d:get("q:" .. key) then return "p" end
  -- one lookup per client key and 5 minutes; then the network's and the node's rate and
  -- the node's in-flight budgets. The client key is spent only once a lookup starts, so
  -- a client turned away by a node budget another client used up is checked next time.
  if d:get("k:" .. client) then return "u" end
  if not limiter.room(d, _M.RDNS_RATE, "node", now) then return "u" end
  if not limiter.take(d, _M.RDNS_NET_RATE, network(ip, client), 1, now) then return "u" end
  if not limiter.take(d, _M.RDNS_RATE, "node", 1, now) then return "u" end
  local n = d:incr("n", 1, 0, INFLIGHT_TTL)
  if not n or n > _M.RDNS_INFLIGHT then
    if n then d:incr("n", -1) end
    return "u"
  end
  d:expire("n", INFLIGHT_TTL)
  -- safe_add: a full dict refuses the key instead of pushing out cached verdicts
  if not d:safe_add("k:" .. client, true, _M.RDNS_PER_KEY) then
    d:incr("n", -1)
    return "u"
  end
  if not d:add("q:" .. key, true, PENDING_TTL) then
    d:incr("n", -1)
    return "p"
  end
  local ok, err = ngx.timer.at(0, lookup, key, ip, bot.rdns, B.ns)
  if not ok then
    d:delete("q:" .. key)
    d:incr("n", -1)
    ngx.log(ngx.WARN, "corvus verified bots: reverse DNS check not started: ", tostring(err))
    return "u"
  end
  return "p"
end

-- verdict(ctx, bot): "v" | "f" | "u" | "p" for the request (once per request, cached in
-- ctx), also written to $corvus_bot.
function _M.verdict(ctx, bot)
  local v = ctx.__botv
  if v then return v end
  local ip, bin = ipkey.remote()
  local now = ngx.time()
  if not bot.list or not bin then
    v = "u"
  elseif iplist.has(bot.list, bin) then
    v = "v"
  elseif B.rdns and #bot.rdns > 0 then
    v = rdns(bot, ip, ngx.now())
    -- no definite answer: the verdict without reverse DNS
    if v == "u" and fresh(now) then v = "f" end
  elseif fresh(now) then
    v = "f"
  else
    v = "u"
  end
  ctx.__botv = v
  ngx.var.corvus_bot = v .. ":" .. bot.id
  return v
end

-- check(ctx): the verdict of the request's bot claim, or nil without a claim.
function _M.check(ctx)
  local bot = _M.claim(ctx)
  if not bot then return nil end
  return _M.verdict(ctx, bot)
end

-- cached_check(ctx): the verdict of the request's bot claim without starting a reverse DNS
-- lookup, for the log phase (corvus/scenario.lua), or nil without a claim. The verdict
-- the request already got ($corvus_bot, set when a check asked for one), else the
-- published networks and a cached reverse DNS verdict.
function _M.cached_check(ctx)
  local v = ctx.__botv
  if v and v ~= "p" then return v end
  local logged = ngx.var.corvus_bot
  if logged and logged ~= "" and sub(logged, 1, 1) ~= "p" then return sub(logged, 1, 1) end
  if not B then return nil end
  local bot = _M.claim(ctx)
  if not bot then return nil end
  local ip, bin = ipkey.remote()
  if not bot.list or not bin then return "u" end
  if iplist.has(bot.list, bin) then return "v" end
  local d = B.rdns and #bot.rdns > 0 and dict()
  local c = d and d:get("c:" .. bot.id .. "|" .. ipkey.client(ip))
  if c then return c end
  return fresh(ngx.time()) and "f" or "u"
end

-- Exposed for tests.
_M._lookup = lookup

return _M
