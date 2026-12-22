-- Corvus behaviour scenarios (ADR-007): what one client does over several requests, counted
-- in the log phase of proxy hosts (corvus/rules.lua _M.log calls observe). M1 ships two
-- built-in scenarios, each a fixed predicate and a distinct count:
--
--   p  corvus/http-probing     the upstream answered 400, 403 or 404 for a path that is not
--                              a static asset: distinct paths per client
--   f  corvus/sensitive-files  the attack-pattern map named the request "dotfile" or
--                              "scanner" for its path, not its query string (any
--                              status): distinct paths per client
--
-- corvus-control pushes the settings with the ban list (PUT /bans "scn", kept in
-- corvus_ctl "scn" / "scn_v"; workers look for a new version at most once a second):
--   {"v":1, "exempt":["<hex net>/<prefix>", ...], "exclude":["<domain>[/<path>]", ...],
--    "s":[{"k":"p","id":"corvus/http-probing","m":"sim"|"on","t":15,"w":30,"d":900,"b":900}]}
-- t: distinct values that make a hit, w: window (s), d: first ban (s), b: how long a hit
-- keeps the client from being counted again (the "blackhole"). A scenario whose k this
-- gateway does not know is ignored, so an older gateway never runs a newer scenario.
-- Without "scn" (an older corvus-control) nothing is counted.
--
-- Counting (lua_shared_dict corvus_scn, keys per scenario k and client key):
--   c|<k>|<key>|<bucket>  values first seen in the bucket floor(now / w) (TTL 2w). The
--                         window is estimated as prev * (1 - (now % w) / w) + cur, the
--                         sliding-window approximation; its error is at most the
--                         previous bucket's count and, for random arrivals, about
--                         0.4 * sqrt(prev) on average (scenario_test.lua checks both).
--   d|<k>|<key>|<crc32>   a value already counted (TTL 2w; not per bucket, so a client
--                         that keeps asking for the same few paths is counted once).
--                         A CRC-32 collision counts less, never more; so does a
--                         marker pushed out of a full dict (see hit).
--   l|<k>|<key>           a list of up to 5 "<status> <path>" samples (no query string,
--                         TTL 2w), taken out at a hit
--   o|<k>|<key>           the client made a hit: not counted again for b seconds (at
--   O|<k>|<key>           least 2w, so what it did before has left the window); only the
--                         worker that adds it goes on. The buckets start again at zero.
--                         "o" in simulation, "O" in mode on: a client the simulation
--                         sampled is counted at once when the scenario is switched on.
--   cap|<k>|<minute>      hits per scenario and minute on this node, at most CAP; over it
--                         the hit is counted as dropped (corvus_scn_sim "drop|<k>") and
--                         the client keeps its count (no blackhole), so its next new
--                         value after the minute makes the hit
-- Memory per client is bounded: a bucket never counts more than t values (the t-th makes
-- a hit, after which nothing is added for at least 2w), and values live 2w, so a client
-- holds at most 3t + 3 entries and about 2t + 4 in practice. When the dict is full the
-- least recently used entries are pushed out (counted in corvus_ctl "evict|corvus_scn",
-- the time of the last one in "evict_at|corvus_scn"): a client loses counts, a missed
-- detection. A client's older distinct-value markers can go before its bucket does, and
-- a value asked for again would then count twice, so no hit is made (it is counted as
-- dropped) while entries were pushed out within the last two windows.
--
-- A hit in mode "on" bans exactly like bad behaviour: a pending record "p:<key>" in
-- corvus_bb_q (the scenario id in "scn"), then the local ban (corvus_bans "<key>" =
-- "scn", TTL d); corvus-control records it with its escalation and acknowledges it. In
-- mode "sim" nothing is banned: corvus_scn_sim counts it ("n|<k>") and keeps a sample
-- ("s|<k>|<key>", read and deleted by report()).
--
-- Never counted: banned clients, requests a security rule allowed ($corvus_skip), the
-- gateway's own answers (challenge, login page: ngx.ctx.corvus_no_bb), requests the
-- access queue held, /.well-known/acme-challenge/ and /__corvus/, the security
-- exceptions "autoban" (flag a of $corvus_exc) and "scenario:<name>" ($corvus_scnx),
-- the hosts and paths left out of bad behaviour, requests a browser made for a page
-- (from_page), exempt networks and verified bots (corvus/goodbot.lua, cached verdicts
-- only: the log phase never starts a reverse DNS lookup).
--
-- observe never fails the request: an error in a scenario switches that scenario off in
-- this worker (until the next settings) and is counted in corvus_ctl "scn_err|<k>";
-- settings that do not compile switch every scenario off ("scn_err|_").

local cjson = require("cjson.safe")
local args = require("corvus.args")
local cond = require("corvus.cond")
local exceptions = require("corvus.exceptions")
local goodbot = require("corvus.goodbot")
local ipkey = require("corvus.ipkey")

local sub, find, lower, match, gsub = string.sub, string.find, string.lower, string.match, string.gsub
local floor, max, min = math.floor, math.max, math.min
local tonumber, tostring, type, ipairs, pairs, pcall = tonumber, tostring, type, ipairs, pairs, pcall

local _M = {}

-- Hits per scenario, node and minute; samples kept per report; samples per client.
_M.CAP = 2000
_M.REPORT_MAX = 200
local SAMPLES = 5
local PATH_MAX = 256
local SAMPLE_TTL = 3600

-- Static assets: a missing one is a broken page, not a probe.
local STATIC = {
  css = true,
  js = true,
  mjs = true,
  map = true,
  png = true,
  jpg = true,
  jpeg = true,
  gif = true,
  svg = true,
  ico = true,
  woff = true,
  woff2 = true,
  ttf = true,
  webp = true,
  avif = true,
  mp4 = true,
  webm = true,
}

-- static(path): whether the path names a static asset by its extension.
local function static(path)
  local ext = match(path, "%.(%w+)$")
  return ext ~= nil and STATIC[lower(ext)] == true
end
_M._static = static

-- The attack-pattern map's PCREs by category (rules.json "exploit_patterns", set by
-- corvus/rules.lua configure).
local PATTERNS = {}

-- patterns(list): the attack-pattern table as { category, PCRE } in map order.
function _M.patterns(list)
  local by = {}
  for _, p in ipairs(type(list) == "table" and list or {}) do
    local l = by[p[1]] or {}
    l[#l + 1] = p[2]
    by[p[1]] = l
  end
  PATTERNS = by
end

-- in_path(cat): whether the request's path names category cat by itself. The map matches
-- "$request_uri $uri", query string included, so "/login?next=/.git/" would count
-- "/login" (a link anyone can put on a page); with a query string the category's
-- patterns are tried again on "<raw path> $uri" (no table: not counted).
local function in_path(cat)
  local ru = ngx.var.request_uri or ""
  local q = find(ru, "?", 1, true)
  if not q then return true end
  local subject = sub(ru, 1, q - 1) .. " " .. (ngx.var.uri or "")
  for _, re in ipairs(PATTERNS[cat] or {}) do
    if ngx.re.find(subject, re, "joi") then return true end
  end
  return false
end

-- Access queue answers (corvus/waitroom.lua) that held the request: not the client's fault
-- (as corvus/rules.lua WR_HELD).
local WR_HELD = { ["cookie-check"] = true, queue = true, full = true, ["ip-limit"] = true }

-- The built-in scenarios, by gateway key. statuses / cats: what makes a request a
-- candidate (looked up per request without a dict access); match(r): the predicate on
-- the request r = { status, cat, path }.
local DEFS = {
  p = {
    id = "corvus/http-probing",
    name = "http-probing",
    statuses = { 400, 403, 404 },
    match = function(r)
      -- the upstream answered: a 403 from a block rule, IP list or country rule is not
      -- path enumeration (and would escalate a client that is already blocked)
      local up = ngx.var.upstream_status
      return up ~= nil and up ~= "" and up ~= "-" and not static(r.path)
    end,
  },
  f = {
    id = "corvus/sensitive-files",
    name = "sensitive-files",
    cats = { "dotfile", "scanner" },
    match = function(r) return r.cat ~= nil and in_path(r.cat) end,
  },
}
_M._defs = DEFS

local function clamp(v, lo, hi, def)
  v = tonumber(v)
  if not v then return def end
  return min(max(floor(v), lo), hi)
end

-- compile: the pushed settings, indexed for the fast path; nil when no scenario is on.
local function compile(c)
  if type(c) ~= "table" or type(c.s) ~= "table" then return nil end
  local out = { by_status = {}, by_cat = {}, list = {}, cats = false }
  for _, s in ipairs(c.s) do
    local def = type(s) == "table" and DEFS[s.k]
    if def and (s.m == "sim" or s.m == "on") then
      local w = clamp(s.w, 10, 3600, 60)
      local d = clamp(s.d, 60, 2592000, 900)
      local sc = {
        k = s.k,
        id = type(s.id) == "string" and s.id or def.id,
        name = def.name,
        def = def,
        on = s.m == "on",
        -- the blackhole marker's prefix, per mode: a client that made a would-ban in
        -- simulation is counted at once when the operator switches the scenario on
        ok = (s.m == "on" and "O|" or "o|") .. s.k .. "|",
        t = clamp(s.t, 2, 500, 15),
        w = w,
        d = d,
        -- at least two windows: when a client is counted again, what it did before has
        -- left the window (and its distinct values the dict)
        b = max(clamp(s.b, 1, 2592000, d), 2 * w),
      }
      out.list[#out.list + 1] = sc
      for _, st in ipairs(def.statuses or {}) do
        local l = out.by_status[st] or {}
        l[#l + 1] = sc
        out.by_status[st] = l
      end
      for _, ct in ipairs(def.cats or {}) do
        local l = out.by_cat[ct] or {}
        l[#l + 1] = sc
        out.by_cat[ct] = l
        out.cats = true
      end
    end
  end
  if #out.list == 0 then return nil end
  out.exempt = cond.ip_matcher(type(c.exempt) == "table" and c.exempt or {})
  out.exclude = cond.host_paths(c.exclude)
  return out
end

local CFG_V, CFG = nil, nil -- per-worker compiled settings and their version
local CFG_AT = -1 -- when this worker last looked for a new version (ngx.now())
local OFF = {} -- scenarios switched off in this worker after an error (k → true)
local cur = nil -- the scenario being evaluated (for the error accounting)

-- failed: scenario cur raised err; switched off in this worker.
local function failed(err)
  local k = cur and cur.k or "_"
  if cur then OFF[k] = true end
  local ctl = ngx.shared.corvus_ctl
  if ctl then ctl:incr("scn_err|" .. k, 1, 0) end
  ngx.log(ngx.ERR, "corvus: scenario ", cur and cur.id or "engine", " failed, switched off in this worker: ", tostring(err))
end

local function config()
  local now = ngx.now()
  if now - CFG_AT < 1 then return CFG end
  CFG_AT = now
  local ctl = ngx.shared.corvus_ctl
  local v = ctl and ctl:get("scn_v")
  if not v then
    CFG_V, CFG = nil, nil
    return nil
  end
  if v ~= CFG_V then
    -- never fails the request: settings that do not compile switch the scenarios off
    local ok, c = pcall(compile, cjson.decode(ctl:get("scn") or ""))
    if not ok then
      failed(c)
      c = nil
    end
    CFG_V, CFG, OFF = v, c, {}
  end
  return CFG
end

-- reset forgets this worker's compiled settings (tests).
function _M._reset()
  CFG_V, CFG, CFG_AT, OFF = nil, nil, -1, {}
end

-- store(ctl, scn): keep the settings of a ban-list push for the workers (corvus/rules.lua
-- set_bans). A push without them (an older corvus-control) switches scenarios off.
function _M.store(ctl, scn)
  if not ctl then return end
  local raw = type(scn) == "table" and cjson.encode(scn) or ""
  if raw and ctl:get("scn") ~= raw and (raw ~= "" or ctl:get("scn_v")) then
    ctl:set("scn", raw)
    ctl:incr("scn_v", 1, 0)
  end
end

-- account: a write that pushed other entries out of dict name.
local function account(forcible, name)
  if forcible then
    local ctl = ngx.shared.corvus_ctl
    if ctl then
      ctl:incr("evict|" .. name, 1, 0)
      if name == "corvus_scn" then ctl:set("evict_at|corvus_scn", ngx.now()) end
    end
  end
end

-- estimate(d, base, w, now): the sliding-window estimate of distinct values for base
-- ("<k>|<key>") and the current bucket's key and count.
local function estimate(d, base, w, now)
  local b = floor(now / w)
  local ck = "c|" .. base .. "|" .. b
  local prev = d:get("c|" .. base .. "|" .. (b - 1)) or 0
  local n = d:get(ck) or 0
  return prev * (1 - (now % w) / w) + n, ck, n
end
_M._estimate = estimate

-- path_norm: the request's normalised path (corvus/args.lua path), without the query
-- string, at most PATH_MAX bytes.
local function path_norm()
  local p = args.path(ngx.var.uri or "") or ""
  if #p > PATH_MAX then p = sub(p, 1, PATH_MAX) end
  return p
end

-- sample text: control characters (a decoded %0a) never reach the record
local function sample(status, path) return tostring(status) .. " " .. gsub(path, "%c", "?") end

-- evidence: the samples of base, taken out of the dict (at most SAMPLES), or nil.
local function evidence(d, base)
  local lk = "l|" .. base
  local out = {}
  for _ = 1, SAMPLES do
    local v = d:lpop(lk)
    if type(v) ~= "string" then break end
    out[#out + 1] = v
  end
  d:delete(lk)
  return #out > 0 and out or nil
end

-- hit: the client key made scenario s's threshold (n distinct values) on this request.
local function hit(s, d, key, base, n, now)
  local sim = ngx.shared.corvus_scn_sim
  -- entries pushed out of the dict within the last two windows may have been this
  -- client's distinct-value markers: a value asked for again would then be counted
  -- twice. Not a hit (a missed detection, counted as dropped), never a false ban.
  local ctl = ngx.shared.corvus_ctl
  local ev = ctl and ctl:get("evict_at|corvus_scn")
  if ev and now - ev <= 2 * s.w then
    if sim then account(select(3, sim:incr("drop|" .. s.k, 1, 0)), "corvus_scn_sim") end
    return
  end
  local ok, _, forcible = d:add(s.ok .. key, 1, s.b)
  account(forcible, "corvus_scn")
  if not ok then return end -- another worker had it first (or no room: not counted)
  local c
  c, _, forcible = d:incr("cap|" .. s.k .. "|" .. floor(now / 60), 1, 0, 120)
  account(forcible, "corvus_scn")
  if not c or c > _M.CAP then
    -- over the cap: the client is not blackholed and keeps its count, so it is dealt
    -- with by its next new value once the minute is over (a flood of hits delays other
    -- clients by at most a minute, it does not let them through for b seconds)
    d:delete(s.ok .. key)
    if sim then account(select(3, sim:incr("drop|" .. s.k, 1, 0)), "corvus_scn_sim") end
    return
  end
  -- the count starts again (the values seen stay seen for 2w): a client whose ban ends
  -- is not banned again for what it did before
  local paths = evidence(d, base)
  local b = floor(now / s.w)
  d:delete("c|" .. base .. "|" .. b)
  d:delete("c|" .. base .. "|" .. (b - 1))
  local host = ngx.var.corvus_host
  local rec = {
    id = tostring(now) .. "-" .. tostring(math.random(1, 1000000000)),
    ip = key,
    host = host,
    counts = {},
    window = s.w,
    t = ngx.time(),
    scn = s.id,
    k = s.k,
    n = floor(n + 0.5),
    paths = paths,
    dec = "ban",
  }
  if s.on then
    local q, bans = ngx.shared.corvus_bb_q, ngx.shared.corvus_bans
    if not q or not bans then return end
    rec.m = "on"
    -- pending record first: a concurrent ban-list push then keeps the local ban; both
    -- only into free space, as bad-behaviour bans
    local raw = cjson.encode(rec)
    ok = q:safe_set("p:" .. key, raw, s.d)
    if not ok then ngx.log(ngx.ERR, "corvus: scenario ban ", key, " not queued for corvus-control") end
    ok = bans:safe_set(key, "scn", s.d)
    if not ok then
      ngx.log(ngx.ERR, "corvus: scenario ban ", key, " not stored")
      return
    end
    ngx.log(ngx.WARN, "corvus: scenario ban ", key, " on ", host, " (", s.id, ": ", rec.n, " in ", s.w, "s)")
    return
  end
  if not sim then return end
  rec.m = "sim"
  account(select(3, sim:incr("n|" .. s.k, 1, 0)), "corvus_scn_sim")
  local err
  ok, err = sim:safe_add("s|" .. s.k .. "|" .. key, cjson.encode(rec), SAMPLE_TTL)
  if not ok and err == "no memory" then account(select(3, sim:incr("sfull|" .. s.k, 1, 0)), "corvus_scn_sim") end
end

-- count: one candidate request of scenario s from client key. Four dict operations for a
-- new value (overflow marker, value, bucket, previous bucket), one more while samples
-- are kept, two for a value seen before.
local function count(s, d, key, status, path)
  local base = s.k .. "|" .. key
  if d:get(s.ok .. key) then return end
  local w = s.w
  local ok, _, forcible = d:add("d|" .. base .. "|" .. ngx.crc32_short(path), 1, 2 * w)
  if forcible then account(forcible, "corvus_scn") end
  if not ok then return end -- seen before (or no room)
  local now = ngx.now()
  local b = floor(now / w)
  local n
  n, _, forcible = d:incr("c|" .. base .. "|" .. b, 1, 0, 2 * w)
  if forcible then account(forcible, "corvus_scn") end
  if not n then return end
  if n <= SAMPLES then
    local lk = "l|" .. base
    if d:rpush(lk, sample(status, path)) == 1 then d:expire(lk, 2 * w) end
  end
  local prev = d:get("c|" .. base .. "|" .. (b - 1)) or 0
  local est = prev * (1 - (now % w) / w) + n
  if est >= s.t then return hit(s, d, key, base, est, now) end
end

-- from_page: whether the request was made by a browser for a page: Sec-Fetch-Site other
-- than "none" (typed in, a bookmark), or, from a browser without Fetch Metadata, a Referer.
local function from_page()
  local site = ngx.var.http_sec_fetch_site
  if site ~= nil and site ~= "" then return lower(site) ~= "none" end
  local ref = ngx.var.http_referer
  return ref ~= nil and ref ~= ""
end
_M._from_page = from_page

-- skipped_by: whether $corvus_scnx (",<name>,...", "*" for all) names scenario s
local function skipped_by(scnx, s)
  if not scnx or scnx == "" then return false end
  return find(scnx, ",*,", 1, true) ~= nil or find(scnx, "," .. s.name .. ",", 1, true) ~= nil
end

local function run(cfg, a, b, status, cat, room)
  -- the gate bad behaviour also uses (corvus/rules.lua _M.log)
  if ngx.var.corvus_ban == "1" or ngx.var.corvus_skip == "1" then return end
  local ctx = ngx.ctx
  if ctx.corvus_no_bb then return end
  if room and WR_HELD[ctx.corvus_wr] then return end
  local uri = ngx.var.uri or ""
  if sub(uri, 1, 28) == "/.well-known/acme-challenge/" or sub(uri, 1, 10) == "/__corvus/" then return end
  if exceptions.flag(ngx.var.corvus_exc, "a") then return end
  -- hosts and paths left out of bad behaviour (bad_behaviour_exclude)
  if cfg.exclude and cond.host_path_in(cfg.exclude, lower(ngx.var.host or ""), uri) then return end
  -- a request a browser made for a page (an image, a script, a frame, a link followed):
  -- any page, another site's or a comment on this one, can make its visitors ask for
  -- /.env or fifteen missing paths. Scanners do not send these headers (one that does
  -- passes the scenarios; the attack patterns and bad behaviour still apply).
  if from_page() then return end
  local addr, bin = ipkey.remote()
  if not bin or cond.key_exempt(cfg.exempt, bin) then return end
  local key = ipkey.client(addr)
  local bans, d = ngx.shared.corvus_bans, ngx.shared.corvus_scn
  if not d or (bans and bans:get(key)) then return end
  local scnx = ngx.var.corvus_scnx
  local r = { status = status, cat = cat }
  local bot -- verified bot (cached verdicts only), looked up once a scenario matches
  for pass = 1, 2 do
    local list = b
    if pass == 1 then list = a end
    for i = 1, list and #list or 0 do
      local s = list[i]
      -- a scenario that matched by status and category runs once
      if not OFF[s.k] and not r[s] and not skipped_by(scnx, s) then
        r[s] = true
        cur = s
        r.path = r.path or path_norm()
        local ok, err = pcall(s.def.match, r)
        if not ok then
          failed(err)
        elseif err then
          if bot == nil then bot = goodbot.cached_check(ctx) == "v" end
          if not bot then
            ok, err = pcall(count, s, d, key, status, r.path)
            if not ok then failed(err) end
          end
        end
        cur = nil
      end
    end
  end
end

-- observe(host_id, room, status): the log phase of a proxy host (after the access log
-- record). status: the response status as a number, when the caller read it already
-- (corvus/rules.lua _M.log); otherwise it is read here. Requests no scenario looks at
-- cost a status lookup and, while sensitive-files is not off, the read of
-- $corvus_exploit_log (cached by nginx after the access log record read it).
function _M.observe(_, room, status)
  local cfg = config()
  if not cfg then return end
  if status == nil then status = tonumber(ngx.var.status) end
  local a = status and cfg.by_status[status]
  local cat, b
  if cfg.cats then
    cat = ngx.var.corvus_exploit_log
    b = cat and cfg.by_cat[cat]
    if not b then cat = nil end
  end
  if not a and not b then return end
  local ok, err = pcall(run, cfg, a, b, status, cat, room)
  if not ok then
    failed(err)
    cur = nil
  end
end

-- report(epoch): the status-port answer for corvus-control (the caller checked the status
-- key): counters since the shared memory was created (epoch) and up to REPORT_MAX
-- samples, which are deleted once read.
--   {"epoch":"..","n":{"<k>":{"sim":n,"drop":n,"sfull":n}},"err":{"<k>":n},
--    "evict":{"corvus_scn":n,"corvus_scn_sim":n},"samples":[{...}, ...]}
function _M.report(epoch)
  local sim, ctl = ngx.shared.corvus_scn_sim, ngx.shared.corvus_ctl
  local n, errs, evict, samples = {}, {}, {}, {}
  for k in pairs(DEFS) do
    local e = { sim = 0, drop = 0, sfull = 0 }
    if sim then
      e.sim = sim:get("n|" .. k) or 0
      e.drop = sim:get("drop|" .. k) or 0
      e.sfull = sim:get("sfull|" .. k) or 0
    end
    n[k] = e
    errs[k] = ctl and ctl:get("scn_err|" .. k) or 0
  end
  if ctl then
    errs._ = ctl:get("scn_err|_") or nil
    evict.corvus_scn = ctl:get("evict|corvus_scn") or 0
    evict.corvus_scn_sim = ctl:get("evict|corvus_scn_sim") or 0
  end
  if sim then
    for _, key in ipairs(sim:get_keys(0)) do
      if #samples >= _M.REPORT_MAX then break end
      if sub(key, 1, 2) == "s|" then
        local rec = cjson.decode(sim:get(key) or "")
        sim:delete(key)
        if type(rec) == "table" then samples[#samples + 1] = rec end
      end
    end
  end
  if cjson.empty_array_mt then setmetatable(samples, cjson.empty_array_mt) end
  ngx.header["Content-Type"] = "application/json"
  ngx.say(cjson.encode({ epoch = epoch or "", n = n, err = errs, evict = evict, samples = samples }) or "{}")
end

return _M
