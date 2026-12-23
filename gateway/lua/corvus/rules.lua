-- Corvus security rules (Cloudflare-style custom rules), evaluated in the rewrite phase
-- of every proxy host — before rate limiting, Basic auth and the access queue.
--
-- One ordered list per host (rules.json, rendered by corvus-control). Walk top → bottom:
--   block → respond (blocked page / status) and stop
--   allow → skip later rules, attack-pattern blocking and rate limiting
--           (optionally Basic auth too) and stop
--   log   → record and continue
--   skip  → leave out the named checks for this request and continue: "challenge" (the
--           under-attack challenge and later challenge rules), "exploits" or
--           "exploits:<category>" (attack-pattern blocking), "body" or
--           "body:<signature>" (body inspection). Everything else still applies.
--   challenge → serve the challenge page (corvus/challenge.lua) and stop, unless the
--           request carries a valid challenge pass: then continue with later rules
-- After the rules, hosts with "block exploits" refuse requests that match the
-- attack-pattern map ($corvus_exploit) or the decoded request target
-- (corvus/exploits.lua), unless the host exempts the category for the path; hosts in
-- "under attack" mode challenge every remaining visitor without a pass
-- (corvus/underattack.lua); and body inspection runs (request headers and cookies
-- first, then the body).
-- Hosts with fake-bot handling (corvus/goodbot.lua) log, challenge or block a request
-- whose User-Agent claims a verified bot from outside its networks, right before the
-- under-attack challenge; under attack, verified bots are not challenged ("vb").
-- Precedence: bans → block / allow / challenge / skip rules → exploit blocking →
-- fake bots → under-attack challenge → header and body blocking → login page (corvus/login.lua;
-- skipped by allow rules with "skip Basic auth") → (later phases) rate limiting, Basic
-- auth, access queue.
-- Reading bodies and serving challenge pages happen before nginx's rate limiting, so
-- they have per-client budgets of their own (corvus/limiter.lua).
--
-- Expressions are in disjunctive normal form: any group whose conditions all match.

local cjson = require("cjson.safe")
local body = require("corvus.body")
local reqargs = require("corvus.args")
local exploits = require("corvus.exploits")
local challenge = require("corvus.challenge")
local crypto = require("corvus.crypto")
local underattack = require("corvus.underattack")
local goodbot = require("corvus.goodbot")
local h3reload = require("corvus.h3reload")
local login = require("corvus.login")
local page = require("corvus.page")
local accesslog = require("corvus.accesslog")
local ipkey = require("corvus.ipkey")
local cond = require("corvus.cond")
local exceptions = require("corvus.exceptions")
local limiter = require("corvus.limiter")
local scenario = require("corvus.scenario")
local ffi = require("ffi")
local bit = require("bit")

local find, sub, lower, byte = string.find, string.sub, string.lower, string.byte
local re_find = ngx.re.find
local tonumber, type, pairs, ipairs = tonumber, type, pairs, ipairs

local _M = {}

local HOSTS = {} -- host id → { rules = {...}, cf = bool, exploits = bool }
-- The attack-pattern map as { category, PCRE } in map order (rules.json
-- "exploit_patterns", rendered from the same table as the nginx map $corvus_exploit).
local EXPLOIT_PATTERNS = {}
local GEO -- country range table (see control/internal/geoip)
local BLOCK_PAGE = "<!doctype html><title>Blocked</title><p>Access denied.</p>"
local ERROR_PAGE =
  "<!doctype html><title>Unavailable</title><p>The site is temporarily unavailable. Please try again shortly.</p>"
local CHALLENGE_PAGE = [[<!doctype html><meta charset=utf-8><title>Checking your browser</title>]]
  .. [[<form method=post action="/__corvus/challenge/verify"><input type=hidden name=t value="{{TOKEN}}">]]
  .. [[<input type=hidden name=r value="{{RETURN}}"><button>Continue</button></form>]]
local LOGIN_PAGE = [[<!doctype html><meta charset=utf-8><title>Sign in</title>]]
  .. [[<form method=post action="/__corvus/login"><input type=hidden name=csrf value="{{CSRF}}">]]
  .. [[<input type=hidden name=r value="{{RETURN}}"><input type=hidden name=step value="{{STEP}}">]]
  .. [[<input name=username autocomplete=username><input type=password name=secret autocomplete=current-password>]]
  .. [[<input name=code autocomplete=one-time-code><input name=enroll_code><input name=recovery>]]
  .. [[<button>Sign in</button></form><pre>{{RECOVERY}}</pre><a href="{{RETURN}}">Continue</a>]]

pcall(ffi.cdef, "int memcmp(const void *s1, const void *s2, size_t n);")

local function read_file(path)
  local f, err = io.open(path, "rb")
  if not f then return nil, err end
  local d = f:read("*a")
  f:close()
  return d
end

-- ------------------------------------------------------------------ country

local function load_geo(path)
  if not path or path == "" then return nil end
  local data = read_file(path)
  if not data or #data < 16 or sub(data, 1, 6) ~= "CVGEO1" then return nil end
  local p = ffi.cast("const uint8_t*", data)
  local hdr = ffi.cast("const uint32_t*", p + 8)
  local n4, n6 = tonumber(hdr[0]), tonumber(hdr[1])
  if #data ~= 16 + n4 * 6 + n6 * 18 or n4 == 0 then
    ngx.log(ngx.ERR, "corvus rules: country database has an unexpected size, ignored")
    return nil
  end
  return {
    data = data, -- keeps the buffer alive for the pointers below
    n4 = n4,
    n6 = n6,
    s4 = ffi.cast("const uint32_t*", p + 16),
    c4 = 16 + n4 * 4,
    s6 = p + 16 + n4 * 6,
    c6 = 16 + n4 * 6 + n6 * 16,
  }
end

local function geo_lookup(bin)
  local g = GEO
  if not g then return nil end
  local lo, hi
  if #bin == 4 then
    local b1, b2, b3, b4 = byte(bin, 1, 4)
    local x = ((b1 * 256 + b2) * 256 + b3) * 256 + b4
    lo, hi = 0, g.n4 - 1
    while lo < hi do -- last index with start <= x
      local mid = math.floor((lo + hi + 1) / 2)
      if tonumber(g.s4[mid]) <= x then
        lo = mid
      else
        hi = mid - 1
      end
    end
    local o = g.c4 + lo * 2
    return sub(g.data, o + 1, o + 2)
  elseif #bin == 16 and g.n6 > 0 then
    local key = ffi.cast("const uint8_t*", bin)
    lo, hi = 0, g.n6 - 1
    while lo < hi do
      local mid = math.floor((lo + hi + 1) / 2)
      if ffi.C.memcmp(g.s6 + mid * 16, key, 16) <= 0 then
        lo = mid
      else
        hi = mid - 1
      end
    end
    local o = g.c6 + lo * 2
    return sub(g.data, o + 1, o + 2)
  end
  return nil
end

-- ------------------------------------------------------------------ compile

local ip_matcher, ip_in, key_exempt = cond.ip_matcher, cond.ip_in, cond.key_exempt
local skipped, used, has = exceptions.skipped, exceptions.used, exceptions.has
local band = bit.band

-- Stage bits of rules.json "exf" (control/internal/detections Stage*).
local ST_DETECT, ST_BODY, ST_CHALLENGE = 1, 2, 4

-- skipped_at: skipped() at a gateway stage: the host's pending exceptions are evaluated
-- only when one of them changes that stage (host.exf); the skip rules the request
-- matched always count.
local function skipped_at(ctx, host, stage, kind, name)
  local exf = host.exf
  if exf and band(exf, stage) ~= 0 then return skipped(ctx, kind, name) end
  return has(ctx, kind, name)
end

function _M.init(path)
  local raw = read_file(path)
  if not raw then return end
  local cfg = cjson.decode(raw)
  if type(cfg) ~= "table" then
    ngx.log(ngx.ERR, "corvus rules: cannot parse ", path)
    return
  end
  local compiled = {}
  cond.reset_lists()
  for i, r in ipairs(cfg.rules or {}) do
    local groups = {}
    for gi, g in ipairs(r.groups or {}) do
      local cs = {}
      for ci, c in ipairs(g) do
        cs[ci] = cond.compile(c)
        -- outcome of a regex that cannot be evaluated (see test): fail closed
        cs[ci].on_error = r.action == "block" or r.action == "challenge"
        -- a repeated argument (see test): allow rules need every value to satisfy the
        -- condition, the other actions any value
        cs[ci].every = r.action == "allow"
      end
      groups[gi] = cs
    end
    compiled[i] = {
      id = r.id,
      action = r.action,
      status = r.status or 403,
      skip_auth = r.skip_auth and true or false,
      tag = r.id .. ":" .. r.action,
      groups = groups,
      ch = r.action == "challenge" and challenge.settings(r.challenge) or nil,
      skip = r.action == "skip" and exceptions.compile_skip(r.skip, true) or nil,
    }
  end
  local excs = exceptions.compile(cfg.exceptions)
  HOSTS = {}
  for hid, h in pairs(cfg.hosts or {}) do
    local list = {}
    for _, idx in ipairs(h.rules or {}) do
      list[#list + 1] = compiled[idx]
    end
    -- keys: proxy host id (number) or "r<id>" for redirection hosts
    local under_attack = underattack.settings(h.under_attack, h.vb)
    -- fake-bot handling: log | challenge | block (absent: off); the challenge is the
    -- under-attack one (virtual rule 0, the host's under-attack settings)
    local fake = (h.fake == "log" or h.fake == "block" or (h.fake == "challenge" and type(h.bot_ch) == "table")) and h.fake or nil
    local bot_ch = fake == "challenge" and underattack.settings(h.bot_ch) or nil
    HOSTS[tonumber(hid) or hid] = {
      rules = list,
      cf = h.cf and true or false,
      exploits = h.exploits and true or false,
      body = h.body or "off",
      body_max = tonumber(h.body_max) or 1048576,
      -- bodies above body_max: "block" refuses them (body inspection in block mode),
      -- except under the oversize_pass path prefixes; "pass" (also when absent, as
      -- before the setting existed) lets them through uninspected
      oversize = h.oversize == "block" and "block" or "pass",
      oversize_pass = type(h.oversize_pass) == "table" and h.oversize_pass or {},
      exploit_exempt = exploits.compile(h.exploit_exempt),
      under_attack = under_attack,
      under_attack_rule = under_attack and { id = underattack.RULE, ch = under_attack.ch } or nil,
      fake = fake,
      bot_rule = bot_ch and { id = underattack.RULE, ch = bot_ch.ch, domain = bot_ch.domain } or nil,
      login = login.settings(h.login),
    }
    local hc = HOSTS[tonumber(hid) or hid]
    hc.reads_body = hc.body ~= "off"
    for _, rule in ipairs(list) do
      for _, g in ipairs(rule.groups) do
        for _, c in ipairs(g) do
          if c.f == "http.body" then hc.reads_body = true end
        end
      end
    end
    -- security exceptions of the host (corvus/exceptions.lua) and the stages they change
    local ex = {}
    for _, idx in ipairs(type(h.ex) == "table" and h.ex or {}) do
      ex[#ex + 1] = excs[idx]
    end
    if #ex > 0 then
      hc.ex = ex
      -- the stages the exceptions change; none named (a hand-written rules.json): all
      local exf = h.exf == nil and 63 or tonumber(h.exf) or 63
      hc.exf = exf
      -- rate limit (8), access queue (16), automatic bans (32): later phases read the
      -- outcome, so the exceptions are evaluated at the start of the rewrite phase
      hc.ex_early = band(exf, 56) ~= 0
    end
    hc.idle = #list == 0 and not hc.exploits and hc.body == "off" and not under_attack and not hc.login and not hc.ex and not fake
  end
  EXPLOIT_PATTERNS = {}
  for _, p in ipairs(type(cfg.exploit_patterns) == "table" and cfg.exploit_patterns or {}) do
    if type(p) == "table" and type(p[1]) == "string" and type(p[2]) == "string" then
      EXPLOIT_PATTERNS[#EXPLOIT_PATTERNS + 1] = p
    end
  end
  scenario.patterns(EXPLOIT_PATTERNS)
  GEO = load_geo(cfg.geo)
  goodbot.init(cfg.bots)
  if cfg.body_signatures then body.set_signatures(cfg.body_signatures) end
  if cfg.block_page then BLOCK_PAGE = read_file(cfg.block_page) or BLOCK_PAGE end
  if cfg.error_page then ERROR_PAGE = read_file(cfg.error_page) or ERROR_PAGE end
  if cfg.challenge_page then CHALLENGE_PAGE = read_file(cfg.challenge_page) or CHALLENGE_PAGE end
  if cfg.login_page then LOGIN_PAGE = read_file(cfg.login_page) or LOGIN_PAGE end
  challenge.init()
  login.init()
end

-- ------------------------------------------------------------------ under attack

local UNDER_ATTACK_EXEMPT_V, UNDER_ATTACK_EXEMPT = nil, nil -- per-worker exempt networks and their version

local function under_attack_exempt()
  local d = ngx.shared.corvus_ua
  if not d then return nil end
  local v = d:get("exempt_v")
  if not v then return nil end
  if v ~= UNDER_ATTACK_EXEMPT_V then
    local list = cjson.decode(d:get("exempt") or "")
    UNDER_ATTACK_EXEMPT = ip_matcher(type(list) == "table" and list or {})
    UNDER_ATTACK_EXEMPT_V = v
  end
  return UNDER_ATTACK_EXEMPT
end

-- ------------------------------------------------------------------ per-client budgets

-- Client addresses never limited by the budgets of corvus/limiter.lua: the under-attack
-- exemptions (automatic-ban exemptions and loopback).
local function budget_exempt()
  local ex, bin = under_attack_exempt(), select(2, ipkey.remote())
  return ex ~= nil and bin ~= nil and ip_in(ex, bin)
end

-- Whether the request's body may be read (once per request, cached in ctx): the client's
-- body budget is charged with the size the gateway will read. A body of unannounced
-- length (chunked, HTTP/2 without Content-Length: also every HTTP/2 GET) needs room in
-- the budget and is charged with the size read afterwards (body_settle).
-- A request without a body to read (cost 0: most requests) spends nothing whoever sends
-- it, so neither the exemptions nor the client key are looked up for it.
local function body_budget(ctx, host)
  local ok = ctx.__body_ok
  if ok == nil then
    local cost = limiter.body_cost(host.body_max)
    if cost == 0 or budget_exempt() then
      ok = true
    else
      local client = ipkey.client(ngx.var.remote_addr)
      if cost == nil then
        ok = limiter.room(ngx.shared.corvus_lim, limiter.BODY, client, ngx.now())
        if ok then ctx.__body_settle = client end
      else
        ok = limiter.take(ngx.shared.corvus_lim, limiter.BODY, client, cost, ngx.now())
      end
    end
    ctx.__body_ok = ok
  end
  return ok
end

-- body_settle charges a body of unannounced length with the size read, once.
local function body_settle(ctx)
  local client = ctx.__body_settle
  if not client then return end
  ctx.__body_settle = nil
  local n = ngx.ctx.corvus_body_len or 0
  limiter.charge(ngx.shared.corvus_lim, limiter.BODY, client, math.ceil(n / 1024), ngx.now())
end

-- budgeted: fn(host.body_max) (a corvus/body.lua reader) within the client's body
-- budget; nil, with the request marked over budget (answered by _M.rewrite after the
-- rule), when the budget is spent and the body must not be read.
local function budgeted(ctx, host, fn)
  if not body_budget(ctx, host) then
    ctx.__over_budget = true
    return nil
  end
  local v = fn(host.body_max)
  body_settle(ctx)
  return v
end

-- ------------------------------------------------------------------ evaluate

-- Request fields, read lazily and cached per request.
local function field(ctx, c, host)
  local f = c.f
  local key = c.var or f
  local v = ctx[key]
  if v ~= nil then
    if v == false then return nil end
    return v
  end
  if f == "ip.src" then
    local _, bin = ipkey.remote()
    v = bin
  elseif f == "ip.country" then
    -- Cloudflare's country header is trusted only when this host takes the client
    -- address from Cloudflare and real-IP processing actually replaced the peer address.
    if host.cf and ngx.var.realip_remote_addr ~= ngx.var.remote_addr then
      local h = ngx.var.http_cf_ipcountry
      if h and find(h, "^%u%u$") then v = h end
    end
    if not v then
      local _, bin = ipkey.remote()
      v = geo_lookup(bin or "")
    end
    if v then ngx.var.corvus_cc = v end
  elseif f == "http.host" then
    v = ngx.var.host
  elseif f == "http.path" then
    v = ngx.var.uri
  elseif f == "http.path_normalized" then
    v = reqargs.path(ngx.var.uri)
  elseif f == "http.query" then
    v = ngx.var.args or "" -- raw, as the client sent it
  elseif f == "http.query_decoded" then
    v = reqargs.decoded_query(ngx.var.args)
  elseif f == "http.query_arg" then
    -- all values of the named argument (a list), or nil when it is absent
    local m = ctx["#query_args"]
    if m == nil then
      m = reqargs.parse(ngx.var.args)
      ctx["#query_args"] = m
    end
    v = m[c.name]
  elseif f == "http.body_arg" then
    local m = ctx["#body_args"]
    if m == nil then
      m = budgeted(ctx, host, body.args) or false -- false: body not read (too large, compressed …)
      ctx["#body_args"] = m
    end
    v = m and m[c.name] or nil
  elseif f == "http.method" then
    v = ngx.req.get_method()
  elseif f == "http.scheme" then
    v = ngx.var.scheme
  elseif f == "http.user_agent" then
    v = ngx.var.http_user_agent
  elseif f == "http.user_agent_list" then -- lower-cased once for all list conditions
    v = ngx.var.http_user_agent
    if v then v = lower(v) end
  elseif f == "http.referer" then
    v = ngx.var.http_referer
  elseif f == "http.header" then
    v = ngx.var[c.var]
  elseif f == "http.body" then
    v = budgeted(ctx, host, body.text) -- normalised (see corvus/body.lua)
  elseif f == "http.body_state" then
    v = budgeted(ctx, host, body.state) -- none | complete | too_large | uninspectable
  end
  ctx[key] = (v == nil) and false or v
  return v
end

-- oversize_refused: a body above the host's limit is refused here (body inspection in
-- block mode with oversize "block", and the path is not one of the upload paths that let
-- large bodies pass). Paths are checked as the login page's excluded paths are.
local function oversize_refused(host)
  if host.body ~= "block" or host.oversize ~= "block" then return false end
  return not login.excluded(ngx.var.uri, ngx.var.request_uri, host.oversize_pass)
end

-- body_incomplete (http.body and http.body_arg conditions): the body cannot be inspected
-- completely, and the host does not let such a body pass: compressed, unreadable,
-- unsupported charset, malformed multipart, refused JSON or a normalisation limit; or
-- above the limit where oversize_refused.
-- A body above the limit on a host that lets it pass is matched as far as it was read
-- (not at all when it was not read), as before the setting existed.
local function body_incomplete(ctx, host)
  local st = ctx.corvus_body_state
  if st == nil then
    st = budgeted(ctx, host, body.state)
    if st == nil then return false end -- over the body budget (see budgeted)
    ctx.corvus_body_state = st
  end
  if st == "uninspectable" then return true end
  return st == "too_large" and oversize_refused(host)
end

cond.hooks(field, body_incomplete)

-- Serves a block, error or challenge page: {{STATUS}} {{RID}} {{HOST}} {{IP}} {{TIME}}
-- (and the page's own `vars`) are replaced with HTML-escaped values; unknown
-- placeholders render empty.
local function send_page(tpl, status, vars)
  ngx.status = status
  ngx.header["Content-Type"] = "text/html; charset=utf-8"
  ngx.header["Cache-Control"] = "no-store"
  local html = string.gsub(tpl, "{{(%u+)}}", function(k)
    local v
    if vars and vars[k] ~= nil then
      v = vars[k]
    elseif k == "STATUS" then
      v = status
    elseif k == "RID" then
      v = ngx.var.request_id or "-"
    elseif k == "HOST" then
      v = ngx.var.host
    elseif k == "IP" then
      v = ipkey.remote()
    elseif k == "TIME" then
      v = ngx.http_time(ngx.time())
    end
    return page.escape(v)
  end)
  ngx.print(html)
  return ngx.exit(ngx.HTTP_OK) -- status already set; finalize the request
end

-- $corvus_why: the check that decided a refused or challenged request (ADR-010 M2), for
-- the console's decision panel and its exception suggestions: "<check>" or
-- "<check>@<where>", e.g. "exploits:sqli", "body:php-object@header", "rule:7",
-- "challenge@under_attack". Set only where Corvus answers the request itself; log-only
-- detections and requests let through leave it empty. It is logged in an escaped field
-- (corvus/accesslog.lua), never in $corvus_log_fields: later versions may name a
-- client-chosen argument in <where>, so each part is cut to WHY_PART bytes and the whole
-- to WHY_MAX (control/internal/traffic/parse.go reads at most that).
local WHY_PART, WHY_MAX = 64, 160

local function set_why(check, where)
  if #check > WHY_PART then check = sub(check, 1, WHY_PART) end
  local v = check
  if where then
    if #where > WHY_PART then where = sub(where, 1, WHY_PART) end
    v = check .. "@" .. where
  end
  if #v > WHY_MAX then v = sub(v, 1, WHY_MAX) end
  ngx.var.corvus_why = v
end
_M._why = set_why -- unit tests

-- refuse_budget: the per-client budget of corvus/limiter.lua is spent (429).
local function refuse_budget()
  set_why("budget")
  return limiter.refuse()
end

local function deny(status)
  if status == 444 then return ngx.exit(444) end
  return send_page(BLOCK_PAGE, status)
end

-- content_by_lua of the per-host error_page locations (@corvus_e502 …): only
-- errors nginx generates itself (upstream refused / timed out / invalid response).
function _M.upstream_error(status) return send_page(ERROR_PAGE, status) end

-- Challenge page. Status 403 (as Cloudflare's challenge pages): the request did not
-- reach the site, and unlike 503 (+ Retry-After) it neither invites HTTP clients to
-- retry in a loop nor shows up as a server error in 5xx monitoring and error rates.
-- Clients without a browser simply see a 403. Never cached (no-store); not counted
-- as bad behaviour (ngx.ctx.corvus_no_bb, see _M.log).
-- Requests that are not a page load (fetch/XHR, CORS preflight, API clients) get a JSON
-- 403 instead of the page (challenge.wants_page).
-- Challenge pages are limited per client (corvus/limiter.lua): over the budget the client
-- gets a short 429, which counts as bad behaviour. Unsolved challenge pages count too
-- (every CHALLENGE_BB-th, see _M.log); JSON answers do not: a browser sends CORS
-- preflights and cross-site fetches without the pass cookie, and it cannot solve them.
local function send_challenge(rule, ret)
  if
    not budget_exempt()
    and not limiter.take(ngx.shared.corvus_lim, limiter.CHALLENGE, ipkey.client(ngx.var.remote_addr), 1, ngx.now())
  then
    return refuse_budget()
  end
  ngx.ctx.corvus_no_bb = true
  ngx.header["X-Corvus-Challenge"] = rule.ch.name
  ngx.header["X-Robots-Tag"] = "noindex"
  if
    not challenge.wants_page(
      ngx.req.get_method(),
      ngx.var.http_sec_fetch_mode,
      ngx.var.http_accept,
      ngx.var.http_x_requested_with
    )
  then
    -- scripts and API clients cannot solve the page: a short JSON answer instead
    ngx.status = 403
    ngx.header["Content-Type"] = "application/json"
    ngx.header["Cache-Control"] = "no-store"
    -- the reference the page would show ($request_id: hex digits), to find the log entry
    local rid = ngx.var.request_id
    if type(rid) ~= "string" or find(rid, "[^%w]") then rid = "" end
    ngx.print('{"error":"challenge_required","message":"Open this page in a browser to continue","request_id":"' .. rid .. '"}')
    return ngx.exit(ngx.HTTP_OK)
  end
  ngx.ctx.corvus_challenged = true
  return send_page(CHALLENGE_PAGE, 403, challenge.page_vars(rule.id, rule.ch, ret))
end

-- A bot claim under attack whose reverse DNS check is running (corvus/goodbot.lua):
-- asked to come back. Not bad behaviour; nothing is cached.
local function send_retry()
  ngx.ctx.corvus_no_bb = true
  set_why("under_attack", "retry")
  ngx.var.corvus_rule = underattack.TAG .. ":bot_retry"
  ngx.status = 503
  ngx.header["Retry-After"] = "120"
  ngx.header["Cache-Control"] = "no-store"
  ngx.header["Content-Type"] = "text/plain; charset=utf-8"
  ngx.print("Verifying the crawler; try again shortly.\n")
  return ngx.exit(ngx.HTTP_OK)
end

-- fake_bot: fake-bot handling of the host (log | challenge | block): a request whose
-- User-Agent claims a verified bot from outside its networks (verdict "f"). Skipped by
-- an exception or a skip rule for "bot"; the challenge also by one for "challenge"
-- (skip rules count on hosts without exceptions too: skipped_at). true when it answered
-- the request (challenge, block).
local function fake_bot(ctx, host, uri)
  if goodbot.check(ctx) ~= "f" then return end
  if skipped_at(ctx, host, ST_CHALLENGE, "bot") then
    used(ctx, { "bot" })
    return
  end
  local mode = host.fake
  if mode == "block" then
    ngx.var.corvus_rule = "bot:block"
    set_why("bot")
    deny(403)
    return true
  elseif mode == "challenge" then
    if uri == challenge.VERIFY_PATH then return end
    local rule = host.bot_rule
    if challenge.passed(ctx, rule.ch, rule.domain) then return end
    if skipped_at(ctx, host, ST_CHALLENGE, "challenge") then
      used(ctx, { "challenge" }, "c")
      return
    end
    ngx.var.corvus_rule = "bot:challenge"
    set_why("challenge", "bot")
    send_challenge(rule, challenge.return_path())
    return true
  end
end

-- Parent domain of the host's under-attack pass cookie (also the fake-bot challenge's),
-- or nil.
local function ua_domain(host)
  if not host then return nil end
  if host.under_attack then return host.under_attack.domain end
  return host.bot_rule and host.bot_rule.domain or nil
end

local function challenge_rule(host, rid)
  if not host then return nil end
  if rid == underattack.RULE then return host.under_attack_rule or host.bot_rule end
  for _, rule in ipairs(host.rules) do
    if rule.id == rid and rule.ch then return rule end
  end
  return nil
end

local function is_acme(uri) -- byte test first: no substring for ordinary paths
  return byte(uri, 2) == 46 and sub(uri, 1, 28) == "/.well-known/acme-challenge/"
end

-- A ban covers the exact address (manual bans) or the client key: the IPv4 address or
-- the IPv6 /64 (automatic bans), see ipkey.lua.
local function banned(bans, ip)
  if not ip then return false end
  if bans:get(ip) then return true end
  if find(ip, ":", 1, true) then
    local k = ipkey.client(ip)
    return k ~= ip and bans:get(k) ~= nil
  end
  return false
end

-- ------------------------------------------------------------------ login page

-- Session versions pushed by corvus-control (corvus_signin: "data" = JSON, "v" = counter),
-- decoded once per worker and version.
local SI_V, SI_ST = nil, nil

local function signin_state()
  local d = ngx.shared.corvus_signin
  if not d then return nil end
  local v = d:get("v")
  if not v then return nil end
  if v ~= SI_V then
    SI_ST = login.normalize_state(cjson.decode(d:get("data") or ""))
    SI_V = v
  end
  return SI_ST
end

-- The request's valid session for the host (parsed cookie) and the pushed state, or nil.
local function valid_session(host_id, lg)
  local tok = ngx.var["cookie_" .. login.COOKIE]
  if not tok then return nil end
  local s = login.parse_session(tok, host_id, ngx.var.host, ngx.time())
  if not s then return nil end
  local st = signin_state()
  if not login.session_ok(s, host_id, lg.mode, st) then return nil end
  -- signed out here before corvus-control's next push listed it
  if s.sid and ngx.shared.corvus_signin:get("rv:" .. s.sid) then return nil end
  return s, st
end

-- Login check of the rewrite phase (after the under-attack challenge). A request with a
-- valid session goes on (its session cookie is not passed to the backend; with "pass
-- user" the user name is sent as X-Corvus-User); anything else is answered here.
local function login_check(host_id, lg, uri)
  if login.exempt_path(uri) or login.excluded(uri, ngx.var.request_uri, lg.exclude) then return end
  local s, st = valid_session(host_id, lg)
  if s then
    local raw = ngx.var.http_cookie
    if raw then
      local rest = login.strip_cookie(ngx.req.get_headers()["cookie"] or raw)
      if rest == "" then
        ngx.req.clear_header("Cookie")
      else
        ngx.req.set_header("Cookie", rest)
      end
    end
    if lg.pass_user and s.uid > 0 then
      local name = login.header_name(st.names[s.uid])
      if name then
        ngx.var.corvus_user = name
        ngx.req.set_header("X-Corvus-User", name)
      end
    end
    return
  end
  ngx.var.corvus_rule = "login:required"
  set_why("login")
  ngx.ctx.corvus_no_bb = true -- not bad behaviour (see _M.log)
  ngx.header["Cache-Control"] = "no-store"
  if login.wants_page(ngx.req.get_method(), ngx.var.http_accept) then
    return ngx.redirect(login.PAGE .. "?r=" .. ngx.escape_uri(login.return_target(ngx.var.request_uri)), 302)
  end
  ngx.status = 401
  ngx.header["Content-Type"] = "application/json"
  ngx.print('{"error":"login_required","message":"Sign in first"}')
  return ngx.exit(ngx.HTTP_OK)
end

-- map_next: the category of the first attack pattern of the map that matches the request
-- and that pass (a function of a category) does not accept, or nil. The nginx map names
-- only its first match: when that category is skipped or exempt, a later pattern of
-- another category (one only the map has, such as "scanner") must still block. A pattern
-- that cannot be evaluated counts as a match (fail closed).
local function map_next(uri, pass)
  if #EXPLOIT_PATTERNS == 0 then return nil end
  local subject = (ngx.var.request_uri or "") .. " " .. (uri or "")
  local passed = {}
  for _, p in ipairs(EXPLOIT_PATTERNS) do
    local c = p[1]
    if passed[c] == nil then
      local from, _, err = re_find(subject, p[2], "joi")
      if from or err then
        passed[c] = pass(c) and true or false
        if not passed[c] then return c end
      end
    end
  end
  return nil
end

function _M.rewrite(host_id)
  -- HTTP/3 requests being answered, for a worker that shuts down (corvus/h3reload.lua)
  if h3reload.on then h3reload.enter() end
  -- X-Corvus-User comes only from the login page (see login_check), never from a client.
  if ngx.var.http_x_corvus_user ~= nil then ngx.req.clear_header("X-Corvus-User") end
  local host = HOSTS[host_id]
  if not host then return end

  -- Banned client addresses (automatic or manual bans pushed by corvus-control).
  -- Certificate validation is never blocked.
  local bans = ngx.shared.corvus_bans
  if bans and banned(bans, (ipkey.remote())) then
    if is_acme(ngx.var.uri) then return end
    ngx.var.corvus_ban = "1"
    set_why("ban")
    return deny(403)
  end
  -- Nothing else configured for this host (no rules, exploit or body blocking, under
  -- attack mode): done, without reading request fields.
  if host.idle then return end
  local uri = ngx.var.uri
  if is_acme(uri) then return end

  local ctx = {}
  -- Security exceptions (corvus/exceptions.lua): evaluated at the first check that asks,
  -- or now when they change a later phase (rate limit, access queue, automatic bans),
  -- which reads the outcome from $corvus_rlx and the flags of $corvus_exc.
  local hex = host.ex
  if hex then
    exceptions.pending(ctx, hex, host)
    if host.ex_early then
      exceptions.eval(ctx)
      if skipped(ctx, "ratelimit") then
        ngx.var.corvus_rlx = "1"
        used(ctx, { "ratelimit" }, "r")
      end
      if skipped(ctx, "waitroom") then used(ctx, { "waitroom" }, "w") end
      if skipped(ctx, "autoban") then used(ctx, { "autoban" }, "a") end
      -- behaviour scenarios left out (log phase, corvus/scenario.lua): in a variable,
      -- which an internal redirect (error_page) keeps and ngx.ctx does not
      local sx = exceptions.scenarios(ctx)
      if sx then
        ngx.var.corvus_scnx = sx
        for name in string.gmatch(sx, "[^,]+") do
          used(ctx, name == "*" and { "scenario" } or { "scenario:" .. name, "scenario" })
        end
      end
    end
  end
  -- "Under attack" mode, decided first: a client without a pass is marked in the log
  -- ($corvus_ban "c") whatever answers it (the challenge, or a block rule, attack-pattern
  -- or body blocking before it), so corvus-control does not count its requests toward
  -- keeping the mode on (control/internal/underattack): the mode already holds it off.
  -- A verified bot (corvus/goodbot.lua) on a host that lets them through is not
  -- challenged ("bot"); a claim whose reverse DNS check runs is asked to come back
  -- ("retry", answered where the challenge would be).
  local ua_challenge, ua_bot = false, false
  if host.under_attack then
    local d = ngx.shared.corvus_ua
    local until_ = d and d:get("h:" .. tostring(host_id))
    local now = ngx.time()
    if underattack.active(host.under_attack, until_, now) then
      local ex, bin = under_attack_exempt(), select(2, ipkey.remote())
      local ip_ex = (ex ~= nil and bin ~= nil and ip_in(ex, bin)) or false
      local bot = host.under_attack.vb and goodbot.in_use() and function() return goodbot.check(ctx) end or nil
      local dec =
        underattack.decide(host.under_attack, until_, now, uri, ip_ex, challenge.pass(ctx, host.under_attack.domain), bot)
      if dec == "bot" then
        ua_bot = true
      elseif dec == "challenge" or dec == "retry" then
        if hex and skipped_at(ctx, host, ST_CHALLENGE, "under_attack") then
          used(ctx, { "under_attack", "challenge" }, "c")
        else
          ua_challenge = dec == "retry" and "retry" or true
          ngx.var.corvus_ban = "c"
        end
      end
    end
  end
  for _, rule in ipairs(host.rules) do
    local hit = cond.matches(ctx, rule, host)
    -- a body condition found the client over its body budget: the body was not read
    if ctx.__over_budget then return refuse_budget() end
    if hit then
      local a = rule.action
      if a == "log" then
        if ngx.var.corvus_rule == "" then ngx.var.corvus_rule = rule.tag end
      elseif a == "skip" then
        if ngx.var.corvus_rule == "" then ngx.var.corvus_rule = rule.tag end
        exceptions.merge(ctx, rule.skip, "r" .. rule.id)
        -- no under-attack challenge: the request is no longer an unverified client's
        if ua_challenge and rule.skip.challenge then
          ua_challenge = false
          ngx.var.corvus_ban = ""
          used(ctx, { "challenge" }, "c")
        end
      elseif a == "challenge" then
        -- the verify endpoint itself is never challenged (block rules still apply); a
        -- challenge skip rule above or an exception (in any position) leaves it out
        if uri ~= challenge.VERIFY_PATH then
          local sk = skipped_at(ctx, host, ST_CHALLENGE, "challenge")
          if not challenge.passed(ctx, rule.ch, ua_domain(host)) then
            if not sk then
              ngx.var.corvus_rule = rule.tag
              set_why("challenge", "rule:" .. rule.id)
              return send_challenge(rule, challenge.return_path())
            end
            used(ctx, { "challenge" }, "c")
          end
        end
      else
        ngx.var.corvus_rule = rule.tag
        if a == "block" then
          set_why("rule:" .. rule.id)
          return deny(rule.status)
        end
        -- allow: skip later rules, attack-pattern blocking, the under-attack challenge and
        -- rate limiting; with "skip Basic auth" also the login page
        ngx.var.corvus_skip = "1"
        if ua_challenge then ngx.var.corvus_ban = "" end
        if rule.skip_auth then
          ngx.var.corvus_auth = "off"
          return
        end
        if host.login then return login_check(host_id, host.login, uri) end
        return
      end
    end
  end
  -- Attack patterns: the raw-request map ($corvus_exploit) first; then, on hosts with
  -- "block exploits", the decoded request target, also when the map's category is exempt
  -- (the map names only its first match). Categories a skip rule leaves out are neither
  -- blocked nor logged as detections ($corvus_xskip empties $corvus_x). What the access
  -- log shows ($corvus_exploit_log) is $corvus_x unless set here in $corvus_exploit_d: a
  -- category only the decoded check found, or "exempt:<category>" for a request that
  -- passed only because of an exemption (not a detection: it does not count toward
  -- automatic bans or security alerts).
  local x = (host.exploits or ctx.__skip or hex) and ngx.var.corvus_exploit or ""
  local xskipped = x ~= "" and skipped_at(ctx, host, ST_DETECT, "exploits", x)
  if xskipped then
    ngx.var.corvus_xskip = "1"
    used(ctx, { "exploits:" .. x, "exploits" })
  end
  -- pending exceptions that can skip attack-pattern categories
  local xex = ctx.__exc ~= nil and host.exf ~= nil and band(host.exf, ST_DETECT) ~= 0
  if host.exploits then
    local raw_uri = ngx.var.request_uri
    local ex = host.exploit_exempt
    local exempt = ex and function(c) return exploits.exempt(ex, c, uri, raw_uri, login.excluded) end
    if x ~= "" and not xskipped and not (exempt and exempt(x)) then
      -- the block page itself: a bare 403 would go through the host's error_page, which
      -- a rate limit policy answering 403 maps to its "rate limited" response
      set_why("exploits:" .. x)
      return deny(403)
    end
    local pass
    if exempt or ctx.__skip or xex then
      pass = function(c)
        if skipped_at(ctx, host, ST_DETECT, "exploits", c) then
          used(ctx, { "exploits:" .. c, "exploits" })
          return true
        end
        return exempt ~= nil and exempt(c)
      end
    end
    if x ~= "" then
      -- the map's category was skipped or exempt: the next category of the map
      local nx = map_next(uri, pass)
      if nx then
        ngx.var.corvus_exploit_d = nx
        set_why("exploits:" .. nx)
        return deny(403)
      end
    end
    local found, passed = exploits.check(raw_uri, pass)
    if found then
      ngx.var.corvus_exploit_d = found
      set_why("exploits:" .. found, "decoded")
      return deny(403)
    end
    -- logged as exempt: a detection that passed because of an exemption, not a skip rule
    if x ~= "" and not xskipped then
      ngx.var.corvus_exploit_d = "exempt:" .. x
    elseif passed and not skipped_at(ctx, host, ST_DETECT, "exploits", passed) then
      ngx.var.corvus_exploit_d = "exempt:" .. passed
    end
  elseif xskipped then
    -- a host that only logs: the map's category was skipped, the map's next category
    -- that is not is logged (a skipped category must not hide another from automatic
    -- bans and security alerts)
    local nx = map_next(uri, function(c)
      if skipped_at(ctx, host, ST_DETECT, "exploits", c) then
        used(ctx, { "exploits:" .. c, "exploits" })
        return true
      end
      return false
    end)
    if nx then ngx.var.corvus_exploit_d = nx end
  end
  -- Fake bots: a claim from outside the bot's networks (allow rules returned above).
  if host.fake and fake_bot(ctx, host, uri) then return end
  -- "Under attack" mode: challenge every visitor without a pass (before the body is read:
  -- the challenge answers it whatever it sends).
  if ua_challenge == "retry" then return send_retry() end
  if ua_challenge then
    ngx.var.corvus_rule = underattack.TAG .. ":challenge"
    set_why("challenge", "under_attack")
    return send_challenge(host.under_attack_rule, challenge.return_path())
  end
  if ua_bot and ngx.var.corvus_rule == "" then ngx.var.corvus_rule = underattack.TAG .. ":bot" end
  -- Request header and body inspection (virtual patching for request-borne exploits),
  -- within the client's body budget. Signatures a skip rule leaves out are not matched.
  if host.body ~= "off" and skipped_at(ctx, host, ST_BODY, "body") then
    used(ctx, { "body" }, "b") -- not read at all
  elseif host.body ~= "off" then
    local s = ctx.__skip
    local skip_sigs = s and s.body or nil
    if skip_sigs == true then skip_sigs = nil end
    local sig, too_large, dropped = body.inspect_headers(skip_sigs), false, nil
    if not sig then
      if not body_budget(ctx, host) then return refuse_budget() end
      sig, too_large, dropped = body.inspect(host.body_max, skip_sigs)
      body_settle(ctx)
    end
    -- a result the skip set left out (body:encoded): not inspected, logged as such
    if dropped and not sig then
      used(ctx, { "body:" .. dropped, "body" }, "b")
      if not too_large then ngx.var.corvus_body = "skip:" .. dropped end
    end
    if too_large then
      -- Above the host's size limit: not read, or only its start inspected. A signature
      -- in that start counts; otherwise hosts in block mode with oversize "block" refuse
      -- the body (413), except under their upload paths, and the others let it pass
      -- (logged as skipped), as before the setting existed.
      local refuse = oversize_refused(host)
      -- skipped size check (body:too_large): passes as a host that lets large bodies pass
      if refuse and skipped_at(ctx, host, ST_BODY, "body", "too_large") then
        refuse = false
        if not sig then used(ctx, { "body:too_large" }, "b") end
      end
      if sig and not refuse and (body.UNINSPECTED[sig] or sig == "multipart-anomaly") then sig = nil end
      if not sig then
        if refuse then
          ngx.var.corvus_body = "too-large:block"
          set_why("body:too_large")
          return deny(413)
        end
        sig = "skip:too_large"
      end
    end
    -- A body that was read but cannot be inspected completely (compressed, unreadable,
    -- cut short by a normalisation limit, unsupported charset): hosts in block mode
    -- refuse it, hosts that only log record it as not inspected (it is not a detection).
    if sig and body.UNINSPECTED[sig] and host.body ~= "block" then sig = "skip:" .. sig end
    if sig then
      if sub(sig, 1, 5) == "skip:" then
        ngx.var.corvus_body = sig -- not inspected: log only
      else
        ngx.var.corvus_body = sig .. ":" .. host.body
        if host.body == "block" then
          -- "header:<signature>": found in a request header or cookie
          local hs = sub(sig, 1, 7) == "header:" and sub(sig, 8) or nil
          if hs then
            set_why("body:" .. hs, "header")
          elseif body.UNINSPECTED[sig] or sig == "multipart-anomaly" then
            set_why("body:" .. sig)
          else
            set_why("body:" .. sig, "body")
          end
          return deny(403)
        end
      end
    end
  end
  -- Login page: every request needs a valid session (excluded paths aside).
  if host.login then return login_check(host_id, host.login, uri) end
end

-- content_by_lua of /__corvus/challenge/verify (every proxy and redirection host):
-- POST t=<challenge token>&c=<counter>&r=<return path>. Solved → pass cookie and 303
-- back to r (same-host paths only); failed → a fresh challenge (403), or the block
-- page when the token does not name a challenge rule of this host.
-- Log field $corvus_rule: "<rule>:challenge_pass" / "<rule>:challenge_fail".
function _M.challenge_verify(host_id)
  ngx.ctx.corvus_no_bb = true
  if ngx.req.get_method() ~= "POST" then
    ngx.header["Allow"] = "POST"
    return ngx.exit(405)
  end
  ngx.req.read_body()
  local args = ngx.req.get_post_args(8)
  if type(args) ~= "table" then args = {} end
  local host = HOSTS[host_id]
  local ok, rid, res = challenge.verify(args, function(id) return challenge_rule(host, id) ~= nil end, function(id)
    if id == underattack.RULE then return ua_domain(host) end
  end)
  local r = args.r
  if type(r) == "table" then r = r[1] end
  local ret = challenge.safe_return(r)
  local tag = rid == underattack.RULE and underattack.TAG or rid
  if ok then
    ngx.var.corvus_rule = tag .. ":challenge_pass"
    local d = ngx.shared.corvus_bb
    if d then d:delete("ch|" .. ipkey.client(ngx.var.remote_addr) .. "|" .. tostring(host_id)) end
    ngx.header["Set-Cookie"] = res
    ngx.header["Cache-Control"] = "no-store"
    return ngx.redirect(ret, 303)
  end
  local rule = rid and challenge_rule(host, rid)
  if not rule then return deny(403) end
  ngx.var.corvus_rule = tag .. ":challenge_fail"
  return send_challenge(rule, ret)
end

-- ------------------------------------------------------------------ login page endpoints

-- The form nonce cookie (see corvus/login.lua): reused while present, otherwise a new one.
local function form_nonce()
  local n = ngx.var["cookie_" .. login.NONCE_COOKIE]
  if type(n) == "string" and #n == 32 and not find(n, "[^0-9a-f]") then return n, nil end
  n = crypto.random_hex(16)
  local c = login.NONCE_COOKIE .. "=" .. n .. "; Path=/__corvus/; Max-Age=" .. login.FORM_TTL .. "; HttpOnly; SameSite=Strict"
  if ngx.var.scheme == "https" then c = c .. "; Secure" end
  return n, c
end

-- Serves the login page. state: signin | totp | enroll | recovery | signedin | unavailable;
-- v: page values (ERROR, RETURN, USER, STEP, QR, KEY, RETRY, ENROLLCODE, RECOVERY).
local function login_view(host_id, lg, state, v, status, cookies)
  local nonce, nc = form_nonce()
  cookies = cookies or {}
  if nc then cookies[#cookies + 1] = nc end
  if #cookies > 0 then ngx.header["Set-Cookie"] = cookies end
  ngx.header["X-Robots-Tag"] = "noindex"
  ngx.header["X-Frame-Options"] = "DENY"
  -- same-origin, not no-referrer: with no-referrer the page's own form POSTs would carry
  -- Origin: null, which the cross-site check below refuses. Other sites still get nothing.
  ngx.header["Referrer-Policy"] = "same-origin"
  v.MODE = lg.mode
  v.STATE = state
  v.ERROR = v.ERROR or ""
  v.CSRF = login.make_form(host_id, ngx.var.host, nonce, ngx.time())
  return send_page(LOGIN_PAGE, status or 200, v)
end

-- A browser POST sent from another site, including a sibling subdomain that SameSite does
-- not separate. Sec-Fetch-Site decides when the browser sends it (same-site, a sibling
-- subdomain, is refused). Otherwise the Origin host must be this host; the scheme and port
-- are not compared (a tunnel or proxy in front may end TLS, cookies ignore ports), and
-- Origin "null" is refused because any page can make its own requests send it. No Origin
-- (a non-browser client) is not cross-site: the form token still has to verify.
local function cross_site()
  local fetch = ngx.var.http_sec_fetch_site
  if type(fetch) == "string" then return fetch ~= "same-origin" and fetch ~= "none" end
  local origin = ngx.var.http_origin
  if type(origin) ~= "string" then return false end
  local host = origin:lower():match("^https?://([^/]+)$")
  if not host then return true end
  host = host:match("^(%[[^%]]+%])") or (host:match("^([^:]+)") or ""):gsub("%.$", "")
  return host ~= (ngx.var.host or ""):lower()
end

local function post_arg(args, k, max)
  local v = args[k]
  if type(v) == "table" then v = v[1] end
  if type(v) ~= "string" or #v > max then return "" end
  return v
end

-- content_by_lua of /__corvus/login (hosts with a login page). GET shows the form; POST
-- checks it with corvus-control (sign-in socket, internal location /__corvus/signin-check),
-- then signs the session cookie and goes back to r. Fails closed: when corvus-control
-- cannot be asked, nobody new signs in (existing sessions stay valid).
-- Log field $corvus_rule: "login:succeeded" / "login:failed" / "login:limited" /
-- "login:totp" / "login:enroll".
function _M.login_page(host_id)
  ngx.ctx.corvus_no_bb = true
  local host = HOSTS[host_id]
  local lg = host and host.login
  if not lg then return ngx.exit(404) end
  local method = ngx.req.get_method()
  if method == "GET" or method == "HEAD" then
    local q = ngx.req.get_uri_args(8)
    local r = q.r
    if type(r) == "table" then r = r[1] end
    local ret = login.return_target(r)
    return login_view(host_id, lg, valid_session(host_id, lg) and "signedin" or "signin", { RETURN = ret })
  end
  if method ~= "POST" then
    ngx.header["Allow"] = "GET, POST"
    return ngx.exit(405)
  end
  if cross_site() then return deny(403) end
  ngx.req.read_body()
  local args = ngx.req.get_post_args(12)
  if type(args) ~= "table" then args = {} end
  local ret = login.return_target(post_arg(args, "r", 2048))
  local user = lg.mode == "users" and post_arg(args, "username", 128) or ""
  local now = ngx.time()
  if not login.check_form(post_arg(args, "csrf", 100), host_id, ngx.var.host, ngx.var["cookie_" .. login.NONCE_COOKIE], now) then
    -- the form is too old, or was not loaded in this browser: show a fresh one
    return login_view(host_id, lg, "signin", { ERROR = "expired", RETURN = ret, USER = user }, 403)
  end
  local step = login.safe_step(post_arg(args, "step", 128))
  local req = cjson.encode({
    host_id = host_id,
    host = ngx.var.host or "",
    client = ipkey.client(ngx.var.remote_addr),
    username = user,
    secret = step == "" and post_arg(args, "secret", 1024) or "",
    step = step,
    code = step ~= "" and (string.gsub(post_arg(args, "code", 16), "%s", "")) or "",
    enroll_code = step ~= "" and post_arg(args, "enroll_code", 32) or "",
    recovery = step ~= "" and post_arg(args, "recovery", 32) or "",
    device = login.safe_device(ngx.var["cookie_" .. login.DEVICE_COOKIE]),
  })
  local res = ngx.location.capture("/__corvus/signin-check", { method = ngx.HTTP_POST, body = req })
  local out = res and res.status == 200 and cjson.decode(res.body or "")
  if type(out) ~= "table" then
    ngx.log(
      ngx.ERR,
      "corvus login: the sign-in check is unavailable (status ",
      tostring(res and res.status),
      "); nobody can sign in until corvus-control answers"
    )
    return login_view(host_id, lg, "signin", { ERROR = "unavailable", RETURN = ret, USER = user }, 503)
  end
  local tag = login.rule_tag(out.event)
  if tag then ngx.var.corvus_rule = tag end
  local result = out.result
  if result == "ok" then
    local uid, ver = tonumber(out.user_id) or 0, tonumber(out.version)
    -- a PIN sign-in on a users host (or the reverse) can only follow a settings change
    if not ver or (lg.mode == "pin") ~= (uid == 0) then
      return login_view(host_id, lg, "signin", { ERROR = "unavailable", RETURN = ret }, 503)
    end
    local hours = math.floor(tonumber(out.hours) or lg.hours)
    if hours < 1 or hours > login.MAX_HOURS then hours = lg.hours end
    local https = ngx.var.scheme == "https"
    local sid = crypto.random_hex(16)
    local cookies = { login.session_cookie(login.make_session(host_id, uid, ver, hours, ngx.var.host, now, sid), hours, https) }
    local dev = login.safe_device(out.device)
    if dev ~= "" then cookies[2] = login.device_cookie(dev, https) end
    ngx.header["Cache-Control"] = "no-store"
    local codes = login.safe_recovery(out.recovery)
    if codes ~= "" then
      -- just enrolled: show the recovery codes once, then continue
      return login_view(host_id, lg, "recovery", { RETURN = ret, RECOVERY = codes }, 200, cookies)
    end
    ngx.header["Set-Cookie"] = cookies
    return ngx.redirect(ret, 303)
  end
  local failed = out.event == "login_failed"
  if result == "totp" or result == "enroll" then
    local st = login.safe_step(out.step)
    if st ~= "" then
      return login_view(host_id, lg, result, {
        ERROR = failed and "code" or "",
        RETURN = ret,
        STEP = st,
        QR = login.safe_qr(out.qr_png),
        KEY = login.safe_key(out.key),
        ENROLLCODE = out.enroll_code == true and "1" or "",
      }, failed and 401 or 200)
    end
  elseif result == "limited" then
    local after = math.floor(tonumber(out.retry_after) or 60)
    if after < 1 then after = 1 end
    ngx.header["Retry-After"] = after
    return login_view(host_id, lg, "signin", { ERROR = "limited", RETRY = after, RETURN = ret, USER = user }, 429)
  elseif result == "unavailable" then
    return login_view(host_id, lg, "unavailable", { ERROR = "unavailable", RETURN = ret }, 503)
  end
  -- wrong credentials (never which part), or a second step that ran out
  return login_view(host_id, lg, "signin", { ERROR = "fail", RETURN = ret, USER = user }, 401)
end

-- Ends the request's session for good (not only in this browser): its id is refused
-- here at once and reported to corvus-control, which keeps it in the pushed state until
-- the session would have expired. Sessions without an id (issued by older versions)
-- can only be cleared from the browser.
local function end_session(host_id, lg)
  local s = valid_session(host_id, lg)
  if not s or not s.sid then return end
  local ttl = s.exp - ngx.time()
  if ttl <= 0 then return end
  local d = ngx.shared.corvus_signin
  -- safe_set: never evict the pushed state to make room
  local ok, err = d:safe_set("rv:" .. s.sid, true, ttl)
  if not ok then ngx.log(ngx.WARN, "corvus login: signed-out session not stored: ", tostring(err)) end
  local res = ngx.location.capture("/__corvus/signin-check", {
    method = ngx.HTTP_POST,
    body = cjson.encode({ host_id = host_id, op = "logout", sid = s.sid, exp = s.exp }),
  })
  if not res or res.status ~= 200 then
    ngx.log(
      ngx.WARN,
      "corvus login: corvus-control did not record a sign-out (status ",
      tostring(res and res.status),
      "); the session is refused until the gateway restarts"
    )
  end
end

-- content_by_lua of /__corvus/logout: POST only, from the login page (form token) or
-- from a page of the same site (Origin): ends the session and clears its cookie.
function _M.logout(host_id)
  ngx.ctx.corvus_no_bb = true
  if ngx.req.get_method() ~= "POST" then
    ngx.header["Allow"] = "POST"
    return ngx.exit(405)
  end
  if cross_site() then return deny(403) end
  ngx.req.read_body()
  local args = ngx.req.get_post_args(4)
  if type(args) ~= "table" then args = {} end
  local same =
    login.check_form(post_arg(args, "csrf", 100), host_id, ngx.var.host, ngx.var["cookie_" .. login.NONCE_COOKIE], ngx.time())
  if not same then
    -- a button on a page of this site: cross_site() above already refused other sites, so
    -- a browser saying same-origin, or naming a (matching) Origin, is enough
    local fetch, origin = ngx.var.http_sec_fetch_site, ngx.var.http_origin
    same = fetch == "same-origin" or (fetch == nil and type(origin) == "string" and origin ~= "null")
  end
  if not same then return deny(403) end
  local host = HOSTS[host_id]
  if host and host.login then end_session(host_id, host.login) end
  ngx.header["Set-Cookie"] = login.clear_cookie(ngx.var.scheme == "https")
  ngx.header["Cache-Control"] = "no-store"
  return ngx.redirect(login.PAGE, 303)
end

-- The status-port handlers below change or read the gateway's protection state. They
-- require the per-start key corvus-control passes in CORVUS_STATUS_KEY (header
-- X-Corvus-Status-Key), so they are not reachable through a proxied target that points
-- at the loopback status port. Without a key in the environment every request is
-- refused. On refusal the response (403) is sent and false returned.
function _M.status_key_ok()
  local want = os.getenv("CORVUS_STATUS_KEY")
  local got = ngx.var.http_x_corvus_status_key
  local ok = type(want) == "string" and want ~= "" and crypto.const_eq(got, want)
  if not ok then
    ngx.status = 403
    ngx.say("forbidden")
  end
  return ok
end

-- Settings and markers corvus-control and the gateway keep in shared memory (bad-behaviour
-- settings, shared-memory epoch), apart from the records clients cause, so a flood of
-- those can never push them out. A configuration rendered before corvus_ctl existed
-- keeps them in corvus_bb_q.
local function control_dict() return ngx.shared.corvus_ctl or ngx.shared.corvus_bb_q end

-- Status-port handler: replace the ban list. Body:
--   {"ips": {"<ip>": <expires unix | 0>}, "removed": ["<ip>", ...], "ack": {...}, "bb": {...}}
-- "ips" is the full list. Each entry holds its expiry ("0" = permanent) and is only
-- written when it changed, then stale entries are removed, so a ban never lapses while
-- the list is being replaced. With "removed" (the entries dropped since corvus-control's
-- previous push) only those are deleted; without it the whole store is swept
-- (get_keys locks the dict every request reads, so corvus-control asks for a sweep
-- only every few minutes and after a gateway restart). Gateway-local bad-behaviour
-- bans corvus-control has not recorded yet (pending record in corvus_bb_q) are kept.
-- A ban the store has no room for (or one that pushed other entries out) is reported
-- with status 507, so corvus-control shows the ban list as not synchronised.
function _M.set_bans()
  if not _M.status_key_ok() then return end
  ngx.req.read_body()
  local data = ngx.req.get_body_data()
  local cfg = data and cjson.decode(data)
  if type(cfg) ~= "table" or type(cfg.ips) ~= "table" then
    ngx.status = 400
    ngx.say("bad request")
    return
  end
  local d = ngx.shared.corvus_bans
  if not d then
    ngx.status = 503
    ngx.say("no ban store")
    return
  end
  local now = ngx.time()
  local q = ngx.shared.corvus_bb_q
  -- bad-behaviour settings (applied by every worker on its next request)
  local ctl = control_dict()
  if ctl and type(cfg.bb) == "table" then
    local raw = cjson.encode(cfg.bb)
    if raw and ctl:get("cfg") ~= raw then
      ctl:set("cfg", raw)
      ctl:incr("cfg_v", 1, 0)
    end
  end
  -- behaviour scenario settings (corvus/scenario.lua); none from an older corvus-control
  scenario.store(ctl, cfg.scn)
  if q then
    -- gateway bans corvus-control has processed: drop their pending records (and the
    -- local ban unless corvus-control keeps it: it is in "ips" then)
    if type(cfg.ack) == "table" then
      for ip, id in pairs(cfg.ack) do
        ip = tostring(ip)
        local key = "p:" .. ip
        local h = cjson.decode(q:get(key) or "")
        if type(h) == "table" and h.id == id then
          q:delete(key)
          if cfg.ips[ip] == nil then d:delete(ip) end
        end
      end
    end
  end
  local function pending(k) return q and q:get("p:" .. k) end
  local n, failed, evicted, why = 0, 0, 0, nil
  for ip, exp in pairs(cfg.ips) do
    exp = tonumber(exp) or 0
    local ttl = exp > 0 and (exp - now) or 0
    if exp == 0 or ttl > 0 then
      local v = exp == 0 and "0" or string.format("%d", exp)
      -- unchanged entries are not rewritten (a write locks the dict longer than a read)
      if d:get(ip) == v then
        n = n + 1
      else
        local ok, err, forcible = d:set(ip, v, ttl)
        if ok then
          n = n + 1
        else
          failed, why = failed + 1, err
        end
        -- the store was full: older entries (other bans) were pushed out to make room
        if forcible then evicted = evicted + 1 end
      end
    elseif not pending(ip) then
      d:delete(ip) -- already over
    end
  end
  if type(cfg.removed) == "table" then
    for _, k in ipairs(cfg.removed) do
      k = tostring(k)
      if cfg.ips[k] == nil and not pending(k) then d:delete(k) end
    end
  else
    for _, k in ipairs(d:get_keys(0)) do
      if cfg.ips[k] == nil and not pending(k) then d:delete(k) end
    end
  end
  if failed > 0 or evicted > 0 then
    ngx.log(
      ngx.ERR,
      "corvus: ban store full: ",
      failed,
      " bans not stored (",
      tostring(why),
      "), ",
      evicted,
      " writes pushed out other entries; raise lua_shared_dict corvus_bans"
    )
    ngx.status = 507
    ngx.say("ban store full: ", n, " of the bans stored, ", failed, " not stored, ", evicted, " writes pushed out other bans")
    return
  end
  ngx.say(n)
end

-- init_by_lua: load the ban list corvus-control last pushed (its seed file, written
-- after every push that changed the list) when the shared memory is new, so a restarted
-- gateway enforces bans before corvus-control's next push (it pushes the full list then,
-- which also removes bans lifted in between). A reload keeps the shared memory, which is
-- newer than the file: it is loaded once per shared memory only.
function _M.seed_bans(path)
  local d, ctl = ngx.shared.corvus_bans, ngx.shared.corvus_ctl
  if not d or not ctl or not ctl:add("seeded", true) then return end
  local data = read_file(path)
  if not data then return end -- first start: nothing pushed yet
  local cfg = cjson.decode(data)
  if type(cfg) ~= "table" or type(cfg.ips) ~= "table" then
    ngx.log(ngx.ERR, "corvus: ban list seed file ", path, " is unreadable, ignored")
    return
  end
  local now, n, failed = ngx.time(), 0, 0
  for ip, exp in pairs(cfg.ips) do
    exp = tonumber(exp) or -1
    if type(ip) == "string" and (exp == 0 or exp > now) then
      local ok = d:safe_set(ip, exp == 0 and "0" or string.format("%d", exp), exp > 0 and (exp - now) or 0)
      if ok then
        n = n + 1
      else
        failed = failed + 1
      end
    end
  end
  if failed > 0 then ngx.log(ngx.ERR, "corvus: ban store full: ", failed, " bans of the seed file not stored") end
  return n
end

-- Status-port handler: replace the automatic under-attack activations. Body:
-- {"hosts": {"<proxy host id>": <activation ends, unix>}, "exempt": ["<hex net>/<prefix>", ...]}.
-- Entries expire on their own at the end of the activation, so a stopped
-- corvus-control never leaves a host challenged for longer than announced.
function _M.set_under_attack()
  if not _M.status_key_ok() then return end
  ngx.req.read_body()
  local data = ngx.req.get_body_data()
  local cfg = data and cjson.decode(data)
  if type(cfg) ~= "table" or type(cfg.hosts) ~= "table" then
    ngx.status = 400
    ngx.say("bad request")
    return
  end
  local d = ngx.shared.corvus_ua
  if not d then
    ngx.status = 503
    ngx.say("no under-attack store")
    return
  end
  if type(cfg.exempt) == "table" then
    local raw = cjson.encode(cfg.exempt)
    if raw and d:get("exempt") ~= raw then
      d:set("exempt", raw)
      d:incr("exempt_v", 1, 0)
    end
  end
  local now = ngx.time()
  local keep, n = {}, 0
  for id, exp in pairs(cfg.hosts) do
    exp = tonumber(exp) or 0
    local key = "h:" .. tostring(id)
    if exp > now and d:set(key, exp, exp - now) then
      keep[key] = true
      n = n + 1
    end
  end
  for _, k in ipairs(d:get_keys(0)) do
    if sub(k, 1, 2) == "h:" and not keep[k] then d:delete(k) end
  end
  ngx.say(n)
end

-- Status-port handler: replace the sign-in session versions (login pages). Body:
--   {"users": {"<id>": <version>}, "names": {"<id>": "<name>"},
--    "hosts": {"<host id>": <pin version>}, "access": {"<host id>": [<user id>, ...]}}
-- (see corvus/login.lua normalize_state). Stored whole; every worker decodes it once per
-- version. Until the first push no session is valid (fail closed).
function _M.set_signin_sessions()
  if not _M.status_key_ok() then return end
  ngx.req.read_body()
  local data = ngx.req.get_body_data()
  local st = data and login.normalize_state(cjson.decode(data))
  if not st then
    ngx.status = 400
    ngx.say("bad request")
    return
  end
  local d = ngx.shared.corvus_signin
  if not d then
    ngx.status = 503
    ngx.say("no sign-in store")
    return
  end
  if d:get("data") ~= data or not d:get("v") then
    local ok, err = d:set("data", data)
    if not ok then
      ngx.status = 507
      ngx.say("sign-in store: ", tostring(err))
      return
    end
    d:incr("v", 1, 0)
  end
  local n = 0
  for _ in pairs(st.users) do
    n = n + 1
  end
  ngx.say(n)
end

-- ------------------------------------------------------------------ bad behaviour
--
-- BunkerWeb-style: responses with one of the configured status codes are counted per
-- client (IPv4 address or IPv6 /64) and proxy host (corvus_bb, TTL = window). When the
-- threshold is reached the client is banned here immediately (corvus_bans, first-ban duration) and a pending record
-- is queued (corvus_bb_q "p:<ip>"); corvus-control polls the records, stores the ban
-- with its escalation and acknowledges them with the next ban-list push.

local BB_V, BB_CFG = nil, nil -- per-worker compiled settings and their version
local BB_AT = -1 -- when this worker last checked the version (ngx.now())

-- Hosts and path prefixes whose responses are not counted (bad_behaviour_exclude):
-- compiled by cond.host_paths, matched by cond.host_path_in against the host the
-- request names. Behaviour scenarios (corvus/scenario.lua) use the same list.
local bb_exclude, bb_excluded = cond.host_paths, cond.host_path_in

-- Settings pushed by corvus-control; each worker looks for a new version at most once a
-- second (a shared-dict read per request is measurable on the hot path).
local function bb_config()
  local now = ngx.now()
  if now - BB_AT < 1 then return BB_CFG end
  BB_AT = now
  local q = control_dict()
  if not q then return nil end
  local v = q:get("cfg_v")
  if not v then
    BB_V, BB_CFG = nil, nil
    return nil
  end
  if v ~= BB_V then
    local c = cjson.decode(q:get("cfg") or "")
    local cfg
    if type(c) == "table" and c.enabled == true and type(c.codes) == "table" then
      local codes, list = {}, {}
      for _, x in ipairs(c.codes) do
        x = tonumber(x)
        if x then
          codes[x] = true
          list[#list + 1] = x
        end
      end
      cfg = {
        codes = codes,
        list = list,
        threshold = math.max(tonumber(c.threshold) or 10, 1),
        window = math.max(tonumber(c.window) or 60, 1),
        duration = math.max(tonumber(c.duration) or 900, 1),
        exempt = ip_matcher(type(c.exempt) == "table" and c.exempt or {}),
        exclude = bb_exclude(c.exclude),
      }
    end
    BB_V, BB_CFG = v, cfg
  end
  return BB_CFG
end

-- Unsolved challenges per bad-behaviour response: a client that keeps getting challenge
-- pages without solving them (a flood that does not run the page) is counted, a browser
-- that needs a few tries is not. Solving a challenge resets the count (challenge_verify).
local CHALLENGE_BB = 5

-- Access queue decisions that answer the client instead of the site (waitroom.lua). The
-- per-IP limit on new queue entries ("ip-limit") is also not bad behaviour: it hits people
-- behind a shared address (office, mobile carrier), whose retry page reloads by itself, and
-- counting it would ban the whole address while everyone there is just waiting.
local WR_HELD = { ["cookie-check"] = true, queue = true, full = true, ["ip-limit"] = true }

-- log_by_lua of every proxy host: access log record, then bad-behaviour counting. room: the host has an access queue (its decision is
-- in ngx.ctx; ngx.ctx is not touched otherwise, creating it costs a table per request).
function _M.log(host_id, room)
  if h3reload.on then h3reload.done() end
  if room then
    local wr = ngx.ctx.corvus_wr
    if wr then ngx.var.corvus_wr = wr end
  end
  accesslog.record() -- the host's access log (nginx's own access_log is off there)
  -- behaviour scenarios (corvus/scenario.lua; never fails the request). Bad behaviour
  -- below then finds a client a scenario banned already banned: one pending record.
  -- the status is read once for both (nothing changes it in the log phase)
  local status = tonumber(ngx.var.status)
  scenario.observe(host_id, room, status)
  local cfg = bb_config()
  if not cfg then return end
  if not status or not cfg.codes[status] then return end
  -- A challenge page is not bad behaviour by itself (a browser solves it), but every
  -- CHALLENGE_BB-th challenge a client leaves unsolved counts as one response (below).
  local challenged = ngx.ctx.corvus_challenged
  -- already banned, allowed by a security rule, answered otherwise without fault (login
  -- page) or held by the access queue (cookie check, waiting, queue full): not counted
  if ngx.var.corvus_ban == "1" or ngx.var.corvus_skip == "1" or (ngx.ctx.corvus_no_bb and not challenged) then return end
  -- a security exception that skips automatic bans (flag "a", corvus/exceptions.lua)
  if exceptions.flag(ngx.var.corvus_exc, "a") then return end
  if room and WR_HELD[ngx.ctx.corvus_wr] then return end
  local uri = ngx.var.uri or ""
  -- the gateway's own endpoints (certificate validation, access queue) never count
  if sub(uri, 1, 28) == "/.well-known/acme-challenge/" or sub(uri, 1, 10) == "/__corvus/" then return end
  -- hosts and paths left out of the count (only looked up for a counted status code)
  local ex = cfg.exclude
  if ex and bb_excluded(ex, lower(ngx.var.host or ""), uri) then return end
  local addr, bin = ipkey.remote()
  if not bin or key_exempt(cfg.exempt, bin) then return end
  -- counted and banned per client key: an IPv6 host can switch addresses inside its /64
  local ip = ipkey.client(addr)
  local bans, d, q = ngx.shared.corvus_bans, ngx.shared.corvus_bb, ngx.shared.corvus_bb_q
  if not bans or not d or not q or bans:get(ip) then return end

  local base = ip .. "|" .. tostring(host_id)
  if challenged then
    local c = d:incr("ch|" .. base, 1, 0, cfg.window)
    if not c or c % CHALLENGE_BB ~= 0 then return end
  end
  local n = d:incr(base, 1, 0, cfg.window)
  d:incr(base .. "|" .. status, 1, 0, cfg.window)
  if not n or n < cfg.threshold then return end

  local counts = {}
  for _, code in ipairs(cfg.list) do
    local k = base .. "|" .. code
    local c = d:get(k)
    if c then
      counts[tostring(code)] = c
      d:delete(k)
    end
  end
  d:delete(base)
  local id = tostring(ngx.now()) .. "-" .. tostring(math.random(1, 1000000000))
  local rec = cjson.encode({ id = id, ip = ip, host = ngx.var.corvus_host, counts = counts, window = cfg.window, t = ngx.time() })
  -- pending record first: a concurrent ban-list push then keeps the local ban. Both are
  -- written only into free space (safe_set): a flood of local bans must never push out
  -- other pending records or the bans corvus-control pushed.
  local ok, err = q:safe_set("p:" .. ip, rec, cfg.duration)
  if not ok then
    -- without a record corvus-control never learns of it: the ban below lasts until the
    -- next ban-list push
    ngx.log(ngx.ERR, "corvus: bad behaviour ban ", ip, " not queued for corvus-control: ", tostring(err))
  end
  ok, err = bans:safe_set(ip, "bb", cfg.duration)
  if not ok then
    ngx.log(ngx.ERR, "corvus: bad behaviour ban ", ip, " not stored: ", tostring(err))
    return
  end
  ngx.log(ngx.WARN, "corvus: bad behaviour ban ", ip, " on ", ngx.var.corvus_host, " (", n, " responses in ", cfg.window, "s)")
end

-- Status-port handler: pending gateway bans, {"hits": [<record>, ...], "epoch": "<id>"}.
-- The epoch is created with the shared memory: when it changes, the gateway restarted
-- with empty stores and corvus-control pushes its full lists again.
-- epoch: the shared-memory epoch (created with the first read).
local function epoch_id()
  local ctl = control_dict()
  if not ctl then return "" end
  local epoch = ctl:get("epoch")
  if not epoch then
    ctl:add("epoch", string.format("%.3f-%d", ngx.now(), ngx.worker.pid()))
    epoch = ctl:get("epoch") or ""
  end
  return epoch
end

function _M.bad_behaviour_hits()
  if not _M.status_key_ok() then return end
  local q = ngx.shared.corvus_bb_q
  local out = {}
  local epoch = epoch_id()
  if q then
    for _, k in ipairs(q:get_keys(0)) do
      if sub(k, 1, 2) == "p:" then
        local v = q:get(k)
        if v then out[#out + 1] = v end
      end
    end
  end
  ngx.say('{"hits":[', table.concat(out, ","), '],"epoch":', cjson.encode(epoch), "}")
end

-- Status-port handler: behaviour scenario counters and samples (corvus/scenario.lua
-- report), polled by corvus-control. The epoch is the one of /bad-behaviour.
function _M.scenarios()
  if not _M.status_key_ok() then return end
  scenario.report(epoch_id())
end

-- Exposed for tests.
_M._compile_cond = cond.compile
_M._test = cond.test

return _M
