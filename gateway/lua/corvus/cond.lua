-- Conditions of security rules and security exceptions (corvus/rules.lua,
-- corvus/exceptions.lua): compiling the conditions of rules.json, matching client
-- addresses against networks and IP lists, and evaluating a condition against the request.
--
-- Request fields are read by the caller's field function (rules.lua: lazily, cached per
-- request in ctx), set with hooks(); so is the check of a body that could not be
-- inspected completely.
--
-- Conditions on the normalised path in exceptions carry "guard": they hold only when the
-- raw request path does not hide separators or dot segments (args.raw_path_hides) and,
-- for eq and under, starts with the value once percent-decoded (clients send non-ASCII
-- paths and spaces encoded; the value is a decoded path), as the login page's excluded
-- paths: an exception must not apply to a request a backend reads as another path.

local reqargs = require("corvus.args")
local ualist = require("corvus.ualist")
local iplist = require("corvus.iplist")
local bit = require("bit")

local find, sub, lower, byte, char, gsub = string.find, string.sub, string.lower, string.byte, string.char, string.gsub
local re_find = ngx.re.find
local tonumber, type, ipairs = tonumber, type, ipairs

local _M = {}

-- hooks set by corvus/rules.lua
local H = {
  field = function() return nil end,
  body_incomplete = function() return false end,
}

-- hooks sets the request field reader field(ctx, c, host) and body_incomplete(ctx, host).
function _M.hooks(field, body_incomplete)
  H.field, H.body_incomplete = field, body_incomplete
end

-- ------------------------------------------------------------------ IP matching

-- Networks arrive pre-encoded by the compiler as "<hex network bytes>/<prefix>"
-- (8 hex digits for IPv4, 32 for IPv6). A matcher keeps, per address family and
-- prefix length, a set of masked network byte strings: lookup cost is one table
-- probe per distinct prefix length, independent of the number of networks.
local function unhex(h)
  return (h:gsub("..", function(x) return string.char(tonumber(x, 16)) end))
end

local function mask(bin, p)
  local full = math.floor(p / 8)
  local s = sub(bin, 1, full)
  local rem = p % 8
  if rem > 0 then
    local b = byte(bin, full + 1)
    local m = 256 - 2 ^ (8 - rem)
    s = s .. string.char(bit.band(b, m))
  end
  return s
end

-- IPv4 networks are kept as masked 32-bit numbers (no string building per lookup).
local band, bor, lshift = bit.band, bit.bor, bit.lshift
local function v4mask(p) return p == 0 and 0 or lshift(-1, 32 - p) end
local function v4num(bin)
  local b1, b2, b3, b4 = byte(bin, 1, 4)
  return bor(lshift(b1, 24), lshift(b2, 16), lshift(b3, 8), b4)
end

local function ip_matcher(nets)
  -- p64: the /64s of IPv6 networks narrower than a /64 (see key_exempt)
  local m = { [4] = { lens = {}, sets = {}, masks = {} }, [16] = { lens = {}, sets = {} }, p64 = {} }
  for _, n in ipairs(nets) do
    local hex, p = n:match("^(%x+)/(%d+)$")
    p = tonumber(p)
    if hex and p and (#hex == 8 or #hex == 32) and p <= #hex * 4 then
      local fam = m[#hex / 2]
      local set = fam.sets[p]
      if not set then
        set = {}
        fam.sets[p] = set
        fam.lens[#fam.lens + 1] = p
        if fam.masks then fam.masks[p] = v4mask(p) end
      end
      if #hex == 8 then
        set[band(v4num(unhex(hex)), fam.masks[p])] = true
      else
        local net = mask(unhex(hex), p)
        set[net] = true
        if p > 64 then m.p64[sub(net, 1, 8)] = true end
      end
    end
  end
  for _, fam in ipairs({ m[4], m[16] }) do
    table.sort(fam.lens, function(a, b) return a > b end)
  end
  return m
end

-- IP lists referenced by a condition: range files mapped once per configuration load
-- (corvus/iplist.lua), keyed by SHA-256. A file that cannot be used rejects the whole
-- configuration (init_by_lua fails: `openresty -t` reports it, a reload keeps the
-- running configuration); corvus-control checks the files before it renders them.
local LIST_FILES = {}

local function list_files(refs)
  if type(refs) ~= "table" or #refs == 0 then return nil end
  local out = {}
  for i, r in ipairs(refs) do
    local l = LIST_FILES[r.h]
    if not l then
      local err
      l, err = iplist.open(r.p, r.h)
      if not l then error("corvus rules: IP list file " .. tostring(r.p) .. ": " .. tostring(err), 0) end
      LIST_FILES[r.h] = l
    end
    out[i] = l
  end
  return out
end

local function in_lists(ls, bin)
  for i = 1, #ls do
    if iplist.has(ls[i], bin) then return true end
  end
  return false
end

local function ip_in(m, bin)
  local fam = m[#bin]
  if not fam then return false end
  local lens, sets = fam.lens, fam.sets
  if #bin == 4 then
    local x, masks = v4num(bin), fam.masks
    for i = 1, #lens do
      local p = lens[i]
      if sets[p][band(x, masks[p])] then return true end
    end
    return false
  end
  for i = 1, #lens do
    local p = lens[i]
    if sets[p][mask(bin, p)] then return true end
  end
  return false
end

-- key_exempt reports whether a client key (an IPv4 address, or the /64 of an IPv6
-- address) overlaps a network of m: the address is inside one, or one lies inside the
-- client's /64. Bans cover the whole /64, so an exempt IPv6 host must keep its /64 from
-- being banned, as corvus-control's exempt check does.
local function key_exempt(m, bin)
  if ip_in(m, bin) then return true end
  return #bin == 16 and m.p64[sub(bin, 1, 8)] == true
end

-- reset_lists forgets the mapped IP list files (a new configuration maps them again).
function _M.reset_lists() LIST_FILES = {} end

-- compile_cond: a condition of rules.json. exception: a condition of a security exception
-- (path conditions get the guard, see the top of this file).
local function compile_cond(c, exception)
  local cc = { f = c.f, op = c.op, ci = c.ci and true or false }
  if exception and c.f == "http.path_normalized" then cc.guard = true end
  if c.f == "http.header" then cc.var = "http_" .. c.n:gsub("-", "_") end
  if c.f == "http.query_arg" or c.f == "http.body_arg" then
    -- corvus-control stores the name normalised already; normalise again so that a
    -- hand-written rules.json compares names the same way
    cc.name = reqargs.name(c.n or "")
    cc.var = c.f .. ":" .. cc.name
  end
  local v = c.v or {}
  if c.f == "ip.src" then
    cc.ip = ip_matcher(v)
    cc.lists = list_files(c.l)
  elseif c.f == "http.user_agent_list" then
    cc.ua = ualist.new(v)
  elseif c.op == "in" or c.op == "not_in" then
    cc.set = {}
    for _, x in ipairs(v) do
      cc.set[cc.ci and lower(x) or x] = true
    end
  elseif c.op == "matches" or c.op == "not_matches" then
    -- Patterns are validated as RE2, which reads them as UTF-8. Patterns whose meaning
    -- depends on that (non-ASCII text, \p/\P classes, \x and octal escapes) run in checked
    -- UTF-8 mode ("u", never the unchecked "U"): a subject that is not valid UTF-8 is an
    -- evaluation error, handled fail-closed in test. Other patterns keep byte mode so
    -- invalid UTF-8 does not trip them.
    cc.re = v[1]
    local utf = cc.re ~= nil and (find(cc.re, "[\128-\255]") or find(cc.re, "\\[pPx0-7]"))
    cc.reopt = "jo" .. (utf and "u" or "") .. (cc.ci and "i" or "")
    -- ngx.re.find returns nil, nil, err for a pattern PCRE rejects (pcall catches the rest)
    local ok, r1, _, err = pcall(re_find, "", cc.re, cc.reopt)
    if not ok or err then
      ngx.log(ngx.ERR, "corvus rules: invalid regex ignored: ", tostring(ok and err or r1))
      cc.re = nil
    end
  else
    cc.v = cc.ci and lower(v[1] or "") or (v[1] or "")
  end
  return cc
end

-- Regex evaluation errors are logged at most once a minute per worker.
local regex_err_logged = 0
local function regex_error(c, err)
  local now = ngx.time()
  if now - regex_err_logged < 60 then return end
  regex_err_logged = now
  ngx.log(
    ngx.WARN,
    "corvus rules: regex could not be evaluated (",
    tostring(err),
    "), rule condition treated as ",
    c.on_error and "matching" or "not matching"
  )
end

-- under: whether path v is p or below it, segment by segment: "/api" covers "/api" and
-- "/api/x", not "/apix"; "/api/" covers "/api/" and "/api/x".
local function under(v, p)
  local n = #p
  if sub(v, 1, n) ~= p then return false end
  return #v == n or byte(p, n) == 47 or byte(v, n + 1) == 47
end
_M.under = under

local guarded -- forward
local test_value, test_cond -- forward

local function test(ctx, c, host)
  local f = c.f
  if c.guard then return guarded(ctx, c, host) end
  if (f == "http.body" or f == "http.body_arg") and H.body_incomplete(ctx, host) then
    -- The body was not inspected completely: as for a regex that cannot be evaluated,
    -- the outcome is unknown unless the inspected part already decides it. Fail closed:
    -- block and challenge rules treat the condition as holding, allow and log rules do
    -- not.
    if H.field(ctx, c, host) ~= nil then
      local r = test_cond(ctx, c, host)
      if f == "http.body" then
        -- a match for contains/matches, a match for not_contains/not_matches
        if r == (c.op == "contains" or c.op == "matches") then return r end
      elseif r and not c.every and c.op ~= "not_exists" then
        -- an argument value read already satisfies an any-value condition; the unread
        -- rest of the body can add values, not take this one away
        return true
      end
    end
    return c.on_error == true
  end
  return test_cond(ctx, c, host)
end

-- test_cond: the condition c against the request, without the incomplete-body handling.
test_cond = function(ctx, c, host)
  local op = c.op
  local v = H.field(ctx, c, host)
  if op == "exists" then return v ~= nil and v ~= "" end
  if op == "not_exists" then return v == nil or v == "" end
  if c.f == "ip.src" then
    local hit = v ~= nil and (ip_in(c.ip, v) or (c.lists ~= nil and in_lists(c.lists, v)))
    if op == "in" then return hit end
    return not hit
  end
  if c.f == "http.user_agent_list" then
    local hit = ualist.match(c.ua, v) -- absent User-Agent: never "in" a list
    if op == "in" then return hit end
    return not hit
  end
  if c.f == "ip.country" and v == nil then
    return false -- no country information: never match (avoid blocking everyone)
  end
  if v == nil then
    -- absent header/value: only negative operators match
    return op == "ne" or op == "not_contains" or op == "not_matches" or op == "not_in"
  end
  if type(v) == "table" then
    -- A repeated argument (a=1&a=2): applications read different occurrences (PHP the
    -- last, many frameworks the first, some all of them), so whichever value the
    -- application uses must not let a request skip a rule. Block, challenge and log rules
    -- hold when the condition holds for any value (for a negative operator: any value
    -- that does not match); allow rules only when it holds for every value.
    if (op == "matches" or op == "not_matches") and not c.re then return false end
    local any = not c.every
    for _, x in ipairs(v) do
      local r = test_value(c, op, x)
      if r == nil then return c.on_error == true end -- regex error: fail closed (see below)
      if r == any then return any end
    end
    return not any
  end
  local r = test_value(c, op, v)
  if r == nil then return c.on_error == true end
  return r
end

-- test_value: one string value against a string operator; nil when a regex could not be
-- evaluated.
test_value = function(c, op, v)
  if c.ci then v = lower(v) end
  if op == "in" then return c.set[v] == true end
  if op == "not_in" then return c.set[v] ~= true end
  if op == "eq" then return v == c.v end
  if op == "ne" then return v ~= c.v end
  if op == "contains" then return find(v, c.v, 1, true) ~= nil end
  if op == "not_contains" then return find(v, c.v, 1, true) == nil end
  if op == "starts_with" then return sub(v, 1, #c.v) == c.v end
  if op == "ends_with" then return #c.v <= #v and sub(v, -#c.v) == c.v end
  if op == "under" then return under(v, c.v) end
  if op == "matches" or op == "not_matches" then
    if not c.re then return false end
    local from, _, err = re_find(v, c.re, c.reopt)
    if err then
      -- The regex could not be evaluated (e.g. PCRE match limit): the outcome is
      -- unknown. Fail closed: the condition holds for block and challenge rules (either
      -- operator), and does not hold for allow and log rules, so an evaluation error
      -- never lets a request skip a check (the caller applies c.on_error).
      regex_error(c, err)
      return nil
    end
    if op == "matches" then return from ~= nil end
    return from == nil
  end
  return false
end

local function matches(ctx, rule, host)
  for _, g in ipairs(rule.groups) do
    local all = true
    for _, c in ipairs(g) do
      if not test(ctx, c, host) then
        all = false
        break
      end
    end
    if all then return true end
  end
  return false
end

-- guarded: a path condition of an exception (see the top of this file).
guarded = function(ctx, c, host)
  if not test_cond(ctx, c, host) then return false end
  -- the raw path, once per request; false when it cannot be used (absent, or hiding
  -- separators or dot segments)
  local raw = ctx["#raw_path"]
  if raw == nil then
    raw = ngx.var.request_uri
    if type(raw) == "string" then
      local q = find(raw, "?", 1, true)
      if q then raw = sub(raw, 1, q - 1) end
      if reqargs.raw_path_hides(raw) then
        raw = false
      elseif find(raw, "%", 1, true) then
        -- decoded once, as nginx decodes $uri ("%2F", "%5C" and "%2E" were refused above)
        raw = gsub(raw, "%%(%x%x)", function(h) return char(tonumber(h, 16)) end)
      end
    else
      raw = false
    end
    ctx["#raw_path"] = raw
  end
  if not raw then return false end
  if c.op == "eq" or c.op == "under" then
    local p = sub(raw, 1, #c.v)
    if c.ci then p = lower(p) end
    return p == c.v
  end
  return true
end

-- Hosts and path prefixes whose responses are not counted by bad behaviour and the
-- behaviour scenarios (bad_behaviour_exclude), as pushed: "<domain>" or "<domain>/<path
-- prefix>", the domain as the admin wrote it and matched against the request's host
-- ($host), "*.suffix" against its subdomains (see host_path_in). Compiled to domain
-- (lower case) → true (the whole domain) or a list of prefixes; nil when there are none.
local function host_paths(list)
  if type(list) ~= "table" then return nil end
  local ex
  for _, e in ipairs(list) do
    if type(e) == "string" and e ~= "" then
      local h, p = e, nil
      local i = find(e, "/", 1, true)
      if i then
        h, p = sub(e, 1, i - 1), sub(e, i)
      end
      h = lower(h)
      ex = ex or {}
      if not p or p == "/" then
        ex[h] = true
      elseif ex[h] ~= true then
        local l = ex[h] or {}
        l[#l + 1] = p
        ex[h] = l
      end
    end
  end
  return ex
end

-- host_path_in: whether the entries of ex (host_paths) cover a request for host h (lower
-- case, as $host) and path uri: an entry for h itself or a wildcard "*.suffix" that h is
-- a subdomain of, at any depth (as nginx matches server names). Only the domain the
-- request names counts, never the other domains of the proxy host that served it.
local function host_path_in(ex, h, uri)
  local e = ex[h]
  local i = 0
  while true do
    if e == true then return true end
    if e then
      for j = 1, #e do
        local p = e[j]
        if sub(uri, 1, #p) == p then return true end
      end
    end
    i = find(h, ".", i + 1, true)
    if not i then return false end
    e = ex["*" .. sub(h, i)]
  end
end

_M.host_paths = host_paths
_M.host_path_in = host_path_in
_M.ip_matcher = ip_matcher
_M.ip_in = ip_in
_M.key_exempt = key_exempt
_M.compile = compile_cond
_M.test = test
_M.matches = matches

return _M
