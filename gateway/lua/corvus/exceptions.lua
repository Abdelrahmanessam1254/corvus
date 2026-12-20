-- Security exceptions (ADR-010) and the per-request skip set they share with the "skip"
-- rule action (corvus/rules.lua).
--
-- An exception lets requests that match its scope skip named checks. Exceptions are not
-- ordered: every exception of the host that matches applies, and their skips are unioned
-- with those of the skip rules the request matched. What can be skipped (rules.json, ids of
-- control/internal/detections; cat:<category> arrives expanded):
--   challenge        challenge rules (any position) and the under-attack challenge
--   under_attack     the under-attack challenge only
--   bot              fake-bot handling (corvus/goodbot.lua, exceptions only)
--   exploits, exploits:<category>   attack-pattern blocking
--   body, body:<signature>, body:too_large, body:encoded   header and body inspection
--   ratelimit        limit_req / limit_conn of the host and its paths ($corvus_rlx)
--   waitroom         the access queue (corvus/waitroom.lua)
--   autoban          bad-behaviour counting here and automatic bans in corvus-control
--   scenario, scenario:<name>   behaviour scenarios (corvus/scenario.lua; $corvus_scnx)
-- Never: bans, block rules, the results of a body that could not be inspected
-- completely (NEVER_SKIP), the per-client budgets, the login page and Basic auth.
--
-- Exceptions are evaluated once per request, lazily (at the first check that asks), or at
-- the start of the rewrite phase when the host has exceptions for the later phases (rate
-- limit, access queue, automatic bans: rules.json "exf"). An expired exception ("exp")
-- does not apply, also while corvus-control is stopped. A condition whose regular
-- expression cannot be evaluated does not hold (the exception does not apply).
--
-- What a request used is logged in $corvus_exc: "<flags>:<entries>". flags is a sorted
-- subset of a (autoban), b (body skipped), c (challenge skipped), r (rate limit), w
-- (access queue); later phases read the flags (r, w, a). entries are
-- "<source>><skip>" joined by ";" (source: an exception id, or r<rule id> for a skip
-- rule), at most MAX_ENTRIES bytes, then "+<n>" for the n entries left out.

local cond = require("corvus.cond")

local match, find, concat = string.match, string.find, table.concat
local tonumber, type, ipairs, pairs, tostring = tonumber, type, ipairs, pairs, tostring

local _M = {}

local MAX_ENTRIES = 128

-- Body results that are never skipped, whatever a configuration names: a body the
-- gateway could not inspect completely is refused on hosts in block mode (corvus-control
-- refuses them too, control/internal/detections Evasion; this is defence in depth).
local NEVER_SKIP = {
  ["unreadable"] = true,
  ["items-overflow"] = true,
  ["unsupported-charset"] = true,
  ["unparsed-json"] = true,
  ["regex-error"] = true,
  ["multipart-anomaly"] = true,
}
_M.NEVER_SKIP = NEVER_SKIP

local WHOLE = { challenge = true, under_attack = true, bot = true, ratelimit = true, waitroom = true, autoban = true }

-- compile_skip: the checks a skip list leaves out: { challenge = bool, …, exploits = true |
-- {category = true}, body = true | {signature = true}, ids = { <id>, … } }. Unknown names
-- are ignored (newer configurations read by an older gateway skip less, never more), and
-- so are the NEVER_SKIP results. rule: a skip rule's list (only challenge, exploits and
-- body, as before exceptions existed).
function _M.compile_skip(list, rule)
  local out = { ids = {} }
  if type(list) ~= "table" then return out end
  for _, f in ipairs(list) do
    if type(f) == "string" then
      local kind, arg = match(f, "^([a-z_]+):(.+)$")
      kind = kind or f
      local ok = true
      if kind == "body" and arg and NEVER_SKIP[arg] then
        ok = false
      elseif WHOLE[kind] and not arg and (not rule or kind == "challenge") then
        out[kind] = true
      elseif kind == "exploits" or kind == "body" or (kind == "scenario" and not rule) then
        if not arg then
          out[kind] = true
        elseif out[kind] ~= true then
          out[kind] = out[kind] or {}
          out[kind][arg] = true
        end
      else
        ok = false
      end
      if ok then out.ids[#out.ids + 1] = f end
    end
  end
  return out
end

-- merge adds a compiled skip list to the request's (ctx.__skip), remembering for every id
-- the first source that named it (ctx.__skip_src: id → source).
function _M.merge(ctx, s, src)
  local cur = ctx.__skip
  if not cur then
    cur = {}
    ctx.__skip = cur
    ctx.__skip_src = {}
  end
  for k in pairs(WHOLE) do
    if s[k] then cur[k] = true end
  end
  for _, kind in ipairs({ "exploits", "body", "scenario" }) do
    local v = s[kind]
    if v == true then
      cur[kind] = true
    elseif v and cur[kind] ~= true then
      cur[kind] = cur[kind] or {}
      for k in pairs(v) do
        cur[kind][k] = true
      end
    end
  end
  local srcs = ctx.__skip_src
  for _, id in ipairs(s.ids) do
    if srcs[id] == nil then srcs[id] = src end
  end
end

-- has: whether the request's skip set leaves out check kind (for name). "under_attack"
-- is also left out by "challenge".
function _M.has(ctx, kind, name)
  local s = ctx.__skip
  if not s then return false end
  if kind == "under_attack" and s.challenge then return true end
  local v = s[kind]
  if v == true then return true end
  return v ~= nil and name ~= nil and v[name] == true
end

-- scenarios: the behaviour scenarios the request's skip set leaves out, as $corvus_scnx
-- (",<name>,<name>," sorted; ",*," for all of them), or nil for none.
function _M.scenarios(ctx)
  local s = ctx.__skip
  local v = s and s.scenario
  if not v then return nil end
  if v == true then return ",*," end
  local names = {}
  for k in pairs(v) do
    names[#names + 1] = k
  end
  table.sort(names)
  return "," .. concat(names, ",") .. ","
end

local FLAG_ORDER = { "a", "b", "c", "r", "w" }

-- render: $corvus_exc of the request (see the top of this file).
local function render(u)
  local f = {}
  for _, c in ipairs(FLAG_ORDER) do
    if u.flags[c] then f[#f + 1] = c end
  end
  local out, n, size = {}, #u.entries, 0
  for i = 1, n do
    local e = u.entries[i]
    if size + #e + (i > 1 and 1 or 0) > MAX_ENTRIES then
      out[#out + 1] = "+" .. (n - i + 1)
      break
    end
    out[#out + 1] = e
    size = size + #e + (i > 1 and 1 or 0)
  end
  local s = concat(out, ";")
  s = string.gsub(s, ";%+", "+")
  return concat(f) .. ":" .. s
end
_M._render = render

-- used records that a stage used a skip: ids are the skip ids that could have caused it,
-- most specific first (the entry names the first one a source named); flag (optional) is
-- set. $corvus_exc is written at once, so every way the request ends logs it.
function _M.used(ctx, ids, flag)
  local srcs = ctx.__skip_src
  if not srcs then return end
  local u = ctx.__used
  if not u then
    u = { flags = {}, entries = {}, seen = {} }
    ctx.__used = u
  end
  for _, id in ipairs(ids) do
    local src = srcs[id]
    if src then
      local e = tostring(src) .. ">" .. id
      if not u.seen[e] then
        u.seen[e] = true
        u.entries[#u.entries + 1] = e
      end
      break
    end
  end
  if flag then u.flags[flag] = true end
  ngx.var.corvus_exc = render(u)
end

-- flag: whether $corvus_exc (a value or nil) has flag c.
function _M.flag(exc, c)
  if not exc or exc == "" then return false end
  local f = match(exc, "^([a-z]*):")
  return f ~= nil and find(f, c, 1, true) ~= nil
end

-- compile: the exceptions of rules.json ({ {id, m = groups, skip = ids, exp}, … }), in
-- order (hosts refer to them by index).
function _M.compile(list)
  local out = {}
  if type(list) ~= "table" then return out end
  for i, e in ipairs(list) do
    if type(e) == "table" then
      local groups = {}
      for gi, g in ipairs(type(e.m) == "table" and e.m or {}) do
        local cs = {}
        for ci, c in ipairs(g) do
          cs[ci] = cond.compile(c, true)
          cs[ci].on_error = false -- a condition that cannot be evaluated does not hold
          cs[ci].every = false
        end
        groups[gi] = cs
      end
      out[i] = {
        src = tostring(e.id or i),
        groups = groups,
        skip = _M.compile_skip(e.skip),
        exp = tonumber(e.exp),
      }
    end
  end
  return out
end

-- pending marks the host's exceptions (compiled, see compile) for evaluation at the first
-- check that asks (skipped).
function _M.pending(ctx, list, host)
  if list and #list > 0 then
    ctx.__exc, ctx.__exc_host = list, host
  end
end

-- eval evaluates the request's pending exceptions once: the skips of every one that
-- applies (not expired, and a group of conditions holds) are merged into ctx.__skip.
function _M.eval(ctx)
  local list, host = ctx.__exc, ctx.__exc_host
  if not list then return end
  ctx.__exc = nil
  local now = ngx.time()
  for i = 1, #list do
    local e = list[i]
    if (not e.exp or e.exp > now) and #e.groups > 0 and cond.matches(ctx, e, host) then _M.merge(ctx, e.skip, e.src) end
  end
end

-- skipped: has() after evaluating the pending exceptions.
function _M.skipped(ctx, kind, name)
  if ctx.__exc then _M.eval(ctx) end
  return _M.has(ctx, kind, name)
end

return _M
