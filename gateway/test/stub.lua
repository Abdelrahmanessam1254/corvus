-- Test helper (not a test itself): stand-ins for the OpenResty pieces the pure gateway
-- helpers use, so they can be unit-tested with plain LuaJIT.
--   resty.sha256 → pure-Lua SHA-256 (same new/update/final interface)
--   resty.random → deterministic bytes
--   ngx          → encode_base64, time (settable), log, var, ctx, worker.pid
local bit = require("bit")
local band, bor, bxor, bnot, rshift, lshift, ror = bit.band, bit.bor, bit.bxor, bit.bnot, bit.rshift, bit.lshift, bit.ror
local byte, char, rep = string.byte, string.char, string.rep

local K = {
  0x428a2f98,
  0x71374491,
  0xb5c0fbcf,
  0xe9b5dba5,
  0x3956c25b,
  0x59f111f1,
  0x923f82a4,
  0xab1c5ed5,
  0xd807aa98,
  0x12835b01,
  0x243185be,
  0x550c7dc3,
  0x72be5d74,
  0x80deb1fe,
  0x9bdc06a7,
  0xc19bf174,
  0xe49b69c1,
  0xefbe4786,
  0x0fc19dc6,
  0x240ca1cc,
  0x2de92c6f,
  0x4a7484aa,
  0x5cb0a9dc,
  0x76f988da,
  0x983e5152,
  0xa831c66d,
  0xb00327c8,
  0xbf597fc7,
  0xc6e00bf3,
  0xd5a79147,
  0x06ca6351,
  0x14292967,
  0x27b70a85,
  0x2e1b2138,
  0x4d2c6dfc,
  0x53380d13,
  0x650a7354,
  0x766a0abb,
  0x81c2c92e,
  0x92722c85,
  0xa2bfe8a1,
  0xa81a664b,
  0xc24b8b70,
  0xc76c51a3,
  0xd192e819,
  0xd6990624,
  0xf40e3585,
  0x106aa070,
  0x19a4c116,
  0x1e376c08,
  0x2748774c,
  0x34b0bcb5,
  0x391c0cb3,
  0x4ed8aa4a,
  0x5b9cca4f,
  0x682e6ff3,
  0x748f82ee,
  0x78a5636f,
  0x84c87814,
  0x8cc70208,
  0x90befffa,
  0xa4506ceb,
  0xbef9a3f7,
  0xc67178f2,
}

local function sha256(msg)
  local len = #msg
  local bits = len * 8
  msg = msg .. "\128" .. rep("\0", (55 - len) % 64)
  -- 64-bit big-endian length (messages here are far below 2^32 bits)
  msg = msg
    .. "\0\0\0\0"
    .. char(band(rshift(bits, 24), 255), band(rshift(bits, 16), 255), band(rshift(bits, 8), 255), band(bits, 255))
  local H = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
  local W = {}
  for blk = 1, #msg, 64 do
    for i = 0, 15 do
      local a, b, c, d = byte(msg, blk + i * 4, blk + i * 4 + 3)
      W[i] = bor(lshift(a, 24), lshift(b, 16), lshift(c, 8), d)
    end
    for i = 16, 63 do
      local x, y = W[i - 15], W[i - 2]
      local s0 = bxor(ror(x, 7), ror(x, 18), rshift(x, 3))
      local s1 = bxor(ror(y, 17), ror(y, 19), rshift(y, 10))
      W[i] = bit.tobit(W[i - 16] + s0 + W[i - 7] + s1)
    end
    local a, b, c, d, e, f, g, h = H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8]
    for i = 0, 63 do
      local S1 = bxor(ror(e, 6), ror(e, 11), ror(e, 25))
      local ch = bxor(band(e, f), band(bnot(e), g))
      local t1 = bit.tobit(h + S1 + ch + K[i + 1] + W[i])
      local S0 = bxor(ror(a, 2), ror(a, 13), ror(a, 22))
      local mj = bxor(band(a, b), band(a, c), band(b, c))
      local t2 = bit.tobit(S0 + mj)
      h, g, f, e, d, c, b, a = g, f, e, bit.tobit(d + t1), c, b, a, bit.tobit(t1 + t2)
    end
    H[1], H[2], H[3], H[4] = bit.tobit(H[1] + a), bit.tobit(H[2] + b), bit.tobit(H[3] + c), bit.tobit(H[4] + d)
    H[5], H[6], H[7], H[8] = bit.tobit(H[5] + e), bit.tobit(H[6] + f), bit.tobit(H[7] + g), bit.tobit(H[8] + h)
  end
  local out = {}
  for i = 1, 8 do
    local v = H[i]
    out[i] = char(band(rshift(v, 24), 255), band(rshift(v, 16), 255), band(rshift(v, 8), 255), band(v, 255))
  end
  return table.concat(out)
end

package.preload["resty.sha256"] = function()
  local M = {}
  M.__index = M
  function M.new() return setmetatable({ buf = {} }, M) end
  function M:update(s)
    self.buf[#self.buf + 1] = s
    return true
  end
  function M:final() return sha256(table.concat(self.buf)) end
  return M
end

package.preload["resty.random"] = function()
  local n = 0
  return {
    bytes = function(len)
      n = n + 1
      local t = {}
      for i = 1, len do
        t[i] = char((i * 37 + n * 11) % 256)
      end
      return table.concat(t)
    end,
  }
end

local B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local function encode_base64(s)
  local out = {}
  for i = 1, #s, 3 do
    local a, b, c = byte(s, i, i + 2)
    local n = lshift(a, 16) + lshift(b or 0, 8) + (c or 0)
    local q = { rshift(n, 18), band(rshift(n, 12), 63), band(rshift(n, 6), 63), band(n, 63) }
    out[#out + 1] = B64:sub(q[1] + 1, q[1] + 1)
      .. B64:sub(q[2] + 1, q[2] + 1)
      .. (b and B64:sub(q[3] + 1, q[3] + 1) or "=")
      .. (c and B64:sub(q[4] + 1, q[4] + 1) or "=")
  end
  return table.concat(out)
end

-- ngx.decode_base64: nil for input that is not padded base64
local function decode_base64(s)
  if #s % 4 ~= 0 or s:find("[^%w+/=]") or s:find("=[^=]") then return nil end
  local out = {}
  for i = 1, #s, 4 do
    local n, pad = 0, 0
    for j = i, i + 3 do
      local c = s:sub(j, j)
      if c == "=" then
        pad = pad + 1
        n = lshift(n, 6)
      else
        n = lshift(n, 6) + (B64:find(c, 1, true) - 1)
      end
    end
    local t = char(rshift(n, 16), band(rshift(n, 8), 255), band(n, 255))
    out[#out + 1] = t:sub(1, 3 - pad)
  end
  return table.concat(out)
end

-- ngx.crc32_short: CRC-32 (IEEE, as zlib) of a string
local CRC = {}
for i = 0, 255 do
  local c = i
  for _ = 1, 8 do
    if band(c, 1) == 1 then
      c = bxor(rshift(c, 1), 0xedb88320)
    else
      c = rshift(c, 1)
    end
  end
  CRC[i] = c
end
local function crc32(s)
  local c = bnot(0)
  for i = 1, #s do
    c = bxor(rshift(c, 8), CRC[band(bxor(c, byte(s, i)), 255)])
  end
  c = bnot(c)
  return c < 0 and c + 4294967296 or c
end

local now = 1700000000
ngx = {
  WARN = 5,
  ERR = 4,
  encode_base64 = encode_base64,
  decode_base64 = decode_base64,
  time = function() return now end,
  now = function() return now end,
  crc32_short = crc32,
  log = function() end,
  var = {},
  ctx = {},
  worker = { pid = function() return 1 end },
}

local M = { sha256 = sha256, crc32 = crc32 }
function M.set_time(t) now = t end

-- dict(opts): a stand-in for a lua_shared_dict with the parts of its interface the gateway
-- uses. Entries expire with their TTL against ngx.time() (set_time). opts.cap: the number
-- of entries it holds; a write of a new key beyond it pushes out the least recently used
-- entry and reports it (forcible, the third result), as the real dict does when its
-- memory is full, while safe_set / safe_add refuse with "no memory" instead.
-- d.writes counts the calls that change it; d.nomem makes every write fail.
function M.dict(opts)
  opts = opts or {}
  local d = { data = {}, exp = {}, used = {}, cap = opts.cap, writes = 0, tick = 0 }
  local function live(self, k)
    local e = self.exp[k]
    if e and e <= ngx.time() then
      self.data[k], self.exp[k], self.used[k] = nil, nil, nil
    end
    return self.data[k] ~= nil
  end
  local function touch(self, k)
    self.tick = self.tick + 1
    self.used[k] = self.tick
  end
  function d:count()
    local n = 0
    for k in pairs(self.data) do
      if live(self, k) then n = n + 1 end
    end
    return n
  end
  -- full(k): whether a new entry for k does not fit without pushing another out
  local function full(self, k) return self.cap ~= nil and not live(self, k) and self:count() >= self.cap end
  local function evict(self)
    local victim, at = nil, nil
    for x in pairs(self.data) do
      if at == nil or self.used[x] < at then
        victim, at = x, self.used[x]
      end
    end
    if victim then
      self.data[victim], self.exp[victim], self.used[victim] = nil, nil, nil
    end
  end
  local function store(self, k, v, ttl)
    local forcible = false
    if full(self, k) then
      evict(self)
      forcible = true
    end
    self.writes = self.writes + 1
    self.data[k] = v
    self.exp[k] = (ttl and ttl > 0) and (ngx.time() + ttl) or nil
    touch(self, k)
    return true, nil, forcible
  end
  function d:get(k)
    if not live(self, k) then return nil end
    touch(self, k)
    return self.data[k]
  end
  function d:ttl(k)
    if not live(self, k) then return nil, "not found" end
    local e = self.exp[k]
    return e and (e - ngx.time()) or 0
  end
  function d:set(k, v, ttl)
    if self.nomem then return false, "no memory", false end
    if v == nil then
      self:delete(k)
      return true, nil, false
    end
    return store(self, k, v, ttl)
  end
  function d:safe_set(k, v, ttl)
    if self.nomem or full(self, k) then return false, "no memory" end
    return store(self, k, v, ttl)
  end
  -- add finds an existing key like get does: it becomes the most recently used
  function d:add(k, v, ttl)
    if live(self, k) then
      touch(self, k)
      return false, "exists", false
    end
    return self:set(k, v, ttl)
  end
  function d:safe_add(k, v, ttl)
    if live(self, k) then
      touch(self, k)
      return false, "exists"
    end
    return self:safe_set(k, v, ttl)
  end
  function d:incr(k, by, init, init_ttl)
    if self.nomem then return nil, "no memory", false end
    if live(self, k) then
      self.writes = self.writes + 1
      self.data[k] = self.data[k] + by
      touch(self, k)
      return self.data[k], nil, false
    end
    if init == nil then return nil, "not found", false end
    local _, _, forcible = store(self, k, init + by, init_ttl)
    return init + by, nil, forcible
  end
  -- lists (rpush / lpop / llen) and expire
  function d:rpush(k, v)
    if self.nomem then return nil, "no memory" end
    local l = live(self, k) and self.data[k] or nil
    if l ~= nil and type(l) ~= "table" then return nil, "value not a list" end
    if not l then
      if full(self, k) then evict(self) end
      l = {}
      self.data[k], self.exp[k] = l, nil
    end
    self.writes = self.writes + 1
    l[#l + 1] = v
    touch(self, k)
    return #l
  end
  function d:lpop(k)
    local l = live(self, k) and self.data[k] or nil
    if type(l) ~= "table" then return nil end
    self.writes = self.writes + 1
    return table.remove(l, 1)
  end
  function d:llen(k)
    local l = live(self, k) and self.data[k] or nil
    return type(l) == "table" and #l or 0
  end
  function d:expire(k, ttl)
    if not live(self, k) then return nil, "not found" end
    self.exp[k] = (ttl and ttl > 0) and (ngx.time() + ttl) or nil
    return true
  end
  function d:delete(k)
    self.writes = self.writes + 1
    self.data[k], self.exp[k], self.used[k] = nil, nil, nil
  end
  function d:get_keys(max)
    local out = {}
    for k in pairs(self.data) do
      if live(self, k) then out[#out + 1] = k end
    end
    table.sort(out)
    if max and max > 0 then
      for i = #out, max + 1, -1 do
        out[i] = nil
      end
    end
    return out
  end
  function d:flush_all()
    self.data, self.exp, self.used = {}, {}, {}
  end
  return d
end

M.failed = 0

-- seconds(s): a time limit for a "stays linear" check. Under LuaCov (coverage.sh: JIT off
-- and a hook on every line) code runs about fifty times slower, still linearly.
function M.seconds(s) return package.loaded["luacov.runner"] and s * 100 or s end

-- Show control bytes so a tab, CR, NUL or trailing space is visible in a failure.
local function show(v)
  if type(v) ~= "string" then return tostring(v) end
  local out = {}
  for i = 1, #v do
    local b = v:byte(i)
    if b == 9 then
      out[#out + 1] = "\\t"
    elseif b == 13 then
      out[#out + 1] = "\\r"
    elseif b == 10 then
      out[#out + 1] = "\\n"
    elseif b == 34 then
      out[#out + 1] = '\\"'
    elseif b == 92 then
      out[#out + 1] = "\\\\"
    elseif b < 32 or b == 127 then
      out[#out + 1] = string.format("\\%03d", b)
    else
      out[#out + 1] = string.char(b)
    end
  end
  return '"' .. table.concat(out) .. '"'
end

function M.eq(got, want, what)
  if got ~= want then
    M.failed = M.failed + 1
    local info = debug.getinfo(2, "Sl")
    local where = info and (" (%s:%d)"):format(info.short_src, info.currentline) or ""
    io.stderr:write(("FAIL %s%s\n  got:  %s\n  want: %s\n"):format(what, where, show(got), show(want)))
  end
end
function M.done(name)
  if M.failed > 0 then
    io.stderr:write(M.failed .. " test(s) failed\n")
    os.exit(1)
  end
  print(name .. ": ok")
end
return M
