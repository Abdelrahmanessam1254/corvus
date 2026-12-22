-- Unit tests for corvus/stream.lua (IP bans on TCP/UDP streams). Run with plain LuaJIT
-- from the repository root (CI lua job):
--   luajit gateway/test/stream_test.lua
-- testdata/stream-bans.bin is written by the Go tests (control/internal/autoban,
-- TestStreamBansGoldenFile) from the bans 192.0.2.7, 2001:db8::5, 2001:db8:1:2::/64 and
-- 2001:db8:9:9::/64: both sides must agree on the file.
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq

local GOLDEN = "gateway/test/testdata/stream-bans.bin"

local function read(p)
  local f = assert(io.open(p, "rb"))
  local d = f:read("*a")
  f:close()
  return d
end
local function write(p, d)
  local f = assert(io.open(p, "wb"))
  f:write(d)
  f:close()
end
local function tohex(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end
local function v4(s)
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  return string.char(tonumber(a), tonumber(b), tonumber(c), tonumber(d))
end
local function v6(hex32)
  return (hex32:gsub("..", function(x) return string.char(tonumber(x, 16)) end))
end
local function u32(n)
  return string.char(n % 256, math.floor(n / 256) % 256, math.floor(n / 65536) % 256, math.floor(n / 16777216) % 256)
end

-- shared dict stand-in (TTL in ngx.time seconds)
local function newdict()
  local data, exp = {}, {}
  local d = {}
  function d.get(_, k)
    if exp[k] and exp[k] <= ngx.time() then
      data[k], exp[k] = nil, nil
    end
    return data[k]
  end
  function d.set(_, k, v, ttl)
    data[k], exp[k] = v, (ttl and ttl > 0) and (ngx.time() + ttl) or nil
    return true
  end
  function d.add(self, k, v, ttl)
    if self:get(k) ~= nil then return false, "exists" end
    return self:set(k, v, ttl)
  end
  function d.incr(self, k, n, init)
    local v = self:get(k)
    if v == nil then
      if init == nil then return nil, "not found" end
      v = init
    end
    data[k] = v + n
    return data[k]
  end
  function d.get_keys(self)
    local t = {}
    for k in pairs(data) do
      if self:get(k) ~= nil then t[#t + 1] = k end
    end
    table.sort(t)
    return t
  end
  return d
end

local logs, exits, timers = {}, {}, {}
ngx.ERROR = -1
ngx.WARN = 5
ngx.ERR = 4
ngx.now = function() return ngx.time() end
ngx.log = function(level, ...) logs[#logs + 1] = { level = level, msg = table.concat({ ... }) } end
ngx.exit = function(code) exits[#exits + 1] = code end
ngx.timer = {
  every = function(iv, f)
    timers[#timers + 1] = { iv = iv, f = f }
    return true
  end,
}
ngx.shared = { corvus_stream = newdict() }
local hello_addr
package.loaded["ngx.ssl"] = { raw_client_addr = function() return hello_addr, "inet" end }

local stream = require("corvus.stream")
local dict = ngx.shared.corvus_stream

-- a directory with the golden file under its SHA-256 name and the current link
local dir = os.tmpname()
os.remove(dir)
os.execute("mkdir -p " .. dir)
local status = dir .. "/status.json"
local golden = read(GOLDEN)
local GSHA = tohex(T.sha256(golden))
eq(GSHA, "56724e584e9f8f197725ac08a7036cc5314fa94383747899a277c866f7807b09", "golden file unchanged")
local function put(data)
  local name = tohex(T.sha256(data)) .. ".bin"
  write(dir .. "/" .. name, data)
  return name
end
local function link(name) os.execute("ln -sfn " .. name .. " " .. dir .. "/current") end
-- a range file of IPv4 addresses (sorted) under its SHA-256 name
local function v4file(addrs)
  local payload = {}
  for _, a in ipairs(addrs) do
    local b1, b2, b3, b4 = v4(a):byte(1, 4)
    local x = ((b1 * 256 + b2) * 256 + b3) * 256 + b4
    payload[#payload + 1] = u32(x) .. u32(x)
  end
  local p = table.concat(payload)
  return put("CVIPSET\0" .. u32(1) .. u32(0) .. u32(#addrs) .. u32(0) .. u32(0) .. u32(0) .. T.sha256(p) .. p)
end

-- check(addr) → whether the connection was refused (ngx.exit(ngx.ERROR) called once)
local function refused(id, bin, hello)
  local before = #exits
  if hello then
    hello_addr = bin
    stream.check_hello(id)
  else
    ngx.var = { binary_remote_addr = bin }
    stream.check(id)
  end
  local n = #exits - before
  if n > 1 then error("ngx.exit called " .. n .. " times") end
  if n == 1 then eq(exits[#exits], ngx.ERROR, "exit code") end
  return n == 1
end

-- no current link: fail-open, logged, ok = 0
eq(stream.init(dir, status), false, "init without a list")
eq(#logs > 0 and logs[#logs].level, ngx.ERR, "missing list logged at ERR")
eq(refused(7, v4("192.0.2.7")), false, "no list: allowed")
stream.start()
eq(#timers, 1, "one timer per worker")
eq(timers[1].iv, 1, "every second")
local tick = timers[1].f
tick()
local st = read(status)
eq(st:match('"ok":(%d)'), "0", "status ok=0 without a list")
eq(st:match('"snapshot":"([^"]*)"'), "", "no snapshot")

-- the golden list: loaded by the master with its checksum
local gname = put(golden)
eq(gname, GSHA .. ".bin", "golden name")
link(gname)
logs = {}
eq(stream.init(dir, status), true, "init with the golden list")
eq(#logs, 0, "no error")
local cases = {
  { "IPv4 banned", v4("192.0.2.7"), true },
  { "IPv4 neighbour", v4("192.0.2.8"), false },
  { "IPv4 other", v4("198.51.100.1"), false },
  { "IPv6 /128 banned", v6("20010db8000000000000000000000005"), true },
  { "IPv6 /128 is exact (next address)", v6("20010db8000000000000000000000006"), false },
  { "IPv6 in a banned /64 (first)", v6("20010db8000100020000000000000000"), true },
  { "IPv6 in a banned /64 (other)", v6("20010db800010002123456789abcdef0"), true },
  { "IPv6 in a banned /64 (last)", v6("20010db80001000200000000ffffffff"):sub(1, 8) .. string.rep("\255", 8), true },
  { "IPv6 neighbouring /64", v6("20010db8000100030000000000000000"), false },
  { "IPv6 /64 below", v6("20010db80001000100000000ffffffff"), false },
  { "IPv4-mapped banned address", v6("00000000000000000000ffffc0000207"), true },
  { "IPv4-mapped other address", v6("00000000000000000000ffffc0000208"), false },
}
for _, c in ipairs(cases) do
  eq(refused(7, c[2]), c[3], "check: " .. c[1])
  eq(refused(9, c[2], true), c[3], "check_hello: " .. c[1])
end
eq(dict:get("r:7"), 6, "refusals counted per stream (check)")
eq(dict:get("r:9"), 6, "refusals counted per stream (check_hello)")

-- a fresh dict: one refusal is one count
ngx.shared.corvus_stream = newdict()
dict = ngx.shared.corvus_stream
eq(refused(7, v4("192.0.2.7")), true, "banned IPv4 refused")
eq(dict:get("r:7"), 1, "r:7 = 1")
eq(refused(7, v4("192.0.2.9")), false, "unbanned IPv4 allowed")
eq(dict:get("r:7"), 1, "allowed connections are not counted")

-- Lua errors let the connection through and are counted
eq(refused(7, 12345), false, "error: allowed")
eq(dict:get("err"), 1, "error counted")
package.loaded["ngx.ssl"] = {
  raw_client_addr = function() error("no ssl") end,
}
eq(refused(9, v4("192.0.2.7"), true), false, "hello error: allowed")
eq(dict:get("err"), 2, "hello error counted")
package.loaded["ngx.ssl"] = { raw_client_addr = function() return hello_addr, "inet" end }

-- the worker timer: state and status file
T.set_time(1700000100)
tick()
local s = read(status)
eq(
  s,
  string.format('{"written":1700000100,"epoch":"","snapshot":"%s","ok":1,"ranges":4,"rejects":{"7":1},"errors":2}\n', gname),
  "status file"
)
eq(dict:get("w:1"), gname .. "|1|4", "worker state")
-- another worker on an old list makes the whole state not ok
dict:set("w:2", "old.bin|1|4", 5)
T.set_time(1700000106) -- the writer lock (5 s) has expired; worker 2's state too
dict:set("w:2", "old.bin|1|4", 5)
tick()
eq(read(status):match('"ok":(%d)'), "0", "a worker on another list: not ok")
T.set_time(1700000112) -- worker 2's state expired
tick()
eq(read(status):match('"ok":(%d)'), "1", "expired worker state ignored")
-- the writer lock: within 5 s nobody writes again
os.remove(status)
T.set_time(1700000113)
tick()
eq(io.open(status) == nil, true, "status written at most every 5 s")
T.set_time(1700000117)
tick()
eq(io.open(status) ~= nil, true, "status written again after 5 s")

-- the epoch is set once (master, first configuration load)
dict:add("epoch", "e1")
stream.init(dir, status)
eq(dict:get("epoch"), "e1", "epoch kept across reloads")

-- swap: the link changes, the next check uses the new list (no checksum by workers)
local other = v4file({ "192.0.2.9", "203.0.113.5" })
local replaced = stream._state().list
link(other)
tick()
eq(replaced.base, nil, "the replaced list is unmapped at once")
eq(require("corvus.iplist").has(replaced, v4("192.0.2.7")), false, "an unmapped list is empty")
eq(refused(7, v4("192.0.2.7")), false, "after the swap: old ban gone")
eq(refused(7, v4("203.0.113.5")), true, "after the swap: new ban")
eq(dict:get("w:1"), other .. "|1|2", "worker state after the swap")

-- a damaged target keeps the previous list, ok = 0, logged once
local bad = string.rep("ab", 32) .. ".bin"
write(dir .. "/" .. bad, "CVIPSET\0" .. u32(1) .. u32(0) .. u32(5) .. string.rep("\0", 52))
link(bad)
logs = {}
tick()
eq(refused(7, v4("203.0.113.5")), true, "damaged file: previous list kept")
eq(dict:get("w:1"), other .. "|0|2", "damaged file: not ok")
eq(#logs, 1, "damaged file logged")
tick()
eq(#logs, 1, "damaged file logged once")
-- missing link: previous list kept, not ok
os.remove(dir .. "/current")
logs = {}
tick()
eq(refused(7, v4("203.0.113.5")), true, "missing link: previous list kept")
eq(stream._state().ok, false, "missing link: not ok")
link(other)
tick()
eq(stream._state().ok, true, "link back: ok")
-- unexpected link targets are refused
link("../etc/passwd")
tick()
eq(stream._state().ok, false, "unexpected link target: not ok")
link(other)
tick()

-- the WARN line: one per worker and minute at most (first the refusals above)
T.set_time(1700000900)
tick()
T.set_time(1700001000)
logs = {}
local function warns()
  local n, last = 0, nil
  for _, l in ipairs(logs) do
    if l.level == ngx.WARN then
      n, last = n + 1, l.msg
    end
  end
  return n, last
end
refused(7, v4("203.0.113.5"))
refused(7, v4("192.0.2.9"))
refused(8, v6("20010db8000000000000000000000005")) -- not banned in "other"
tick()
local n, msg = warns()
eq(n, 1, "one WARN line")
eq(
  msg,
  "corvus: stream 7: refused 2 connections from banned addresses (last: 192.0.2.9)",
  "WARN line names the stream, the count and the last address"
)
refused(7, v4("203.0.113.5"))
T.set_time(1700001030)
tick()
eq(warns(), 1, "no second line within a minute")
T.set_time(1700001061)
tick()
n, msg = warns()
eq(n, 2, "next line after a minute")
eq(msg, "corvus: stream 7: refused 1 connections from banned addresses (last: 203.0.113.5)", "second WARN line")
T.set_time(1700001200)
tick()
eq(warns(), 2, "nothing refused: no line")
-- several streams in one line, IPv6 address in full
local v6list = put(golden)
link(v6list)
tick()
refused(3, v6("20010db8000100020000000000000001"), true)
refused(7, v4("192.0.2.7"))
T.set_time(1700001300)
tick()
n, msg = warns()
eq(n, 3, "third line")
eq(
  msg,
  "corvus: stream 3: refused 1 connections from banned addresses (last: 2001:db8:1:2:0:0:0:1); "
    .. "stream 7: refused 1 connections from banned addresses (last: 192.0.2.7)",
  "streams in one line"
)

-- IPv4-mapped IPv6 address is logged in IPv4 form
refused(7, v6("00000000000000000000ffffc0000207"))
T.set_time(1700001400)
tick()
n, msg = warns()
eq(n, 4, "fourth line")
eq(msg, "corvus: stream 7: refused 1 connections from banned addresses (last: 192.0.2.7)", "IPv4-mapped logged as IPv4")

-- a timer stopped by the worker exit does nothing; init never throws
tick(true)
logs = {}
eq(stream.init(nil, status), false, "init with a bad directory does not throw")
eq(#logs, 1, "and logs")
stream.init(dir, status)

-- start without init (no stream block loaded): no timer
local fresh = dofile("gateway/lua/corvus/stream.lua")
local before = #timers
fresh.start()
eq(#timers, before, "no timer without init")
ngx.timer.every = function() return nil, "too many timers" end
logs = {}
stream.start()
eq(#logs, 1, "timer failure logged")

-- status file that cannot be written: logged
local saved = stream._state().status
stream._state().status = dir .. "/missing-dir/status.json"
T.set_time(1700002000)
logs = {}
tick()
eq(#logs, 1, "status write failure logged")
stream._state().status = saved

os.execute("rm -rf " .. dir)
T.done("stream")
