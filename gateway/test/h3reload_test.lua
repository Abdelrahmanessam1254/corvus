-- Unit tests for corvus/h3reload.lua. Run with plain LuaJIT from the repository root
-- (CI lua job):  luajit gateway/test/h3reload_test.lua
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq
local ffi = require("ffi")

ngx.NOTICE = 6
local logs = {}
ngx.log = function(level, ...)
  local t = {}
  for i = 1, select("#", ...) do
    t[i] = tostring((select(i, ...)))
  end
  logs[#logs + 1] = { level, table.concat(t) }
end
-- timers: kept, and run by the test; ngx.sleep moves the clock and runs `on_sleep`
local timers, on_sleep, timer_err, now = {}, nil, nil, 1000
ngx.now = function() return now end
ngx.timer = {
  at = function(delay, fn, ...)
    if timer_err and timer_err(delay) then return nil, timer_err(delay) end
    timers[#timers + 1] = { delay = delay, fn = fn, args = { ... } }
    return true
  end,
}
ngx.sleep = function(s)
  now = now + s
  if on_sleep then on_sleep() end
end
local function fire(premature)
  local t = table.remove(timers, 1)
  return t.fn(premature, unpack(t.args))
end

local h3 = require("corvus.h3reload")
local real_leave = h3._leave
local left = {}
h3._leave = function(port)
  left[#left + 1] = port
  return 1
end

-- requests being answered: HTTP/3 only, once per request, whatever the order
eq(h3.on, false, "off until start()")
ngx.var = { http3 = "", connection = "7" }
h3.enter()
eq(h3.active(), 0, "a TCP request is not counted")
ngx.var = { connection = "7" }
h3.enter()
eq(h3.active(), 0, "no $http3 variable: not counted")
ngx.var = { http3 = "h3", connection = "8" }
h3.enter()
h3.enter()
eq(h3.active(), 1, "an HTTP/3 request counted once (rewrite runs again after an internal redirect)")
ngx.var = { http3 = "h3", connection = "9" }
h3.enter()
eq(h3.active(), 2, "a second request")
ngx.var = { http3 = "h3", connection = "10" }
h3.done()
eq(h3.active(), 2, "a request that was not counted takes nothing off")
ngx.var = { http3 = "h3", connection = "8" }
h3.done()
h3.done()
eq(h3.active(), 1, "logged once")
ngx.var = { http3 = "h3", connection = "9" }
h3.done()
eq(h3.active(), 0, "all answered")
h3.done()
eq(h3.active(), 0, "never below zero")

-- start: a long timer that is set again when it fires; not in a helper process
ngx.worker.id = function() return nil end
h3.start(443, 3)
eq(h3.on, false, "a helper process (no worker id) does not start it")
eq(#timers, 0, "and sets no timer")
ngx.worker.id = function() return 0 end
h3.start(443, 3)
eq(h3.on, true, "on after start()")
eq(#timers, 1, "one timer per worker")
eq(timers[1].delay < 2 ^ 31 / 1000, true, "the delay fits a 32-bit millisecond clock")
fire(false)
eq(#timers, 1, "set again when it fires")
eq(#left, 0, "a timer that fires leaves nothing")

-- the worker starts shutting down with no HTTP/3 request: leaves at once
fire(true)
eq(#left, 1, "left the socket at once")
eq(left[1], 443, "the HTTPS port")
eq(#timers, 0, "no further timer")
eq(logs[#logs][1], ngx.NOTICE, "a notice line")
eq(logs[#logs][2]:find("no HTTP/3 request being answered", 1, true) ~= nil, true, "the line says why")

-- with a request being answered: waits for it, then leaves
left = {}
ngx.var = { http3 = "h3", connection = "20" }
h3.enter()
h3.start(443, 30)
fire(true)
eq(#left, 0, "not left while a request is being answered")
eq(#timers, 1, "a timer to wait with")
eq(timers[1].delay, 0, "started without delay (the only kind a worker shutting down may start)")
local sleeps = 0
on_sleep = function()
  sleeps = sleeps + 1
  if sleeps == 4 then h3.done() end
end
local t0 = now
fire(false)
eq(#left, 1, "left when the request was answered")
eq(now - t0 < 1, true, "without waiting the whole time")
eq(
  logs[#logs][2]:find("its HTTP/3 requests were answered, 0.8 s after", 1, true) ~= nil,
  true,
  "the line says so, and how long it took (the request and as long again)"
)
eq(logs[#logs][1], ngx.NOTICE, "as a notice")

-- the grace time: after a request was logged the worker stays as long as the request
-- took, 2 s (what start() was given) at least and 10 s at most; a request that comes in
-- the meantime is waited for as well
left, sleeps = {}, 0
ngx.var = { http3 = "h3", connection = "30" }
h3.enter()
h3.start(443, 30, 2)
fire(true)
local done_at, second_done_at
on_sleep = function()
  sleeps = sleeps + 1
  if sleeps == 10 then
    h3.done() -- 1 s in: stays 2 s
    done_at = now
  elseif sleeps == 20 then
    ngx.var = { http3 = "h3", connection = "31" }
    h3.enter() -- 1 s later, within the grace time
  elseif sleeps == 50 then
    h3.done() -- took 3 s: stays 3 s
    second_done_at = now
  end
  if done_at and not second_done_at and now - done_at > 2.5 then
    eq(#left, 0, "still there: a request came during the grace time")
  end
  if second_done_at and now - second_done_at < 2.8 then eq(#left, 0, "still there: the second request took 3 s") end
end
fire(false)
eq(#left, 1, "left in the end")
eq(now - second_done_at >= 3 and now - second_done_at < 3.2, true, "as long after the last request as it took, 3 s")
left, on_sleep = {}, nil
ngx.var = { http3 = "h3", connection = "33" }
h3.enter()
now = now + 100
h3.start(443, 30, 2)
fire(true)
h3.done()
t0 = now
fire(false)
eq(#left, 1, "left after a request that took 100 s")
eq(now - t0 >= 10 and now - t0 < 10.2, true, "10 s later, the longest grace time")

-- a request logged just before the worker starts shutting down: the grace time counts
-- from when it was logged, so the worker does not leave at once
left = {}
ngx.var = { http3 = "h3", connection = "32" }
h3.enter()
h3.done()
now = now + 0.5
h3.start(443, 30, 2)
fire(true)
eq(#left, 0, "a request logged half a second ago: not left yet")
t0 = now
fire(false)
eq(#left, 1, "left")
eq(now - t0 >= 1.5 and now - t0 < 1.7, true, "when the 2 s since that request are over")
now = now + 10
h3.start(443, 30, 2)
fire(true)
eq(#left, 2, "the last request long ago: left at once")
eq(#timers, 0, "without a timer")

-- a request that outlasts the wait: leaves after max_drain
left = {}
ngx.var = { http3 = "h3", connection = "21" }
h3.enter()
h3.start(443, 3, 2)
fire(true)
t0 = now
fire(false)
eq(#left, 1, "left after the wait")
eq(now - t0 >= 3 and now - t0 < 3.2, true, "after 3 s")
eq(logs[#logs][2]:find("1 HTTP/3 request(s) still being answered after 3.", 1, true) ~= nil, true, "the line counts them")
eq(logs[#logs][2]:find("CORVUS_HTTP3_RELOAD_DRAIN", 1, true) ~= nil, true, "and names the setting")
eq(logs[#logs][1], ngx.WARN, "as a warning: responses were given up")

-- no timer to wait with: leaves at once
left = {}
h3.start(443, 3)
timer_err = function(delay) return delay == 0 and "process exiting" or nil end
fire(true)
eq(#left, 1, "no timer: left at once")
timer_err = function() return "too many pending timers" end
h3.start(443, 3)
eq(logs[#logs][1], ngx.ERR, "a timer that cannot be started at all is an error line")
timer_err = nil
h3.done()
eq(h3.active(), 0, "nothing counted any more")
now = now + 10

-- the table is bounded: requests that were never logged (a server block without the log
-- handler) are dropped once they are an hour old and the table is full; while it is full
-- of newer ones, further requests are not counted
for i = 1, 4096 do
  ngx.var = { http3 = "h3", connection = "L" .. i }
  h3.enter()
end
eq(h3.active(), 4096, "4096 requests counted")
ngx.var = { http3 = "h3", connection = "L5000" }
h3.enter()
eq(h3.active(), 4096, "the table is full: one more is not counted")
h3.done()
eq(h3.active(), 4096, "and takes nothing off when it is logged")
now = now + 3601
ngx.var = { http3 = "h3", connection = "N1" }
h3.enter()
eq(h3.active(), 1, "an hour later the leftovers are dropped when the next request comes")
h3.done()
eq(h3.active(), 0, "and the count is right again")
now = now + 10

-- what leaving reports
left = {}
h3._leave = function() return 0, "no QUIC socket found" end
h3.start(443, 3)
fire(true)
eq(logs[#logs][1], ngx.WARN, "nothing left: a warning")
eq(logs[#logs][2]:find("no QUIC socket found", 1, true) ~= nil, true, "with the reason")
h3._leave = function() error("boom") end
h3.start(443, 3)
fire(true)
eq(logs[#logs][1], ngx.ERR, "a failure is an error line, not a broken worker")

-- the real thing (Linux): an unconnected UDP socket bound to a port, registered in an
-- epoll instance, is taken out; a connected one and one on another port stay
if jit.os == "Linux" then
  ffi.cdef([[
    int socket(int domain, int type, int protocol);
    int bind(int fd, const void *addr, unsigned int len);
    int connect(int fd, const void *addr, unsigned int len);
    int setsockopt(int fd, int level, int optname, const void *optval, unsigned int optlen);
    int epoll_create1(int flags);
    int close(int fd);
    struct h3t_ev { uint32_t events; uint64_t data; } __attribute__((packed));
  ]])
  local C = ffi.C
  local function addr(port)
    local sa = ffi.new("unsigned char[16]")
    ffi.cast("unsigned short *", sa)[0] = 2
    sa[2], sa[3] = math.floor(port / 256), port % 256
    sa[4], sa[5], sa[6], sa[7] = 127, 0, 0, 1
    return sa
  end
  local function udp(port)
    local fd = C.socket(2, 2, 0)
    assert(fd >= 0, "socket")
    -- SO_REUSEPORT: two sockets on one port, as nginx's per-worker sockets are
    assert(C.setsockopt(fd, 1, 15, ffi.new("int[1]", 1), 4) == 0, "SO_REUSEPORT")
    if port then assert(C.bind(fd, addr(port), 16) == 0, "bind") end
    return fd
  end
  -- a free port: bound by the kernel, read back
  local probe = udp()
  assert(C.bind(probe, addr(0), 16) == 0)
  local sa, len = ffi.new("unsigned char[16]"), ffi.new("unsigned int[1]", 16)
  assert(C.getsockname(probe, sa, len) == 0)
  local port = sa[2] * 256 + sa[3]
  C.close(probe)

  local quic = udp(port)
  local other = udp(0)
  local connected = udp(port)
  assert(C.connect(connected, addr(9), 16) == 0)
  local ep, ep2 = C.epoll_create1(0), C.epoll_create1(0)
  local ev = ffi.new("struct h3t_ev", { events = 1 })
  for _, fd in ipairs({ quic, other, connected }) do
    assert(C.epoll_ctl(ep, 1, fd, ev) == 0, "EPOLL_CTL_ADD")
  end
  local n, err = real_leave(port)
  eq(n, 1, "one registration removed" .. (err and (": " .. err) or ""))
  eq(C.epoll_ctl(ep, 2, quic, ev), -1, "the QUIC socket is no longer in the epoll instance")
  eq(C.epoll_ctl(ep, 2, other, ev), 0, "a UDP socket on another port stayed")
  eq(C.epoll_ctl(ep, 2, connected, ev), 0, "a connected UDP socket on the port stayed")
  n = real_leave(port)
  eq(n, 0, "nothing to remove the second time")
  n, err = real_leave(1)
  eq(n, 0, "no socket on that port")
  eq(err, "no QUIC socket found", "and the reason")
  for _, fd in ipairs({ quic, other, connected, ep, ep2 }) do
    C.close(fd)
  end
end

T.done("h3reload_test")
