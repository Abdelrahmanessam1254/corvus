-- Corvus — HTTP/3 across a configuration reload (#1122).
--
-- nginx opens one UDP socket per worker for a QUIC listen (reuseport) and a reload keeps
-- those sockets: worker N of the new configuration reads the very socket worker N of the
-- old one reads, and without quic_bpf (CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON: not in a
-- hardened container) a worker that is shutting down goes on reading it for as long as it
-- lives (nginx issue 1937). Each datagram goes to whichever of the two reads first. An old
-- worker answers a new connection with a Retry the new worker cannot verify, or with a
-- second Retry, so new HTTP/3 connections fail while an old worker is there: for the
-- 65 s QUIC idle timeout of a connection it lost packets of, or as long as a WebSocket or
-- a download holds it (worker_shutdown_timeout, 10 minutes).
--
-- So a worker that starts shutting down takes its QUIC sockets out of its event loop
-- (epoll_ctl(EPOLL_CTL_DEL) on its own epoll instance), as soon as it can afford to:
--   - at once when it is answering no HTTP/3 request and the grace time of the last one
--     is over: the worker that is only kept by WebSockets or downloads over TCP, or by
--     nothing, which is the common case;
--   - else when the HTTP/3 requests it was answering are done, and a grace time after
--     each of them. A request counts from its rewrite phase to its log phase, and the log
--     phase comes when nginx has handed the last of the response to the QUIC stream: up to
--     64 KB (the stream buffer) are then still to be sent as the client's flow control
--     allows, and to be acknowledged. How long that takes depends on how fast the client
--     takes the response, so the grace time is as long as the request took, `grace`
--     seconds at least and GRACE_MAX at most;
--   - after `max_drain` seconds whatever is being answered, so that one endless HTTP/3
--     response cannot keep the socket for the whole worker_shutdown_timeout.
-- While it waits, things are as without this module: both workers read, new connections
-- can fail, and a transfer under way goes on (slower: the new worker reads part of its
-- packets, which the client sends again). Nothing is closed: the socket belongs to the new
-- workers too, and the old worker still sends on it. Once it has left, nothing arrives
-- from its clients any more, acknowledgements included, so what is left of a response
-- that outlasted max_drain is lost after at most a few hundred KB (the client sees the
-- transfer stall and end at the QUIC idle timeout).
--
--   start(port, max_drain, grace)  init_worker_by_lua, only rendered when a host has
--                                  HTTP/3 and CORVUS_HTTP3_RELOAD_DRAIN is not off
--   enter() / done()               rewrite and log phase (corvus/rules.lua): the HTTP/3
--                                  requests this worker is answering
--
-- This reaches under nginx (its epoll instance, found by trying the worker's descriptors),
-- which nginx does not promise to keep working. It relies on: the epoll event method
-- (Linux), a QUIC listening socket being an unconnected UDP socket bound to the HTTPS
-- port, and a worker that is shutting down never touching that listening event again.
-- deploy/dev/itest.sh checks the outcome (new HTTP/3 connections answered while old
-- workers are held, and across reloads; downloads under way during a reload completed).
-- Remove this when nginx hands such packets to the right worker itself.
local _M = {}

local SOL_SOCKET, SO_TYPE, SOCK_DGRAM = 1, 3, 2
local AF_INET, AF_INET6 = 2, 10
local EPOLL_CTL_DEL = 2
local ENOENT = 2
local MAX_FD = 1023
local POLL = 0.1
-- re-armed when it fires: under 2^31 ms, the furthest an nginx timer can be set where
-- its millisecond clock has 32 bits
local REARM = 10 * 86400

local ffi_ok, ffi = pcall(require, "ffi")
if ffi_ok then
  ffi_ok = pcall(
    ffi.cdef,
    [[
    int epoll_ctl(int epfd, int op, int fd, void *event);
    int getsockopt(int fd, int level, int optname, void *optval, unsigned int *optlen);
    int getsockname(int fd, void *addr, unsigned int *len);
    int getpeername(int fd, void *addr, unsigned int *len);
  ]]
  )
end

-- HTTP/3 requests being answered by this worker: $connection (in HTTP/3 every request
-- stream has its own connection number; an internal redirect keeps it, ngx.ctx would not)
-- to the time the request came. stay_until: when the grace time of the requests logged
-- so far is over. min_grace: the shortest grace time (start()).
local inflight, active, stay_until, min_grace = {}, 0, 0, 0
-- the longest grace time, in seconds
local GRACE_MAX = 10
_M.on = false -- true once start() ran: rules.lua asks before it reads $http3

-- A request leaves the table in its log phase (the log_by_lua of its server block). One
-- that never gets there, in a server block that has the rewrite handler but not the log
-- handler (none today), would stay for good, and would make every worker wait max_drain.
-- So the table is bounded and mends itself: at MAX_TRACKED entries, those older than
-- STALE are dropped (a response that takes over an hour is taken for such a leftover
-- then), and while it is still full, further requests are not counted.
local MAX_TRACKED = 4096
local STALE = 3600

function _M.active() return active end

local function sweep(now)
  for id, since in pairs(inflight) do
    if now - since > STALE then
      inflight[id] = nil
      active = active - 1
    end
  end
end

function _M.enter()
  local v = ngx.var
  local h3 = v.http3
  if h3 == nil or h3 == "" then return end
  local id = v.connection
  if id == nil or inflight[id] then return end
  local now = ngx.now()
  if active >= MAX_TRACKED then
    sweep(now)
    if active >= MAX_TRACKED then return end
  end
  inflight[id] = now
  active = active + 1
end

function _M.done()
  if active == 0 then return end
  local id = ngx.var.connection
  local since = id ~= nil and inflight[id]
  if not since then return end
  inflight[id] = nil
  active = active - 1
  local now = ngx.now()
  local grace = now - since
  if grace < min_grace then
    grace = min_grace
  elseif grace > GRACE_MAX then
    grace = GRACE_MAX
  end
  if now + grace > stay_until then stay_until = now + grace end
end

-- quic_fds: the unconnected UDP sockets of this process bound to `port` (the worker
-- inherits the socket of every worker; only its own is in its event loop)
local function quic_fds(port)
  local C = ffi.C
  local fds = {}
  local ty, len, sa = ffi.new("int[1]"), ffi.new("unsigned int[1]"), ffi.new("unsigned char[128]")
  for fd = 3, MAX_FD do
    len[0] = ffi.sizeof("int")
    if C.getsockopt(fd, SOL_SOCKET, SO_TYPE, ty, len) == 0 and ty[0] == SOCK_DGRAM then
      len[0] = 128
      if C.getsockname(fd, sa, len) == 0 then
        local family = ffi.cast("unsigned short *", sa)[0]
        -- sin_port and sin6_port: bytes 2 and 3, network order
        if (family == AF_INET or family == AF_INET6) and sa[2] * 256 + sa[3] == port then
          len[0] = 128
          if C.getpeername(fd, sa, len) ~= 0 then fds[#fds + 1] = fd end
        end
      end
    end
  end
  return fds
end

-- leave: takes the QUIC sockets out of every epoll instance of this process (nginx has
-- one). Returns how many registrations were removed.
local function leave(port)
  if not ffi_ok then return 0, "no FFI" end
  local C = ffi.C
  local fds = quic_fds(port)
  if #fds == 0 then return 0, "no QUIC socket found" end
  local ev = ffi.new("unsigned char[16]")
  -- epoll instances: where EPOLL_CTL_DEL of a socket works or says "not registered"
  -- (any other descriptor answers EINVAL, a closed one EBADF)
  local eps, n = {}, 0
  for ep = 3, MAX_FD do
    if ep ~= fds[1] then
      if C.epoll_ctl(ep, EPOLL_CTL_DEL, fds[1], ev) == 0 then
        n = n + 1
        eps[#eps + 1] = ep
      elseif ffi.errno() == ENOENT then
        eps[#eps + 1] = ep
      end
    end
  end
  for i = 2, #fds do
    for _, ep in ipairs(eps) do
      if C.epoll_ctl(ep, EPOLL_CTL_DEL, fds[i], ev) == 0 then n = n + 1 end
    end
  end
  return n
end
_M._leave = leave -- replaced by the unit test

-- lost: requests were given up (a warning; the gateway logs warnings and above)
local function leave_and_log(port, why, lost)
  local ok, n, err = pcall(_M._leave, port)
  if not ok then
    ngx.log(ngx.ERR, "corvus: http3 reload: leaving the QUIC socket failed: ", n)
  elseif n == 0 then
    -- new HTTP/3 connections can fail while this worker lives (#1122)
    ngx.log(
      ngx.WARN,
      "corvus: http3 reload: worker shutting down still reads the QUIC socket: ",
      err or "not in an epoll instance"
    )
  else
    ngx.log(lost and ngx.WARN or ngx.NOTICE, "corvus: http3 reload: worker shutting down left the QUIC socket (", why, ")")
  end
end

-- quiet: no HTTP/3 request being answered, and the grace time of the last ones is over
local function quiet(now) return active == 0 and now >= stay_until end

local function drain(_, port, max_drain)
  local began = ngx.now()
  local now = began
  while not quiet(now) and now - began < max_drain do
    ngx.sleep(POLL)
    now = ngx.now()
  end
  local waited = string.format("%.1f", now - began)
  if quiet(now) then
    return leave_and_log(port, "its HTTP/3 requests were answered, " .. waited .. " s after it began to shut down")
  end
  leave_and_log(
    port,
    active
      .. " HTTP/3 request(s) still being answered after "
      .. waited
      .. " s (CORVUS_HTTP3_RELOAD_DRAIN): what is left of them is lost",
    true
  )
end

local arm

-- on_exit: the timer is cut short ("premature") when the worker starts shutting down
local function on_exit(premature, port, max_drain)
  if not premature then return arm(port, max_drain) end
  if quiet(ngx.now()) then return leave_and_log(port, "no HTTP/3 request being answered") end
  -- ngx.sleep needs a timer of its own; one with no delay can still be started now
  local ok, err = ngx.timer.at(0, drain, port, max_drain)
  if not ok then leave_and_log(port, "no timer to wait with: " .. tostring(err)) end
end

arm = function(port, max_drain)
  local ok, err = ngx.timer.at(REARM, on_exit, port, max_drain)
  if not ok then
    ngx.log(ngx.ERR, "corvus: http3 reload: timer not started, workers shutting down will keep reading the QUIC socket: ", err)
  end
end

-- start: per worker (init_worker_by_lua). port is the HTTPS port nginx listens on,
-- max_drain the longest wait in seconds for HTTP/3 requests being answered, grace the
-- shortest time the worker stays after one of them was logged (seconds, default 0).
function _M.start(port, max_drain, grace)
  -- not in nginx's helper processes (cache manager, privileged agent), which read no socket
  if ngx.worker.id() == nil then return end
  _M.on = true
  min_grace = grace or 0
  arm(port, max_drain)
end

return _M
