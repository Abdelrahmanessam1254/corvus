-- Corvus — IP bans on TCP/UDP streams (ADR-008 M1).
--
-- corvus-control writes the ban list (manual, automatic and bad-behaviour bans: the list
-- it pushes to the http shared memory) as a range file, <dir>/<sha256>.bin, and points
-- the symlink <dir>/current at it (control/internal/autoban/snapshot.go). The file has
-- the format of IP list files (corvus/iplist.lua): IPv4 /32s, IPv6 /128s and /64s.
--
--   init(dir, status)  init_by_lua (master, also `openresty -t`): maps the current file
--                      after checking its SHA-256. Never throws: without a usable file
--                      streams accept every client (fail-open) and the state says so.
--   start()            init_worker_by_lua: a timer per worker, every second
--                      - reads the link (one readlink call) and maps a new file when it
--                        changed (header, size and order checked; not the SHA-256, which
--                        costs ~20 ms for 250,000 IPv6 bans; the master checks it at the
--                        next reload). A missing or damaged file keeps the previous list.
--                      - publishes the worker's state, and one worker writes the status
--                        file for corvus-control every 5 seconds (traffic/streambans.go)
--                      - logs the refused connections, one WARN line a minute at most
--   check(id)          preread_by_lua (plain TCP, UDP): closes the connection of a
--                      banned client before any byte is read or forwarded. UDP: the
--                      refused session ends, so the next datagram of the client starts
--                      a new one and is checked (and counted) again
--
-- A ban does not end connections or UDP sessions that were open before it: nginx has
-- no hook to close a proxied session from Lua, and the checks run once per connection
-- (preread, ClientHello). A UDP session lasts while the client sends at least every
-- proxy_timeout (60 s); a TCP connection until either side closes it or 1 h idle.
--   check_hello(id)    ssl_client_hello_by_lua (TLS terminated by the gateway): aborts
--                      the handshake (fatal alert) before any certificate is sent
--
-- The client address is $binary_remote_addr (on PROXY protocol listeners the header's
-- address for trusted sources), IPv4-mapped IPv6 addresses as IPv4. A failed check lets
-- the connection through and is counted ("err"). Counters live in the corvus_stream dict:
-- r:<stream id> refused connections (UDP: refused datagrams), err, epoch (shared memory created), w:<pid> worker
-- state "<file>|<ok>|<ranges>" (5 s TTL), wlock (status writer).

local ffi = require("ffi")
local iplist = require("corvus.iplist")
local ipkey = require("corvus.ipkey")

local C = ffi.C
local byte, concat, format = string.byte, table.concat, string.format

pcall(ffi.cdef, "long readlink(const char *path, char *buf, size_t bufsiz);")

local _M = {}

local LINK = "current"
local STATUS_EVERY = 5 -- seconds between status file writes (one worker)
local WARN_EVERY = 60 -- seconds between WARN lines of a worker
local STATE_TTL = 5 -- seconds a worker's state is kept without an update

-- worker state (the master's is inherited by every worker it forks)
local st = {
  dir = nil,
  status = nil,
  list = nil, -- mapped ban list (nil: none, every client is allowed)
  name = nil, -- file name of list
  ok = false, -- list is the one the link names
  bad = nil, -- a file name that could not be opened (not retried until the link changes)
}
local refused = {} -- stream id → { n = count, last = binary address } since the last WARN line
local last_warn = 0

local function dict() return ngx.shared.corvus_stream end

local buf = ffi.new("char[?]", 256)

-- target of dir/current: a file name "<sha256>.bin"; nil, err otherwise
local function link_target()
  local n = tonumber(C.readlink(st.dir .. "/" .. LINK, buf, 255))
  if n < 0 then return nil, "no current ban list (" .. st.dir .. "/" .. LINK .. ")" end
  local name = ffi.string(buf, n)
  if not name:match("^%x+%.bin$") or #name ~= 68 then return nil, "unexpected ban list link " .. name end
  return name
end

local function load(name, verify)
  local l, err = iplist.open(st.dir .. "/" .. name, verify and name:sub(1, 64) or nil)
  if not l then return nil, err end
  local old = st.list
  st.list, st.name, st.ok, st.bad = l, name, true, nil
  -- unmapped at once: the stream VM allocates little, so a garbage collection (the
  -- mapping's finalizer) can be far away, and every list change maps a new file (the
  -- old one, deleted by corvus-control after a minute, would keep its disk space and
  -- page cache). Nothing else holds the list and a check does not yield.
  iplist.close(old)
  return l
end

-- init(dir, status): master (configuration load). Never throws.
function _M.init(dir, status)
  st.dir, st.status, st.list, st.name, st.ok, st.bad = dir, status, nil, nil, false, nil
  local ok, err = pcall(function()
    local d = dict()
    if d then d:add("epoch", format("%d-%d", math.floor(ngx.now() * 1000), math.random(1, 1e9))) end
    local name, lerr = link_target()
    if not name then return lerr end
    local _, oerr = load(name, true)
    if oerr then
      st.bad = name
      return "ban list " .. name .. " not used: " .. oerr
    end
  end)
  if not ok or err then ngx.log(ngx.ERR, "corvus: streams refuse no banned client: ", tostring(err)) end
  return st.ok
end

-- refresh: maps the file the link names when it changed
function _M.refresh()
  local name, err = link_target()
  if not name then
    if st.ok then ngx.log(ngx.ERR, "corvus: stream bans: ", err, "; the previous list stays in use") end
    st.ok = false
    return
  end
  if name == st.name then
    st.ok = true
    return
  end
  if name == st.bad then return end
  local _, oerr = load(name, false)
  if oerr then
    st.bad, st.ok = name, false
    ngx.log(ngx.ERR, "corvus: stream bans: ", name, " not used: ", oerr, "; the previous list stays in use")
  end
end

local function ranges() return st.list and (st.list.n4 + st.list.n6) or 0 end

-- text form of a binary address (for the log)
local function addr_text(bin)
  bin = ipkey.unmap_bin(bin)
  if #bin == 4 then return format("%d.%d.%d.%d", byte(bin, 1, 4)) end
  local g = {}
  for i = 1, 15, 2 do
    local a, b = byte(bin, i, i + 1)
    g[#g + 1] = format("%x", a * 256 + b)
  end
  return concat(g, ":")
end

-- the status file for corvus-control (written by one worker every STATUS_EVERY seconds)
function _M.write_status()
  local d = dict()
  local keys = d:get_keys(0)
  local rejects, ok, name = {}, st.ok, st.name
  for _, k in ipairs(keys) do
    local id = k:match("^r:(%d+)$")
    if id then
      rejects[#rejects + 1] = format('"%s":%d', id, tonumber(d:get(k)) or 0)
    elseif k:sub(1, 2) == "w:" then
      local wname, wok = (d:get(k) or ""):match("^([^|]*)|(%d)|")
      if wok ~= "1" or wname ~= (name or "") then ok = false end
    end
  end
  table.sort(rejects)
  local body = format(
    '{"written":%d,"epoch":"%s","snapshot":"%s","ok":%d,"ranges":%d,"rejects":{%s},"errors":%d}\n',
    ngx.time(),
    tostring(d:get("epoch") or ""),
    name or "",
    ok and 1 or 0,
    ranges(),
    concat(rejects, ","),
    tonumber(d:get("err")) or 0
  )
  local tmp = st.status .. ".tmp" .. ngx.worker.pid()
  local f, err = io.open(tmp, "w")
  if not f then return nil, err end
  f:write(body)
  f:close()
  local ren, rerr = os.rename(tmp, st.status)
  if not ren then
    os.remove(tmp)
    return nil, rerr
  end
  return body
end

-- one WARN line with the connections refused since the last one
function _M.flush_warn(now)
  if now - last_warn < WARN_EVERY or next(refused) == nil then return end
  local ids = {}
  for id in pairs(refused) do
    ids[#ids + 1] = id
  end
  table.sort(ids)
  local parts = {}
  for _, id in ipairs(ids) do
    local r = refused[id]
    parts[#parts + 1] = format("stream %d: refused %d connections from banned addresses (last: %s)", id, r.n, addr_text(r.last))
  end
  ngx.log(ngx.WARN, "corvus: ", concat(parts, "; "))
  refused, last_warn = {}, now
end

local function tick(premature)
  if premature then return end
  local ok, err = pcall(_M.refresh)
  if not ok then ngx.log(ngx.ERR, "corvus: stream bans: ", err) end
  local d = dict()
  d:set("w:" .. ngx.worker.pid(), format("%s|%d|%d", st.name or "", st.ok and 1 or 0, ranges()), STATE_TTL)
  if d:add("wlock", true, STATUS_EVERY) then
    local wok, res, werr = pcall(_M.write_status)
    if not wok or not res then ngx.log(ngx.ERR, "corvus: stream ban status not written: ", tostring(werr or res)) end
  end
  _M.flush_warn(ngx.now())
end
_M._tick = tick

-- start: per worker (init_worker_by_lua)
function _M.start()
  if not st.dir then return end
  local ok, err = ngx.timer.every(1, tick)
  if not ok then ngx.log(ngx.ERR, "corvus: stream ban timer not started: ", err) end
end

local function banned(bin)
  local l = st.list
  if not l then return false end
  return iplist.has(l, ipkey.unmap_bin(bin))
end

local function refuse(id, bin)
  dict():incr("r:" .. id, 1, 0)
  local r = refused[id]
  if r then
    r.n, r.last = r.n + 1, bin
  else
    refused[id] = { n = 1, last = bin }
  end
  return ngx.exit(ngx.ERROR)
end

-- check(id): preread phase (plain TCP, UDP)
function _M.check(id)
  local bin = ngx.var.binary_remote_addr
  local ok, hit = pcall(banned, bin)
  if not ok then
    dict():incr("err", 1, 0)
    return
  end
  if hit then return refuse(id, bin) end
end

local function hello_addr() return (require("ngx.ssl").raw_client_addr()) end

-- check_hello(id): TLS ClientHello (streams that terminate TLS)
function _M.check_hello(id)
  local ok, bin = pcall(hello_addr)
  local hit
  if ok then
    ok, hit = pcall(banned, bin)
  end
  if not ok then
    dict():incr("err", 1, 0)
    return
  end
  if hit then return refuse(id, bin) end
end

-- state for tests
function _M._state() return st end

return _M
