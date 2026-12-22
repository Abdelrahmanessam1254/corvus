-- Access log of proxy hosts, batched per worker (log_by_lua, see corvus/rules.lua _M.log).
--
-- nginx's syslog output sends one datagram per request; at high request rates the
-- datagram, the receiver's wake-up and its read cost more CPU than proxying the request.
-- Here each worker collects the records in memory and a timer sends them to corvus-control
-- in datagrams of up to CHUNK bytes (newline-separated records), so one datagram carries
-- about a hundred requests.
--
-- Record format (same as log_format corvus_log in nginx.conf; parsed by
-- control/internal/traffic/parse.go — keep the field order):
--   c1 TAB msec TAB host TAB method TAB status TAB body_bytes TAB request_time TAB ip TAB wr TAB
--   exploit TAB limit_req TAB rule TAB country TAB body TAB ban TAB uri TAB user_agent TAB
--   referrer_origin TAB utm_source TAB utm_medium TAB utm_campaign TAB request_id TAB exc TAB
--   bot TAB why
-- The fields up to "ban" come from one variable, $corvus_log_fields (a map in nginx.conf
-- that composes them in C: one variable read instead of fourteen); none of them can hold
-- client-chosen bytes. The fields after utm_campaign up to "bot" ($request_id, $corvus_exc,
-- $corvus_bot) are Corvus-generated too and are written as they are (each read directly:
-- a map composing them costs more than the three reads). The others are escaped here
-- like nginx's escape=json, so no value contains a raw tab or newline: also "why"
-- ($corvus_why, the check that decided a refused or challenged request,
-- corvus/rules.lua), which later versions may fill with a client-chosen argument name.
-- New fields are only ever appended at the end, in the order of the registry in
-- control/internal/traffic/parse.go (the "c1" tag stays: a control plane that does not
-- know a field ignores it).
--
-- Traffic sources are logged without secrets: referrer_origin is $corvus_ref (a map in
-- nginx.conf that keeps only scheme://host[:port] of the Referer, never its path or
-- query), and of the query string only the raw utm_source, utm_medium and utm_campaign
-- values (read only when the query mentions "utm_" in any case). corvus-control decodes, cleans and
-- bounds them (control/internal/traffic/source.go).
--
-- Lossy by design, like the syslog output: when corvus-control is not listening or cannot
-- keep up (the send would block), or no timer can be created to send them, records are
-- dropped; requests are never delayed. Dropped records are not silent: they are counted in
-- the shared dict corvus_stats (key "log_dropped", all workers together), which
-- corvus-control reads from the status port (/log-drops) for the console, its metrics and
-- an alert, and the first drop of each minute is logged at WARN (error_log level) with the
-- number dropped since the previous message. Detections in dropped records (exploit,
-- rule matches, sign-in failures) reach neither the automatic bans nor the alerts.

local find, gsub, sub, char, format = string.find, string.gsub, string.sub, string.char, string.format
local concat = table.concat

local _M = {}

local CHUNK = 16384 -- bytes per datagram (a full buffer is sent at once)
local INTERVAL = 0.5 -- seconds: flush of a partly filled buffer
local MAX_URI, MAX_UA = 1024, 512 -- corvus-control keeps less (traffic.go)
local MAX_REF, MAX_UTM = 256, 300 -- corvus-control keeps 200 and 100 (decoded; source.go)
local MAX_WHY = 160 -- as corvus/rules.lua sets it; corvus-control drops a longer value

local PATH -- unix datagram socket of corvus-control
local buf, nbuf, size = {}, 0, 0
local started = false
local warned_drop, warned_timer = 0, 0
local unreported = 0 -- records dropped by this worker since its last WARN message
local DROP_KEY = "log_dropped" -- corvus_stats: records dropped by all workers

-- nginx escape=json: " \ and control characters
local ESC = { ['"'] = '\\"', ["\\"] = "\\\\", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t", ["\b"] = "\\b", ["\f"] = "\\f" }
for i = 0, 31 do
  local c = char(i)
  if not ESC[c] then ESC[c] = format("\\u%04x", i) end
end
local NEED = '[%z\1-\31"\\]'

local function esc(s, max)
  if s == nil or s == "" then return "" end
  if #s > max then s = sub(s, 1, max) end
  if find(s, NEED) then s = gsub(s, NEED, ESC) end
  return s
end
_M.escape = esc -- unit tests

-- Counts the records of a batch that could not be sent (one per line) and logs the
-- first drop of a minute at WARN, so it shows with the default error_log level.
local function dropped(lines, why)
  local n = select(2, gsub(lines, "\n", ""))
  if n == 0 then return end
  local stats = ngx.shared and ngx.shared.corvus_stats
  if stats then stats:incr(DROP_KEY, n, 0) end
  unreported = unreported + n
  local now = ngx.now()
  if now - warned_drop >= 60 then
    warned_drop = now
    ngx.log(
      ngx.WARN,
      "corvus access log: ",
      unreported,
      " records dropped (",
      tostring(why),
      "); their security events are not counted by corvus-control"
    )
    unreported = 0
  end
end
_M._dropped = dropped -- unit tests

local function send(_premature, lines)
  local sock = ngx.socket.udp()
  local ok, err = sock:setpeername("unix:" .. PATH)
  if ok then
    ok, err = sock:send(lines)
  end
  sock:close()
  if not ok then dropped(lines, err) end
end

-- Hands the buffered records to a timer (cosockets are not available in the log phase).
-- When the timer cannot be created (too many pending), the batch is dropped and counted.
local function flush()
  if nbuf == 0 then return end
  local data = concat(buf, "", 1, nbuf)
  buf, nbuf, size = {}, 0, 0
  local ok, err = ngx.timer.at(0, send, data)
  if not ok then dropped(data, "no timer: " .. tostring(err)) end
end

-- Periodic flush; also runs (premature) when the worker exits, e.g. on a reload.
local function tick(premature)
  if premature then
    if nbuf > 0 then send(true, concat(buf, "", 1, nbuf)) end
    nbuf = 0
    return
  end
  flush()
end

function _M.init(path) PATH = path end

-- Status-port handler (/log-drops): records dropped since the shared memory was created,
-- {"dropped": <n>, "epoch": "<id>"}. The epoch is created with the shared memory: when it
-- changes, the gateway restarted and the count started again from zero.
function _M.drops()
  if not require("corvus.rules").status_key_ok() then return end
  local stats = ngx.shared.corvus_stats
  local n, epoch = 0, ""
  if stats then
    n = stats:get(DROP_KEY) or 0
    epoch = stats:get("epoch")
    if not epoch then
      stats:add("epoch", format("%.3f-%d", ngx.now(), ngx.worker.pid()))
      epoch = stats:get("epoch") or ""
    end
  end
  ngx.header["Content-Type"] = "application/json"
  ngx.say(format('{"dropped":%d,"epoch":"%s"}', n, epoch))
end

-- Appends the current request (log phase).
function _M.record()
  if not PATH then return end
  if not started then
    -- retried with the next request when the timer cannot be created (e.g. too many
    -- pending timers), so a quiet worker still flushes once it works
    local ok, err = ngx.timer.every(INTERVAL, tick)
    if ok then
      started = true
    else
      local now = ngx.now()
      if now - warned_timer > 60 then
        warned_timer = now
        ngx.log(ngx.ERR, "corvus access log: flush timer not started: ", err)
      end
    end
  end
  local var = ngx.var
  local src = "\t" .. esc(var.corvus_ref, MAX_REF)
  local args = var.args
  -- nginx matches $arg_ names case-insensitively (UTM_Source=x sets $arg_utm_source)
  if args and find(args, "[Uu][Tt][Mm]_") then
    src = src
      .. "\t"
      .. esc(var.arg_utm_source, MAX_UTM)
      .. "\t"
      .. esc(var.arg_utm_medium, MAX_UTM)
      .. "\t"
      .. esc(var.arg_utm_campaign, MAX_UTM)
  else
    src = src .. "\t\t\t"
  end
  local line = "c1\t"
    .. (var.corvus_log_fields or "")
    .. "\t"
    .. esc(var.uri, MAX_URI)
    .. "\t"
    .. esc(var.http_user_agent, MAX_UA)
    .. src
    .. "\t"
    .. (var.request_id or "")
    .. "\t"
    .. (var.corvus_exc or "")
    .. "\t"
    .. (var.corvus_bot or "")
    .. "\t"
    .. esc(var.corvus_why, MAX_WHY)
    .. "\n"
  nbuf = nbuf + 1
  buf[nbuf] = line
  size = size + #line
  if size >= CHUNK then flush() end
end

return _M
