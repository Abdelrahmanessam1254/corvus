-- Unit tests for corvus/accesslog.lua. Run with plain LuaJIT from the repository root
-- (CI lua job):  luajit gateway/test/accesslog_test.lua
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq

local sent, timers, every, every_fails, logged = {}, 0, 0, 0, 0
local log_levels = {}
_G.ngx = {
  now = function() return 1762243516.123 end,
  var = {},
  timer = {
    at = function(_, _fn, data)
      timers = timers + 1
      sent[#sent + 1] = data
      return true
    end,
    every = function()
      every = every + 1
      if every_fails > 0 then
        every_fails = every_fails - 1
        return nil, "too many pending timers"
      end
      return true
    end,
  },
  log = function(level)
    logged = logged + 1
    log_levels[#log_levels + 1] = level
  end,
  NOTICE = 6,
  WARN = 5,
  ERR = 4,
}
-- minimal ngx.shared dict (incr with init, get, add)
local function dict()
  local data = {}
  return {
    data = data,
    get = function(_, k) return data[k] end,
    add = function(_, k, v)
      if data[k] ~= nil then return false, "exists" end
      data[k] = v
      return true
    end,
    incr = function(_, k, n, init)
      if data[k] == nil then data[k] = init end
      data[k] = data[k] + n
      return data[k]
    end,
  }
end
local stats = dict()
ngx.shared = { corvus_stats = stats }
local al = require("corvus.accesslog")

-- nginx escape=json
eq(al.escape('a"b\\c', 100), 'a\\"b\\\\c', "quote and backslash")
eq(al.escape("x\ty\nz\r\0\1\127", 100), "x\\ty\\nz\\r\\u0000\\u0001\127", "control characters")
eq(al.escape("ünï", 100), "ünï", "UTF-8 unchanged")
eq(al.escape(nil, 10), "", "absent value")
eq(al.escape("", 10), "", "empty value")
eq(al.escape("abcdef", 3), "abc", "truncated")

-- not initialised: nothing recorded
al.record()
eq(every, 0, "no timer before init")

al.init("/data/run/corvus-access.sock")
-- $corvus_log_fields is composed by nginx (map in nginx.conf)
ngx.var = {
  corvus_log_fields = "1762243516.123\tshop.example.com\tGET\t403\t1234\t0.012\t203.0.113.9\tqueue\tsqli\t"
    .. "REJECTED_DRY_RUN\t7:block\tKR\tsig:log\t1",
  uri = '/a"b\\c\td',
  http_user_agent = "Mozilla/5.0 \1 ünïcode",
  -- the request id, the exceptions that applied and the verified-bot verdict (the
  -- registry of control/internal/traffic/parse.go), read one by one
  request_id = "0123456789abcdef0123456789abcdef",
  corvus_exc = "ac:12>autoban;r3>challenge",
  corvus_bot = "f:googlebot",
  -- the check that decided ($corvus_why, corvus/rules.lua): escaped here, never in the
  -- unescaped maps
  corvus_why = "exploits:sqli",
}
-- The same lines are parsed by control/internal/traffic/parse_test.go (TestParseLuaRecord).
local want = "c1\t1762243516.123\tshop.example.com\tGET\t403\t1234\t0.012\t203.0.113.9\tqueue\t"
  .. 'sqli\tREJECTED_DRY_RUN\t7:block\tKR\tsig:log\t1\t/a\\"b\\\\c\\td\tMozilla/5.0 \\u0001 ünïcode\t\t\t\t'
  .. "\t0123456789abcdef0123456789abcdef\tac:12>autoban;r3>challenge\tf:googlebot\texploits:sqli\n"
al.record()
eq(every, 1, "periodic flush timer started once")
eq(timers, 0, "small batch kept in memory")

-- a full buffer is handed to a timer as one datagram
ngx.var = { corvus_log_fields = "1762243516.123\th\tGET\t200\t0\t0\t1.1.1.1\t-\t\t\t\t\t\t", uri = "/" }
local n = 1
while timers == 0 and n < 1000 do
  al.record()
  n = n + 1
end
eq(timers, 1, "flushed when the buffer is full")
eq(sent[1]:sub(1, #want), want, "record format")
local lines = 0
for _ in sent[1]:gmatch("\n") do
  lines = lines + 1
end
eq(lines, n, "every record in the datagram")
eq(
  sent[1]:match("\n(c1[^\n]*)\n$"),
  "c1\t1762243516.123\th\tGET\t200\t0\t0\t1.1.1.1\t-\t\t\t\t\t\t\t/\t\t\t\t\t\t\t\t\t",
  "absent User-Agent (and no $request_id, $corvus_exc, $corvus_bot or $corvus_why: four empty fields)"
)
al.record()
eq(every, 1, "timer not started again")

-- traffic sources: the referrer origin from nginx ($corvus_ref) and only the three UTM
-- values, read only when the query mentions "utm_"; never the rest of the query
local function last_record()
  sent, timers = {}, 0
  while timers == 0 do
    al.record()
  end
  return (sent[1]:match("\n(c1[^\n]*)\t\t\t\t\n$"))
end
local base = "c1\t1\th\tGET\t200\t0\t0\t1.1.1.1\t-\t\t\t\t\t\t\t/p\tUA\t"
ngx.var = {
  corvus_log_fields = "1\th\tGET\t200\t0\t0\t1.1.1.1\t-\t\t\t\t\t\t",
  uri = "/p",
  http_user_agent = "UA",
  corvus_ref = "https://www.google.com",
  args = "utm_source=ig&token=abc&utm_campaign=fall%22x",
  arg_utm_source = "ig",
  arg_utm_campaign = 'fall"x\t',
}
eq(last_record(), base .. 'https://www.google.com\tig\t\tfall\\"x\\t', "referrer origin and UTM values")
ngx.var.args = "q=1"
eq(last_record(), base .. "https://www.google.com\t\t\t", "UTM values not read without utm_ in the query")
-- nginx matches argument names case-insensitively: $arg_utm_source is set for UTM_Source
ngx.var.args, ngx.var.arg_utm_campaign = "UTM_Source=ig", nil
eq(last_record(), base .. "https://www.google.com\tig\t\t", "UTM values read when the query names them in upper case")
ngx.var.args = "Utm_Source=ig"
eq(last_record(), base .. "https://www.google.com\tig\t\t", "UTM values read when the query names them in mixed case")
ngx.var.args, ngx.var.arg_utm_source = "utm_source=x", string.rep("s", 400)
eq(#last_record():match("\t(s+)\t\t"), 300, "UTM value bounded")

-- $corvus_why: escaped like the client values (later versions may put a client-chosen
-- argument name in it) and cut to MAX_WHY bytes, so a record keeps its fields
local function why_of(v)
  ngx.var = { corvus_log_fields = "1\th\tGET\t403\t0\t0\t1.1.1.1\t-\t\t\t\t\t\t", uri = "/", corvus_why = v }
  sent, timers = {}, 0
  while timers == 0 do
    al.record()
  end
  return (sent[1]:match("\t([^\t\n]*)\n$"))
end
eq(why_of("body:php-object@header"), "body:php-object@header", "why: logged as is")
eq(why_of('x@a\tb"\n'), 'x@a\\tb\\"\\n', "why: tab, quote and newline escaped")
eq(why_of("x@\1"), "x@\\u0001", "why: control characters escaped")
eq(#why_of(string.rep("w", 400)), 160, "why: cut to 160 bytes")
eq(why_of(nil), "", "why: empty when not set")

-- the flush timer cannot be created (fresh worker): logged, and retried with the next
-- request instead of never flushing
package.loaded["corvus.accesslog"] = nil
local al2 = require("corvus.accesslog")
al2.init("/data/run/corvus-access.sock")
every, every_fails, logged = 0, 1, 0
al2.record()
eq(every, 1, "timer creation attempted")
eq(logged, 1, "failure logged")
al2.record()
eq(every, 2, "timer creation retried with the next request")
al2.record()
eq(every, 2, "timer not started again once it works")

-- the datagrams: sent to corvus-control's unix socket by the periodic flush and when the
-- worker exits; when corvus-control is not listening the records are dropped, which is
-- noted at most once a minute
package.loaded["corvus.accesslog"] = nil
local tick, deliveries, peer, sock_err = nil, {}, nil, nil
ngx.timer.every = function(_, fn)
  tick = fn
  return true
end
ngx.timer.at = function(_, fn, data)
  fn(false, data)
  return true
end
ngx.socket = {
  udp = function()
    return {
      setpeername = function(_, p)
        peer = p
        if sock_err == "peer" then return nil, "no such file" end
        return true
      end,
      send = function(_, d)
        if sock_err == "send" then return nil, "would block" end
        deliveries[#deliveries + 1] = d
        return true
      end,
      close = function() end,
    }
  end,
}
local al3 = require("corvus.accesslog")
al3.init("/data/run/corvus-access.sock")
ngx.var = { corvus_log_fields = "1\th\tGET\t200\t0\t0\t1.1.1.1\t-\t\t\t\t\t\t", uri = "/p" }
al3.record()
al3.record()
tick(false)
eq(#deliveries, 1, "periodic flush sends the buffered records as one datagram")
eq(peer, "unix:/data/run/corvus-access.sock", "sent to corvus-control's socket")
eq(select(2, deliveries[1]:gsub("\n", "")), 2, "both records in the datagram")
tick(false)
eq(#deliveries, 1, "nothing buffered: nothing sent")
al3.record()
tick(true)
eq(#deliveries, 2, "worker exit: the rest is sent at once")
tick(true)
eq(#deliveries, 2, "worker exit with an empty buffer: nothing sent")
logged, sock_err = 0, "send"
al3.record()
tick(false)
eq(logged, 1, "dropped records are noted")
eq(log_levels[#log_levels], ngx.WARN, "at WARN, the level error_log shows")
eq(stats.data.log_dropped, 1, "dropped record counted for corvus-control")
sock_err = "peer"
al3.record()
al3.record()
tick(false)
eq(logged, 1, "at most once a minute")
eq(stats.data.log_dropped, 3, "every dropped record counted, also when not logged")
eq(#deliveries, 2, "nothing delivered while corvus-control is not listening")
sock_err = nil

-- no timer can be created for a full or flushed batch (too many pending timers): the
-- batch is dropped, which is counted instead of ignored
ngx.timer.at = function() return nil, "too many pending timers" end
stats.data.log_dropped = nil
al3.record()
al3.record()
tick(false)
eq(stats.data.log_dropped, 2, "records of a batch without a timer counted")
eq(#deliveries, 2, "nothing delivered without a timer")
ngx.timer.at = function(_, fn, data)
  fn(false, data)
  return true
end

-- the first drop of each minute is logged again after a minute, with the records dropped
-- since the previous message
local t0 = 1762243516.123
local function log_capture()
  local msgs = {}
  ngx.log = function(level, ...) msgs[#msgs + 1] = { level = level, text = table.concat({ ... }) } end
  return msgs
end
local msgs = log_capture()
ngx.now = function() return t0 + 120 end
al3._dropped("c1\tx\nc1\ty\n", "would block") -- 4 dropped unlogged above, 2 here
eq(#msgs, 1, "logged again after a minute")
eq(msgs[1] and msgs[1].level, ngx.WARN, "at WARN")
eq(
  msgs[1] and msgs[1].text,
  "corvus access log: 6 records dropped (would block); their security events are not counted by corvus-control",
  "message counts the records dropped since the last message"
)
ngx.now = function() return t0 + 130 end
al3._dropped("c1\tz\n", "would block")
eq(#msgs, 1, "not again within the minute")
ngx.now = function() return t0 + 181 end
al3._dropped("c1\tz\n", "would block")
eq(msgs[2] and msgs[2].text:match("^corvus access log: (%d+) records"), "2", "count carried to the next message")
ngx.log = function(level)
  logged = logged + 1
  log_levels[#log_levels + 1] = level
end
ngx.now = function() return t0 end

-- status port: the count for corvus-control, with the shared-memory epoch
do
  local said, status
  package.loaded["corvus.rules"] = {
    status_key_ok = function()
      if status then return true end
      ngx.status = 403
      return false
    end,
  }
  ngx.header = {}
  ngx.say = function(s) said = s end
  ngx.worker = { pid = function() return 42 end }
  al3.drops()
  eq(said, nil, "refused without the status key")
  status = true
  stats.data.log_dropped = 7
  al3.drops()
  eq(said, '{"dropped":7,"epoch":"1762243516.123-42"}', "count and epoch")
  stats.data.log_dropped = nil
  al3.drops()
  eq(said, '{"dropped":0,"epoch":"1762243516.123-42"}', "nothing dropped yet; same epoch")
  package.loaded["corvus.rules"] = nil
end

-- The two faults have separate once-a-minute limits: a timer failure in this
-- minute must not silence a dropped-records notice in the same minute.
package.loaded["corvus.accesslog"] = nil
local al4 = require("corvus.accesslog")
al4.init("/data/run/corvus-access.sock")
-- this section's own timer stub: fail once, then succeed and keep tick
local timer_fail = true
ngx.timer.every = function(_, fn)
  tick = fn
  if timer_fail then
    timer_fail = false
    return nil, "too many pending timers"
  end
  return true
end
logged, log_levels = 0, {}
al4.record() -- first record: ngx.timer.every fails once -> ERR
eq(logged, 1, "timer failure logged")
sock_err = "send"
al4.record()
tick(false) -- flush fails to deliver -> WARN, same minute
eq(logged, 2, "dropped records are noted even after a timer failure")
eq(log_levels[1], ngx.ERR, "first message is the timer error")
eq(log_levels[2], ngx.WARN, "second message is the dropped-records warning")
al4.record()
tick(false)
eq(logged, 2, "each message still at most once a minute")
sock_err = nil

T.done("accesslog_test")
