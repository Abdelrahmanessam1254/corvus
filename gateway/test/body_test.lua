-- Unit tests for corvus/body.lua (normalisation, multipart and charset handling, limits).
-- Run with plain LuaJIT from the repository root (CI lua job):
--   luajit gateway/test/body_test.lua
-- cjson and ngx.re are OpenResty modules: a small JSON decoder stands in for cjson, and
-- signatures are matched as plain substrings.
package.path = "gateway/lua/?.lua;gateway/test/?.lua;" .. package.path
local T = require("stub")
local eq = T.eq

-- ---------------------------------------------------------------- stand-ins
local function json_decode(s, max_depth)
  local pos, depth = 1, 0
  local function ws() pos = s:find("[^ \t\r\n]", pos) or #s + 1 end
  local value
  local function str()
    local out = {}
    pos = pos + 1
    while true do
      local c = s:sub(pos, pos)
      if c == "" then error("unterminated string") end
      if c == '"' then
        pos = pos + 1
        break
      end
      if c == "\\" then
        local e = s:sub(pos + 1, pos + 1)
        if e == "u" then
          local n = tonumber(s:sub(pos + 2, pos + 5), 16)
          pos = pos + 6
          -- as cjson: a surrogate must be a high one followed by a low one
          if n >= 0xD800 and n <= 0xDFFF then
            local lo = s:sub(pos, pos + 1) == "\\u" and tonumber(s:sub(pos + 2, pos + 5), 16)
            if n >= 0xDC00 or not lo or lo < 0xDC00 or lo > 0xDFFF then error("invalid unicode escape code") end
            pos = pos + 6
          end
          out[#out + 1] = n < 128 and string.char(n) or "?"
        else
          out[#out + 1] = ({ n = "\n", r = "\r", t = "\t", b = "\b", f = "\f" })[e] or e
          pos = pos + 2
        end
      else
        out[#out + 1] = c
        pos = pos + 1
      end
    end
    return table.concat(out)
  end
  value = function()
    ws()
    local c = s:sub(pos, pos)
    if c == "{" or c == "[" then
      depth = depth + 1
      if depth > max_depth then error("Found too many nested data structures") end
      local t, close = {}, c == "{" and "}" or "]"
      pos = pos + 1
      ws()
      if s:sub(pos, pos) == close then
        pos = pos + 1
        depth = depth - 1
        return t
      end
      while true do
        ws()
        if c == "{" then
          local k = str()
          ws()
          if s:sub(pos, pos) ~= ":" then error("expected colon") end
          pos = pos + 1
          t[k] = value()
        else
          t[#t + 1] = value()
        end
        ws()
        local d = s:sub(pos, pos)
        pos = pos + 1
        if d == close then break end
        if d ~= "," then error("expected comma") end
      end
      depth = depth - 1
      return t
    elseif c == '"' then
      return str()
    elseif s:sub(pos, pos + 3) == "true" then
      pos = pos + 4
      return true
    elseif s:sub(pos, pos + 4) == "false" then
      pos = pos + 5
      return false
    elseif s:sub(pos, pos + 3) == "null" then
      pos = pos + 4
      return false
    end
    local a, b = s:find("^-?%d+%.?%d*[eE]?[-+]?%d*", pos)
    if not a then error("unexpected character") end
    pos = b + 1
    return tonumber(s:sub(a, b))
  end
  local v = value()
  ws()
  if pos <= #s then error("trailing data") end
  return v
end

package.loaded["cjson.safe"] = {
  new = function()
    local depth = 1000
    return {
      decode_max_depth = function(d) depth = d end,
      decode = function(s)
        local ok, v = pcall(json_decode, s, depth)
        if ok then return v end
        return nil, tostring(v)
      end,
    }
  end,
}

ngx.re = {
  find = function(s, p)
    if p == "LIMIT" and s ~= "" then return nil, nil, "pcre_exec() failed: -8" end
    return (s:find(p, 1, true))
  end,
}
ngx.unescape_uri = function(s)
  return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
end
local REQ = { body = "", version = 1.1 }
ngx.req = {
  http_version = function() return REQ.version end,
  read_body = function() end,
  get_body_data = function() return REQ.body end,
  get_body_file = function() return nil end,
}

local body = require("corvus.body")
local norm, params = body._normalise, body._parse_params
body.set_signatures({ { id = "marker", pattern = "EVIL" } })

local function inspect(b, ct, skip)
  ngx.ctx = {}
  REQ.body = b
  ngx.var = { http_content_length = tostring(#b), content_length = tostring(#b), content_type = ct }
  return body.inspect(1048576, skip)
end

local function lines(text)
  local t = {}
  for l in (text .. "\n"):gmatch("(.-)\n") do
    t[l] = true
  end
  return t
end

-- ---------------------------------------------------------------- basics
eq(inspect('{"a":"EVIL"}', "application/json"), "marker", "json value")
eq(inspect('{"a":"fine"}', "application/json"), nil, "clean json")
eq(inspect("a=EV%49L", "application/x-www-form-urlencoded"), "marker", "form value decoded")
eq(inspect("", "multipart/form-data"), nil, "empty body with a multipart type is fine")

-- ---------------------------------------------------------------- item limit
local N = body.MAX_ITEMS
local pad = {}
for i = 1, N + 10 do
  pad[i] = '"x"'
end
local big = "[" .. table.concat(pad, ",") .. ',"EVIL"]'
eq(inspect(big, "application/json"), "items-overflow", "array padded past the item limit")
local _, meta = norm(big, "application/json")
eq(meta.truncated, true, "padded array marked truncated")
local formpad = string.rep("a=b&", N + 10) .. "z=EVIL"
eq(inspect(formpad, "application/x-www-form-urlencoded"), "items-overflow", "form padded past the item limit")
local nested = "v=" .. ngx.unescape_uri('{"a":"{\\"b\\":\\"{\\\\\\"c\\\\\\":1}\\"}"}')
_, meta = norm(nested, "application/x-www-form-urlencoded")
eq(meta.truncated, true, "JSON in strings nested past the limit")
local deep = string.rep("[", 70) .. string.rep("]", 70)
_, meta = norm(deep, "application/json")
eq(meta.truncated, true, "JSON nested deeper than the decoder accepts")
_, meta = norm('{"a":"[draft] title"}', "application/json")
eq(meta.truncated, nil, "bracketed text is not nested JSON")
-- an empty array/object at the JSON-in-string limit holds nothing left uninspected
local function in_strings(inner) -- inner JSON as a string value, three levels down
  local l3 = '{"c":' .. string.format("%q", inner) .. "}"
  local l2 = '{"b":' .. string.format("%q", l3) .. "}"
  return '{"a":' .. string.format("%q", l2) .. "}"
end
for _, empty in ipairs({ "[]", "{}", " [ ] " }) do
  _, meta = norm(in_strings(empty), "application/json")
  eq(meta.truncated, nil, "empty " .. empty .. " at the limit")
end
_, meta = norm(in_strings('{"d":1}'), "application/json")
eq(meta.truncated, true, "non-empty object at the limit")
_, meta = norm(in_strings("[1]"), "application/json")
eq(meta.truncated, true, "non-empty array at the limit")
for k, v in pairs(body.UNINSPECTED) do
  eq(v, true, "uninspected id " .. k)
end

-- ---------------------------------------------------------------- charset / NUL
eq(inspect('{"a":"b"}', "application/json; charset=utf-16"), "unsupported-charset", "utf-16 json")
eq(inspect('{"a":"b"}', 'application/json; charset="UTF-8"'), nil, "quoted utf-8")
eq(inspect("a=b", "application/x-www-form-urlencoded; charset=ISO-8859-1"), nil, "latin-1 form")
eq(inspect("a=b", "application/x-www-form-urlencoded; charset=utf-7"), "unsupported-charset", "utf-7 form")
-- ASCII-compatible legacy charsets are read as bytes
for _, cs in ipairs({ "EUC-KR", "cp949", "Shift_JIS", "GBK", "gb18030", "Big5", "latin1", "cp1252", "windows-1251", "koi8-r" }) do
  eq(inspect("a=%B0%A1&b=EVI", "application/x-www-form-urlencoded; charset=" .. cs), nil, cs .. " form")
  eq(inspect('{"a":"\176\161"}', "application/json; charset=" .. cs), nil, cs .. " json")
end
eq(inspect("a=EVIL", "application/x-www-form-urlencoded; charset=euc-kr"), "marker", "euc-kr form is inspected")
eq(inspect('{"a":"EVIL"}', "application/json; charset=euc-kr"), "marker", "euc-kr json is inspected")
-- charsets that are not ASCII-compatible
for _, cs in ipairs({
  "UTF-16",
  "utf-16le",
  "UTF-16BE",
  "utf16",
  "utf-32",
  "UTF-32LE",
  "ucs-2",
  "UCS-4",
  "utf-7",
  "ISO-10646-UCS-2",
  "unicode",
  "ebcdic-cp-us",
  "IBM037",
  "cp037",
  "ibm01140",
  "cp1140",
  "IBM1047",
  "cp500",
  "csIBM037",
}) do
  eq(inspect('{"a":"b"}', "application/json; charset=" .. cs), "unsupported-charset", cs .. " json")
end
eq(inspect("a=b", "application/x-www-form-urlencoded; charset=utf-16"), "unsupported-charset", "utf-16 form")
for _, cs in ipairs({ "ibm437", "cp850", "cp1250", "ibm866" }) do -- ASCII-compatible code pages
  eq(inspect('{"a":"b"}', "application/json; charset=" .. cs), nil, cs .. " json")
end
eq(inspect('{\0"\0a\0"\0:\0"\0b\0"\0}\0', "application/json"), "unsupported-charset", "NUL bytes in json")
eq(inspect("\255\254{", "application/json"), "unsupported-charset", "UTF-16 byte order mark")
eq(inspect('{"a":"EVIL"}', "application/json; charset=utf-16"), "marker", "a signature match wins")
eq(inspect("x\0y", "application/octet-stream"), nil, "NUL bytes in other types are fine")

-- ---------------------------------------------------------------- content type parameters
local mt, ps = params('multipart/form-data; boundary="a;b\\"c"; x=1')
eq(mt, "multipart/form-data", "media type")
eq(ps[1][1] .. "=" .. ps[1][2], 'boundary=a;b"c', "quoted boundary with ; and quoted pair")
eq(ps[2][2], "1", "token parameter")
eq(params('text/plain; a="unterminated'), nil, "unterminated quoted string")
eq(params("text/plain; a=b c"), nil, "junk after a value")
eq(inspect('{"a":"EVIL"}', "application/json; x=multipart/form-data"), "marker", "media type is not matched as a substring")

-- ---------------------------------------------------------------- multipart
local function mp(b, parts, close)
  local out = {}
  for _, p in ipairs(parts) do
    out[#out + 1] = "--" .. b .. "\r\n" .. p .. "\r\n"
  end
  if close ~= false then out[#out + 1] = "--" .. b .. "--\r\n" end
  return table.concat(out)
end
local field = 'Content-Disposition: form-data; name="f"\r\n\r\nEVIL'
local MP = "multipart/form-data; boundary="

eq(inspect(mp("XX", { field }), MP .. "XX"), "marker", "plain multipart")
eq(inspect(mp("XX", { field }), MP .. '"XX"'), "marker", "quoted boundary")
-- only the parameter named "boundary" counts
eq(inspect(mp("REAL", { field }), MP .. 'REAL; xboundary="FAKE"'), "marker", "xboundary is another parameter")
eq(inspect(mp("REAL", { field }), MP .. 'REAL; boundary="FAKE"'), "multipart-anomaly", "repeated boundary")
eq(inspect(mp("XX", { field }), "multipart/form-data"), "multipart-anomaly", "missing boundary")
eq(inspect(mp("XX", { field }), MP .. "YY"), "multipart-anomaly", "boundary never appears")
eq(inspect("--XX--\r\n", MP .. "XX"), nil, "empty form (close delimiter only)")
eq(inspect("--XX--", MP .. "XX"), nil, "empty form without a line break")
local _, m0 = norm("--XX--\r\n", MP .. "XX")
eq(m0.anomaly, nil, "empty form is not an anomaly")
eq(inspect("EVIL", MP .. "XX"), "multipart-anomaly", "no delimiter")
eq(inspect(mp("XX", { field }, false), MP .. "XX"), "multipart-anomaly", "no close delimiter")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="f"\r\nEVIL' }), MP .. "XX"),
  "multipart-anomaly",
  "part without a header section"
)
-- a delimiter must start a line
local inline = "--XX\r\n" .. 'Content-Disposition: form-data; name="f"\r\n\r\nkeep --XX\r\nEVIL\r\n--XX--\r\n'
local text = norm(inline, MP .. "XX")
eq(lines(text)["keep --XX  EVIL"], true, "delimiter inside a value is content")
-- the boundary followed by other text is not a delimiter
text = norm('--XX\r\nContent-Disposition: form-data; name="f"\r\n\r\na\r\n--XXY\r\nb\r\n--XX--', MP .. "XX")
eq(lines(text)["a  --XXY  b"], true, "longer boundary-like line is content")
-- preamble before the first delimiter is skipped
eq(
  inspect("EVIL preamble\r\n" .. mp("XX", { 'Content-Disposition: form-data; name="f"\r\n\r\nok' }), MP .. "XX"),
  nil,
  "preamble ignored"
)
-- header section ends at the first empty line, LF or CRLF
text = norm('--XX\r\nContent-Disposition: form-data; name="f"\n\nv1\r\n\r\nv2\r\n--XX--\r\n', MP .. "XX")
eq(lines(text)["v1    v2"], true, "LF empty line ends the headers")
text = norm("--XX\r\n\r\nraw\r\n--XX--\r\n", MP .. "XX")
eq(lines(text)["raw"], true, "part without headers")
-- name and filename, quoted or not
text = norm(mp("XX", { "Content-Disposition: form-data; name=__proto__\r\n\r\nv" }), MP .. "XX")
eq(lines(text)["__proto__"], true, "unquoted name")
eq(lines(text)["v"], true, "value of an unquoted name")
text = norm(mp("XX", { "Content-Disposition: form-data; name=f; filename=a.txt\r\n\r\nEVIL" }), MP .. "XX")
eq(lines(text)["a.txt"], true, "unquoted filename")
eq(lines(text)["EVIL"], nil, "file contents are skipped")
text = norm(mp("XX", { 'Content-Disposition: form-data; xfilename="n"; name="f"\r\n\r\nEVIL' }), MP .. "XX")
eq(lines(text)["EVIL"], true, "xfilename is not a filename")
-- browsers do not escape backslashes in file names
text = norm(mp("XX", { 'Content-Disposition: form-data; name="f"; filename="C:\\Users\\me\\a.txt"\r\n\r\nEVIL' }), MP .. "XX")
eq(lines(text)["C:\\Users\\me\\a.txt"], true, "Windows path kept as sent")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="f"; filename="dir\\"\r\n\r\nv' }), MP .. "XX"),
  nil,
  "filename ending with a backslash"
)
text = norm(mp("XX", { 'Content-Disposition: form-data; name="f"; filename="dir\\"\r\n\r\nv' }), MP .. "XX")
eq(lines(text)["dir\\"], true, "trailing backslash kept")
text = norm(mp("XX", { "Content-Disposition: form-data; name=f; filename= my file.txt \r\n\r\nEVIL" }), MP .. "XX")
eq(lines(text)["my file.txt"], true, "unquoted filename with a space")
eq(lines(text)["EVIL"], nil, "file contents of an unquoted filename are skipped")
local _, cdp = params('form-data; name="a\\"; filename=x y', true)
eq(cdp[1][2] .. "|" .. cdp[2][2], "a\\|x y", "disposition parameters")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="a"; name="b"\r\n\r\nv' }), MP .. "XX"),
  "multipart-anomaly",
  "repeated name"
)
eq(
  inspect(
    mp("XX", { 'Content-Disposition: form-data; name="a"\r\nContent-Disposition: form-data; name="b"\r\n\r\nv' }),
    MP .. "XX"
  ),
  "multipart-anomaly",
  "repeated Content-Disposition"
)
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="f"\r\n\r\n{"k":"EVIL"}' }), MP .. "XX"),
  "marker",
  "JSON field value decoded"
)

-- ---------------------------------------------------------------- read errors
ngx.ctx = {}
ngx.var = { http_content_length = "10", content_length = "2000000", content_type = "application/json" }
local sig, too_large = body.inspect(1048576)
eq(tostring(sig) .. ":" .. tostring(too_large), "nil:true", "body announced above the limit: not read, too large")
eq(body.state(1048576), "too_large", "state of a body announced above the limit")
ngx.ctx = {}
ngx.var = { http_content_length = "10", content_length = "10", content_type = "application/json" }
local saved = ngx.req.get_body_data
ngx.req.get_body_data = function() return nil end
ngx.req.get_body_file = function() return "/nonexistent/corvus-body" end
eq(body.inspect(1048576), "unreadable", "unreadable body")
ngx.req.get_body_data = saved
ngx.ctx = {}
ngx.var = { http_content_length = "10", content_length = "10", content_type = "application/json", http_content_encoding = "gzip" }
eq(body.inspect(1048576), "encoded", "compressed body")
ngx.ctx = {}
do
  local got, _, dropped = body.inspect(1048576, { encoded = true })
  eq(
    tostring(got) .. ":" .. tostring(dropped),
    "nil:encoded",
    "a compressed body can be skipped (body:encoded), reported as left out"
  )
end
ngx.ctx = {}
ngx.req.get_body_data = function() return nil end
ngx.req.get_body_file = function() return "/nonexistent/corvus-body" end
ngx.var = { http_content_length = "10", content_length = "10", content_type = "application/json" }
eq(body.inspect(1048576, { unreadable = true }), "unreadable", "an unreadable body is never skipped")
ngx.req.get_body_data = saved

-- ---------------------------------------------------------------- JSON the decoder refuses
-- a UTF-8 byte order mark is skipped, as parsers do
eq(inspect('\239\187\191{"a":"EVIL"}', "application/json"), "marker", "json after a BOM")
eq(inspect('\239\187\191{"a":"fine"}', "application/json"), nil, "clean json after a BOM")
-- declared as JSON but not readable as JSON: not inspected completely (a lenient parser in
-- the application may read it); a signature in the raw text still matches first
eq(inspect('{"a":"fine"} x', "application/json"), "unparsed-json", "text after the document")
eq(inspect('{"a":"EVIL"} x', "application/json"), "marker", "signature in unparsed json")
eq(body.UNINSPECTED["unparsed-json"], true, "unparsed json counts as not inspected")
eq(inspect("  \n", "application/json"), nil, "blank body with a json type is fine")
-- other types are not expected to be JSON
eq(inspect("[section] x", "text/plain"), nil, "text that only looks like json")

-- ---------------------------------------------------------------- lone UTF-16 surrogates
-- JSON.parse accepts a lone surrogate escape, cjson refuses the document: the escapes it
-- hides behind must still be read, whatever the content type
local lone = '{"k":"EV\\u0049L","z":"\\ud800"}'
eq(inspect(lone, "text/plain"), "marker", "lone surrogate in a text body")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="0"\r\n\r\n' .. lone }), MP .. "XX"),
  "marker",
  "lone surrogate in a multipart field"
)
eq(inspect("0=" .. lone:gsub("\\", "%%5C"), "application/x-www-form-urlencoded"), "marker", "lone surrogate in a form value")
eq(inspect(lone, "application/json"), "marker", "lone surrogate in a json body")
eq(inspect('{"a":"fine","z":"\\udc00"}', "application/json"), nil, "lone low surrogate in clean json")
eq(inspect('{"a":"fine","z":"\\ud83d\\ude00\\udbff"}', "application/json"), nil, "pair then a lone surrogate")
text = norm(
  mp("XX", {
    'Content-Disposition: form-data; name="0"\r\n\r\n{"then":"$1:_\\u005fproto__:then","s":"resolved\\u005fmodel","z":"\\ud800"}',
  }),
  MP .. "XX"
)
eq(lines(text)["$1:__proto__:then"], true, "escaped reference decoded")
eq(lines(text)["resolved_model"], true, "escaped status decoded")
-- still not readable as JSON: the escapes are resolved in the raw text
eq(inspect('{"k":"EV\\u0049L",}', "text/plain"), "marker", "escapes in json-looking text")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="0"\r\n\r\n["EV\\u0049L" x' }), MP .. "XX"),
  "marker",
  "escapes in a json-looking field"
)
text = norm('{"k":"EV\\\\u0049L\\"\\/\\u00e9",}', "text/plain")
eq(lines(text)['{"k":"EV\\u0049L"/?",}'], true, "escaped backslash and other escapes")
-- ordinary text is still not "unparsed"
local _, mt1 = norm("[draft] C:\\temp {x}", "text/plain")
eq(mt1.unparsed, nil, "json-looking text is not unparsed")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="0"\r\n\r\n{draft} a\\b' }), MP .. "XX"),
  nil,
  "json-looking field passes"
)

-- ---------------------------------------------------------------- signature that cannot be evaluated
-- (the matcher stub fails for the pattern LIMIT on a non-empty subject, as PCRE does at
-- its match limit): the body was not checked, which is not "no match"
body.set_signatures({ { id = "heavy", pattern = "LIMIT" }, { id = "marker", pattern = "EVIL" } })
eq(inspect('{"a":"fine"}', "application/json"), "regex-error", "signature not evaluated")
eq(inspect('{"a":"EVIL"}', "application/json"), "marker", "a later signature still matches")
eq(body.UNINSPECTED["regex-error"], true, "regex error counts as not inspected")
body.set_signatures({ { id = "marker", pattern = "EVIL" } })

-- ---------------------------------------------------------------- arguments (http.body_arg)
local function bargs(b, ct)
  ngx.ctx = {}
  REQ.body = b
  ngx.var = { http_content_length = tostring(#b), content_length = tostring(#b), content_type = ct }
  return body.args(1048576)
end
local function arg(b, ct, name)
  local m = bargs(b, ct)
  local l = m and m[name]
  return l and table.concat(l, "|") or nil
end
local FORM = "application/x-www-form-urlencoded"
-- wp2shell in a POST body: PHP fills $_POST, WordPress reads rest_route from it
eq(arg("rest_route=/batch/v1", FORM, "rest_route"), "/batch/v1", "form argument")
eq(arg("rest.route=%2Fbatch%2Fv1", FORM, "rest_route"), "/batch/v1", "form: PHP name, decoded value")
eq(arg("rest%5Froute=/%62atch/v1&x=1", FORM, "rest_route"), "/batch/v1", "form: encoded name and value")
eq(arg("a=%2541", FORM, "a"), "%41", "form values decoded once, as PHP")
eq(arg("a=1&a=2", FORM, "a"), "1|2", "form: every occurrence")
eq(
  arg(mp("XX", { 'Content-Disposition: form-data; name="rest.route"\r\n\r\n/batch/v1' }), MP .. "XX", "rest_route"),
  "/batch/v1",
  "multipart field"
)
eq(
  arg(mp("XX", { 'Content-Disposition: form-data; name="up"; filename="a.txt"\r\n\r\ndata' }), MP .. "XX", "up"),
  nil,
  "multipart file parts are not arguments"
)
eq(
  arg('{"action":"assets/generate-transform","n":3,"o":{"x":"y"}}', "application/json", "action"),
  "assets/generate-transform",
  "JSON top-level member"
)
eq(arg('{"n":3}', "application/json", "n"), "3", "JSON number")
eq(arg('{"o":{"x":"y"}}', "application/json", "x"), nil, "nested JSON members are not arguments")
eq(arg("rest_route=/batch/v1", "text/plain", "rest_route"), nil, "other types have no arguments")
-- PHP selects the form parser by the type up to ";", "," or a space, and reads multipart
-- bodies more leniently than RFC 7578: arguments it reads must be seen here too
eq(arg("rest_route=/batch/v1", FORM .. ",text/plain", "rest_route"), "/batch/v1", "form type with a comma (PHP)")
eq(arg("rest_route=/batch/v1", FORM .. " x", "rest_route"), "/batch/v1", "form type with a space (PHP)")
eq(
  arg(
    mp("XX", { 'Content-Disposition: form-data; name="rest_route"\r\n\r\n/batch/v1' }),
    "multipart/form-data, boundary=XX",
    "rest_route"
  ),
  "/batch/v1",
  "multipart type with a comma (PHP)"
)
eq(
  arg(
    mp("FAKE", { "Content-Disposition: form-data; name='rest_route'\r\n\r\n/batch/v1" }),
    MP .. "REAL; xboundary=FAKE",
    "rest_route"
  ),
  nil,
  "RFC boundary REAL: no such part"
)
eq(
  arg(
    mp("FAKE", { "Content-Disposition: form-data; name='rest_route'\r\n\r\n/batch/v1" }),
    "multipart/form-data; xboundary=FAKE; boundary=REAL",
    "rest_route"
  ),
  "/batch/v1",
  "PHP's boundary (first 'boundary' text) is read too"
)
eq(
  arg(
    mp("XX", { 'Content-Disposition: form-data; name="a"\r\n\r\n1' })
      .. mp("XX", { 'Content-Disposition: form-data;\r\n name="rest_route"\r\n\r\n/batch/v1' }),
    MP .. "XX",
    "rest_route"
  ),
  "/batch/v1",
  "folded header in a part after the close delimiter (PHP)"
)
eq(
  arg(mp("XX", { 'Content-Disposition: form-data; name="rest_route"\r\n\r\n/batch/v1' }), MP .. "XX", "rest_route"),
  "/batch/v1",
  "a field read by both parsers is listed once"
)
-- a long Content-Disposition parameter with white space inside is parsed in linear time
local t0 = os.clock()
arg(mp("XX", { "Content-Disposition: form-data; name=a" .. string.rep(" ", 300000) .. "b\r\n\r\n1" }), MP .. "XX", "a")
eq(os.clock() - t0 < T.seconds(1), true, "long disposition parameter is cheap")
eq(next(bargs("", FORM)), nil, "empty body")
bargs("a=1", FORM)
ngx.ctx = {}
local none, why = body.args(2)
eq(none, nil, "body above the limit: no arguments")
eq(why, "too_large", "reason")

-- ---------------------------------------------------------------- bodies above the limit
-- A body without a Content-Length is read by nginx anyway: its first max bytes are
-- inspected, and it is reported as too large.
local function inspect_chunked(b, ct, max)
  ngx.ctx = {}
  REQ.body = b
  ngx.var = { http_transfer_encoding = "chunked", content_type = ct }
  local s1, s2 = body.inspect(max)
  return tostring(s1) .. ":" .. tostring(s2)
end
eq(
  inspect_chunked('{"a":"EVIL","pad":"' .. string.rep("x", 100) .. '"}', "application/json", 32),
  "marker:true",
  "signature in the start"
)
eq(
  inspect_chunked('{"a":"fine","pad":"' .. string.rep("x", 100) .. 'EVIL"}', "application/json", 32),
  "nil:true",
  "past the limit: not seen"
)
eq(
  inspect_chunked(
    mp("XX", { field, 'Content-Disposition: form-data; name="g"\r\n\r\n' .. string.rep("y", 200) }),
    MP .. "XX",
    120
  ),
  "marker:true",
  "multipart cut at the limit: no anomaly for the missing close delimiter"
)
eq(inspect_chunked('{"a":"fine"}', "application/json", 1024), "nil:false", "body within the limit")
eq(body.state(1024), "complete", "state of an inspected body")
inspect_chunked('{"a":"fine","b":"' .. string.rep("x", 100) .. '"}', "application/json", 32)
eq(body.state(32), "too_large", "state of a body read past the limit")
inspect_chunked("", "application/json", 32)
eq(body.state(32), "none", "state without a body")
inspect_chunked('{"a":"fine"} x', "application/json", 1024)
eq(body.state(1024), "uninspectable", "state of json the decoder refuses")
inspect_chunked(mp("XX", { field }, false), MP .. "XX", 1024)
eq(body.state(1024), "uninspectable", "state of malformed multipart")
ngx.ctx = {}
ngx.var = { http_content_length = "10", content_length = "10", content_type = "application/json", http_content_encoding = "gzip" }
eq(body.state(1048576), "uninspectable", "state of a compressed body")

-- ---------------------------------------------------------------- repeated JSON keys
-- The decoder keeps the last value of a repeated key; other parsers keep the first.
eq(inspect('{"a":"EVIL","a":"fine"}', "application/json"), "marker", "first of two repeated keys")
eq(inspect('{"a":"EV\\u0049L","a":"fine"}', "application/json"), "marker", "escaped first value of a repeated key")
eq(inspect('{"o":{"k":"EVIL","k":1}}', "application/json"), "marker", "repeated key in a nested object")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="0"\r\n\r\n{"k":"EVIL","k":"x"}' }), MP .. "XX"),
  "marker",
  "repeated key in JSON inside a multipart field"
)
eq(inspect('{"a":"fine","b":["x","y"]}', "application/json"), nil, "clean json with arrays")
text = norm('{"a":"x","a":"x","b":"\\u00e9"}', "application/json")
local count = 0
for l in (text .. "\n"):gmatch("(.-)\n") do
  if l == "x" then count = count + 1 end
end
eq(count, 1, "string tokens already seen are not added again")
eq(lines(text)["\195\169"], true, "string token escapes decoded as UTF-8")

-- ---------------------------------------------------------------- multipart encodings and files
body.set_signatures({ { id = "log4shell", pattern = "JNDI" }, { id = "marker", pattern = "EVIL" } })
local function filepart(content, extra)
  return mp("XX", { 'Content-Disposition: form-data; name="f"; filename="a.txt"\r\n' .. (extra or "") .. "\r\n" .. content })
end
eq(inspect(filepart("start JNDI"), MP .. "XX"), "log4shell", "file signature in the start of a file")
eq(inspect(filepart("EVIL"), MP .. "XX"), nil, "other signatures do not look at file contents")
eq(inspect(filepart(string.rep("x", body.FILE_PREFIX) .. "JNDI"), MP .. "XX"), nil, "only the start of a file is read")
eq(
  inspect(filepart(ngx.encode_base64("JNDI"), "Content-Transfer-Encoding: base64\r\n"), MP .. "XX"),
  "log4shell",
  "base64 file part decoded"
)
local function cte(enc, content)
  return mp("XX", { 'Content-Disposition: form-data; name="f"\r\nContent-Transfer-Encoding: ' .. enc .. "\r\n\r\n" .. content })
end
eq(inspect(cte("base64", ngx.encode_base64("a EVIL b")), MP .. "XX"), "marker", "base64 field decoded")
eq(inspect(cte("BASE64", ngx.encode_base64("a EVIL") .. "\r\n"), MP .. "XX"), "marker", "base64 with a line break")
eq(inspect(cte("base64", (ngx.encode_base64("EVIL!"):gsub("=", ""))), MP .. "XX"), "marker", "base64 without padding")
eq(inspect(cte("quoted-printable", "=45V=\r\nIL"), MP .. "XX"), "marker", "quoted-printable field decoded")
eq(inspect(cte("8bit", "fine"), MP .. "XX"), nil, "other transfer encodings as sent")
eq(
  inspect(mp("XX", { 'Content-Disposition: form-data; name="x"\r\nContent-Type: text/xml\r\n\r\n<a>&#69;VIL</a>' }), MP .. "XX"),
  "marker",
  "character references in an XML part"
)

-- ---------------------------------------------------------------- XML character references
eq(inspect("<a>&#69;&#x56;IL</a>", "application/xml"), "marker", "numeric character references")
eq(inspect("<a>&amp;#69;VIL</a>", "text/xml"), "marker", "escaped character reference")
eq(inspect("<a>&lt;EVIL&gt;</a>", "application/soap+xml"), "marker", "named entities")
eq(inspect("<a>&#1114112;&#xZZ;fine &unknown;</a>", "text/xml"), nil, "invalid references kept")
eq(inspect("<a>EV<![CDATA[]]>IL</a>", "application/xml"), "marker", "CDATA section splitting a value")
eq(inspect("<a>EV<!-- x -->IL</a>", "text/xml"), "marker", "comment splitting a value")
eq(inspect("<a>EV<![CdAtA[I]]>L</a>", "text/xml"), "marker", "CDATA content kept")
eq(inspect("<a>&#69;VI&#x4c</a>", "text/xml"), "marker", "references without a semicolon")
eq(lines(norm("<a>&#36abc</a>", "text/xml"))["<a>$abc</a>"], true, "a decimal reference followed by a hex letter")
eq(inspect("<a>" .. string.rep("<!--", 50000) .. "</a>", "text/xml"), nil, "unterminated comments")
eq(
  inspect(
    mp("XX", { 'Content-Disposition: form-data; name="x"\r\nContent-Type: application/xml\r\n\r\n<a>EV<![CDATA[]]>IL</a>' }),
    MP .. "XX"
  ),
  "marker",
  "CDATA in an XML part"
)
text = norm("<a>&#xe9;</a>", "text/xml")
eq(lines(text)["<a>\195\169</a>"], true, "references above ASCII as UTF-8")

-- ---------------------------------------------------------------- request headers and cookies
local HDR = {}
ngx.req.get_headers = function() return HDR end
local function headers(h)
  HDR = h
  return body.inspect_headers()
end
eq(headers({ ["user-agent"] = "Mozilla JNDI" }), "header:log4shell", "signature in a header")
eq(headers({ ["x-forwarded-for"] = { "1.2.3.4", "EV%49L" } }), "header:marker", "percent-encoded value of a repeated header")
eq(headers({ cookie = "a=1; b=EV%2549L" }), "header:marker", "double-encoded cookie value")
eq(headers({ cookie = "EVIL=1" }), "header:marker", "cookie name")
eq(headers({ ["user-agent"] = "Mozilla/5.0", cookie = "sid=abc" }), nil, "ordinary headers")
eq(headers({}), nil, "no headers")
body.set_signatures({ { id = "heavy", pattern = "LIMIT" } })
eq(headers({ ["user-agent"] = "x" }), "regex-error", "signature not evaluated on headers")

-- signatures left out by a skip rule are not matched; the others still are
body.set_signatures({ { id = "first", pattern = "EVIL" }, { id = "second", pattern = "BAD" } })
eq(inspect('{"a":"EVIL"}', "application/json", { first = true }), nil, "skipped signature")
eq(inspect('{"a":"EVIL BAD"}', "application/json", { first = true }), "second", "other signatures still match")
eq(
  inspect('{"a":"b"}', "application/json; charset=utf-16", { ["unsupported-charset"] = true }),
  "unsupported-charset",
  "a body that cannot be inspected is never skipped"
)
eq(inspect('{"a":"b"}', "application/json; charset=utf-16", { first = true }), "unsupported-charset", "other results kept")
-- a multipart anomaly is never skipped
eq(inspect(mp("XX", { field }, false), MP .. "XX"), "multipart-anomaly", "malformed multipart")
eq(
  inspect(mp("XX", { field }, false), MP .. "XX", { ["multipart-anomaly"] = true }),
  "multipart-anomaly",
  "a skip list naming the anomaly does not let it through"
)
-- request headers and cookies: the same skip list
HDR = { ["user-agent"] = "EVIL BAD" }
eq(body.inspect_headers({ first = true }), "header:second", "skipped signature in a header")
eq(body.inspect_headers({ first = true, second = true }), nil, "all signatures skipped in headers")
body.set_signatures({ { id = "marker", pattern = "EVIL" } })

-- ---------------------------------------------------------------- header gate
-- Signatures without a known gate (all of the above): headers always matched in full.
eq(body._has_header_gate(), false, "no gate for unknown signatures")
-- The built-in signatures and those of the default rule bundle have a gate (a bundle
-- update that changes a pattern needs a gate for it in HEADER_GATES, or loses it).
local f = assert(io.open("control/internal/sigs/default.json", "rb"))
local bundle = json_decode(f:read("*a"), 100)
f:close()
body.set_signatures(bundle.signatures)
eq(body._has_header_gate(), true, "gate for the default rule bundle")
-- The gate is one PCRE alternation matched with "joi": the stand-in reads its
-- alternatives (literals, escaped, and [oc]:\d+:") case-insensitively.
-- sig_calls counts the signature calls (any other options).
local signature_find = ngx.re.find
local sig_calls = 0
ngx.re.find = function(s, p, o)
  if o ~= "joi" then
    sig_calls = sig_calls + 1
    return signature_find(s, p, o)
  end
  local l = s:lower()
  for alt in (p .. "|"):gmatch("(.-)|") do
    local hit
    if alt == [=[[oc]:\d+:"]=] then
      hit = l:find('[oc]:%d+:"')
    else
      alt = alt:gsub("\\x(%x%x)", function(h) return string.char(tonumber(h, 16)) end):gsub("\\(.)", "%1")
      hit = l:find(alt:lower(), 1, true)
    end
    if hit then return hit, hit end
  end
  return nil
end
package.loaded["corvus.body"] = nil
local fresh = require("corvus.body")
eq(fresh._has_header_gate(), true, "gate for the built-in signatures")
local open = fresh._header_gate_open
for _, s in ipairs({
  "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nAccept: */*\r\nCookie: __Secure-sid=abc; _ga=GA1.1.2\r\n\r\n",
  'sec-ch-ua: "Chromium";v="131", "Not_A Brand";v="24"\r\nCookie: pref=%7B%22lang%22%3A%22ko%22%7D\r\n',
  "Cookie: a=100%; b=%zz; c=%%41\r\n",
  "",
}) do
  eq(open(s), false, "gate closed: " .. s)
end
for _, s in ipairs({
  "User-Agent: ${jndi:ldap://x}\r\n",
  "X-Api-Version: %24%7Bjndi:ldap://x%7D\r\n",
  "Cookie: a=%2524%257Bjndi\r\n",
  "Referer: x$y\r\n",
  "Cookie: __PROTO__=1\r\n",
  "X: a.Constructor.prototype\r\n",
  'Cookie: s=O:8:"stdClass":0:{}\r\n',
  "Cookie: s=o%3A8%3A%22x%22\r\n",
  "X: Monolog\\Handler\\x\r\n",
  "Cookie: __class=1\r\n",
  "Cookie: PHP_SESSION_UPLOAD_PROGRESS=1\r\n",
  "Cookie: rO0ABXNyABFqYXZh\r\n",
  "X: \172\237\0\5\r\n",
  "Cookie: x=%25%37%32O0ABxxxxxxxxx\r\n",
  "Next-Action: RESOLVED_MODEL\r\n",
}) do
  eq(open(s), true, "gate open: " .. s)
end
-- HTTP/2 (no raw header): the header values joined; HTTP/1 with the raw header block.
-- Whether the signatures ran is read from sig_calls: on HTTP/2 the headers are read
-- for the gate either way.
fresh.set_signatures(bundle.signatures)
local walked
ngx.req.get_headers = function()
  walked = true
  return HDR
end
HDR = { ["user-agent"] = "Mozilla/5.0", cookie = { "a=1", "b=2" } }
REQ.version = 2
sig_calls = 0
eq(fresh.inspect_headers(), nil, "HTTP/2: ordinary headers")
eq(sig_calls, 0, "HTTP/2: gate closed, signatures not run")
HDR = { ["user-agent"] = "Mozilla/5.0", cookie = { "a=1", "b=%2524%257Bjndi:x%257D" } }
sig_calls = 0
fresh.inspect_headers()
eq(sig_calls, #bundle.signatures, "HTTP/2: gate open (double-encoded cookie), every signature run")
HDR = { ["user-agent"] = "Mozilla ${jndi:x}" }
sig_calls = 0
fresh.inspect_headers()
eq(sig_calls, #bundle.signatures, "HTTP/2: gate open, every signature run")
REQ.version = 1.1
walked, sig_calls = false, 0
ngx.req.raw_header = function() return "User-Agent: Mozilla/5.0\r\nCookie: a=1\r\n\r\n" end
eq(fresh.inspect_headers(), nil, "HTTP/1: gate closed")
eq(walked, false, "HTTP/1: gate closed, headers not read")
eq(sig_calls, 0, "HTTP/1: gate closed, signatures not run")
ngx.req.raw_header = function() return "User-Agent: Mozilla ${jndi:x}\r\n\r\n" end
fresh.inspect_headers()
eq(walked, true, "HTTP/1: gate open, headers walked")
eq(sig_calls, #bundle.signatures, "HTTP/1: gate open, every signature run")
ngx.req.raw_header = function() error("no raw header") end
walked, sig_calls = false, 0
fresh.inspect_headers()
eq(walked, true, "HTTP/1 without a raw header: headers walked")
eq(sig_calls, #bundle.signatures, "HTTP/1 without a raw header: header values gated, signatures run")
ngx.req.raw_header = nil
ngx.re.find = signature_find
package.loaded["corvus.body"] = body

T.done("body_test")
