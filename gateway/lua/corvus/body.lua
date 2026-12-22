-- Corvus request body inspection ("virtual patching" for body-borne exploits).
--
-- Reads the request body (bounded), normalises it by content type and matches a small
-- set of high-signal signatures. Normalisation defeats the usual wrapping tricks:
--   JSON        → decoded; keys and string values (nested), JSON inside string values too.
--                 Every string token of the raw text is read as well, so a value hidden by
--                 a later duplicate key (the decoder keeps the last one) is still seen.
--   urlencoded  → keys/values percent-decoded (twice, for double encoding)
--   multipart   → field names, file names and non-file values; values that look like JSON
--                 are decoded as well; base64 and quoted-printable parts are decoded. The
--                 first FILE_PREFIX bytes of file contents are matched by the signatures in
--                 FILE_SIGNATURES only (file contents are often code or data that the other
--                 signatures would misread).
--   other       → raw text (JSON-looking bodies are decoded; XML/HTML character references
--                 such as &#36; are resolved in a copy)
-- A JSON-looking value the decoder refuses is also added with its escapes resolved.
-- The normalised text is one item per line, so signatures can anchor on whole keys/values.
-- Bodies whose Content-Length is above the host limit are not read (reported as
-- "too_large"); bodies without a Content-Length that turn out larger are inspected up to
-- the limit (the rest is not) and reported as too large as well. Bodies that are read but
-- cannot be inspected completely are reported with their own ids (see UNINSPECTED):
-- compressed bodies (Content-Encoding), bodies whose normalisation hit a limit, and
-- JSON/form bodies in a charset that is not ASCII-compatible (UTF-16/32, UTF-7, EBCDIC)
-- or with NUL bytes.
-- inspect_headers matches the same signatures against the request headers and cookies.

local cjson_new = require("cjson.safe").new
local args = require("corvus.args")
local find, lower, sub, byte, gsub = string.find, string.lower, string.sub, string.byte, string.gsub
local re_find = ngx.re.find
local unescape = ngx.unescape_uri
local concat = table.concat

local _M = {}

local json = cjson_new()
json.decode_max_depth(64)

local MAX_ITEMS = 100000 -- normalised items per request
local MAX_PARTS = 1000 -- multipart parts before "anomaly"
local MAX_BRACKETS = 32 -- PHP array nesting in a field name before "anomaly"
local MAX_JSON_IN_STRING = 3 -- levels of JSON decoded inside string values
local FILE_PREFIX = 8192 -- bytes of each multipart file part matched by FILE_SIGNATURES

-- Signatures that are also matched against the start of uploaded files (multipart parts
-- with a file name). The others (prototype keys, PHP serialized objects and class names)
-- are common in ordinary source code and data files.
local FILE_SIGNATURES = { ["log4shell"] = true, ["java-deser"] = true, ["react2shell"] = true }

-- Results of inspect() for bodies that were read but could not be inspected completely.
-- Hosts in block mode refuse them; hosts that only log record them as not inspected.
_M.UNINSPECTED = {
  ["encoded"] = true, -- Content-Encoding (compressed body)
  ["unreadable"] = true, -- buffered body file could not be read
  ["items-overflow"] = true, -- normalisation stopped at a limit
  ["unsupported-charset"] = true, -- JSON/form body in a charset the decoders cannot read
  ["unparsed-json"] = true, -- declared as JSON, but not readable as JSON here
  ["regex-error"] = true, -- a signature could not be evaluated (match limit)
}

-- Results that a skip list never leaves out (see corvus/rules.lua NEVER_SKIP): a body that
-- could not be inspected completely must not pass because a configuration names it.
_M.NEVER_SKIP = {
  ["unreadable"] = true,
  ["items-overflow"] = true,
  ["unsupported-charset"] = true,
  ["unparsed-json"] = true,
  ["regex-error"] = true,
  ["multipart-anomaly"] = true,
}

-- High-signal signatures (id, PCRE, options). Matched against the normalised text.
-- Keep them specific: this is virtual patching, not a generic WAF.
local SIGNATURES = {
  -- React Server Components / Next.js Server Actions RCE (CVE-2025-55182 "React2Shell")
  { "react2shell", [=[\$@?\d*:(?:__proto__|constructor|prototype)(?::|$)|^resolved_model$|^\$@\d+$]=], "joim" },
  -- JavaScript prototype pollution via request keys/paths (Node.js apps)
  { "proto-pollution", [=[^__proto__$|__proto__(?:\]|\.|\[)|constructor(?:\]?\[|\.)prototype]=], "joim" },
  -- PHP object injection (serialized objects) and common gadget-chain classes
  { "php-object", [=[(?:^|[^a-z0-9_])[oc]:\d+:"[a-z_\\][a-z0-9_\\]*":\d+:\{]=], "joim" },
  { "php-gadget", [=[(?:illuminate|monolog|guzzlehttp|symfony|laminas|doctrine|phpggc)\\+[a-z]+\\+[a-z]]=], "joim" },
  -- Craft CMS RCE (CVE-2025-32432): "__class" object instantiation
  { "craft-class", [=[^__class$]=], "joim" },
  -- PHP session upload-progress abuse (php2shell CVE-2026-109618/109619 vector)
  { "php-upload-progress", [=[^php_session_upload_progress$]=], "joim" },
  -- Log4Shell-style lookups, including nested ones that assemble "jndi" from other
  -- lookups (${${lower:j}ndi:, ${j${k8s:k5:-ND}i:)
  {
    "log4shell",
    [=[\$\{(?:jndi|lower:|upper:|env:|sys:|java:|ctx:|main:|date:|k8s:|docker:|base64:|::-|\$\{)|\$\{[^}${\s\x60'"]{1,32}\$\{]=],
    "joim",
  },
  -- Java serialized objects (base64 / raw magic)
  { "java-deser", [=[(?:^|[^A-Za-z0-9+/])rO0AB[A-Za-z0-9+/]{8}|\xac\xed\x00\x05]=], "jom" },
}

-- Header gates (see inspect_headers): for a signature (pattern and options, exactly as
-- above or in the default rule bundle), PCRE alternatives that find, in any text the
-- signature matches a line of, a string every match of the signature holds. They are
-- matched case-insensitively (a superset for the signatures that are not), in one
-- alternation: one PCRE call per text instead of eight, and no anchors or repetition
-- that could backtrack. A signature list with a pattern not listed here (a rule bundle
-- that changed it) has no gate: its headers are always matched in full.
local HEADER_GATES = {}
for _, g in ipairs({
  {
    [=[\$@?\d*:(?:__proto__|constructor|prototype)(?::|$)|^resolved_model$|^\$@\d+$]=],
    "joim",
    { [=[\$]=], "resolved_model" },
  },
  {
    [=[^__proto__$|__proto__(?:\]|\.|\[)|constructor(?:\]?\[|\.)prototype]=],
    "joim",
    { "__proto__", "constructor" },
  },
  { [=[(?:^|[^a-z0-9_])[oc]:\d+:"[a-z_\\][a-z0-9_\\]*":\d+:\{]=], "joim", { [=[[oc]:\d+:"]=] } },
  {
    [=[(?:illuminate|monolog|guzzlehttp|symfony|laminas|doctrine|phpggc)\\+[a-z]+\\+[a-z]]=],
    "joim",
    { [=[\\]=] },
  },
  { [=[^__class$]=], "joim", { "__class" } },
  { [=[^php_session_upload_progress$]=], "joim", { "php_session_upload_progress" } },
  {
    [=[\$\{(?:jndi|lower:|upper:|env:|sys:|java:|ctx:|main:|date:|k8s:|docker:|base64:|::-|\$\{)|\$\{[^}${\s\x60'"]{1,32}\$\{]=],
    "joim",
    { [=[\$\{]=] },
  },
  {
    [=[(?:^|[^A-Za-z0-9+/])rO0AB[A-Za-z0-9+/]{8}|\xac\xed\x00\x05]=],
    "jom",
    { "rO0AB", [=[\xac\xed\x00\x05]=] },
  },
}) do
  HEADER_GATES[g[1] .. "\0" .. g[2]] = g[3]
end

-- header_gate(list): the gate of a signature list (one alternation of the alternatives
-- of its signatures, each once), or nil when a signature has none.
local function header_gate(list)
  local out, seen = {}, {}
  for _, s in ipairs(list) do
    local g = HEADER_GATES[s[2] .. "\0" .. s[3]]
    if not g then return nil end
    for _, alt in ipairs(g) do
      if not seen[alt] then
        seen[alt] = true
        out[#out + 1] = alt
      end
    end
  end
  return concat(out, "|")
end

local HEADER_GATE = header_gate(SIGNATURES)

-- ------------------------------------------------------------------ read

-- may_have_body: HTTP/1 announces a body with Content-Length or Transfer-Encoding. HTTP/2
-- and HTTP/3 have no Transfer-Encoding and Content-Length is optional there, so a request
-- without it may still carry a body (streamed uploads, fetch with a stream body).
local function may_have_body()
  local cl = tonumber(ngx.var.http_content_length or "")
  if cl then return cl > 0 end
  if (ngx.var.http_transfer_encoding or "") ~= "" then return true end
  return (ngx.req.http_version() or 1) >= 2
end

-- Returns the raw body (possibly "") and whether it was cut at max, or nil + reason
-- ("too_large", "unreadable"). A body announced larger than max is not read: request
-- bodies stream to the backend (proxy_request_buffering off), and reading it here would
-- hold large uploads back until they are complete. A body without a Content-Length is
-- read by nginx anyway: its first max bytes are inspected.
local function read_raw(max, has_body)
  if not has_body then return "", false end
  local cl = tonumber(ngx.var.content_length)
  if cl and cl > max then return nil, "too_large" end
  ngx.req.read_body()
  local data = ngx.req.get_body_data()
  if not data then
    local path = ngx.req.get_body_file()
    if not path then return "", false end
    local f = io.open(path, "rb")
    if not f then return nil, "unreadable" end
    data = f:read(max + 1)
    f:close()
    data = data or ""
  end
  -- bytes taken in for inspection (at most max + 1), for the per-client body budget of a
  -- body without announced length (corvus/limiter.lua, corvus/rules.lua body_budget)
  ngx.ctx.corvus_body_len = math.min(#data, max + 1)
  if #data > max then return sub(data, 1, max), true end
  return data, false
end

-- ------------------------------------------------------------------ normalise

-- Items are collected in acc (acc.n = count). When a limit stops the walk (item count,
-- nesting depth), acc.truncated is set: the body was only partly inspected.
local function add(acc, v)
  if acc.n >= MAX_ITEMS then
    acc.truncated = true
    return
  end
  acc.n = acc.n + 1
  acc[acc.n] = v
  acc.seen[v] = true
end

-- utf8: the UTF-8 encoding of code point cp ("?" when it is not a valid one).
local function utf8(cp)
  if cp < 0x80 then return string.char(cp) end
  if cp < 0x800 then return string.char(0xC0 + math.floor(cp / 0x40), 0x80 + cp % 0x40) end
  if cp < 0x10000 then
    return string.char(0xE0 + math.floor(cp / 0x1000), 0x80 + math.floor(cp / 0x40) % 0x40, 0x80 + cp % 0x40)
  end
  if cp < 0x110000 then
    return string.char(
      0xF0 + math.floor(cp / 0x40000),
      0x80 + math.floor(cp / 0x1000) % 0x40,
      0x80 + math.floor(cp / 0x40) % 0x40,
      0x80 + cp % 0x40
    )
  end
  return "?"
end

local flatten -- forward

local function looks_json(s)
  local b = byte(s, (find(s, "%S")) or 1)
  return b == 123 or b == 91 -- { or [
end

-- fix_surrogates: s with each lone UTF-16 surrogate escape (\ud800-\udbff not followed by
-- \udc00-\udfff, or \udc00-\udfff on its own) replaced by \ufffd, or nil when there is
-- none. JavaScript's JSON.parse accepts lone surrogates; cjson refuses the document.
local function fix_surrogates(s)
  local out, pos, last = {}, 1, 1
  while true do
    local i = find(s, "\\", pos, true)
    if not i then break end
    pos = i + 2
    if byte(s, i + 1) == 117 and find(s, "^%x%x%x%x", i + 2) then -- \uXXXX
      local cp = tonumber(sub(s, i + 2, i + 5), 16)
      pos = i + 6
      local lone = cp >= 0xDC00 and cp <= 0xDFFF
      if cp >= 0xD800 and cp <= 0xDBFF then
        if find(s, "^\\u[dD][c-fC-F]%x%x", pos) then
          pos = pos + 6
        else
          lone = true
        end
      end
      if lone then
        out[#out + 1] = sub(s, last, i - 1)
        out[#out + 1] = "\\ufffd"
        last = i + 6
      end
    end
  end
  if #out == 0 then return nil end
  out[#out + 1] = sub(s, last)
  return concat(out)
end

-- decode_json: the decoded value, or nil. A document nested deeper than the decoder
-- accepts marks the body as only partly inspected.
local function decode_json(acc, s)
  local ok, obj, err = pcall(json.decode, s)
  if not ok then return nil end
  if obj == nil and type(err) == "string" then
    if find(err, "nested", 1, true) then
      acc.truncated = true
    else
      local fixed = fix_surrogates(s)
      if fixed then return decode_json(acc, fixed) end
    end
  end
  return obj
end

local SIMPLE_ESCAPES = { b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }

local function unescape_one(c, h)
  if c == "u" and #h == 4 then
    local cp = tonumber(h, 16)
    return cp < 128 and string.char(cp) or "?"
  end
  return (SIMPLE_ESCAPES[c] or c) .. h
end

-- loose_unescape: JSON string escapes in s resolved without parsing the document
-- (\uXXXX below 0x80 as the character, others as "?"), so that signatures still see
-- escaped text in JSON-looking values the decoder refuses.
local function loose_unescape(s) return (gsub(s, "\\(.)(%x?%x?%x?%x?)", unescape_one)) end

-- json_unescape: the text of a JSON string token (without the quotes) as a decoder reads
-- it: escapes resolved, \uXXXX (and surrogate pairs) as UTF-8, a lone surrogate as U+FFFD.
local function json_unescape(s)
  if not find(s, "\\", 1, true) then return s end
  local out, i, n = {}, 1, #s
  while i <= n do
    local j = find(s, "\\", i, true)
    if not j then
      out[#out + 1] = sub(s, i)
      break
    end
    out[#out + 1] = sub(s, i, j - 1)
    local c = sub(s, j + 1, j + 1)
    if c == "u" and find(s, "^%x%x%x%x", j + 2) then
      local cp = tonumber(sub(s, j + 2, j + 5), 16)
      i = j + 6
      if cp >= 0xD800 and cp <= 0xDBFF and find(s, "^\\u[dD][c-fC-F]%x%x", i) then
        local lo = tonumber(sub(s, i + 2, i + 5), 16)
        cp = 0x10000 + (cp - 0xD800) * 0x400 + (lo - 0xDC00)
        i = i + 6
      elseif cp >= 0xD800 and cp <= 0xDFFF then
        cp = 0xFFFD
      end
      out[#out + 1] = utf8(cp)
    else
      out[#out + 1] = SIMPLE_ESCAPES[c] or c
      i = j + 2
    end
  end
  return concat(out)
end

local add_value -- forward

-- json_tokens adds every string token of the JSON text s (keys and values) that is not an
-- item yet. The decoder keeps only the last value of a repeated key, while other parsers
-- keep the first: both must be seen. In a document cut short (a body above the limit),
-- the unterminated last string is added as it is.
local function json_tokens(acc, s, depth)
  local pos = 1
  while true do
    local q = find(s, '"', pos, true)
    if not q then return end
    local i, e = q + 1
    while true do
      e = find(s, '["\\]', i)
      if not e or byte(s, e) == 34 then break end
      i = e + 2
    end
    local tok = json_unescape(sub(s, q + 1, (e or #s + 1) - 1))
    if not acc.seen[tok] then
      if acc.n >= MAX_ITEMS then
        acc.truncated = true
        return
      end
      add_value(acc, tok, depth)
    end
    if not e then return end
    pos = e + 1
  end
end

-- XML/HTML character references (&#36; &#x24; and the five XML entities), resolved as an
-- XML or HTML parser in the application would; numeric references decoded twice for
-- "&amp;#36;". Code points as UTF-8. CDATA markers and comments are removed first: an
-- XML parser reads "${jn<![CDATA[]]>di:" and "${jn<!---->di:" as "${jndi:".
local XML_ENTITIES = { lt = "<", gt = ">", amp = "&", quot = '"', apos = "'" }
local function code_point(cp)
  cp = tonumber(cp)
  if not cp or cp > 0x10FFFF then return nil end
  return utf8(cp)
end
local function dec_ref(d) return code_point(d) end
local function hex_ref(h) return code_point(tonumber(h, 16)) end

-- xml_strip: s without CDATA markers and comments (plain searches: linear).
local function xml_strip(s)
  if find(s, "<![", 1, true) then s = gsub(gsub(s, "<!%[[Cc][Dd][Aa][Tt][Aa]%[", ""), "%]%]>", "") end
  local a = find(s, "<!--", 1, true)
  if not a then return s end
  local out, pos = {}, 1
  while a do
    local e = find(s, "-->", a + 4, true)
    if not e then break end
    out[#out + 1] = sub(s, pos, a - 1)
    pos = e + 3
    a = find(s, "<!--", pos, true)
  end
  out[#out + 1] = sub(s, pos)
  return concat(out)
end

local function decode_entities(s)
  s = xml_strip(s)
  for _ = 1, 2 do
    local d = gsub(s, "&#[xX](%x+);?", hex_ref)
    d = gsub(d, "&#(%d+);?", dec_ref)
    d = gsub(d, "&(%a+);", XML_ENTITIES)
    if d == s then break end
    s = d
  end
  return s
end

add_value = function(acc, v, depth)
  add(acc, v)
  if #v > 1 and looks_json(v) then
    local obj = decode_json(acc, v)
    if obj == nil and find(v, "\\", 1, true) then
      -- not readable as JSON here, but a more lenient parser in the application may
      -- read it: keep the escaped text visible to the signatures
      add(acc, loose_unescape(v))
    end
    if type(obj) == "table" then
      -- JSON nested in string values deeper than this is not walked ("[]" and "{}" hold
      -- nothing to walk)
      if depth >= MAX_JSON_IN_STRING then
        if next(obj) ~= nil then acc.truncated = true end
        return
      end
      flatten(acc, obj, depth + 1)
      json_tokens(acc, v, depth + 1)
    end
  end
end

flatten = function(acc, obj, depth)
  for k, v in pairs(obj) do
    if acc.n >= MAX_ITEMS then
      acc.truncated = true
      return
    end
    if type(k) == "string" then add(acc, k) end
    local t = type(v)
    if t == "string" then
      add_value(acc, v, depth)
    elseif t == "table" then
      flatten(acc, v, depth)
    end
  end
end

local function add_form_value(acc, x)
  if not x or x == "" then return end
  local d = unescape((gsub(x, "+", " ")))
  if find(d, "%", 1, true) then d = unescape(d) end
  add_value(acc, d, 1)
end

local function decode_form(acc, s, meta)
  for pair in s:gmatch("[^&]+") do
    if acc.n >= MAX_ITEMS then
      acc.truncated = true
      return
    end
    local k, v = pair:match("^([^=]*)=?(.*)$")
    add_form_value(acc, k)
    add_form_value(acc, v)
    -- form arguments as the application reads them (decoded once, PHP-style names)
    meta.args = args.add(meta.args, args.decode(k), args.decode(v))
  end
end

-- trim: s without leading and trailing white space. Linear: the pattern
-- "^%s*(.-)%s*$" takes quadratic time on a long value with white space inside it (a
-- multipart Content-Disposition parameter can be as long as the body).
local function trim(s)
  local a = find(s, "%S")
  if not a then return "" end
  local b = #s
  while b > a do
    local c = byte(s, b)
    if c ~= 32 and (c < 9 or c > 13) then break end
    b = b - 1
  end
  return sub(s, a, b)
end

-- Header parameters (RFC 9110, RFC 6266): `; name=token` or `; name="quoted \" string"`.
-- Returns the media type / disposition type (lower case) and a list of { name, value }
-- (names lower case, values as sent), or nil when the parameter list is malformed.
-- disposition (Content-Disposition of a multipart part): browsers send file names as
-- they are (HTML: only CR, LF and '"' are percent-encoded), so a backslash is literal
-- in a quoted value, and an unquoted value runs to the next ";" (trimmed), as in
-- `filename=my file.txt`.
local function parse_params(h, disposition)
  local semi = find(h, ";", 1, true)
  local base = lower(trim(sub(h, 1, (semi or #h + 1) - 1)))
  local list = {}
  if not semi then return base, list end
  local pos, n = semi + 1, #h
  while true do
    local _, e = find(h, "^[%s;]*", pos)
    pos = e + 1
    if pos > n then break end
    local ns, ne = find(h, "^[%w!#%$%%&'%*%+%-%.%^_`|~]+", pos)
    if not ns then return nil end
    local name = lower(sub(h, ns, ne))
    _, e = find(h, "^%s*=%s*", ne + 1)
    if not e then return nil end
    pos = e + 1
    local value
    if byte(h, pos) == 34 then -- quoted string
      local buf, i = {}, pos + 1
      while true do
        local c = byte(h, i)
        if not c then return nil end -- unterminated
        if c == 34 then break end
        if c == 92 and i < n and not disposition then i = i + 1 end -- quoted pair
        buf[#buf + 1] = sub(h, i, i)
        i = i + 1
      end
      value, pos = concat(buf), i + 1
    elseif disposition then
      local vs, ve = find(h, "^[^;]*", pos)
      value, pos = trim(sub(h, vs, ve)), ve + 1
    else
      local vs, ve = find(h, "^[^;%s]*", pos)
      value, pos = sub(h, vs, ve), ve + 1
    end
    _, e = find(h, "^%s*", pos)
    pos = e + 1
    if pos <= n and byte(h, pos) ~= 59 then return nil end -- anything but ";" after a value
    list[#list + 1] = { name, value }
  end
  return base, list
end

-- param: the value of the named parameter, and true when it appears more than once.
local function param(list, name)
  local v, dup = nil, false
  for _, p in ipairs(list) do
    if p[1] == name then
      if v ~= nil then
        dup = true
      else
        v = p[2]
      end
    end
  end
  return v, dup
end

-- next_delim finds the next "--boundary" delimiter line at or after pos. A delimiter
-- starts the body or a line and is followed by "--" (close delimiter) or by optional
-- spaces and a line break. Returns the start of the delimiter (including the line break
-- before it, which belongs to the delimiter), the position after the delimiter line,
-- and whether it is the close delimiter.
local function next_delim(s, delim, pos)
  while true do
    local a, b
    if pos == 1 and sub(s, 1, #delim) == delim then
      a, b = 1, #delim
    else
      local nl = find(s, "\n" .. delim, pos, true)
      if not nl then return nil end
      a, b = nl, nl + #delim
      if a > 1 and byte(s, a - 1) == 13 then a = a - 1 end -- CRLF
    end
    if sub(s, b + 1, b + 2) == "--" then return a, #s + 1, true end
    local _, le = find(s, "^[ \t]*\r?\n", b + 1)
    if le then return a, le + 1, false end
    pos = b + 1 -- the boundary followed by other text is content, not a delimiter
  end
end

local CD_HEADER = "^[Cc][Oo][Nn][Tt][Ee][Nn][Tt]%-[Dd][Ii][Ss][Pp][Oo][Ss][Ii][Tt][Ii][Oo][Nn]%s*:(.*)$"
local CTE_HEADER = "^[Cc][Oo][Nn][Tt][Ee][Nn][Tt]%-[Tt][Rr][Aa][Nn][Ss][Ff][Ee][Rr]%-[Ee][Nn][Cc][Oo][Dd][Ii][Nn][Gg]%s*:(.*)$"
local CT_HEADER = "^[Cc][Oo][Nn][Tt][Ee][Nn][Tt]%-[Tt][Yy][Pp][Ee]%s*:(.*)$"

local function qp_byte(h) return string.char(tonumber(h, 16)) end

-- decode_cte: the content of a part with Content-Transfer-Encoding base64 or
-- quoted-printable decoded (some multipart parsers honour it), or nil.
local function decode_cte(cte, v)
  cte = lower(trim(cte or ""))
  if cte == "base64" then
    local d = ngx.decode_base64((gsub(v, "[%s]", "")))
    if not d then
      -- base64 without padding
      local b = gsub(v, "[%s=]", "")
      d = ngx.decode_base64(b .. string.rep("=", (4 - #b % 4) % 4))
    end
    return d
  elseif cte == "quoted-printable" then
    return (gsub(gsub(v, "=\r?\n", ""), "=(%x%x)", qp_byte))
  end
  return nil
end

-- Multipart: sets meta.anomaly when the structure cannot be parsed unambiguously
-- (missing, empty or repeated boundary parameter, no delimiter, no close delimiter, a
-- part without a header section, repeated or malformed Content-Disposition parameters).
-- A body that starts with the close delimiter has no parts (an empty form).
local function decode_multipart(acc, s, list, meta)
  local boundary, dup = param(list or {}, "boundary")
  if not list or not boundary or boundary == "" or dup then
    meta.anomaly = true
    add(acc, s)
    return
  end
  local delim = "--" .. boundary
  local _, start, close = next_delim(s, delim, 1)
  if not start then
    meta.anomaly = true
    add(acc, s)
    return
  end
  if close then return end
  local parts = 0
  while true do
    local a, nstart, nclose = next_delim(s, delim, start)
    -- no close delimiter: the rest is one part (expected when the body was cut at the limit)
    if not a and not meta.partial then meta.anomaly = true end
    local part = sub(s, start, (a or #s + 1) - 1)
    parts = parts + 1
    if parts > MAX_PARTS then
      meta.anomaly = true
      break
    end
    -- the header section ends at the first empty line (CRLF or LF, whichever is first);
    -- a part that starts with the empty line has no headers
    local hs, he = find("\n" .. part, "\n\r?\n")
    if not hs then
      meta.anomaly = true
      add(acc, part)
    else
      local cd, ncd, cte, pct = nil, 0, nil, nil
      for line in sub(part, 1, hs - 1):gmatch("[^\r\n]+") do
        local v = line:match(CD_HEADER)
        if v then
          cd, ncd = v, ncd + 1
        end
        cte = line:match(CTE_HEADER) or cte
        pct = line:match(CT_HEADER) or pct
      end
      local name, filename
      if cd then
        local _, ps = parse_params(cd, true)
        if not ps or ncd > 1 then meta.anomaly = true end
        ps = ps or {}
        local d1, d2, d3, fnx
        name, d1 = param(ps, "name")
        filename, d2 = param(ps, "filename")
        fnx, d3 = param(ps, "filename*")
        if d1 or d2 or d3 then meta.anomaly = true end
        if fnx then
          add(acc, fnx)
          filename = filename or fnx
        end
      end
      if name then
        add(acc, name)
        local _, depth = gsub(name, "%[", "")
        if depth > MAX_BRACKETS then meta.anomaly = true end
      end
      local content = sub(part, he)
      local decoded = cte and decode_cte(cte, content)
      if filename then
        add(acc, filename)
        -- the start of the file, for FILE_SIGNATURES only
        local f = acc.files
        f[#f + 1] = sub(decoded or content, 1, FILE_PREFIX)
      else
        add_value(acc, content, 1)
        if decoded then add_value(acc, decoded, 1) end
        if pct and find(lower(pct), "xml", 1, true) and (find(content, "&", 1, true) or find(content, "<!", 1, true)) then
          local d = decode_entities(content)
          if d ~= content then add(acc, d) end
        end
        if name then
          -- PHP does not decode Content-Transfer-Encoding; other parsers may, so a
          -- decoded value is an argument value too
          meta.args = args.add(meta.args, name, content)
          if decoded and decoded ~= content then meta.args = args.add(meta.args, name, decoded) end
        end
      end
    end
    if not a or nclose then break end
    start = nstart
  end
end

-- EBCDIC code pages (IBM/cp numbers): their bytes for JSON and form syntax are not ASCII.
local EBCDIC = {}
for _, n in ipairs({
  37,
  273,
  277,
  278,
  280,
  284,
  285,
  290,
  297,
  420,
  423,
  424,
  500,
  870,
  871,
  875,
  880,
  905,
  918,
  1025,
  1026,
  1047,
  1140,
  1141,
  1142,
  1143,
  1144,
  1145,
  1146,
  1147,
  1148,
  1149,
}) do
  EBCDIC[n] = true
end

-- foreign_charset: the charset does not keep ASCII bytes for ASCII characters, so the
-- decoders here would not read the body as the application does (UTF-16/32, UCS-2/4,
-- UTF-7, EBCDIC). ASCII-compatible charsets (UTF-8, EUC-KR, Shift_JIS, GBK, Big5,
-- ISO-8859-*, windows-125x ...) are read as bytes: the JSON and form syntax is ASCII.
local function foreign_charset(cs)
  cs = gsub(lower(trim(cs)), "[%-_%s]", "")
  if
    find(cs, "^utf16")
    or find(cs, "^utf32")
    or find(cs, "^ucs[24]")
    or find(cs, "^utf7")
    or find(cs, "^iso10646")
    or find(cs, "^csucs4")
    or find(cs, "^unicode")
    or find(cs, "^csunicode")
    or find(cs, "ebcdic", 1, true)
  then
    return true
  end
  local num = cs:match("^c?s?ibm(%d+)$") or cs:match("^cp(%d+)$")
  return num ~= nil and EBCDIC[tonumber(num)] == true
end

-- normalise: the normalised text (one item per line) and meta: anomaly, charset,
-- truncated (a normalisation limit), unparsed (JSON the decoder refuses), partial (raw is
-- only the start of the body) and files (starts of multipart file parts).
local function normalise(raw, ctype, partial)
  local acc, meta = { n = 0, seen = {}, files = {} }, { partial = partial or nil }
  ctype = ctype or ""
  local mtype, list = parse_params(ctype)
  if not mtype then mtype = lower(trim(ctype:match("^[^;]*"))) end
  if raw == "" then return "", meta end
  local is_json = find(mtype, "json", 1, true) ~= nil
  local is_form = mtype == "application/x-www-form-urlencoded"
  if is_json or is_form then
    -- a body in an encoding that is not ASCII-compatible, or with NUL bytes, may be
    -- decoded differently by the application than here
    local cs = list and param(list, "charset")
    if
      (cs and foreign_charset(cs))
      or find(raw, "\0", 1, true)
      or sub(raw, 1, 2) == "\254\255"
      or sub(raw, 1, 2) == "\255\254"
    then
      meta.charset = true
    end
  end
  if mtype == "multipart/form-data" then
    decode_multipart(acc, raw, list, meta)
  elseif is_json then
    -- a UTF-8 byte order mark is not part of the document (parsers skip it)
    if sub(raw, 1, 3) == "\239\187\191" then raw = sub(raw, 4) end
    local obj = decode_json(acc, raw)
    if type(obj) == "table" then
      flatten(acc, obj, 1)
      json_tokens(acc, raw, 1)
      -- top-level members with a plain value are arguments too (frameworks such as
      -- Craft CMS and Laravel read JSON bodies as request parameters)
      for k, v in pairs(obj) do
        local t = type(v)
        if type(k) == "string" and (t == "string" or t == "number" or t == "boolean") then
          meta.args = args.add(meta.args, k, tostring(v))
        end
      end
    elseif type(obj) == "string" then
      add_value(acc, obj, 1)
    else
      add(acc, raw)
      -- Declared as JSON but not readable as JSON here (text after the document, for
      -- example): a more lenient parser in the application may still read it, and the
      -- raw text hides escaped characters from the signatures. Its string tokens are
      -- read one by one. The start of a body cut at the limit is not a whole document.
      if obj == nil then
        json_tokens(acc, raw, 1)
        if not acc.truncated and not partial and find(raw, "%S") then meta.unparsed = true end
      end
    end
  elseif is_form then
    decode_form(acc, raw, meta)
  else
    add_value(acc, raw, 1)
    if looks_json(raw) then
      json_tokens(acc, raw, 1)
    elseif find(raw, "&", 1, true) or find(raw, "<!", 1, true) then
      -- XML (SOAP, XML-RPC, SAML) and HTML read character references (&#36;{jndi:),
      -- CDATA sections and comments
      local d = decode_entities(raw)
      if d ~= raw then add(acc, d) end
    end
  end
  -- Body arguments as PHP reads them as well: PHP selects its parser by the Content-Type
  -- up to ";", "," or a space, finds the boundary more loosely and splits multipart
  -- bodies more leniently than the RFC parser above, so an argument hidden from that
  -- parser must still reach rule conditions (see corvus/args.lua).
  local php_type = args.media_type(ctype)
  if php_type == "multipart/form-data" then
    meta.args = args.merge(meta.args, args.multipart(raw, args.boundary(ctype)))
  elseif php_type == "application/x-www-form-urlencoded" and not is_form then
    meta.args = args.merge(meta.args, args.parse(raw))
  end
  if acc.truncated then meta.truncated = true end
  if #acc.files > 0 then
    for i, f in ipairs(acc.files) do
      acc.files[i] = gsub(f, "[\r\n]", " ")
    end
    meta.files = concat(acc.files, "\n")
  end
  acc.n, acc.truncated, acc.seen, acc.files = nil, nil, nil, nil
  -- one item per line; newlines inside values become spaces so ^/$ anchor whole items
  for i = 1, #acc do
    if find(acc[i], "[\r\n]") then acc[i] = gsub(acc[i], "[\r\n]", " ") end
  end
  return concat(acc, "\n"), meta
end

-- ------------------------------------------------------------------ API

-- text(max): normalised body text for rule conditions (cached per request).
-- Returns text, nil, meta; or nil + reason ("encoded", "unreadable", "too_large": a body
-- whose Content-Length is above max, not read). A body that turned out larger than max
-- while it was read gives the text of its first max bytes, with meta.partial set.
function _M.text(max)
  local ctx = ngx.ctx
  if ctx.corvus_body_text ~= nil then
    if ctx.corvus_body_text == false then return nil, ctx.corvus_body_err end
    return ctx.corvus_body_text, nil, ctx.corvus_body_meta
  end
  local has_body = may_have_body()
  if has_body then
    local enc = ngx.var.http_content_encoding
    if enc and enc ~= "" and lower(enc) ~= "identity" then
      ctx.corvus_body_text, ctx.corvus_body_err = false, "encoded"
      return nil, "encoded"
    end
  end
  local raw, x = read_raw(max, has_body)
  if not raw then
    ctx.corvus_body_text, ctx.corvus_body_err = false, x
    return nil, x
  end
  -- nothing to normalise (no body: most requests)
  local text, meta
  if raw == "" and not x then
    text, meta = "", {}
  else
    text, meta = normalise(raw, ngx.var.content_type, x)
  end
  ctx.corvus_body_text, ctx.corvus_body_meta = text, meta
  return text, nil, meta
end

-- args(max): the body's arguments for rule conditions: map of normalised name → list of
-- values (see corvus/args.lua) from urlencoded and multipart forms (file parts are not
-- arguments) and the top-level members of a JSON object. Returns nil + reason when the
-- body is not read (as text).
function _M.args(max)
  local text, err, meta = _M.text(max)
  if not text then return nil, err end
  return (meta and meta.args) or args.EMPTY
end

-- state(max): how completely the body can be inspected, for rules (field
-- "http.body_state"): "none" (no body), "complete", "too_large" (above the limit: not
-- read, or only its start inspected) or "uninspectable" (compressed, unreadable, in a
-- charset the decoders cannot read, malformed multipart, JSON the decoder refuses, or a
-- normalisation limit reached).
function _M.state(max)
  local text, err, meta = _M.text(max)
  if not text then return err == "too_large" and "too_large" or "uninspectable" end
  if meta.partial then return "too_large" end
  if meta.anomaly or meta.charset or meta.truncated or meta.unparsed then return "uninspectable" end
  if text == "" then return "none" end
  return "complete"
end

-- match: the id of the first signature (of those keep accepts, when given, and not in
-- the set skip) that matches text, or nil and whether a signature could not be evaluated.
local function match(text, keep, skip)
  local regex_err = false
  for _, s in ipairs(SIGNATURES) do
    if (not keep or keep[s[1]]) and not (skip and skip[s[1]]) then
      -- nil, nil, err when the match could not be completed (PCRE match limit): the
      -- text was not checked against this signature, which is not "no match"
      local from, _, rerr = re_find(text, s[2], s[3])
      if from then return s[1] end
      if rerr then regex_err = true end
    end
  end
  return nil, regex_err
end

-- inspect(max, skip): returns a signature id when the body matches, an id from UNINSPECTED
-- when the body was read but could not be inspected completely, "multipart-anomaly" for
-- a malformed multipart body, or nil; and, second, true when the body is above the limit
-- (not read, or only its start inspected; for such a body the first result is only ever
-- a signature that matched that start, an id from UNINSPECTED or the anomaly).
-- skip (optional): set of ids left out (security rules with a skip action, security
-- exceptions): those signatures are not matched and those results are not returned,
-- except the NEVER_SKIP results.
local function inspect(max, skip)
  local text, err, meta = _M.text(max)
  if not text then
    if err == "too_large" then return nil, true end
    return err, false
  end
  local partial = meta.partial == true
  if meta.anomaly then return "multipart-anomaly", partial end
  local regex_err = false
  if text ~= "" then
    local id, rerr = match(text, nil, skip)
    if id then return id, partial end
    regex_err = rerr
  end
  if meta.files then
    local id, rerr = match(meta.files, FILE_SIGNATURES, skip)
    if id then return id, partial end
    regex_err = regex_err or rerr
  end
  if meta.charset then return "unsupported-charset", partial end
  if meta.truncated then return "items-overflow", partial end
  if meta.unparsed then return "unparsed-json", partial end
  if regex_err then return "regex-error", partial end
  return nil, partial
end

-- Returns the result (or nil), whether the body was above max, and the result the skip
-- set left out (body:encoded), if any.
function _M.inspect(max, skip)
  local sig, too_large = inspect(max, skip)
  if sig and skip and skip[sig] and not _M.NEVER_SKIP[sig] then return nil, too_large, sig end
  return sig, too_large
end

-- header_items: the request headers as items (one per line), cookies split into names
-- and values; percent-encoded values also decoded (twice, for double encoding).
local function decoded(acc, v)
  acc[#acc + 1] = v
  if find(v, "%", 1, true) then
    local d = unescape(v)
    acc[#acc + 1] = d
    if find(d, "%", 1, true) then acc[#acc + 1] = unescape(d) end
  end
end

local function header_items(h)
  local acc = {}
  h = h or ngx.req.get_headers(0, true)
  for name, vs in pairs(h or {}) do
    if type(vs) ~= "table" then vs = { vs } end
    local cookie = lower(name) == "cookie"
    for _, v in ipairs(vs) do
      if type(v) == "string" then
        if cookie then
          for pair in v:gmatch("[^;]+") do
            local k, cv = pair:match("^%s*([^=]*)=?(.*)$")
            decoded(acc, trim(k))
            decoded(acc, trim(cv))
          end
        else
          decoded(acc, v)
        end
      end
    end
  end
  for i = 1, #acc do
    if find(acc[i], "[\r\n]") then acc[i] = gsub(acc[i], "[\r\n]", " ") end
  end
  return concat(acc, "\n")
end

-- inspect_headers(): "header:<signature id>" when a request header or cookie matches a
-- signature (Log4Shell payloads are usually sent in the User-Agent, Referer or
-- X-Forwarded-For; serialized objects in cookies), "regex-error" when a signature could
-- not be evaluated, or nil. skip: as for inspect.
--
-- Most requests carry nothing any signature could match, and building the header items
-- costs more than the rest of the rewrite phase. So the headers are first tested as one
-- string (HTTP/1: the raw header block; HTTP/2 and HTTP/3: the header values joined)
-- against the gate of the signature list (see HEADER_GATES): only when it passes are the
-- items built and the signatures matched. Every item (a header value, a cookie name or
-- value, trimmed) is a substring of that string, bounded by characters that are neither
-- "%" nor hex digits (":", white space, CR, LF, ";", "="). ngx.unescape_uri decodes each
-- "%XX" in place and keeps everything else, so the string decoded once (twice) holds the
-- items decoded once (twice) as substrings too. A gate literal found in an item is
-- therefore found in one of the three forms of the string.

-- gate_open: whether the gate finds its string in s (or could not be evaluated).
local function gate_open(gate, s)
  local from, _, err = re_find(s, gate, "joi")
  return from ~= nil or err ~= nil
end

local function header_gate_open(gate, s)
  if gate_open(gate, s) then return true end
  if not find(s, "%", 1, true) then return false end
  s = unescape(s)
  if gate_open(gate, s) then return true end
  if not find(s, "%", 1, true) then return false end
  return gate_open(gate, unescape(s))
end
_M._header_gate_open = function(s) return HEADER_GATE == nil or header_gate_open(HEADER_GATE, s) end -- tests

-- header_string: the request headers as one string for the gate (and the header table,
-- when it had to be read for that).
local function header_string()
  local v = ngx.req.http_version()
  if v == 1.1 or v == 1.0 then
    local ok, raw = pcall(ngx.req.raw_header, true)
    if ok and type(raw) == "string" then return raw end
  end
  local h = ngx.req.get_headers(0, true)
  local out = {}
  for _, vs in pairs(h or {}) do
    if type(vs) == "table" then
      for _, x in ipairs(vs) do
        if type(x) == "string" then out[#out + 1] = x end
      end
    elseif type(vs) == "string" then
      out[#out + 1] = vs
    end
  end
  return concat(out, "\n"), h
end

function _M.inspect_headers(skip)
  local h
  local gate = HEADER_GATE
  if gate then
    local s
    s, h = header_string()
    if not header_gate_open(gate, s) then return nil end
  end
  local text = header_items(h)
  if text == "" then return nil end
  local id, rerr = match(text, nil, skip)
  if id then return "header:" .. id end
  if rerr then return "regex-error" end
  return nil
end

-- set_signatures replaces the signature list with the active rule bundle's
-- ({id, pattern, options}); invalid patterns are skipped, an empty result keeps the
-- built-in list.
function _M.set_signatures(list)
  if type(list) ~= "table" then return end
  local out = {}
  for _, s in ipairs(list) do
    if type(s) == "table" and type(s.id) == "string" and type(s.pattern) == "string" then
      local opts = (type(s.options) == "string" and s.options ~= "") and s.options or "jo"
      -- ngx.re.find returns nil, nil, err for a pattern PCRE rejects
      local ok, _, _, err = pcall(re_find, "", s.pattern, opts)
      if ok and not err then
        out[#out + 1] = { s.id, s.pattern, opts }
      else
        ngx.log(ngx.ERR, "corvus body: invalid signature ", s.id, " ignored")
      end
    end
  end
  if #out > 0 then
    SIGNATURES = out
    HEADER_GATE = header_gate(out)
  end
end

-- Exposed for tests: whether the signature list has a header gate.
function _M._has_header_gate() return HEADER_GATE ~= nil end

-- Exposed for tests.
_M._normalise = normalise
_M.FILE_PREFIX = FILE_PREFIX
_M._parse_params = parse_params
_M.MAX_ITEMS = MAX_ITEMS

return _M
