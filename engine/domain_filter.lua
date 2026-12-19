-- DNS domain rules: exact domains and their subdomains.
--
-- Supported rule formats (one per line):
--   ||example.org^            block example.org and every subdomain (ABP style)
--   @@||example.org^          exception: never block example.org or its subdomains
--   0.0.0.0 example.org       block (hosts style; 127.0.0.1 is accepted too)
--   example.org               block (plain domain)
-- Lines starting with "!" or "#" are comments. A hosts-style trailing comment
-- ("0.0.0.0 x.org # note") is removed. Rules with options ("$script") or cosmetic
-- filters ("##.ad") are rejected on purpose: ignoring their options would block more
-- than the list intends.
--
-- Lookup verdicts: "blocked", "allowed", "exception" (an exception matched) or "invalid".
-- The Kotlin port in android-core must produce the same verdicts for
-- tests/rules_conformance.txt.

local M = {}

local function trim(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- Validates and normalizes a DNS name: lowercase ASCII, no trailing dot, valid labels.
-- Characters are checked before lowercasing so no non-ASCII byte can become ASCII.
local function normalize(s)
  if type(s) ~= "string" or #s == 0 or #s > 254 then return nil end
  if s:find("[^A-Za-z0-9%._%-]") then return nil end
  s = s:lower():gsub("%.$", "")
  if #s == 0 or #s > 253 then return nil end
  if s:find("%.%.") or s:sub(1, 1) == "." or s:sub(-1) == "." then return nil end
  for label in s:gmatch("[^.]+") do
    if #label > 63 or label:sub(1, 1) == "-" or label:sub(-1) == "-" then return nil end
  end
  return s
end

-- An all-numeric last label means an IP address (or junk such as "0.0.0.0"), not a domain.
local function has_numeric_tld(name)
  local tld = name:match("([^.]+)$")
  return tld ~= nil and tld:find("^%d+$") ~= nil
end

function M.new()
  local blocked, allowed = {}, {}
  local filter = {}

  -- Adds a rule. Returns true, or false and "invalid" when the name is not a domain.
  function filter:add(domain, exception)
    local name = normalize(domain)
    if not name or has_numeric_tld(name) then return false, "invalid" end
    if exception then
      allowed[name] = true
    else
      blocked[name] = true
    end
    return true
  end

  -- Parses one list line. Returns true when a rule was added; otherwise false and a reason:
  -- "comment", "unsupported" or "invalid".
  function filter:import(line)
    if type(line) ~= "string" then return false, "invalid" end
    line = trim(line)
    if line == "" or line:find("^[!#]") then return false, "comment" end
    line = trim(line:gsub("%s+#.*$", ""))

    local exception = line:sub(1, 2) == "@@"
    if exception then line = line:sub(3) end

    local domain = line:match("^||([%w%._%-]+)%^$")
    if not domain and not exception then
      domain = line:match("^0%.0%.0%.0%s+([%w%._%-]+)$")
        or line:match("^127%.0%.0%.1%s+([%w%._%-]+)$")
        or line:match("^([%w%._%-]+)$")
    end
    if not domain or not domain:find("%.") then return false, "unsupported" end
    return self:add(domain, exception)
  end

  -- Checks a query name. Returns true only for "blocked".
  -- An exception on the name or any parent domain wins over every block rule.
  function filter:check(domain)
    local name = normalize(domain)
    if not name then return false, "invalid" end
    local hit, suffix = false, name
    while suffix do
      if allowed[suffix] then return false, "exception" end
      if blocked[suffix] then hit = true end
      suffix = suffix:match("^[^.]+%.(.+)$")
    end
    if hit then return true, "blocked" end
    return false, "allowed"
  end

  return filter
end

return M
