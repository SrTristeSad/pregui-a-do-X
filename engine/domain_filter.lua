-- DNS domain rules: exact domains and their subdomains.
local M = {}
local function normalize(s)
  if type(s) ~= "string" then return nil end
  s = s:lower():gsub("%.$", "")
  if #s == 0 or #s > 253 or s:find("[^a-z0-9%.%-]") or s:find("%.%.") then return nil end
  if s:sub(1,1) == "." then return nil end
  for label in s:gmatch("[^.]+") do
    if #label > 63 or label:sub(1,1) == "-" or label:sub(-1) == "-" then return nil end
  end
  return s
end
function M.new()
  local blocked, allowed = {}, {}
  local filter = {}
  function filter:add(domain, exception)
    domain = normalize(domain)
    if not domain then return false end
    local target = exception and allowed or blocked
    target[domain] = true
    return true
  end
  function filter:import(line)
    line = line:match("^%s*(.-)%s*$")
    local exception = line:sub(1,2) == "@@"
    if exception then line = line:sub(3) end
    local domain = line:match("^||([%w%.%-]+)%^$")
    if not domain and not exception then
      domain = line:match("^0%.0%.0%.0%s+([%w%.%-]+)$") or line:match("^127%.0%.0%.1%s+([%w%.%-]+)$") or line:match("^([%w%.%-]+)$")
    end
    if not domain or not domain:find("%.") then return false end
    return self:add(domain, exception)
  end
  function filter:check(domain)
    domain = normalize(domain)
    if not domain then return false, "invalid" end
    local suffix, hit = domain, false
    while suffix do
      if allowed[suffix] then return false, "exception" end
      if blocked[suffix] then hit = true end
      suffix = suffix:match("^[^.]+%.(.+)$")
    end
    return hit, hit and "blocked" or "allowed"
  end
  return filter
end
return M
