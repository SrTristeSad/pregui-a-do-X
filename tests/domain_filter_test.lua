-- Run from the repository root: lua5.4 tests/domain_filter_test.lua
package.path = "./engine/?.lua;" .. package.path
local domain_filter = require("domain_filter")

local failures = 0
local function check_true(name, condition)
  if not condition then
    failures = failures + 1
    print("FAIL: " .. name)
  end
end

-- Focused unit checks: these name the behaviour each rule protects.
do
  local f = domain_filter.new()
  check_true("ABP rule is accepted", f:import("||ads.example.org^"))
  check_true("ABP exception is accepted", f:import("@@||safe.ads.example.org^"))
  check_true("hosts 0.0.0.0 rule is accepted", f:import("0.0.0.0 tracker.example.org"))
  check_true("options rule is rejected", not f:import("||example.org^$script"))
  check_true("cosmetic rule is rejected", not f:import("example.org##.ad"))
  check_true("ABP subdomain is blocked", f:check("ADS.EXAMPLE.ORG."))
  check_true("nested subdomain is blocked", f:check("a.ads.example.org"))
  check_true("exception beats block", not f:check("safe.ads.example.org"))
  check_true("sibling of a blocked name is allowed", not f:check("notads.example.org"))
  check_true("hosts rule blocks its domain", f:check("tracker.example.org"))
  check_true("parent of a blocked name is allowed", not f:check("example.org"))
  check_true("empty label is invalid", not f:check("bad..example.org"))
end

do
  local f = domain_filter.new()
  check_true("IP address is not a rule", not f:import("1.2.3.4"))
  check_true("0.0.0.0 0.0.0.0 line is not a rule", not f:import("0.0.0.0 0.0.0.0"))
  check_true("comment line is not a rule", not f:import("! Title: list"))
  check_true("hosts trailing comment is stripped",
    f:import("0.0.0.0 inline.example.org # note") and f:check("inline.example.org"))
end

-- Shared table: the Kotlin DomainFilter runs the same file and must agree.
local function run_conformance(path)
  local f = domain_filter.new()
  local cases = 0
  for line in io.lines(path) do
    if line:find("%S") and not line:find("^#") then
      local action, input, expected = line:match("^(%a+) | (.-) | (%S+)$")
      if not action then
        failures = failures + 1
        print("FAIL: malformed row: " .. line)
      else
        cases = cases + 1
        local got
        if action == "import" then
          got = tostring(f:import(input) == true)
        elseif action == "check" then
          local _, reason = f:check(input)
          got = reason
        else
          got = "unknown action"
        end
        if got ~= expected then
          failures = failures + 1
          print(string.format("FAIL: %s '%s' expected %s, got %s", action, input, expected, got))
        end
      end
    end
  end
  return cases
end

local cases = run_conformance("tests/rules_conformance.txt")

if failures > 0 then
  print(string.format("%d failure(s)", failures))
  os.exit(1)
end
print(string.format("domain filter tests passed (%d conformance cases)", cases))
