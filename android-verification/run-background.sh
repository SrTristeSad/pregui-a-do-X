#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")" && pwd)"
app="br.preguicadox.app"
seconds="${1:-90}"
mkdir -p "$base/logs"

screen_off() {
    adb shell input keyevent KEYCODE_HOME
    adb shell input keyevent KEYCODE_SLEEP
}
open_app() {
    adb shell input keyevent KEYCODE_WAKEUP
    adb shell wm dismiss-keyguard
    adb shell am start -W -n "$app/.MainActivity" >/dev/null
}

collect() {
    label="$1"
    screen_off
    sleep 20
    adb shell dumpsys batterystats --reset >/dev/null
    date -u +'%FT%TZ' > "$base/logs/$label-time.txt"
    sleep "$seconds"
    date -u +'%FT%TZ' >> "$base/logs/$label-time.txt"
    adb shell dumpsys batterystats "$app" > "$base/logs/$label-battery.txt"
    adb shell dumpsys meminfo "$app" > "$base/logs/$label-memory.txt"
    adb shell dumpsys power > "$base/logs/$label-power.txt"
    adb shell dumpsys activity services "$app" > "$base/logs/$label-services.txt"
    for log in "$base/logs/$label-time.txt" "$base/logs/$label-battery.txt" "$base/logs/$label-memory.txt"; do
        echo "== $(basename "$log") =="
        grep -Ei 'CPU|partial wake|TOTAL PSS|TOTAL SWAP PSS|^[[:digit:]]{4}-|Screen off|Estimated power|foreground service|Uid ' "$log" | head -30 || true
    done
}

adb shell dumpsys battery unplug
trap 'adb shell dumpsys battery reset >/dev/null || true' EXIT
open_app
collect on
open_app
python3 "$base/tap.py" "Desativar proteção"
collect off
