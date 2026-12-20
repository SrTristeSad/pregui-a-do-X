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

vpn_active() {
    adb shell ip addr show tun0 2>/dev/null | grep -q '192.0.2.1'
}

assert_vpn() {
    if [[ "$1" == "on" ]] && ! vpn_active; then
        echo "O túnel deixou de existir durante a amostra ativa." >&2
        exit 1
    fi
    if [[ "$1" == "off" ]] && vpn_active; then
        echo "O túnel continuou ativo durante a amostra de controle." >&2
        exit 1
    fi
}

collect() {
    label="$1"
    screen_off
    sleep 20
    assert_vpn "$label"
    adb shell dumpsys batterystats --reset >/dev/null
    date -u +'%FT%TZ' > "$base/logs/$label-time.txt"
    sleep "$seconds"
    assert_vpn "$label"
    date -u +'%FT%TZ' >> "$base/logs/$label-time.txt"
    adb shell dumpsys batterystats "$app" > "$base/logs/$label-battery.txt"
    adb shell dumpsys meminfo "$app" > "$base/logs/$label-memory.txt"
    adb shell dumpsys meminfo "$app:vpn" > "$base/logs/$label-vpn-memory.txt"
    adb shell dumpsys power > "$base/logs/$label-power.txt"
    adb shell dumpsys activity services "$app" > "$base/logs/$label-services.txt"
    for log in "$base/logs/$label-time.txt" "$base/logs/$label-battery.txt" "$base/logs/$label-memory.txt" "$base/logs/$label-vpn-memory.txt"; do
        echo "== $(basename "$log") =="
        grep -Ei 'CPU|partial wake|TOTAL PSS|TOTAL SWAP PSS|^[[:digit:]]{4}-|Screen off|Estimated power|foreground service|Uid ' "$log" | head -30 || true
    done
}

adb shell dumpsys battery unplug
trap 'adb shell dumpsys battery reset >/dev/null || true' EXIT
adb shell dumpsys package "$app" | grep -m1 'userId='
open_app
collect on
open_app
python3 "$base/tap.py" "Desativar proteção"
sleep 3
if vpn_active; then
    echo "O botão removeu a solicitação de início, mas o túnel continuou ativo."
    adb shell dumpsys activity services "$app" > "$base/logs/stop-button-services.txt"
    if [[ "${REQUIRE_STOP_BUTTON:-0}" == 1 ]]; then exit 1; fi
    adb shell am force-stop "$app"
    for attempt in $(seq 1 20); do
        if ! vpn_active; then break; fi
        sleep 1
    done
    assert_vpn off
    open_app
fi
collect off
