#!/usr/bin/env bash
set -eu
base="$(cd "$(dirname "$0")" && pwd)"
app="br.preguicadox.app"
probe="br.preguicadox.dnsprobe/.DnsProbe"
apk="${APP_APK:-$base/../Preguica-do-X-0.1.0-teste.apk}"
mkdir -p "$base/logs"
adb wait-for-device
for attempt in $(seq 1 120); do
    if [[ $(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]]; then break; fi
    sleep 3
done
adb shell getprop ro.build.version.release | tee "$base/logs/android-version.txt"
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb shell settings put global private_dns_mode off
adb install -r "$apk"
adb install -r "$base/probe/probe.apk"
adb shell am instrument -w -e mode baseline "$probe" | tee "$base/logs/baseline.txt"
adb shell am start -W -n "$app/.MainActivity"
python3 "$base/tap.py" "Ativar proteção"
python3 "$base/tap.py" "android:id/button1"
for attempt in $(seq 1 30); do
    if adb shell ip addr show tun0 | grep -q '192.0.2.1'; then break; fi
    sleep 1
done
adb shell ip addr show tun0 | tee "$base/logs/tunnel.txt"
adb shell logcat -d -s PreguicaDoX | tee "$base/logs/protection.log"
set +e
adb shell am instrument -w -e mode vpn "$probe" | tee "$base/logs/vpn.txt"
probe_status=${PIPESTATUS[0]}
set -e
adb shell logcat -d -b all -v threadtime > "$base/logs/logcat.txt"
grep -Ei 'FATAL EXCEPTION|AndroidRuntime|Process.*br\.preguicadox|PreguicaDoX|Fatal signal|OutOfMemory' \
    "$base/logs/logcat.txt" | tail -100 > "$base/logs/errors.txt" || true
if [[ "$probe_status" != 0 ]]; then
    cat "$base/logs/errors.txt" >&2
    exit "$probe_status"
fi
adb shell dumpsys activity services "$app" > "$base/logs/services.txt"
adb shell dumpsys meminfo "$app:vpn" > "$base/logs/vpn-memory.txt"
