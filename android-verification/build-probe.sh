#!/usr/bin/env bash
set -euo pipefail
base="$(cd "$(dirname "$0")" && pwd)"
probe="$base/probe"
sdk="${ANDROID_HOME:?Android SDK required}"
bt="$sdk/build-tools/35.0.0"
api="$sdk/platforms/android-35/android.jar"
mkdir -p "$probe/classes" "$probe/dex"
javac --release 8 -cp "$api" -d "$probe/classes" "$probe/src/DnsProbe.java"
mapfile -t classes < <(find "$probe/classes" -name '*.class' -print | sort)
"$bt/d8" --min-api 26 --lib "$api" --output "$probe/dex" "${classes[@]}"
"$bt/aapt2" link -I "$api" --manifest "$probe/AndroidManifest.xml" -o "$probe/probe-unsigned.apk"
(cd "$probe/dex" && zip -q -u "$probe/probe-unsigned.apk" classes.dex)
if ! test -s "$probe/probe.keystore"; then
  keytool -genkeypair -keystore "$probe/probe.keystore" -storepass android -keypass android \
    -alias dnsprobe -dname "CN=Local Android DNS Test" -keyalg RSA -keysize 2048 -validity 30
fi
"$bt/zipalign" -f 4 "$probe/probe-unsigned.apk" "$probe/probe-aligned.apk"
"$bt/apksigner" sign --ks "$probe/probe.keystore" --ks-pass pass:android --out "$probe/probe.apk" "$probe/probe-aligned.apk"
