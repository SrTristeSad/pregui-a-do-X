#!/usr/bin/env bash
# Builds and runs the android-core unit tests on the JVM. No Android SDK or Gradle needed.
#
# Requires kotlinc (set KOTLINC to its path if it is not on PATH) and a JDK with keytool.
# Run from anywhere: the script changes to the repository root itself.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KOTLINC="${KOTLINC:-kotlinc}"
PASSWORD="changeit"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Self-signed certificate for localhost, used only by the DoH/DoT tests.
keytool -genkeypair -alias localhost -keyalg RSA -keysize 2048 -validity 2 \
  -dname "CN=localhost" -ext "SAN=dns:localhost,ip:127.0.0.1" \
  -storetype PKCS12 -keystore "$WORK/server.p12" -storepass "$PASSWORD" -keypass "$PASSWORD" >/dev/null 2>&1
keytool -exportcert -alias localhost -keystore "$WORK/server.p12" -storepass "$PASSWORD" \
  -file "$WORK/localhost.cer" >/dev/null 2>&1
keytool -importcert -noprompt -alias localhost -file "$WORK/localhost.cer" \
  -storetype PKCS12 -keystore "$WORK/trust.p12" -storepass "$PASSWORD" >/dev/null 2>&1

cd "$ROOT"
mapfile -t SOURCES < <(find android-core/src/main/kotlin android-core/src/test/kotlin -name '*.kt' | sort)
"$KOTLINC" -include-runtime -d "$WORK/android-core-tests.jar" "${SOURCES[@]}"

java \
  -Djavax.net.ssl.trustStore="$WORK/trust.p12" \
  -Djavax.net.ssl.trustStoreType=PKCS12 \
  -Djavax.net.ssl.trustStorePassword="$PASSWORD" \
  -Ddnstest.keystore="$WORK/server.p12" \
  -jar "$WORK/android-core-tests.jar"
