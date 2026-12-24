#!/usr/bin/env bash
# Build and sign the companion app -> companion/out/netgate-companion.apk
# Asks for the keystore password first; it only ever travels through pipes
# (never argv, environment or disk).
#   KEYSTORE=path  KEY_ALIAS=name (only for a keystore with several keys)
set -euo pipefail
cd "$(dirname "$0")"

SDK=${ANDROID_HOME:-/opt/android/sdk}
BT=${BUILD_TOOLS:-$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 | sort -V | tail -1)}
JAR=$SDK/platforms/android-36/android.jar
KEYSTORE=${KEYSTORE:-$HOME/Documents/state-of-the-art_release.keystore}
KEY_ALIAS=${KEY_ALIAS:-}
OUT=out
APK=$OUT/netgate-companion.apk

[ -f "$JAR" ] || { echo "DEP: $JAR not found (sdkmanager 'platforms;android-36')"; exit 1; }
[ -f "$KEYSTORE" ] || { echo "DEP: keystore $KEYSTORE not found (KEYSTORE=...)"; exit 1; }
{ : </dev/tty; } 2>/dev/null || { echo "The keystore password is asked on a terminal: run this script in one"; exit 1; }

read -rsp "Password for $KEYSTORE: " KSPASS </dev/tty
echo
list=$(keytool -J-Duser.language=en -list -keystore "$KEYSTORE" \
  -storepass:file <(printf '%s\n' "$KSPASS") 2>/dev/null) ||
  { echo "Wrong password, or the keystore is not readable"; exit 1; }
aliases=$(sed -n 's/, .*PrivateKeyEntry.*//p' <<<"$list")
if [ -z "$KEY_ALIAS" ]; then
  [ "$(wc -l <<<"$aliases")" = 1 ] ||
    { printf 'Several keys, choose one with KEY_ALIAS=...:\n%s\n' "$aliases"; exit 1; }
  KEY_ALIAS=$aliases
fi

echo "== compile =="
rm -rf "$OUT"
mkdir -p "$OUT/gen" "$OUT/classes" "$OUT/dex"
"$BT/aapt2" compile --dir res -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/base.apk" -I "$JAR" --manifest AndroidManifest.xml \
  --java "$OUT/gen" "$OUT/res.zip"
find src "$OUT/gen" -name '*.java' -print0 | xargs -0 javac -nowarn -Xlint:-options \
  --release 11 -encoding UTF-8 -classpath "$JAR" -d "$OUT/classes"
find "$OUT/classes" -name '*.class' -print0 | xargs -0 "$BT/d8" --release \
  --min-api 31 --lib "$JAR" --output "$OUT/dex"
(cd "$OUT/dex" && zip -qX ../base.apk classes.dex)

echo "== sign ($KEY_ALIAS) =="
"$BT/zipalign" -f -P 16 4 "$OUT/base.apk" "$OUT/aligned.apk"
"$BT/apksigner" sign --ks "$KEYSTORE" --ks-key-alias "$KEY_ALIAS" \
  --ks-pass file:<(printf '%s\n' "$KSPASS") \
  --v4-signing-enabled false --out "$APK" "$OUT/aligned.apk"
unset KSPASS
"$BT/apksigner" verify --print-certs "$APK" | grep -E "certificate (DN|SHA-256)"
echo "done: companion/$APK ($(stat -c %s "$APK") bytes)"
