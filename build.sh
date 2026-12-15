#!/usr/bin/env bash
# Build warp-masque.apk:
#   gomobile bind (Go core -> android/libs/warpcore.aar)
#   -> Gradle (Kotlin + Jetpack Compose / Material3 UI) assembleRelease
#
# Required tools (override via environment):
#   go, gomobile, gobind   (go install golang.org/x/mobile/cmd/gomobile@latest)
#   JAVA_HOME              JDK 17
#   ANDROID_HOME           SDK with platforms/android-34, build-tools/34.0.0, ndk/26.*
#   gradle                 8.9+ on PATH, or use the bundled ./gradlew
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$PWD"

: "${JAVA_HOME:?set JAVA_HOME to a JDK 17}"
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
export PATH="$JAVA_HOME/bin:$PATH"
NDK="$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)"
export ANDROID_NDK_HOME="$NDK"

echo "== gomobile bind (arm64 + arm)"
mkdir -p android/libs
(cd core && gomobile bind -target=android/arm64,android/arm -androidapi 26 \
    -o "$ROOT/android/libs/warpcore.aar" ./warpcore)

echo "== signing key"
mkdir -p "$ROOT/signing"
if [ -f "$ROOT/signing/keystore.properties" ]; then
    echo "using formal release key from signing/keystore.properties"
    KEYSTORE=""
else
    KEYSTORE="$ROOT/signing/debug.keystore"
fi
if [ -n "$KEYSTORE" ] && [ ! -f "$KEYSTORE" ]; then
    keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=WARP MASQUE Debug,O=Uty,C=CN" >/dev/null 2>&1
    echo "generated $KEYSTORE (keep it: future builds must use the same key to upgrade in place)"
fi

echo "== gradle assembleRelease"
echo "sdk.dir=$ANDROID_HOME" > local.properties
# preferIPv4Stack for the Gradle client only: on some sandboxed VMs Java's
# dual-stack sockets cannot reach the daemon on loopback. The daemon must
# NOT get it, or it cannot resolve IPv6-only proxy hosts for downloads.
export GRADLE_OPTS="${GRADLE_OPTS:-} -Djava.net.preferIPv4Stack=true"
GRADLE_ARGS=(-Dorg.gradle.jvmargs="-Xmx2g -Dfile.encoding=UTF-8")
if [ -x ./gradlew ]; then
    ./gradlew :android:assembleRelease "${GRADLE_ARGS[@]}"
else
    gradle :android:assembleRelease "${GRADLE_ARGS[@]}"
fi
cp android/build/outputs/apk/release/android-release.apk "$ROOT/warp-masque.apk"
"$ANDROID_HOME/build-tools/34.0.0/apksigner" verify --verbose "$ROOT/warp-masque.apk" | head -5
ls -la "$ROOT/warp-masque.apk"
echo "DONE: $ROOT/warp-masque.apk"
