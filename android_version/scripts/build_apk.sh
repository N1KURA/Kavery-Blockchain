#!/bin/bash
# Сборка APK из готовых libkavery_android.so — рецепт без Gradle:
#   javac -> d8 (classes.dex) -> aapt2 link (manifest) -> влить dex+lib
#   -> zipalign -> apksigner (v2+v3).
#
# Ожидает:
#   ANDROID_SDK_ROOT — корень SDK;
#   BUILD_TOOLS      — каталог build-tools (aapt2/d8/zipalign/apksigner);
#   PLATFORM_JAR     — android.jar (platforms/android-34/android.jar);
#   JAVA_HOME        — java 17+ (javac/keytool);
#
# Результат: dist/kavery-1.5.15.0.apk (относительно android_version/)
set -ex

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BT="${BUILD_TOOLS:?BUILD_TOOLS не задан}"
PLATFORM_JAR="${PLATFORM_JAR:?PLATFORM_JAR не задан}"

VERSION_NAME="1.5.15.0"
VERSION_CODE=175
OUT_DIR="$ROOT/dist"
WORK_DIR="$OUT_DIR/work"
mkdir -p "$WORK_DIR"

MANIFEST="$ROOT/app-android/AndroidManifest.xml"
JAVA_DIR="$ROOT/app-android/java"
KS="$ROOT/keystore/kavery-release.keystore"
KS_PASS="$(cat "$ROOT/keystore/keystore.txt")"
SO64="$ROOT/kavery-bridge/target/aarch64-linux-android/release/libkavery_android.so"
SO32="$ROOT/kavery-bridge/target/armv7-linux-androideabi/release/libkavery_android.so"

test -f "$SO64" || { echo "нет $SO64 — сначала build_so_android.sh"; exit 1; }
test -f "$SO32" || { echo "нет $SO32 — сначала build_so_android.sh"; exit 1; }

# 1) Java -> class -> dex -----------------------------------------------------
CLASSES="$WORK_DIR/classes"
mkdir -p "$CLASSES"
javac -source 8 -target 8 -bootclasspath "$PLATFORM_JAR" \
      -classpath "$PLATFORM_JAR" -d "$CLASSES" \
      $(find "$JAVA_DIR" -name '*.java')

"$BT/d8" --release \
         --lib "$PLATFORM_JAR" --min-api 24 \
         --output "$WORK_DIR" \
         $(find "$CLASSES" -name '*.class')

# 2) manifest -> base APK -----------------------------------------------------
AAPT2_OUT="$WORK_DIR/base.apk"
"$BT/aapt2" link -o "$AAPT2_OUT" \
    -I "$PLATFORM_JAR" \
    --manifest "$MANIFEST" \
    --min-sdk-version 24 \
    --target-sdk-version 30 \
    --version-code "$VERSION_CODE" \
    --version-name "$VERSION_NAME" \
    --auto-add-overlay

# 3) влить classes.dex и native libs -----------------------------------------
#    каждая запись переписывается с той же компрессией (DEFLATED);
#    .so извлекаются при установке (extractNativeLibs=true), zipalign выровняет
python3 - "$AAPT2_OUT" "$WORK_DIR/classes.dex" "$SO64" "$SO32" <<'PY'
import sys, zipfile
apk, dex, so64, so32 = sys.argv[1:5]
with zipfile.ZipFile(apk) as z:
    entries = {i.filename: z.read(i.filename) for i in z.infolist()}
entries["classes.dex"] = open(dex, "rb").read()
entries["lib/arm64-v8a/libkavery_android.so"] = open(so64, "rb").read()
entries["lib/armeabi-v7a/libkavery_android.so"] = open(so32, "rb").read()
with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as w:
    for name, data in entries.items():
        zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o644 << 16
        w.writestr(zi, data)
print("merged dex + native libs:", apk)
PY

# 4) zipalign -----------------------------------------------------------------
"$BT/zipalign" -f 4 "$AAPT2_OUT" "$WORK_DIR/aligned.apk"

# 5) подпись v2+v3 ------------------------------------------------------------
mkdir -p "$OUT_DIR"
"$BT/apksigner" sign \
    --ks "$KS" --ks-key-alias kavery \
    --ks-pass pass:"$KS_PASS" --key-pass pass:"$KS_PASS" \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
    --out "$OUT_DIR/kavery-$VERSION_NAME.apk" \
    "$WORK_DIR/aligned.apk"

"$BT/apksigner" verify --print-certs "$OUT_DIR/kavery-$VERSION_NAME.apk" | head -4
"$BT/aapt2" dump badging "$OUT_DIR/kavery-$VERSION_NAME.apk" | grep -E "^package|native-code|sdkVersion" || true
ls -la "$OUT_DIR/kavery-$VERSION_NAME.apk"
echo "APK BUILD OK: $OUT_DIR/kavery-$VERSION_NAME.apk"
