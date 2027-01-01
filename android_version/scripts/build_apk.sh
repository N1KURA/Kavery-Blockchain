#!/bin/bash
# Сборка APK = РЕПАК оригинала 1.5.14.6 (то же приложение, точь-в-точь):
#   repack_apk.py (замена .so + версия) -> zipalign -> apksigner (v2+v3).
#
# Ожидает:
#   BUILD_TOOLS — каталог build-tools (zipalign/apksigner);
#   android_version/keystore/{kavery-release.keystore,keystore.txt}
#     — ключ НЕ хранится в git: в CI восстанавливается из GitHub Secrets
#     (ANDROID_KEYSTORE_B64 / ANDROID_KEYSTORE_PASS), локально — вручную.
#     ВНИМАНИЕ: ключ другой, чем у оригинального APK — перед установкой
#     поверх старую версию придётся удалить.
#
# Результат: dist/kavery-1.5.15.0.apk
set -ex

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BT="${BUILD_TOOLS:?BUILD_TOOLS не задан}"

OUT_DIR="$ROOT/dist"
WORK_DIR="$OUT_DIR/work"
mkdir -p "$OUT_DIR" "$WORK_DIR"

TEMPLATE="$ROOT/template/kavery-1.5.14.6.apk"
KS="$ROOT/keystore/kavery-release.keystore"
KS_PASS="$(cat "$ROOT/keystore/keystore.txt")"
SO64="$ROOT/kavery-bridge/target/aarch64-linux-android/release/libkavery_android.so"
SO32="$ROOT/kavery-bridge/target/armv7-linux-androideabi/release/libkavery_android.so"

test -f "$TEMPLATE" || { echo "нет шаблона $TEMPLATE"; exit 1; }
test -f "$SO64" || { echo "нет $SO64 — сначала build_so_android.sh"; exit 1; }
test -f "$SO32" || { echo "нет $SO32 — сначала build_so_android.sh"; exit 1; }
test -f "$KS" || { echo "нет $KS — ключ в GitHub Secrets / положите вручную"; exit 1; }

# 1) репак: оригинальные dex/ресурсы/манифест, свои .so, версия 1.5.15.0
python3 "$ROOT/scripts/repack_apk.py" "$TEMPLATE" "$SO64" "$SO32" "$WORK_DIR/repacked.apk"

# 2) zipalign 4
"$BT/zipalign" -f 4 "$WORK_DIR/repacked.apk" "$WORK_DIR/aligned.apk"
echo "ZIPALIGN OK"

# 3) подпись v2+v3 (minSdk 24 — v1 не нужна)
"$BT/apksigner" sign \
    --ks "$KS" --ks-key-alias kavery \
    --ks-pass pass:"$KS_PASS" --key-pass pass:"$KS_PASS" \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
    --out "$OUT_DIR/kavery-1.5.15.0.apk" \
    "$WORK_DIR/aligned.apk"
echo "SIGN OK"

# 4) проверки
"$BT/apksigner" verify --print-certs "$OUT_DIR/kavery-1.5.15.0.apk" | head -4
"$BT/aapt2" dump badging "$OUT_DIR/kavery-1.5.15.0.apk" | grep -E "^package|native-code|sdkVersion|application-icon" || true
ls -la "$OUT_DIR/kavery-1.5.15.0.apk"
echo "APK BUILD OK: $OUT_DIR/kavery-1.5.15.0.apk"
