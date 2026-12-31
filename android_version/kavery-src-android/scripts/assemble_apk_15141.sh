#!/bin/bash
# Сборка подписанного APK 1.5.14.1: репак → zipalign → apksigner (v2+v3) → проверки.
set -e
SDK=/home/z/my-project/tools/android-sdk
BT=$SDK/android-14
JAVA=${JAVA_HOME:-}   # системный java 21
W=/home/z/my-project/work/k114
OUT=/home/z/my-project/download
KS_DIR=$OUT/keystore-v3
KS=$KS_DIR/kavery-release-v3.keystore
PASS_FILE=$KS_DIR/storepass.txt

mkdir -p $KS_DIR

# 1) ключ (если ещё нет): RSA-2048, CN=Kavery, O=N1KURA LAB, до 2056 г.
if [ ! -f $KS ]; then
  PASS=$(python3 -c "import secrets,string; print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(24)))")
  printf '%s\n' "$PASS" > $PASS_FILE
  keytool -genkeypair -keystore $KS -alias kavery -keyalg RSA -keysize 2048 \
    -validity 11500 -storepass "$PASS" -keypass "$PASS" \
    -dname "CN=Kavery, O=N1KURA LAB" 2>/dev/null
  echo "KEYGEN OK (пароль в $PASS_FILE)"
fi
PASS=$(cat $PASS_FILE)

# 2) репак с патчем манифеста и новыми .so
python3 /home/z/my-project/scripts/apk_repack.py $W/kavery-1.5.14.1-unsigned.apk

# 3) zipalign 4
$BT/zipalign -f 4 $W/kavery-1.5.14.1-unsigned.apk $W/kavery-1.5.14.1-aligned.apk
echo "ZIPALIGN OK"

# 4) подпись v2+v3 (minSdk 24 — v1 не нужна)
$BT/apksigner sign --ks $KS --ks-key-alias kavery --ks-pass pass:$PASS --key-pass pass:$PASS \
  --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --out $OUT/kavery-1.5.14.1.apk $W/kavery-1.5.14.1-aligned.apk
echo "SIGN OK"

# 5) проверки
$BT/apksigner verify --print-certs $OUT/kavery-1.5.14.1.apk | head -4
$BT/aapt2 dump badging $OUT/kavery-1.5.14.1.apk | grep -E "^package|native-code|sdkVersion" 
ls -la $OUT/kavery-1.5.14.1.apk
