#!/bin/bash
# Сборка libkavery_android.so (v1.5.15) для обоих ABI —.recipe
# kavery-1.5.14 (scripts/build_so_android.sh), переложено на CI-окружение.
#
# Ожидает:
#   ANDROID_NDK_ROOT  — корень NDK (toolchains/llvm/prebuilt/linux-x86_64);
#   RUSTUP_HOME/CARGO_HOME на PATH — cargo с targets:
#     aarch64-linux-android, armv7-linux-androideabi.
#
# Результат: target/{aarch64-linux-android,armv7-linux-androideabi}/release/
#            libkavery_android.so
set -ex

NDK="${ANDROID_NDK_ROOT:?ANDROID_NDK_ROOT не задан}"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
BRIDGE_DIR="$(cd "$(dirname "$0")/.." && pwd)/kavery-bridge"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android24-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$TOOLCHAIN/armv7a-linux-androideabi24-clang"
export CARGO_INCREMENTAL=0
# v1.5.15.2: выравнивание страниц 16 КиБ — иначе .so не загружается на
# новых устройствах с 16K-страничным ядром (POCO X7 Pro и др.):
# UnsatisfiedLinkError, узел не поднимается.
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

cd "$BRIDGE_DIR"

echo "=== aarch64 (arm64-v8a) ==="
cargo build --release --target aarch64-linux-android

echo "=== armv7 (armeabi-v7a) ==="
cargo build --release --target armv7-linux-androideabi

ls -la \
  target/aarch64-linux-android/release/libkavery_android.so \
  target/armv7-linux-androideabi/release/libkavery_android.so

echo "SO BUILD OK"
