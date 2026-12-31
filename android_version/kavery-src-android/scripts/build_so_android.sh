#!/bin/bash
# Сборка libkavery_android.so 1.5.14.1 для обоих ABI (рецепт СВОДКА 12.1/17.2).
set -x
export RUSTUP_HOME=/home/z/my-project/tools/rustup
export CARGO_HOME=/home/z/my-project/tools/cargo
export PATH=/home/z/my-project/tools/cargo/bin:$PATH
NDK=/home/z/my-project/tools/android-sdk/android-ndk-r27c
TOOLCHAIN=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
BR=/home/z/my-project/work/k114/kavery-bridge
cd $BR

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$TOOLCHAIN/aarch64-linux-android24-clang
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER=$TOOLCHAIN/armv7a-linux-androideabi24-clang

cargo build --release --target aarch64-linux-android 2>&1 | tail -5
echo "AARCH64 EXIT: $?"
cargo build --release --target armv7-linux-androideabi 2>&1 | tail -5
echo "ARMV7 EXIT: $?"
ls -la target/aarch64-linux-android/release/libkavery_android.so target/armv7-linux-androideabi/release/libkavery_android.so 2>&1
