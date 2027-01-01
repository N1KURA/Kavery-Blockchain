#!/usr/bin/env python3
# Репак ОРИГИНАЛЬНОГО APK (рецепт СВОДКА 12.1/17.2, порт scripts/apk_repack.py):
#   - шаблон: template/kavery-1.5.14.6.apk (оригинальное приложение);
#   - каждая запись сохраняется со СВОЕЙ компрессией;
#   - заменяются ТОЛЬКО lib/*/libkavery_android.so (исправленное ядро 1.5.15:
#     вход без выкачивания полной истории);
#   - AndroidManifest.xml правится в бинарном AXML: строка «1.5.14.6» →
#     «1.5.15.0» (равная длина, пул строк UTF-16 правится на месте) и
#     versionCode 179 → 180 (u32 в атрибуте, dataType 0x10);
#   - classes.dex, resources.arsc, res/* — БЕЗ ИЗМЕНЕНИЙ (оригинальные).
import struct
import sys
import zipfile

TEMPLATE = sys.argv[1]
SO_ARM64 = sys.argv[2]
SO_ARMV7 = sys.argv[3]
OUT = sys.argv[4]

VER_OLD, VER_NEW = "1.5.14.6", "1.5.15.0"
CODE_OLD, CODE_NEW = 179, 180


def patch_axml(data: bytes) -> bytes:
    out = bytearray(data)
    # 1) строка версии (UTF-16LE, равная длина — правка на месте)
    old16 = VER_OLD.encode("utf-16-le")
    new16 = VER_NEW.encode("utf-16-le")
    n16 = out.count(old16)
    if n16 != 1:
        raise SystemExit(f"AXML: строка «{VER_OLD}» найдена {n16} раз (ожидалась 1) — отмена")
    out = bytearray(bytes(out).replace(old16, new16))
    print(f"AXML: «{VER_OLD}» → «{VER_NEW}» (UTF-16, правка на месте)")

    # 2) versionCode: u32 LE в значении атрибута (dataType 0x10)
    code_old, code_new = struct.pack("<I", CODE_OLD), struct.pack("<I", CODE_NEW)
    n = out.count(code_old)
    if n != 1:
        raise SystemExit(f"AXML: u32 {CODE_OLD} найдено {n} раз (ожидался 1) — отмена")
    out = bytearray(bytes(out).replace(code_old, code_new))
    print(f"AXML: versionCode {CODE_OLD} → {CODE_NEW} (u32 на месте)")
    return bytes(out)


def main() -> None:
    so64 = open(SO_ARM64, "rb").read()
    so32 = open(SO_ARMV7, "rb").read()
    z = zipfile.ZipFile(TEMPLATE)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as w:
        for info in z.infolist():
            name = info.filename
            data = z.read(name)
            if name == "AndroidManifest.xml":
                data = patch_axml(data)
            elif name == "lib/arm64-v8a/libkavery_android.so":
                data = so64
                print(f"{name}: {info.file_size} → {len(data)}")
            elif name == "lib/armeabi-v7a/libkavery_android.so":
                data = so32
                print(f"{name}: {info.file_size} → {len(data)}")
            # компрессия каждой записи — как в оригинале (рецепт 12.1 п.3)
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            w.writestr(zi, data)
    print("OK:", OUT)


if __name__ == "__main__":
    main()
