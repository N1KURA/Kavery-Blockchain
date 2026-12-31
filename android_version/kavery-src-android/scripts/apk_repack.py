#!/usr/bin/env python3
# Репак APK 1.5.14 → 1.5.14.1 по рецепту СВОДКА 12.1/17.2:
#  - каждый элемент оригинала сохраняется со СВОЕЙ компрессией
#    (manifest DEFLATED, res/ + resources.arsc STORED, classes.dex DEFLATED,
#    lib/*.so DEFLATED);
#  - AndroidManifest.xml пропатчен в бинарном AXML: строка «1.5.14.0» →
#    «1.5.14.1» (равная длина — пул строк правится на месте, целостность
#    оффсетов чанков сохраняется) и versionCode 173 → 174 (u32 в атрибуте);
#  - старая подпись (v2/v3 блок) не переносится — новый APK подписывается
#    apksigner отдельно (только zip-записи, блок подписи не копируется).
import struct
import sys
import zipfile

TEMPLATE = "/home/z/my-project/work/k114/kavery-1.5.14.apk"
SO_ARM64 = "/home/z/my-project/work/k114/kavery-bridge/target/aarch64-linux-android/release/libkavery_android.so"
SO_ARMV7 = "/home/z/my-project/work/k114/kavery-bridge/target/armv7-linux-androideabi/release/libkavery_android.so"
OUT = sys.argv[1] if len(sys.argv) > 1 else "/home/z/my-project/work/k114/kavery-1.5.14.1-unsigned.apk"

VER_OLD, VER_NEW = "1.5.14.0", "1.5.14.1"
CODE_OLD, CODE_NEW = 173, 174


def find_pool(buf: bytes) -> tuple[int, int, list[str]]:
    """Первый строковый пул: (offset, strings_start, [строки])."""
    off = 8
    while off + 8 <= len(buf):
        ctype, hdrsz, size = struct.unpack_from("<HHI", buf, off)
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            flags = struct.unpack_from("<I", buf, off + 16)[0]
            utf8 = bool(flags & 0x100)
            strings_start = off + struct.unpack_from("<I", buf, off + 20)[0]
            count = struct.unpack_from("<I", buf, off + 8)[0]
            offsets = struct.unpack_from(f"<{count}I", buf, off + hdrsz)
            strings = []
            for o in offsets:
                p = strings_start + o
                if utf8:
                    n8 = buf[p]
                    p += 1
                    if n8 & 0x80:
                        n8 = ((n8 & 0x7F) << 8) | buf[p]
                        p += 1
                    strings.append(buf[p:p + n8].decode("utf-8", "replace"))
                else:
                    n16 = struct.unpack_from("<H", buf, p)[0]
                    p += 2
                    if n16 & 0x8000:
                        n16 = ((n16 & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                        p += 2
                    strings.append(buf[p:p + n16 * 2].decode("utf-16-le", "replace"))
            return off, strings_start, strings
        off += size
    raise SystemExit("AXML: строковый пул не найден")


def patch_axml(data: bytes) -> bytes:
    out = bytearray(data)
    # 1) строка версии: равная длина в UTF-8 и UTF-16LE — правка на месте
    total = 0
    for old, new in ((VER_OLD.encode(), VER_NEW.encode()),
                     (VER_OLD.encode("utf-16-le"), VER_NEW.encode("utf-16-le"))):
        n = out.count(old)
        if n:
            out = bytearray(bytes(out).replace(old, new))
            total += n
    if total == 0:
        raise SystemExit(f"AXML: строка «{VER_OLD}» не найдена")
    print(f"AXML: «{VER_OLD}» → «{VER_NEW}» ({total} вхожд., правка на месте)")

    # 2) versionCode 173 → 174: u32 LE в значении атрибута (компактный формат
    #    манифеста этого проекта — атрибуты в чанках 0x0102 с inline-значениями).
    #    Вхождение должно быть РОВНО одно, иначе не патчим вовсе.
    code_old = struct.pack("<I", CODE_OLD)
    code_new = struct.pack("<I", CODE_NEW)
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
