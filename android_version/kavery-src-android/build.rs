//! Сборка: для Windows-цели вшивает в kavery.exe иконку и данные о
//! программе (VERSIONINFO) — kavery.rc компилируется windres'ом в
//! объектник и прицепляется линкером. На прочих целях (Linux, тесты)
//! — ничего не делаем.
//!
//! Ожидает windres для целевой платформы на PATH
//! (x86_64-w64-mingw32-windres из llvm-mingw) или путь к нему в
//! переменной окружения WINDRES.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=kavery.rc");
    println!("cargo:rerun-if-changed=kavery.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let target = env::var("TARGET").unwrap_or_default();
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let rc = manifest.join("kavery.rc");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj = out_dir.join("resource.o");

    // windres: сначала явная переменная, затем arch-драйвер llvm-mingw
    // (x86_64-w64-mingw32-windres — сам знает целевую платформу; общий
    // llvm-windres triple «gnullvm» не понимает, для него подставляем
    // эквивалентный mingw-тройлет).
    let arch = target.split('-').next().unwrap_or("x86_64").to_string();
    let rc_target = if target.contains("gnullvm") {
        format!("{arch}-w64-mingw32")
    } else {
        target.clone()
    };
    let windres = env::var("WINDRES").ok().or_else(|| {
        let name = format!("{arch}-w64-mingw32-windres");
        which(&name).map(|_| name)
    });

    let (mut cmd, used_llvm) = match windres {
        Some(name) => (Command::new(name), false),
        None => {
            // llvm-windres требует явную целевую платформу
            match which("llvm-windres") {
                Some(_) => {
                    let mut c = Command::new("llvm-windres");
                    c.arg(format!("--target={rc_target}"));
                    (c, true)
                }
                None => panic!(
                    "не найден windres ({arch}-w64-mingw32-windres или llvm-windres) — \
                     добавьте llvm-mingw/bin в PATH для сборки Windows-ресурсов"
                ),
            }
        }
    };

    // v1.5.0: шим MSVC CRT для статической линковки WebView2LoaderStatic.lib
    // под gnullvm (crate webview2-com-sys пропатчен в vendor/ на статик).
    // Только для gnu-окружения: при настоящей сборке MSVC свои символы
    // даёт CRT — лишние определения конфликтовали бы.
    if target.starts_with("x86_64") && target.contains("gnu") {
        let shim_cpp = manifest.join("msvc_shim.cpp");
        let shim_obj = out_dir.join("msvc_shim.o");
        // llvm-mingw называет драйверы x86_64-w64-mingw32-clang++ (а не
        // x86_64-pc-windows-gnullvm-clang++); пробуем оба варианта
        let candidates = [
            format!("{target}-clang++"),
            "x86_64-w64-mingw32-clang++".to_string(),
            "clang++".to_string(),
        ];
        let mut compiled = false;
        let mut used = String::new();
        for clang in &candidates {
            let st2 = Command::new(clang)
                .args([
                    "--target=x86_64-pc-windows-msvc",
                    "-fms-extensions",
                    "-fms-compatibility",
                    "-c",
                ])
                .arg(&shim_cpp)
                .arg("-O2")
                .arg("-o")
                .arg(&shim_obj)
                .status();
            if let Ok(s2) = st2 {
                if s2.success() {
                    compiled = true;
                    used = clang.clone();
                    break;
                }
            }
        }
        if !compiled {
            panic!(
                "не удалось собрать msvc_shim.cpp (пробовал {:?}) — нужен llvm-mingw/bin в PATH",
                candidates
            );
        }
        let _ = used;
        println!("cargo:rustc-link-arg={}", shim_obj.display());
        println!("cargo:rerun-if-changed=msvc_shim.cpp");
    }

    // bugfix v1.5.3: «--codepage 65001» — вход .rc в UTF-8. Без флага windres
    // читает кириллицу FileDescription как Latin-1 → кракозябры в
    // «Подробностях» exe в Проводнике. Флаг понимают и GNU windres, и llvm-windres.
    let status = cmd
        .arg("--codepage")
        .arg("65001")
        .arg("--input")
        .arg(&rc)
        .arg("--output")
        .arg(&obj)
        .arg("--output-format=coff")
        .status()
        .unwrap_or_else(|e| panic!("не удалось запустить windres ({used_llvm:?}): {e}"));
    if !status.success() {
        panic!("windres завершился с ошибкой: {status}");
    }

    println!("cargo:rustc-link-arg={}", obj.display());
}

/// Простой поиск исполняемого файла в PATH.
fn which(name: &str) -> Option<PathBuf> {
    let paths = env::var("PATH").unwrap_or_default();
    for dir in paths.split(':') {
        if dir.is_empty() {
            continue;
        }
        let p = PathBuf::from(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}
