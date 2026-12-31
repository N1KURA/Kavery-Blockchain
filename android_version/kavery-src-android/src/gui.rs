//! v1.5.0 — ГРАФИЧЕСКИЙ РЕЖИМ (только Windows).
//!
//! kavery.exe без аргументов = самодостаточное приложение (как у Bitcoin):
//! окно с WebView2 показывает панель запуска (static/panel.html), панель
//! управляет дочерними узлами через HTTP-супервизор (crate::sup), а после
//! запуска узла открывает встроенный обозреватель в той же вкладке.
//! Внешний браузер НЕ нужен: WebView2 — штатный компонент Windows 10/11.
//!
//! Деградация: если WebView2 всё же нет (старые LTSC без рантайма) —
//! панель открывается в системном браузере, узлы работают как обычно.
//!
//! CLI-совместимость: exe собран как windows_subsystem (без консоли),
//! но при запуске С аргументами (kavery node … / keygen / send … — то,
//! что вызывает kavery.bat) мы вручную подключаемся к консоли вызвавшего
//! (attach_console), поэтому старый батник продолжает работать.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopProxy};
use tao::window::{Icon, WindowBuilder};
use wry::WebViewBuilder;

use crate::sup::{router, SupState};

/// Порты панели: 7080…7089 (первый свободный).
const PANEL_PORTS: std::ops::RangeInclusive<u16> = 7080..=7089;

/// События от супервизора/трея:
/// Quit — /admin/shutdown_app просит закрыть приложение;
/// Show — клик по значку в трее: показать и сфокусировать окно.
#[derive(Debug)]
enum GuiEvent {
    Quit,
    Show,
}

/// Точка входа GUI-режима (вызывается из main, когда аргументов нет).
pub fn run() -> ! {
    // Рабочий каталог = папка exe (батник делал «cd /d %~dp0»): data-n1,
    // key-*.json и zk-выводы лежат рядом с kavery.exe.
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("kavery.exe"));
    let workdir = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if std::env::set_current_dir(&workdir).is_err() {
        eprintln!("не удалось перейти в {}", workdir.display());
    }
    // v1.5.9.1: паники панельного процесса — в kavery-panel-error.log рядом
    // с exe (окно без консоли: раньше stderr терялся безвозвратно)
    crate::errlog::set_path(workdir.join("kavery-panel-error.log"));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let state = Arc::new(SupState::new(workdir.clone()));

    let el: EventLoop<GuiEvent> = tao::event_loop::EventLoopBuilder::<GuiEvent>::with_user_event().build();
    let proxy: EventLoopProxy<GuiEvent> = el.create_proxy();
    {
        let p2 = proxy.clone();
        *state.exit_hook.lock().unwrap() = Some(Box::new(move || {
            let _ = p2.send_event(GuiEvent::Quit);
        }));
    }

    let port = rt.block_on(bind_panel_server(state.clone()));
    let url = format!("http://127.0.0.1:{port}/");

    // ── окно ──
    let win = WindowBuilder::new()
        .with_title(format!(
            "Kavery {} — панель узла · N1KURA LAB",
            crate::VERSION
        ))
        .with_inner_size(tao::dpi::LogicalSize::new(1180.0, 780.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(960.0, 620.0))
        .with_window_icon(Some(brand_icon()))
        .build(&el);

    match win {
        Ok(win) => match WebViewBuilder::new()
            .with_url(&url)
            .with_initialization_script("window.KAVERY_DESKTOP = true;")
            .build(&win)
        {
            Ok(_webview) => {
                // значок в трее (Shell_NotifyIconW): настоящий логотип Kavery,
                // клик — вернуть окно на экран. Живёт до завершения процесса.
                let p3 = proxy.clone();
                std::thread::spawn(move || {
                    unsafe { tray_thread(p3) };
                });
                // нормальный режим: event loop до закрытия окна
                el.run(move |event, _, cf| {
                    *cf = ControlFlow::Wait;
                    match event {
                        Event::WindowEvent {
                            event: WindowEvent::CloseRequested,
                            ..
                        } => {
                            stop_all_nodes(&state);
                            *cf = ControlFlow::Exit;
                        }
                        Event::UserEvent(GuiEvent::Quit) => {
                            stop_all_nodes(&state);
                            *cf = ControlFlow::Exit;
                        }
                        Event::UserEvent(GuiEvent::Show) => {
                            win.set_visible(true);
                            win.set_focus();
                        }
                        _ => {}
                    }
                });
            }
            Err(e) => fallback(&url, e.to_string(), state, el),
        },
        Err(e) => fallback(&url, e.to_string(), state, el),
    }
}

/// HTTP-сервер панели: занимает первый свободный порт 7080…7089.
async fn bind_panel_server(state: Arc<SupState>) -> u16 {
    for port in PANEL_PORTS {
        let addr = format!("127.0.0.1:{port}");
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(listener) => {
                let app = router(state.clone());
                // v1.5.9.1: смерть HTTP-сервера панели = пустое окно без
                // объяснений; теперь громкий выход с записью в error log
                crate::errlog::watch_task_fatal(
                    "panel-http",
                    tokio::spawn(async move {
                        if let Err(e) = axum::serve(listener, app).await {
                            eprintln!("панель: сервер остановился: {e}");
                        }
                    }),
                );
                return port;
            }
            Err(_) => continue, // занят — пробуем следующий
        }
    }
    // все порты заняты — почти наверняка панель уже открыта другим
    // экземпляром kavery.exe: подсказываем и выходим (один экземпляр —
    // один набор узлов; два супервизора на одном ПК путали бы порты).
    message_box(
        "Панель Kavery уже запущена (все порты 7080–7089 заняты).\n\n\
         Откройте уже работающее окно Kavery в панели задач.\n\
         Если окон нет — освободите порты 7080–7089 и запустите снова.",
    );
    std::process::exit(0);
}

/// Мягкая остановка всех узлов (они сами сохраняют цепь через /api/shutdown).
fn stop_all_nodes(state: &Arc<SupState>) {
    let procs: Vec<Arc<crate::sup::NodeProc>> =
        state.nodes.lock().unwrap().values().cloned().collect();
    for p in procs {
        p.stop();
    }
}

/// Деградация: окна/WebView2 нет — открываем панель в системном браузере,
/// сервер и узлы продолжают работать (выход — кнопка «Выход» на панели).
fn fallback(url: &str, why: String, state: Arc<SupState>, el: EventLoop<GuiEvent>) -> ! {
    message_box(&format!(
        "Не удалось открыть встроенное окно Kavery.\n\n\
         Причина: {why}\n\n\
         Панель откроется в обычном браузере: {url}\n\n\
         Примечание: встроенный движок страниц (WebView2) входит в состав \
         Windows 10/11. Если он отсутствует (старые LTSC) — поставьте \
         «Evergreen Runtime» с сайта Microsoft: один раз, без прав администратора.",
    ));
    let _ = Command::new("cmd")
        .args(["/C", "start", "", url])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .spawn();
    // держим сервер живым до выхода через панель (/admin/shutdown_app)
    el.run(move |event, _, cf| {
        *cf = ControlFlow::Wait;
        if let Event::UserEvent(GuiEvent::Quit) = event {
            stop_all_nodes(&state);
            *cf = ControlFlow::Exit;
        }
    })
}

// ─────────────────────── Windows-API вспомогалки ──────────────────────────

#[cfg(windows)]
fn message_box(text: &str) {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_OK};
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(text),
            &HSTRING::from(format!("Kavery {}", crate::VERSION)),
            MB_OK,
        );
    }
}

#[cfg(not(windows))]
fn message_box(_text: &str) {}

/// CLI-режим под windows_subsystem = "windows": подключаемся к консоли
/// вызвавшего (kavery.bat / cmd), иначе печать уходит «в никуда».
#[cfg(windows)]
pub fn attach_console() {
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Console::{
        AttachConsole, GetStdHandle, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE,
        STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows::core::w;

    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        // stdout/stderr → CONOUT$, stdin → CONIN$ (только если ещё не заданы)
        let conout = CreateFileW(
            w!("CONOUT$"),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_WRITE | FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        );
        if let Ok(h) = conout {
            let cur = GetStdHandle(STD_OUTPUT_HANDLE).unwrap_or_default();
            if cur.is_invalid() {
                let _ = SetStdHandle(STD_OUTPUT_HANDLE, h);
            }
            let cur_err = GetStdHandle(STD_ERROR_HANDLE).unwrap_or_default();
            if cur_err.is_invalid() {
                let _ = SetStdHandle(STD_ERROR_HANDLE, h);
            }
        }
        let conin = CreateFileW(
            w!("CONIN$"),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        );
        if let Ok(h) = conin {
            let cur = GetStdHandle(STD_INPUT_HANDLE).unwrap_or_default();
            if cur.is_invalid() {
                let _ = SetStdHandle(STD_INPUT_HANDLE, h);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn attach_console() {}

/// Настоящий логотип Kavery из kavery.ico (золотой куб на чёрном),
/// 64×64 RGBA — окно, панель задач и Alt-Tab (файл — сырые байты
/// RGBA, подготовленные из ico на этапе поставки).
fn brand_icon() -> Icon {
    const RGBA: &[u8] = include_bytes!("../assets/logo64.rgba.bin");
    Icon::from_rgba(RGBA.to_vec(), 64, 64).expect("иконка Kavery 64×64 RGBA")
}

// ───────────────────────────── Значок в трее ─────────────────────────────

thread_local! {
    /// Прокси event loop для wndproc message-only окна (поток трея один).
    static PROXY: std::cell::RefCell<Option<EventLoopProxy<GuiEvent>>> =
        const { std::cell::RefCell::new(None) };
}

/// Поток значка в трее: своё message-only окно с обработчиком кликов +
/// Shell_NotifyIconW с настоящим логотипом. Клик левой кнопкой — вернуть окно.
unsafe fn tray_thread(proxy: EventLoopProxy<GuiEvent>) {
    use windows::core::w;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WNDCLASSW, HWND_MESSAGE, WM_APP, WM_LBUTTONUP,
    };

    const TRAY_MSG: u32 = WM_APP + 7;

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        const TRAY_MSG: u32 = WM_APP + 7;
        if msg == TRAY_MSG && ((lp.0 as u32) & 0xFFFF) == WM_LBUTTONUP as u32 {
            PROXY.with(|p| {
                if let Some(proxy) = &*p.borrow() {
                    let _ = proxy.send_event(GuiEvent::Show);
                }
            });
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }

    PROXY.with(|p| *p.borrow_mut() = Some(proxy));

    let class_name = w!("KaveryTrayWnd");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        lpszClassName: class_name,
        ..Default::default()
    };
    RegisterClassW(&wc);

    // message-only окно: невидимо, получает только наши сообщения
    let hwnd = CreateWindowExW(
        Default::default(),
        class_name,
        w!("Kavery tray"),
        Default::default(),
        0,
        0,
        0,
        0,
        Some(HWND_MESSAGE),
        None,
        None,
        None,
    );
    let Ok(hwnd) = hwnd else { return };

    let mut nid = NOTIFYICONDATAW {
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: TRAY_MSG,
        hIcon: tray_hicon(),
        ..Default::default()
    };
    let tip: Vec<u16> = format!("Kavery {} — панель узла", crate::VERSION)
        .encode_utf16()
        .collect();
    for (i, ch) in tip.iter().enumerate().take(nid.szTip.len() - 1) {
        nid.szTip[i] = *ch;
    }
    if !Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
        return; // трей недоступен — приложение работает без него
    }

    let mut msg = MSG::default();
    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/// HICON 32×32 из kavery.ico (RGBA-байты → BGRA для CreateIcon).
fn tray_hicon() -> windows::Win32::UI::WindowsAndMessaging::HICON {
    use windows::Win32::UI::WindowsAndMessaging::CreateIcon;
    const W: usize = 32;
    const H: usize = 32;
    let rgba = include_bytes!("../assets/logo32.rgba.bin");
    let mut xor = Vec::with_capacity(W * H * 4);
    for px in rgba.chunks_exact(4) {
        xor.push(px[2]); // B
        xor.push(px[1]); // G
        xor.push(px[0]); // R
        xor.push(px[3]); // A
    }
    let and = [0u8; W * H / 8];
    unsafe { CreateIcon(None, W as i32, H as i32, 1, 32, and.as_ptr(), xor.as_ptr()).unwrap_or_default() }
}
