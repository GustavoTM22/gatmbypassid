use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

use crate::core::engine::Engine;
use crate::core::util;

static APPLYING: AtomicBool = AtomicBool::new(false);
static LAST_LEFT_CLICK: Mutex<Option<Instant>> = Mutex::new(None);

#[cfg(windows)]
struct InstanceGuard(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// Creates the single-instance mutex. Returns None if another tray is running.
#[cfg(windows)]
fn acquire_instance() -> Option<InstanceGuard> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = "Local\\GATMBYPASSID_Tray\0".encode_utf16().collect();
    match unsafe { CreateMutexW(None, true, PCWSTR(name.as_ptr())) } {
        Ok(handle) => {
            let err = unsafe { GetLastError() };
            if err == ERROR_ALREADY_EXISTS {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                None
            } else {
                Some(InstanceGuard(handle))
            }
        }
        Err(_) => None,
    }
}

fn load_icon() -> Option<Icon> {
    #[cfg(windows)]
    if let Ok(icon) = Icon::from_resource(1, None) {
        return Some(icon);
    }
    if let Some(exe) = std::env::current_exe().ok() {
        if let Some(dir) = exe.parent() {
            if let Ok(icon) = Icon::from_path(dir.join("app.ico"), None) {
                return Some(icon);
            }
        }
    }
    Icon::from_path("app.ico", None).ok()
}

fn build_menu() -> Option<(Menu, Vec<MenuItem>)> {
    let items = vec![
        MenuItem::with_id("new", "Nueva identidad", true, None),
        MenuItem::with_id("status", "Ver estado", true, None),
        MenuItem::with_id("rollback", "Deshacer último cambio", true, None),
        MenuItem::with_id("history", "Abrir historial (snapshots)", true, None),
        MenuItem::with_id("capsule", "Abrir cápsula de navegador", true, None),
    ];
    let menu = Menu::new();
    for item in &items {
        menu.append(item).ok()?;
    }
    menu.append(&PredefinedMenuItem::separator()).ok()?;
    let exit = MenuItem::with_id("exit", "Salir", true, None);
    menu.append(&exit).ok()?;
    let mut keep = items;
    keep.push(exit);
    Some((menu, keep))
}

fn register_event_handlers() {
    MenuEvent::set_event_handler(Some(|event: MenuEvent| match event.id.as_ref() {
        "new" => trigger_apply(),
        "status" => trigger_status(),
        "rollback" => trigger_rollback(),
        "history" => trigger_open_history(),
        "capsule" => trigger_open_capsule(),
        "exit" => unsafe {
            windows::Win32::UI::WindowsAndMessaging::PostQuitMessage(0);
        },
        _ => {}
    }));

    TrayIconEvent::set_event_handler(Some(|event: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = event
        {
            let now = Instant::now();
            let mut last = LAST_LEFT_CLICK.lock().unwrap_or_else(|e| e.into_inner());
            let is_double = last
                .map(|prev| now.duration_since(prev) <= Duration::from_millis(600))
                .unwrap_or(false);
            if is_double {
                *last = None;
                drop(last);
                trigger_apply();
            } else {
                *last = Some(now);
            }
        }
    }));
}

/// Background wait on the named rotate event so a second launch of the exe can
/// ask this elevated tray to rotate without another UAC prompt.
#[cfg(windows)]
fn spawn_rotate_waiter(raw_handle: isize) {
    if raw_handle == 0 {
        return;
    }
    std::thread::spawn(move || unsafe {
        use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
        use windows::Win32::System::Threading::{WaitForSingleObject, INFINITE};
        let event = HANDLE(raw_handle as *mut core::ffi::c_void);
        loop {
            let result = WaitForSingleObject(event, INFINITE);
            if result == WAIT_OBJECT_0 {
                trigger_apply();
            } else {
                break;
            }
        }
    });
}

#[cfg(not(windows))]
fn spawn_rotate_waiter(_raw_handle: isize) {}

/// Runs the tray application on the current thread.
/// `auto_apply` triggers a fresh identity right after startup (real launch).
/// `false` is used by the diagnostic `--tray` switch.
pub fn run(auto_apply: bool) {
    #[cfg(windows)]
    {
        let _instance = match acquire_instance() {
            Some(guard) => guard,
            None => {
                // Tray already running: a second launch means "rotate now".
                if auto_apply && util::is_elevated() {
                    run_apply_blocking();
                }
                return;
            }
        };

        unsafe {
            use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        }

        register_event_handlers();

        let Some((menu, _menu_items)) = build_menu() else {
            return;
        };

        let mut builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("GBI-Engine — doble clic: nueva identidad")
            .with_menu_on_left_click(false);
        if let Some(icon) = load_icon() {
            builder = builder.with_icon(icon);
        }

        let _tray_icon = match builder.build() {
            Ok(tray) => tray,
            Err(_) => return,
        };

        if auto_apply {
            if util::is_elevated() {
                spawn_rotate_waiter(util::create_rotate_event());
            }
            trigger_apply();
        }

        // Blocking, event-driven message pump: no polling, ~0% CPU when idle.
        let mut msg = windows::Win32::UI::WindowsAndMessaging::MSG::default();
        unsafe {
            use windows::Win32::UI::WindowsAndMessaging::{
                DispatchMessageW, GetMessageW, TranslateMessage,
            };
            loop {
                let result = GetMessageW(&mut msg, None, 0, 0);
                if result.0 <= 0 {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = auto_apply;
    }
}

fn spawn_exclusive<F>(f: F)
where
    F: FnOnce() + Send + 'static,
{
    if APPLYING.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        #[cfg(windows)]
        unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(
                None,
                windows::Win32::System::Com::COINIT_MULTITHREADED,
            );
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        if result.is_err() {
            notify(
                "GBI-Engine — error",
                "Error interno al ejecutar la operación.",
                "Revisa el estado del sistema e inténtalo de nuevo.",
            );
        }
        #[cfg(windows)]
        unsafe {
            windows::Win32::System::Com::CoUninitialize();
        }
        APPLYING.store(false, Ordering::SeqCst);
    });
}

fn trigger_apply() {
    spawn_exclusive(|| {
        let outcome = run_apply_work();
        notify_outcome(outcome);
    });
}

fn run_apply_blocking() {
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::System::Com::CoInitializeEx(
            None,
            windows::Win32::System::Com::COINIT_MULTITHREADED,
        );
    }
    notify_outcome(run_apply_work());
    std::thread::sleep(Duration::from_millis(300));
    #[cfg(windows)]
    unsafe {
        windows::Win32::System::Com::CoUninitialize();
    }
}

type Notice = (String, String, String);

fn run_apply_work() -> anyhow::Result<Notice> {
    let mut engine = Engine::new_quiet(false, false)?;
    engine.apply(None, &[])?;
    let snap = engine.vault.latest_snapshot().ok().flatten();
    match snap {
        Some(s) => {
            let total = s.actions.len();
            let applied = s.actions.iter().filter(|a| a.applied).count();
            let line1 = format!(
                "Equipo: {} — {}/{} cambios aplicados",
                s.hostname, applied, total
            );
            let line2 = if !util::is_elevated() {
                "Se requieren permisos de administrador (UAC).".to_string()
            } else {
                "Reinicia el equipo para aplicar nombre, MAC y perfil de hardware.".to_string()
            };
            Ok(("GBI-Engine — nueva identidad".to_string(), line1, line2))
        }
        None => Ok((
            "GBI-Engine — nueva identidad".to_string(),
            "Identidad rotada.".to_string(),
            "Reinicia el equipo para aplicar los cambios.".to_string(),
        )),
    }
}

fn notify_outcome(outcome: anyhow::Result<Notice>) {
    match outcome {
        Ok((title, line1, line2)) => notify(&title, &line1, &line2),
        Err(e) => notify(
            "GBI-Engine — error",
            "No se pudo aplicar la identidad.",
            &e.to_string(),
        ),
    }
}

fn trigger_status() {
    spawn_exclusive(|| {
        let host = util::hostname();
        let admin = if util::is_elevated() {
            "administrador"
        } else {
            "usuario normal"
        };
        let line1 = format!("Equipo actual: {host} ({admin})");
        let mut line2 = "Aún no hay identidades aplicadas.".to_string();
        if let Ok(vault) = crate::vault::Vault::open_default() {
            if let Ok(Some(s)) = vault.latest_snapshot() {
                let total = s.actions.len();
                let applied = s.actions.iter().filter(|a| a.applied).count();
                line2 = format!(
                    "Última: {} ({}/{} cambios, {})",
                    s.hostname, applied, total, s.id
                );
            }
        }
        notify("GBI-Engine — estado", &line1, &line2);
    });
}

fn trigger_rollback() {
    spawn_exclusive(|| match Engine::new_quiet(false, false).and_then(|mut e| {
        e.rollback(None)?;
        Ok(())
    }) {
        Ok(()) => notify(
            "GBI-Engine — deshacer",
            "Se restauró la última identidad guardada.",
            "Reinicia el equipo para aplicar los valores restaurados.",
        ),
        Err(e) => notify(
            "GBI-Engine — error",
            "No se pudo deshacer el último cambio.",
            &e.to_string(),
        ),
    });
}

fn trigger_open_history() {
    std::thread::spawn(|| {
        if let Ok(vault) = crate::vault::Vault::open_default() {
            open_folder(&vault.root);
        }
    });
}

fn trigger_open_capsule() {
    std::thread::spawn(|| {
        let root = crate::layers::capsule::profile_root();
        let _ = std::fs::create_dir_all(&root);
        open_folder(&root);
    });
}

fn open_folder(path: &std::path::Path) {
    let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
}

fn notify(title: &str, text1: &str, text2: &str) {
    use tauri_winrt_notification::{Duration as ToastDuration, Toast};
    let shown = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(title)
        .text1(text1)
        .text2(text2)
        .duration(ToastDuration::Short)
        .show();
    if shown.is_err() {
        // If Windows blocks toast notifications (policy/unsupported), fall back to
        // a native message box so the user always gets feedback.
        util::show_message(title, &format!("{text1}\n{text2}"));
    }
}
