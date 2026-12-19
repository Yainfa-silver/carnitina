//! Integración con Windows: diálogo modal, atajo de emergencia e indicador visible.
//!
//! Este módulo concentra las llamadas `unsafe` a la API de Win32 del agente. El
//! permiso `allow(unsafe_code)` se concede función a función, no al módulo entero.

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

use tokio::sync::mpsc::UnboundedSender;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect, SetBkMode,
    SetTextColor, UpdateWindow, DT_CENTER, DT_SINGLELINE, DT_VCENTER, HBRUSH, HGDIOBJ,
    PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, VK_F12,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW, ShowWindow,
    TranslateMessage, CS_HREDRAW, CS_VREDRAW, HMENU, IDYES, MB_DEFBUTTON2, MB_ICONQUESTION,
    MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, MSG, SM_CXSCREEN, SW_SHOWNA, WM_CLOSE, WM_DESTROY,
    WM_HOTKEY, WM_PAINT, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    WS_VISIBLE,
};

/// Diálogo Sí/No siempre encima. Cualquier otra respuesta (No, cerrar) equivale a denegar.
#[allow(unsafe_code)]
pub fn ask_yes_no(title: &str, text: &str) -> bool {
    let title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let flags = MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND | MB_DEFBUTTON2;
    // SAFETY: ambos punteros apuntan a cadenas UTF-16 terminadas en cero y válidas durante la llamada.
    let result = unsafe { MessageBoxW(None, PCWSTR(text.as_ptr()), PCWSTR(title.as_ptr()), flags) };
    result == IDYES
}

const KILL_HOTKEY_ID: i32 = 0x5244;

/// Registra Ctrl+Alt+F12 como atajo global de desconexión de emergencia.
/// Cada pulsación envía `()` por el canal.
#[allow(unsafe_code)]
pub fn spawn_kill_hotkey(tx: UnboundedSender<()>) {
    let _ = std::thread::Builder::new()
        .name("rd-hotkey".into())
        .spawn(move || {
            // SAFETY: llamadas Win32 con argumentos válidos; sin HWND el atajo se
            // asocia al hilo y llega como WM_HOTKEY a su cola de mensajes.
            unsafe {
                let mods = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
                let hwnd = HWND::default();
                if let Err(e) = RegisterHotKey(hwnd, KILL_HOTKEY_ID, mods, VK_F12.0 as u32) {
                    tracing::warn!("no se pudo registrar el atajo Ctrl+Alt+F12: {e}");
                    return;
                }
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, hwnd, 0, 0).as_bool() {
                    if msg.message == WM_HOTKEY && msg.wParam.0 == KILL_HOTKEY_ID as usize {
                        let _ = tx.send(());
                    }
                }
                let _ = UnregisterHotKey(hwnd, KILL_HOTKEY_ID);
            }
        });
}

static INDICATOR_HWND: AtomicIsize = AtomicIsize::new(0);
static INDICATOR_CLOSING: AtomicBool = AtomicBool::new(false);
static INDICATOR_CONTROL: AtomicBool = AtomicBool::new(true);

// SAFETY: callback `WNDPROC` invocado por Windows en el hilo que creó la ventana;
// `hwnd` es la ventana de este proceso y `msg`/`wparam`/`lparam` siguen el contrato
// del mensaje. Todas las llamadas Win32 usan handles obtenidos aquí y válidos
// durante el mensaje; los punteros a texto apuntan a `Vec<u16>` local vivos.
#[allow(unsafe_code)]
unsafe extern "system" fn indicator_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            // Rojo intenso (COLORREF es 0x00BBGGRR).
            let brush = CreateSolidBrush(COLORREF(0x0000_0020));
            FillRect(hdc, &rc, brush);
            let _ = DeleteObject(HGDIOBJ(brush.0));
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, COLORREF(0x00FF_FFFF));
            let label = if INDICATOR_CONTROL.load(Ordering::SeqCst) {
                "CONTROL REMOTO ACTIVO  ·  Ctrl+Alt+F12 para desconectar"
            } else {
                "VISTA REMOTA (sin control)  ·  Ctrl+Alt+F12 para desconectar"
            };
            let mut text: Vec<u16> = label.encode_utf16().collect();
            let mut trc = rc;
            DrawTextW(hdc, &mut text, &mut trc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Barra roja siempre visible en la parte superior de la pantalla mientras
/// el equipo está siendo controlado. Al destruirse, la barra desaparece.
pub struct ControlIndicator {
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ControlIndicator {
    #[allow(unsafe_code)]
    pub fn show(control: bool) -> Option<Self> {
        INDICATOR_CLOSING.store(false, Ordering::SeqCst);
        INDICATOR_CONTROL.store(control, Ordering::SeqCst);
        let thread = std::thread::Builder::new()
            .name("rd-indicator".into())
            .spawn(|| {
                // SAFETY: creación de una ventana Win32 propia en un hilo dedicado.
                unsafe {
                    let Ok(hmodule) = GetModuleHandleW(None) else {
                        tracing::warn!("indicador: no se pudo obtener el módulo del proceso");
                        return;
                    };
                    let hinstance = HINSTANCE(hmodule.0);
                    let class_name = w!("RdControlIndicator");
                    let wc = WNDCLASSW {
                        style: CS_HREDRAW | CS_VREDRAW,
                        lpfnWndProc: Some(indicator_proc),
                        cbClsExtra: 0,
                        cbWndExtra: 0,
                        hInstance: hinstance,
                        hIcon: Default::default(),
                        hCursor: Default::default(),
                        hbrBackground: HBRUSH::default(),
                        lpszMenuName: PCWSTR::null(),
                        lpszClassName: class_name,
                    };
                    RegisterClassW(&wc);
                    let screen_w = GetSystemMetrics(SM_CXSCREEN);
                    let width = 560;
                    let height = 34;
                    let hwnd = match CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        class_name,
                        w!("Control remoto activo"),
                        WS_POPUP | WS_VISIBLE,
                        (screen_w - width) / 2,
                        8,
                        width,
                        height,
                        HWND::default(),
                        HMENU::default(),
                        hinstance,
                        None,
                    ) {
                        Ok(h) => h,
                        Err(e) => {
                            tracing::warn!("indicador: no se pudo crear la ventana: {e}");
                            return;
                        }
                    };
                    // Si ya se pidió cerrar antes de terminar de crearla, no se muestra.
                    if INDICATOR_CLOSING.load(Ordering::SeqCst) {
                        let _ = DestroyWindow(hwnd);
                        return;
                    }
                    INDICATOR_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
                    let _ = ShowWindow(hwnd, SW_SHOWNA);
                    let _ = UpdateWindow(hwnd);
                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    INDICATOR_HWND.store(0, Ordering::SeqCst);
                }
            })
            .ok();
        thread.map(|thread| Self {
            thread: Some(thread),
        })
    }
}

impl Drop for ControlIndicator {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // Marcar el cierre antes de leer el HWND evita la carrera con el hilo
        // creador: o bien el hilo aún no ha entrado en el bucle y sale solo, o
        // bien el HWND ya está publicado y recibe WM_CLOSE.
        INDICATOR_CLOSING.store(true, Ordering::SeqCst);
        let raw = INDICATOR_HWND.swap(0, Ordering::SeqCst);
        if raw != 0 {
            // SAFETY: el HWND se obtuvo en este proceso y sigue vivo hasta WM_DESTROY.
            unsafe {
                let _ = PostMessageW(
                    HWND(raw as *mut core::ffi::c_void),
                    WM_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
