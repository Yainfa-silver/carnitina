//! Integración con Windows: diálogo modal, atajo de emergencia e indicador visible.
//!
//! Este módulo concentra las llamadas `unsafe` a la API de Win32 del agente. El
//! permiso `allow(unsafe_code)` se concede función a función, no al módulo entero.

use std::{
    cell::RefCell,
    sync::{
        atomic::{AtomicBool, AtomicIsize, Ordering},
        Mutex,
    },
};

use tokio::sync::mpsc::UnboundedSender;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect,
    InvalidateRect, SelectObject, SetBkMode, SetTextColor, UpdateWindow, DT_CENTER, DT_LEFT,
    DT_NOPREFIX, DT_SINGLELINE, DT_TOP, DT_VCENTER, DT_WORDBREAK, HBRUSH, HDC, HGDIOBJ,
    PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, VK_ESCAPE, VK_F12,
    VK_RETURN, VK_TAB,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetCursorInfo,
    GetMessageW, GetSystemMetrics, LoadCursorW, PeekMessageW, PostMessageW, PostQuitMessage,
    RegisterClassW,
    SetForegroundWindow, ShowWindow, TranslateMessage, CURSORINFO, CURSOR_SHOWING, CS_HREDRAW,
    CS_VREDRAW, HMENU, IDC_ARROW, MSG, PM_REMOVE, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOW, SW_SHOWNA, WM_CLOSE,
    WM_DESTROY, WM_HOTKEY,
    WM_KEYDOWN, WM_LBUTTONDOWN, WM_PAINT, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
};

use crate::textos;

const DIALOG_W: i32 = 760;
const DIALOG_H: i32 = 470;
const INDICATOR_HEIGHT: i32 = 88;
const ALTO_BOTON: i32 = 52;

fn colorref(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF(u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16))
}

#[derive(Clone, Copy, Default)]
struct Zona {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Zona {
    fn contiene(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    fn a_rect(self) -> RECT {
        RECT {
            left: self.left,
            top: self.top,
            right: self.right,
            bottom: self.bottom,
        }
    }
}

#[derive(Clone, Copy)]
struct BotonesDialogo {
    permitir: Zona,
    denegar: Zona,
}

fn botones_dialogo() -> BotonesDialogo {
    let ancho_boton = 250;
    let separacion = 28;
    let total = ancho_boton * 2 + separacion;
    let x0 = (DIALOG_W - total) / 2;
    let y0 = DIALOG_H - ALTO_BOTON - 64;
    BotonesDialogo {
        permitir: Zona {
            left: x0,
            top: y0,
            right: x0 + ancho_boton,
            bottom: y0 + ALTO_BOTON,
        },
        denegar: Zona {
            left: x0 + ancho_boton + separacion,
            top: y0,
            right: x0 + ancho_boton * 2 + separacion,
            bottom: y0 + ALTO_BOTON,
        },
    }
}

fn zona_boton_indicador(width: i32, height: i32) -> Zona {
    let ancho = 230;
    let x1 = width - 20;
    Zona {
        left: x1 - ancho,
        top: (height - ALTO_BOTON) / 2,
        right: x1,
        bottom: (height + ALTO_BOTON) / 2,
    }
}

#[derive(Default)]
struct DialogState {
    heading: String,
    what: String,
    detail: String,
    permitir_enfocado: bool,
    result: bool,
}

thread_local! {
    static DIALOG: RefCell<DialogState> = RefCell::new(DialogState::default());
}

/// Normaliza una posición del cursor dentro del escritorio virtual a 0..=65535.
pub fn normalize_cursor(
    x: i32,
    y: i32,
    vx: i32,
    vy: i32,
    width: i32,
    height: i32,
) -> Option<(u16, u16)> {
    if width <= 0 || height <= 0 {
        return None;
    }
    let nx = ((i64::from(x) - i64::from(vx)).clamp(0, i64::from(width - 1)) * 65535
        / i64::from(width - 1).max(1)) as u16;
    let ny = ((i64::from(y) - i64::from(vy)).clamp(0, i64::from(height - 1)) * 65535
        / i64::from(height - 1).max(1)) as u16;
    Some((nx, ny))
}

/// Posición y visibilidad del cursor del host, normalizada sobre el escritorio
/// virtual. Devuelve `None` si Windows no la expone.
#[allow(unsafe_code)]
pub fn cursor_position() -> Option<(u16, u16, bool)> {
    let mut info = CURSORINFO {
        cbSize: std::mem::size_of::<CURSORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` es una estructura CURSORINFO local con cbSize válido.
    unsafe { GetCursorInfo(&mut info) }.ok()?;
    // SAFETY: GetSystemMetrics no usa punteros; devuelve métricas globales.
    let (vx, vy, vw, vh) = unsafe {
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
        )
    };
    let (x, y) = normalize_cursor(info.ptScreenPos.x, info.ptScreenPos.y, vx, vy, vw, vh)?;
    let visible = info.flags.0 & CURSOR_SHOWING.0 != 0;
    Some((x, y, visible))
}

#[allow(unsafe_code)]
unsafe fn rellenar(hdc: HDC, rect: RECT, color: COLORREF) {
    let brush = CreateSolidBrush(color);
    FillRect(hdc, &rect, brush);
    let _ = DeleteObject(HGDIOBJ(brush.0));
}

#[allow(unsafe_code, clippy::too_many_arguments)]
unsafe fn dibujar_texto(
    hdc: HDC,
    texto: &str,
    zona: Zona,
    tamano: i32,
    peso: i32,
    color: COLORREF,
    flags: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
) {
    if texto.is_empty() {
        return;
    }
    let font = CreateFontW(
        -tamano,
        0,
        0,
        0,
        peso,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        w!("Segoe UI"),
    );
    let old = SelectObject(hdc, HGDIOBJ(font.0));
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, color);
    let mut wide: Vec<u16> = texto.encode_utf16().collect();
    let mut rc = zona.a_rect();
    DrawTextW(hdc, &mut wide, &mut rc, DT_NOPREFIX | flags);
    SelectObject(hdc, old);
    let _ = DeleteObject(HGDIOBJ(font.0));
}

#[allow(unsafe_code)]
unsafe fn dibujar_boton(hdc: HDC, zona: Zona, texto: &str, fondo: COLORREF, enfocado: bool) {
    if enfocado {
        rellenar(
            hdc,
            RECT {
                left: zona.left - 4,
                top: zona.top - 4,
                right: zona.right + 4,
                bottom: zona.bottom + 4,
            },
            colorref(0, 90, 170),
        );
    }
    rellenar(hdc, zona.a_rect(), fondo);
    dibujar_texto(
        hdc,
        texto,
        zona,
        19,
        600,
        colorref(255, 255, 255),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
}

#[allow(unsafe_code)]
unsafe fn pintar_dialogo(hdc: HDC) {
    let (heading, what, detail, enfocado_permitir) = DIALOG.with(|cell| {
        let estado = cell.borrow();
        (
            estado.heading.clone(),
            estado.what.clone(),
            estado.detail.clone(),
            estado.permitir_enfocado,
        )
    });
    let botones = botones_dialogo();
    rellenar(
        hdc,
        RECT {
            left: 0,
            top: 0,
            right: DIALOG_W,
            bottom: DIALOG_H,
        },
        colorref(250, 250, 250),
    );
    dibujar_texto(
        hdc,
        &heading,
        Zona {
            left: 32,
            top: 28,
            right: DIALOG_W - 32,
            bottom: 92,
        },
        24,
        600,
        colorref(25, 25, 25),
        DT_LEFT | DT_TOP | DT_WORDBREAK,
    );
    dibujar_texto(
        hdc,
        &what,
        Zona {
            left: 32,
            top: 96,
            right: DIALOG_W - 32,
            bottom: 138,
        },
        23,
        700,
        colorref(20, 20, 20),
        DT_LEFT | DT_TOP | DT_WORDBREAK,
    );
    dibujar_texto(
        hdc,
        &detail,
        Zona {
            left: 32,
            top: 142,
            right: DIALOG_W - 32,
            bottom: 250,
        },
        17,
        400,
        colorref(45, 45, 45),
        DT_LEFT | DT_TOP | DT_WORDBREAK,
    );
    rellenar(
        hdc,
        RECT {
            left: 32,
            top: 262,
            right: DIALOG_W - 32,
            bottom: 334,
        },
        colorref(255, 243, 205),
    );
    dibujar_texto(
        hdc,
        textos::AVISO_LLAMADAS,
        Zona {
            left: 48,
            top: 262,
            right: DIALOG_W - 48,
            bottom: 334,
        },
        18,
        600,
        colorref(100, 55, 0),
        DT_CENTER | DT_VCENTER | DT_WORDBREAK,
    );
    dibujar_boton(
        hdc,
        botones.permitir,
        textos::PERMITIR,
        colorref(31, 122, 74),
        enfocado_permitir,
    );
    dibujar_boton(
        hdc,
        botones.denegar,
        textos::NO_PERMITIR,
        colorref(70, 70, 70),
        !enfocado_permitir,
    );
    dibujar_texto(
        hdc,
        textos::AYUDA_TECLADO,
        Zona {
            left: 32,
            top: DIALOG_H - 52,
            right: DIALOG_W - 32,
            bottom: DIALOG_H - 20,
        },
        16,
        400,
        colorref(80, 80, 80),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
}

// SAFETY: callback `WNDPROC` del diálogo modal de este proceso; los handles y
// punteros proceden de mensajes de Windows y se usan dentro del hilo creador.
#[allow(unsafe_code)]
unsafe extern "system" fn dialog_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            pintar_dialogo(hdc);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            let x = (lparam.0 & 0xffff) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
            let botones = botones_dialogo();
            if botones.permitir.contiene(x, y) {
                DIALOG.with(|cell| cell.borrow_mut().result = true);
                let _ = DestroyWindow(hwnd);
            } else if botones.denegar.contiene(x, y) {
                DIALOG.with(|cell| cell.borrow_mut().result = false);
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            let tecla = wparam.0 as u16;
            if tecla == VK_TAB.0 {
                DIALOG.with(|cell| {
                    let mut estado = cell.borrow_mut();
                    estado.permitir_enfocado = !estado.permitir_enfocado;
                });
                let _ = InvalidateRect(hwnd, None, true);
            } else if tecla == VK_RETURN.0 {
                DIALOG.with(|cell| {
                    let mut estado = cell.borrow_mut();
                    estado.result = estado.permitir_enfocado;
                });
                let _ = DestroyWindow(hwnd);
            } else if tecla == VK_ESCAPE.0 {
                DIALOG.with(|cell| cell.borrow_mut().result = false);
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            DIALOG.with(|cell| cell.borrow_mut().result = false);
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Diálogo modal de permiso con who/what claros, «No permitir» por defecto y
/// enfocado, aviso fijo contra llamadas fraudulentas y botones grandes.
#[allow(unsafe_code)]
pub fn ask_permission(window_title: &str, heading: &str, what: &str, detail: &str) -> bool {
    DIALOG.with(|cell| {
        let mut estado = cell.borrow_mut();
        estado.heading = heading.to_string();
        estado.what = what.to_string();
        estado.detail = detail.to_string();
        estado.permitir_enfocado = false;
        estado.result = false;
    });
    let title: Vec<u16> = window_title
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: obtiene el módulo del proceso actual sin punteros externos.
    let Ok(hmodule) = (unsafe { GetModuleHandleW(None) }) else {
        return false;
    };
    let hinstance = HINSTANCE(hmodule.0);
    let class_name = w!("RdConsentDialog");
    // SAFETY: carga el cursor estándar del sistema, sin punteros externos.
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(dialog_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: Default::default(),
        hCursor: cursor,
        hbrBackground: HBRUSH::default(),
        lpszMenuName: PCWSTR::null(),
        lpszClassName: class_name,
    };
    // SAFETY: registro de la clase de ventana propia del diálogo en este proceso.
    let _ = unsafe { RegisterClassW(&wc) };
    // SAFETY: métricas globales de pantalla sin punteros.
    let (screen_w, screen_h) = unsafe {
        (
            GetSystemMetrics(SM_CXSCREEN),
            GetSystemMetrics(SM_CYSCREEN),
        )
    };
    let x = (screen_w - DIALOG_W) / 2;
    let y = (screen_h - DIALOG_H) / 2;
    // SAFETY: se crea una ventana propia del proceso con la clase registrada y
    // un título UTF-16 vivo durante la llamada; `WS_EX_TOPMOST` la mantiene encima.
    let hwnd = match unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            class_name,
            PCWSTR(title.as_ptr()),
            WS_POPUP | WS_VISIBLE,
            x,
            y,
            DIALOG_W,
            DIALOG_H,
            HWND::default(),
            HMENU::default(),
            hinstance,
            None,
        )
    } {
        Ok(h) => h,
        Err(_) => return false,
    };
    // SAFETY: `hwnd` es la ventana recién creada por este hilo.
    let _ = unsafe { ShowWindow(hwnd, SW_SHOW) };
    // SAFETY: `hwnd` es una ventana propia válida; se intenta traer al frente.
    let _ = unsafe { SetForegroundWindow(hwnd) };
    // SAFETY: `hwnd` es una ventana propia válida.
    let _ = unsafe { UpdateWindow(hwnd) };
    let mut msg = MSG::default();
    // SAFETY: bucle de mensajes estándar del hilo que creó la ventana modal.
    unsafe {
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    DIALOG.with(|cell| cell.borrow().result)
}

const KILL_HOTKEY_ID: i32 = 0x5244;

/// Registra Ctrl+Alt+F12 como atajo global de desconexión de emergencia.
/// Cada pulsación envía `()` por el canal.
pub fn spawn_kill_hotkey(tx: UnboundedSender<()>) {
    let _ = spawn_kill_hotkey_cancelable(
        tx,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
}

/// Igual que `spawn_kill_hotkey`, pero el hilo termina y libera el atajo cuando
/// `stop` pasa a `true`. Devuelve el `JoinHandle` para poder esperarlo.
#[allow(unsafe_code)]
pub fn spawn_kill_hotkey_cancelable(
    tx: UnboundedSender<()>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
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
                while !stop.load(Ordering::SeqCst) {
                    // SAFETY: `msg` es local y la cola pertenece a este hilo.
                    while PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE).as_bool() {
                        if msg.message == WM_HOTKEY && msg.wParam.0 == KILL_HOTKEY_ID as usize {
                            let _ = tx.send(());
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                let _ = UnregisterHotKey(hwnd, KILL_HOTKEY_ID);
            }
        })
        .ok()
}

static INDICATOR_HWND: AtomicIsize = AtomicIsize::new(0);
static INDICATOR_CLOSING: AtomicBool = AtomicBool::new(false);
static INDICATOR_LABEL: Mutex<String> = Mutex::new(String::new());
static INDICATOR_KILL: Mutex<Option<UnboundedSender<()>>> = Mutex::new(None);

#[allow(unsafe_code)]
unsafe fn pintar_indicador(hdc: HDC, width: i32, height: i32) {
    let label = INDICATOR_LABEL
        .lock()
        .map(|texto| texto.clone())
        .unwrap_or_default();
    rellenar(
        hdc,
        RECT {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        },
        colorref(185, 25, 25),
    );
    let boton = zona_boton_indicador(width, height);
    rellenar(hdc, boton.a_rect(), colorref(255, 255, 255));
    let zona_texto = Zona {
        left: 22,
        top: 10,
        right: boton.left - 18,
        bottom: 46,
    };
    dibujar_texto(
        hdc,
        &label,
        zona_texto,
        19,
        600,
        colorref(255, 255, 255),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    dibujar_texto(
        hdc,
        textos::ATAJO,
        Zona {
            left: 22,
            top: 46,
            right: boton.left - 18,
            bottom: height - 8,
        },
        16,
        400,
        colorref(255, 235, 235),
        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
    );
    dibujar_texto(
        hdc,
        textos::TERMINAR_AHORA,
        boton,
        19,
        600,
        colorref(150, 15, 15),
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
}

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
            pintar_indicador(hdc, rc.right - rc.left, rc.bottom - rc.top);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let width = rc.right - rc.left;
            let height = rc.bottom - rc.top;
            let x = (lparam.0 & 0xffff) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xffff) as i16 as i32;
            if zona_boton_indicador(width, height).contiene(x, y) {
                if let Ok(guard) = INDICATOR_KILL.lock() {
                    if let Some(tx) = guard.as_ref() {
                        let _ = tx.send(());
                    }
                }
            }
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
/// hay alguien conectado. Incluye quién está conectado y el botón «Terminar ahora».
pub struct ControlIndicator {
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ControlIndicator {
    #[allow(unsafe_code)]
    pub fn show(
        control: bool,
        client_name: &str,
        terminate_tx: UnboundedSender<()>,
    ) -> Option<Self> {
        INDICATOR_CLOSING.store(false, Ordering::SeqCst);
        let label = if control {
            textos::aviso_control(client_name)
        } else {
            textos::aviso_ver(client_name)
        };
        if let Ok(mut guard) = INDICATOR_LABEL.lock() {
            *guard = label;
        }
        if let Ok(mut guard) = INDICATOR_KILL.lock() {
            *guard = Some(terminate_tx);
        }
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
                        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
                        hbrBackground: HBRUSH::default(),
                        lpszMenuName: PCWSTR::null(),
                        lpszClassName: class_name,
                    };
                    RegisterClassW(&wc);
                    let screen_w = GetSystemMetrics(SM_CXSCREEN);
                    let width = (screen_w - 40).clamp(620, 1080);
                    let height = INDICATOR_HEIGHT;
                    let hwnd = match CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        class_name,
                        w!("Aviso de conexión remota"),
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
        if let Ok(mut guard) = INDICATOR_KILL.lock() {
            *guard = None;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizacion_del_cursor_en_escritorio_virtual() {
        assert_eq!(normalize_cursor(0, 0, 0, 0, 1920, 1080), Some((0, 0)));
        assert_eq!(
            normalize_cursor(1919, 1079, 0, 0, 1920, 1080),
            Some((65535, 65535))
        );
        // Segundo monitor a la izquierda (coordenadas negativas).
        assert_eq!(
            normalize_cursor(-1920, 0, -1920, 0, 3840, 1080),
            Some((0, 0))
        );
        assert_eq!(
            normalize_cursor(0, 0, -1920, 0, 3840, 1080),
            Some((32776, 0))
        );
        assert_eq!(normalize_cursor(0, 0, 0, 0, 0, 1080), None);
    }

    #[test]
    fn botones_grandes_y_por_defecto_en_no_permitir() {
        let botones = botones_dialogo();
        assert!(botones.permitir.a_rect().bottom - botones.permitir.a_rect().top >= 44);
        assert!(botones.denegar.a_rect().bottom - botones.denegar.a_rect().top >= 44);
        assert!(botones.permitir.right < botones.denegar.left);
    }
}
