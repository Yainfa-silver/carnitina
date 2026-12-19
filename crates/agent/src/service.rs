//! Servicio de Windows y helper de sesión (A1).
//!
//! El servicio se ejecuta con la cuenta del sistema (LocalSystem) y no captura
//! ni inyecta entrada: solo vigila las sesiones interactivas y lanza un proceso
//! helper (`rd-agent session-helper`) dentro de la sesión del usuario activo con
//! su propio token. El helper es el agente normal (captura DXGI, diálogos,
//! indicador y atajo Ctrl+Alt+F12), por lo que todo lo sensible sigue en espacio
//! de usuario.
//!
//! La lógica de selección de sesión y supervisión del helper es independiente de
//! Win32 para poder probarla sin privilegios de SYSTEM.

use std::time::{Duration, Instant};

/// Sesión interactiva candidata: `(id, está activa)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEntry {
    pub id: u32,
    pub active: bool,
}

/// Elige la sesión interactiva donde lanzar el helper:
/// - nunca la sesión 0 (aislamiento de servicios);
/// - prefiere la sesión de consola activa si está entre las activas;
/// - si no, la sesión activa con el id más bajo.
pub fn choose_interactive_session(sessions: &[SessionEntry], console_id: Option<u32>) -> Option<u32> {
    let is_active = |id: u32| {
        id != 0
            && sessions
                .iter()
                .any(|s| s.id == id && s.active)
    };
    if let Some(console) = console_id {
        if is_active(console) {
            return Some(console);
        }
    }
    sessions
        .iter()
        .filter(|s| s.id != 0 && s.active)
        .map(|s| s.id)
        .min()
}

/// Proceso helper controlado por el servicio.
pub trait HelperHandle: Send {
    fn is_running(&mut self) -> bool;
    fn stop(&mut self);
}

/// Fuente de sesiones activas y lanzador de helpers.
pub trait SessionLauncher: Send {
    fn active_session(&mut self) -> Option<u32>;
    fn launch(&mut self, session_id: u32) -> Result<Box<dyn HelperHandle>, String>;
}

#[derive(Debug, Clone, Copy)]
pub struct SupervisorConfig {
    pub base_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            base_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(30),
        }
    }
}

/// Mantiene un único helper en la sesión activa. Si el helper muere o el usuario
/// cambia de sesión, lo relanza con backoff exponencial acotado.
pub struct HelperSupervisor<L: SessionLauncher> {
    launcher: L,
    config: SupervisorConfig,
    child: Option<(u32, Box<dyn HelperHandle>)>,
    next_start: Option<Instant>,
    backoff: Duration,
}

impl<L: SessionLauncher> HelperSupervisor<L> {
    pub fn new(launcher: L, config: SupervisorConfig) -> Self {
        Self {
            launcher,
            config,
            child: None,
            next_start: None,
            backoff: config.base_backoff,
        }
    }

    /// `true` si hay un helper vivo en la sesión `session_id`.
    pub fn running_in(&self, session_id: u32) -> bool {
        matches!(&self.child, Some((id, _)) if *id == session_id)
    }

    /// Avanza la supervisión: comprueba si el helper sigue vivo y lo relanza o
    /// reemplaza si hace falta. `now` se inyecta para pruebas deterministas.
    pub fn reconcile(&mut self, now: Instant) {
        // 1. ¿Murió el helper actual?
        if let Some((_, handle)) = self.child.as_mut() {
            if !handle.is_running() {
                tracing::warn!("helper de sesión terminó; se relanzará tras una espera");
                self.child = None;
                self.next_start = Some(now + self.backoff);
                self.backoff = (self.backoff * 2).min(self.config.max_backoff);
            }
        }

        // La sesión 0 es la de servicios aislados: nunca se lanza un helper allí.
        let active = self.launcher.active_session().filter(|id| *id != 0);

        // 2. Si hay helper vivo, debe estar en la sesión activa actual.
        if let Some((session_id, handle)) = self.child.as_mut() {
            if active != Some(*session_id) {
                tracing::info!(
                    session = *session_id,
                    ?active,
                    "la sesión activa cambió; se detiene el helper anterior"
                );
                handle.stop();
                self.child = None;
                self.next_start = None;
                self.backoff = self.config.base_backoff;
            } else {
                return;
            }
        }

        // 3. Lanzar si hay sesión activa y ha pasado el backoff.
        let Some(session_id) = active else {
            return;
        };
        if self.next_start.map(|t| now < t).unwrap_or(false) {
            return;
        }
        match self.launcher.launch(session_id) {
            Ok(handle) => {
                tracing::info!(session = session_id, "helper de sesión lanzado");
                self.child = Some((session_id, handle));
                self.next_start = None;
                self.backoff = self.config.base_backoff;
            }
            Err(e) => {
                tracing::warn!(session = session_id, %e, "no se pudo lanzar el helper de sesión");
                self.next_start = Some(now + self.backoff);
                self.backoff = (self.backoff * 2).min(self.config.max_backoff);
            }
        }
    }

    pub fn stop(&mut self) {
        if let Some((_, handle)) = self.child.as_mut() {
            handle.stop();
        }
        self.child = None;
    }
}

/// Arranca el agente como servicio de Windows (bloquea hasta que el SCM lo
/// detenga). En esta máquina no se registra ni instala nada: el registro se hace
/// con `sc.exe create` según README.
pub fn run_as_service() -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_service::run_dispatcher()
    }
    #[cfg(not(windows))]
    {
        Err("el servicio de Windows solo está disponible en Windows".into())
    }
}

#[cfg(windows)]
mod windows_service {
    use std::{
        ffi::c_void,
        mem::size_of,
        path::{Path, PathBuf},
        sync::Mutex,
        time::{Duration, Instant},
    };

    use std::os::windows::ffi::OsStrExt;

    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, NO_ERROR, WAIT_TIMEOUT};
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS,
    };
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows::Win32::System::RemoteDesktop::{
        WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
        WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive,
    };
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, TerminateProcess, WaitForSingleObject, PROCESS_INFORMATION,
        STARTUPINFOW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    };

    use super::{
        choose_interactive_session, HelperHandle, HelperSupervisor, SessionEntry, SessionLauncher,
        SupervisorConfig,
    };

    const SERVICE_NAME: PCWSTR = w!("RdAgent");

    #[derive(Debug, Clone, Copy)]
    enum ServiceEvent {
        Stop,
        Shutdown,
        SessionChange,
    }

    static CONTROL_TX: Mutex<Option<std::sync::mpsc::Sender<ServiceEvent>>> = Mutex::new(None);

    fn send_event(event: ServiceEvent) {
        if let Ok(guard) = CONTROL_TX.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.send(event);
            }
        }
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP => send_event(ServiceEvent::Stop),
            SERVICE_CONTROL_SHUTDOWN => send_event(ServiceEvent::Shutdown),
            SERVICE_CONTROL_SESSIONCHANGE => send_event(ServiceEvent::SessionChange),
            SERVICE_CONTROL_INTERROGATE => {}
            _ => {}
        }
        NO_ERROR.0
    }

    #[allow(unsafe_code)]
    fn set_status(
        handle: SERVICE_STATUS_HANDLE,
        state: SERVICE_STATUS_CURRENT_STATE,
        accepted: u32,
    ) -> Result<(), String> {
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: `handle` lo devuelve RegisterServiceCtrlHandlerExW para este
        // servicio y `status` es una estructura local válida durante la llamada.
        unsafe { SetServiceStatus(handle, &status) }
            .map_err(|e| format!("SetServiceStatus: {e}"))
    }

    #[allow(unsafe_code)]
    fn run_service_inner() -> Result<(), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        if let Ok(mut guard) = CONTROL_TX.lock() {
            *guard = Some(tx);
        }
        // SAFETY: el nombre es una cadena UTF-16 estática terminada en cero y el
        // callback tiene la firma LPHANDLER_FUNCTION_EX esperada por Windows.
        let status_handle = unsafe {
            RegisterServiceCtrlHandlerExW(SERVICE_NAME, Some(control_handler), None)
        }
        .map_err(|e| format!("RegisterServiceCtrlHandlerExW: {e}"))?;

        set_status(status_handle, SERVICE_START_PENDING, 0)?;
        set_status(
            status_handle,
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE,
        )?;

        let launcher = WindowsSessionLauncher::new()?;
        let mut supervisor = HelperSupervisor::new(launcher, SupervisorConfig::default());
        supervisor.reconcile(Instant::now());

        loop {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(ServiceEvent::Stop) | Ok(ServiceEvent::Shutdown) => break,
                Ok(ServiceEvent::SessionChange) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    supervisor.reconcile(Instant::now());
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        set_status(status_handle, SERVICE_STOP_PENDING, 0)?;
        supervisor.stop();
        set_status(status_handle, SERVICE_STOPPED, 0)?;
        Ok(())
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        if let Err(e) = run_service_inner() {
            tracing::error!("servicio RdAgent: {e}");
        }
    }

    #[allow(unsafe_code)]
    pub fn run_dispatcher() -> Result<(), String> {
        let mut name: Vec<u16> = "RdAgent\0".encode_utf16().collect();
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        // SAFETY: la tabla contiene una entrada válida con nombre UTF-16 vivo
        // durante toda la llamada y una entrada centinela nula; el SCM llama a
        // `service_main` en un hilo del proceso mientras esta función bloquea.
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }
            .map_err(|e| format!("StartServiceCtrlDispatcherW: {e}"))
    }

    #[allow(unsafe_code)]
    fn active_sessions() -> Result<Vec<SessionEntry>, String> {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: u32 = 0;
        // SAFETY: WTSEnumerateSessionsW reserva el array y lo libera con
        // WTSFreeMemory; los punteros de salida son locales válidos.
        unsafe {
            WTSEnumerateSessionsW(
                WTS_CURRENT_SERVER_HANDLE,
                0,
                1,
                &mut info,
                &mut count,
            )
        }
        .map_err(|e| format!("WTSEnumerateSessionsW: {e}"))?;
        let mut out = Vec::with_capacity(count as usize);
        // SAFETY: `info` apunta a `count` estructuras devueltas por Win32 y sigue
        // vivo hasta WTSFreeMemory.
        let slice = unsafe {
            if info.is_null() || count == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(info, count as usize)
            }
        };
        for s in slice {
            out.push(SessionEntry {
                id: s.SessionId,
                active: s.State == WTSActive,
            });
        }
        // SAFETY: `info` proviene de WTSEnumerateSessionsW y no se usa después.
        unsafe {
            if !info.is_null() {
                WTSFreeMemory(info as *mut c_void);
            }
        }
        Ok(out)
    }

    pub struct WindowsSessionLauncher {
        exe: PathBuf,
    }

    impl WindowsSessionLauncher {
        pub fn new() -> Result<Self, String> {
            let exe = std::env::current_exe()
                .map_err(|e| format!("no se pudo obtener la ruta del ejecutable: {e}"))?;
            Ok(Self { exe })
        }
    }

    impl SessionLauncher for WindowsSessionLauncher {
        #[allow(unsafe_code)]
        fn active_session(&mut self) -> Option<u32> {
            let sessions = match active_sessions() {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("no se pudieron enumerar las sesiones: {e}");
                    return None;
                }
            };
            // SAFETY: función sin parámetros ni punteros; devuelve el id de la
            // sesión de consola activa o 0xFFFFFFFF si no hay ninguna.
            let console = unsafe { WTSGetActiveConsoleSessionId() };
            let console = if console == u32::MAX { None } else { Some(console) };
            choose_interactive_session(&sessions, console)
        }

        fn launch(&mut self, session_id: u32) -> Result<Box<dyn HelperHandle>, String> {
            if session_id == 0 {
                return Err("se rechaza lanzar el helper en la sesión 0".into());
            }
            spawn_helper(&self.exe, session_id)
        }
    }

    struct WindowsHelperProcess {
        /// Handle de proceso como valor entero: se usa solo en el hilo del
        /// servicio, pero `HANDLE` de windows-rs no implementa `Send`.
        process: isize,
    }

    impl WindowsHelperProcess {
        fn handle(&self) -> HANDLE {
            HANDLE(self.process as *mut c_void)
        }
    }

    impl HelperHandle for WindowsHelperProcess {
        #[allow(unsafe_code)]
        fn is_running(&mut self) -> bool {
            // SAFETY: `self.handle()` es un handle de proceso vivo propiedad de
            // esta estructura hasta el Drop; WaitForSingleObject solo lo consulta.
            let wait = unsafe { WaitForSingleObject(self.handle(), 0) };
            wait == WAIT_TIMEOUT
        }

        #[allow(unsafe_code)]
        fn stop(&mut self) {
            // SAFETY: el handle es válido con acceso PROCESS_TERMINATE
            // (CreateProcessAsUserW devuelve el handle con todos los derechos).
            unsafe {
                let _ = TerminateProcess(self.handle(), 0);
                let _ = WaitForSingleObject(self.handle(), 2000);
            }
        }
    }

    impl Drop for WindowsHelperProcess {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: el handle se cerró una sola vez al destruir la estructura y
            // no se usa después.
            unsafe {
                let _ = CloseHandle(self.handle());
            }
        }
    }

    #[allow(unsafe_code)]
    fn spawn_helper(exe: &Path, session_id: u32) -> Result<Box<dyn HelperHandle>, String> {
        let mut user_token = HANDLE::default();
        // SAFETY: session_id es una sesión interactiva validada por el llamante;
        // WTSQueryUserToken devuelve un token en `user_token` que se cierra abajo.
        unsafe { WTSQueryUserToken(session_id, &mut user_token) }
            .map_err(|e| format!("WTSQueryUserToken(sesión {session_id}): {e}"))?;

        let mut primary_token = HANDLE::default();
        // SAFETY: el token de impersonación proviene de WTSQueryUserToken y se
        // duplica como token primario antes de crear el proceso.
        let dup = unsafe {
            DuplicateTokenEx(
                user_token,
                TOKEN_ALL_ACCESS,
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut primary_token,
            )
        };
        // SAFETY: `user_token` ya no se necesita tras duplicarlo.
        unsafe {
            let _ = CloseHandle(user_token);
        }
        dup.map_err(|e| format!("DuplicateTokenEx: {e}"))?;

        let result = (|| -> Result<HANDLE, String> {
            let mut env: *mut c_void = std::ptr::null_mut();
            // SAFETY: primary_token es un token primario del usuario de la sesión.
            unsafe { CreateEnvironmentBlock(&mut env, primary_token, false) }
                .map_err(|e| format!("CreateEnvironmentBlock: {e}"))?;

            let exe_wide: Vec<u16> = exe
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut cmd = format!("\"{}\" session-helper", exe.display())
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<u16>>();
            let startup = STARTUPINFOW {
                cb: size_of::<STARTUPINFOW>() as u32,
                ..Default::default()
            };
            let mut proc_info = PROCESS_INFORMATION::default();
            // SAFETY: todos los punteros apuntan a búferes locales vivos durante
            // la llamada: ruta y línea de comandos UTF-16 terminadas en cero, bloque
            // de entorno del usuario y estructuras de arranque/proceso.
            let created = unsafe {
                CreateProcessAsUserW(
                    primary_token,
                    PCWSTR(exe_wide.as_ptr()),
                    PWSTR(cmd.as_mut_ptr()),
                    None,
                    None,
                    false,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                    if env.is_null() {
                        None
                    } else {
                        Some(env as *const c_void)
                    },
                    PCWSTR::null(),
                    &startup,
                    &mut proc_info,
                )
            };
            // SAFETY: el bloque de entorno se libera siempre tras crear el proceso.
            unsafe {
                if !env.is_null() {
                    let _ = DestroyEnvironmentBlock(env as *const c_void);
                }
            }
            created.map_err(|e| format!("CreateProcessAsUserW: {e}"))?;
            // SAFETY: el hilo principal del helper no se usa; se cierra su handle.
            unsafe {
                let _ = CloseHandle(proc_info.hThread);
            }
            Ok(proc_info.hProcess)
        })();

        // SAFETY: el token primario ya se usó (o falló) y no se vuelve a usar.
        unsafe {
            let _ = CloseHandle(primary_token);
        }
        let process = result?;
        Ok(Box::new(WindowsHelperProcess {
            process: process.0 as isize,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn elige_sesion_de_consola_activa_y_excluye_la_cero() {
        let sessions = [
            SessionEntry { id: 0, active: true },
            SessionEntry { id: 1, active: true },
            SessionEntry { id: 2, active: true },
        ];
        assert_eq!(choose_interactive_session(&sessions, Some(2)), Some(2));
        assert_eq!(choose_interactive_session(&sessions, Some(9)), Some(1));
        assert_eq!(choose_interactive_session(&sessions, None), Some(1));
    }

    #[test]
    fn sin_sesiones_interactivas_activas_no_hay_candidata() {
        let sessions = [
            SessionEntry { id: 0, active: true },
            SessionEntry { id: 1, active: false },
        ];
        assert_eq!(choose_interactive_session(&sessions, Some(1)), None);
        assert_eq!(choose_interactive_session(&sessions, None), None);
        assert_eq!(choose_interactive_session(&[], Some(1)), None);
    }

    #[derive(Default)]
    struct FakeState {
        active: Option<u32>,
        launches: Vec<u32>,
        fail_launch: bool,
        running: bool,
        stops: u32,
    }

    struct FakeHelper {
        state: Arc<Mutex<FakeState>>,
    }

    impl HelperHandle for FakeHelper {
        fn is_running(&mut self) -> bool {
            self.state.lock().unwrap().running
        }

        fn stop(&mut self) {
            let mut s = self.state.lock().unwrap();
            s.running = false;
            s.stops += 1;
        }
    }

    struct FakeLauncher {
        state: Arc<Mutex<FakeState>>,
    }

    impl SessionLauncher for FakeLauncher {
        fn active_session(&mut self) -> Option<u32> {
            self.state.lock().unwrap().active
        }

        fn launch(&mut self, session_id: u32) -> Result<Box<dyn HelperHandle>, String> {
            let mut s = self.state.lock().unwrap();
            if s.fail_launch {
                return Err("fallo simulado".into());
            }
            s.launches.push(session_id);
            s.running = true;
            drop(s);
            Ok(Box::new(FakeHelper {
                state: self.state.clone(),
            }))
        }
    }

    fn supervisor_with(state: Arc<Mutex<FakeState>>) -> HelperSupervisor<FakeLauncher> {
        HelperSupervisor::new(
            FakeLauncher { state },
            SupervisorConfig {
                base_backoff: Duration::from_secs(2),
                max_backoff: Duration::from_secs(5),
            },
        )
    }

    #[test]
    fn supervisor_lanza_en_la_sesion_activa_y_no_en_la_cero() {
        let state = Arc::new(Mutex::new(FakeState::default()));
        let mut sup = supervisor_with(state.clone());
        let t0 = Instant::now();
        sup.reconcile(t0);
        assert!(state.lock().unwrap().launches.is_empty());

        state.lock().unwrap().active = Some(0);
        sup.reconcile(t0 + Duration::from_secs(1));
        assert!(state.lock().unwrap().launches.is_empty());

        state.lock().unwrap().active = Some(3);
        sup.reconcile(t0 + Duration::from_secs(2));
        assert_eq!(state.lock().unwrap().launches, vec![3]);
        assert!(sup.running_in(3));
    }

    #[test]
    fn supervisor_relanza_con_backoff_tras_caida_del_helper() {
        let state = Arc::new(Mutex::new(FakeState::default()));
        state.lock().unwrap().active = Some(1);
        let mut sup = supervisor_with(state.clone());
        let t0 = Instant::now();
        sup.reconcile(t0);
        assert_eq!(state.lock().unwrap().launches, vec![1]);

        // El helper muere.
        state.lock().unwrap().running = false;
        sup.reconcile(t0 + Duration::from_millis(10));
        assert_eq!(state.lock().unwrap().launches, vec![1], "debe esperar el backoff");
        // Antes de 2 s no se relanza.
        sup.reconcile(t0 + Duration::from_millis(1500));
        assert_eq!(state.lock().unwrap().launches, vec![1]);
        // Pasado el backoff, sí.
        sup.reconcile(t0 + Duration::from_secs(2) + Duration::from_millis(20));
        assert_eq!(state.lock().unwrap().launches, vec![1, 1]);
        assert!(sup.running_in(1));
    }

    #[test]
    fn supervisor_cambia_de_helper_si_cambia_la_sesion_activa() {
        let state = Arc::new(Mutex::new(FakeState::default()));
        state.lock().unwrap().active = Some(1);
        let mut sup = supervisor_with(state.clone());
        let t0 = Instant::now();
        sup.reconcile(t0);
        assert_eq!(state.lock().unwrap().launches, vec![1]);

        state.lock().unwrap().active = Some(2);
        sup.reconcile(t0 + Duration::from_millis(100));
        let s = state.lock().unwrap();
        assert_eq!(s.launches, vec![1, 2]);
        assert_eq!(s.stops, 1, "el helper de la sesión anterior debe detenerse");
        assert!(sup.running_in(2));
    }

    #[test]
    fn supervisor_se_detiene_al_apagar_y_reintenta_si_falla_el_lanzamiento() {
        let state = Arc::new(Mutex::new(FakeState::default()));
        state.lock().unwrap().active = Some(4);
        state.lock().unwrap().fail_launch = true;
        let mut sup = supervisor_with(state.clone());
        let t0 = Instant::now();
        sup.reconcile(t0);
        sup.reconcile(t0 + Duration::from_millis(500));
        assert!(state.lock().unwrap().launches.is_empty());
        state.lock().unwrap().fail_launch = false;
        sup.reconcile(t0 + Duration::from_secs(2));
        assert_eq!(state.lock().unwrap().launches, vec![4]);

        sup.stop();
        assert!(!state.lock().unwrap().running);
        assert_eq!(state.lock().unwrap().stops, 1);
    }
}
