//! Lógica pura de resiliencia del cliente: vigilancia de pérdida de vídeo
//! (A4), reintentos con backoff (A7) y detección de congestión por RTT/jitter.

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogEvent {
    Ok,
    /// Se superó el umbral sin vídeo (se avisa una vez por episodio).
    Stalled,
    /// Se superó el umbral de pérdida: la sesión debe cerrarse y reintentarse.
    Lost,
}

/// Detecta ausencia de fotogramas a partir del tiempo transcurrido desde el
/// último vídeo recibido.
#[derive(Debug, Clone)]
pub struct FrameLossDetector {
    stall_after: Duration,
    loss_after: Duration,
    stalled: bool,
}

impl FrameLossDetector {
    pub fn new(stall_after: Duration, loss_after: Duration) -> Self {
        Self {
            stall_after,
            loss_after,
            stalled: false,
        }
    }

    pub fn check(&mut self, since_last_frame: Duration) -> WatchdogEvent {
        if since_last_frame >= self.loss_after {
            WatchdogEvent::Lost
        } else if since_last_frame >= self.stall_after {
            if self.stalled {
                WatchdogEvent::Ok
            } else {
                self.stalled = true;
                WatchdogEvent::Stalled
            }
        } else {
            self.stalled = false;
            WatchdogEvent::Ok
        }
    }
}

/// Política de reconexión automática con backoff exponencial acotado.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    max_attempts: u32,
    base_delay: Duration,
    max_delay: Duration,
    attempts: u32,
}

impl ReconnectPolicy {
    pub fn new(max_attempts: u32, base_delay: Duration, max_delay: Duration) -> Self {
        Self {
            max_attempts,
            base_delay,
            max_delay,
            attempts: 0,
        }
    }

    pub fn next_delay(&mut self) -> Option<Duration> {
        if self.attempts >= self.max_attempts {
            return None;
        }
        let shift = self.attempts.min(20);
        let base_ms = self.base_delay.as_millis() as u64;
        let max_ms = self.max_delay.as_millis() as u64;
        let delay_ms = base_ms
            .saturating_mul(1u64 << shift)
            .min(max_ms);
        self.attempts += 1;
        Some(Duration::from_millis(delay_ms))
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }
}

/// Detector de congestión por RTT (EWMA) y jitter con histéresis para no
/// oscilar con muestras aisladas.
#[derive(Debug, Clone)]
pub struct CongestionDetector {
    ewma_rtt_ms: Option<f64>,
    jitter_ms: f64,
    congested: bool,
    enter_rtt_ms: f64,
    exit_rtt_ms: f64,
    enter_jitter_ms: f64,
    exit_jitter_ms: f64,
}

impl Default for CongestionDetector {
    fn default() -> Self {
        Self::new(250.0, 175.0, 80.0, 40.0)
    }
}

impl CongestionDetector {
    pub fn new(
        enter_rtt_ms: f64,
        exit_rtt_ms: f64,
        enter_jitter_ms: f64,
        exit_jitter_ms: f64,
    ) -> Self {
        Self {
            ewma_rtt_ms: None,
            jitter_ms: 0.0,
            congested: false,
            enter_rtt_ms,
            exit_rtt_ms,
            enter_jitter_ms,
            exit_jitter_ms,
        }
    }

    pub fn is_congested(&self) -> bool {
        self.congested
    }

    pub fn reset(&mut self) {
        self.ewma_rtt_ms = None;
        self.jitter_ms = 0.0;
        self.congested = false;
    }

    /// Añade una muestra de RTT. Devuelve `Some(estado)` solo cuando cambia
    /// (`true` = entra en congestión, `false` = se recupera).
    pub fn observe_rtt(&mut self, rtt_ms: f32) -> Option<bool> {
        let sample = f64::from(rtt_ms.max(0.0));
        let (ewma, jitter) = match self.ewma_rtt_ms {
            None => (sample, 0.0),
            Some(prev) => (
                prev * 0.7 + sample * 0.3,
                self.jitter_ms * 0.8 + (sample - prev).abs() * 0.2,
            ),
        };
        self.ewma_rtt_ms = Some(ewma);
        self.jitter_ms = jitter;
        let next = if self.congested {
            !(ewma < self.exit_rtt_ms && jitter < self.exit_jitter_ms)
        } else {
            ewma > self.enter_rtt_ms || jitter > self.enter_jitter_ms
        };
        if next != self.congested {
            self.congested = next;
            Some(next)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_avisa_una_vez_y_luego_declara_perdida() {
        let mut w = FrameLossDetector::new(Duration::from_secs(5), Duration::from_secs(15));
        assert_eq!(w.check(Duration::from_millis(100)), WatchdogEvent::Ok);
        assert_eq!(w.check(Duration::from_secs(5)), WatchdogEvent::Stalled);
        assert_eq!(
            w.check(Duration::from_secs(6)),
            WatchdogEvent::Ok,
            "no debe repetir el aviso en el mismo episodio"
        );
        assert_eq!(w.check(Duration::from_secs(15)), WatchdogEvent::Lost);
        // Llega un fotograma: se reinicia el episodio.
        assert_eq!(w.check(Duration::from_millis(10)), WatchdogEvent::Ok);
        assert_eq!(w.check(Duration::from_secs(5)), WatchdogEvent::Stalled);
    }

    #[test]
    fn reconexion_backoff_exponencial_acotado_y_reseteable() {
        let mut p = ReconnectPolicy::new(4, Duration::from_secs(1), Duration::from_secs(3));
        assert_eq!(p.next_delay(), Some(Duration::from_secs(1)));
        assert_eq!(p.next_delay(), Some(Duration::from_secs(2)));
        assert_eq!(p.next_delay(), Some(Duration::from_secs(3)));
        assert_eq!(p.next_delay(), Some(Duration::from_secs(3)));
        assert_eq!(p.next_delay(), None);
        assert_eq!(p.attempts(), 4);
        p.reset();
        assert_eq!(p.next_delay(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn congestion_por_rtt_entra_y_sale_con_histeresis() {
        let mut c = CongestionDetector::default();
        for _ in 0..5 {
            assert_eq!(c.observe_rtt(40.0), None);
        }
        assert!(!c.is_congested());
        // RTT alto sostenido: entra en congestión.
        let mut entered = false;
        for _ in 0..8 {
            if c.observe_rtt(400.0) == Some(true) {
                entered = true;
                break;
            }
        }
        assert!(entered && c.is_congested());
        // Valores intermedios por debajo de salida no recuperan aún.
        let mut recovered = false;
        for _ in 0..40 {
            if c.observe_rtt(20.0) == Some(false) {
                recovered = true;
                break;
            }
        }
        assert!(recovered && !c.is_congested());
    }

    #[test]
    fn jitter_alto_tambien_indica_congestion() {
        let mut c = CongestionDetector::new(10_000.0, 9_000.0, 30.0, 10.0);
        let mut flagged = false;
        for i in 0..30 {
            let sample = if i % 2 == 0 { 50.0 } else { 250.0 };
            if c.observe_rtt(sample) == Some(true) {
                flagged = true;
                break;
            }
        }
        assert!(flagged && c.is_congested());
    }
}
