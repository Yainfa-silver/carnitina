//! Máquina de estados de una sesión de control remoto.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    PendingConsent,
    Negotiating,
    Active,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    IncomingRequest,
    ConsentGranted,
    ConsentDenied,
    Connected,
    Disconnected,
    Revoked,
}

impl SessionState {
    /// Devuelve el siguiente estado, o `None` si la transición no está permitida.
    pub fn on(self, event: SessionEvent) -> Option<SessionState> {
        use SessionEvent as E;
        use SessionState as S;
        match (self, event) {
            (S::Idle, E::IncomingRequest) => Some(S::PendingConsent),
            (S::PendingConsent, E::ConsentGranted) => Some(S::Negotiating),
            (S::PendingConsent, E::ConsentDenied) => Some(S::Closed),
            (S::Negotiating, E::Connected) => Some(S::Active),
            (S::Active, E::Disconnected) => Some(S::Closed),
            (S::PendingConsent | S::Negotiating | S::Active, E::Revoked) => Some(S::Closed),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flujo_feliz_llega_a_activa() {
        let s = SessionState::Idle
            .on(SessionEvent::IncomingRequest)
            .and_then(|s| s.on(SessionEvent::ConsentGranted))
            .and_then(|s| s.on(SessionEvent::Connected));
        assert_eq!(s, Some(SessionState::Active));
    }

    #[test]
    fn no_se_puede_activar_sin_consentimiento() {
        assert_eq!(SessionState::Idle.on(SessionEvent::Connected), None);
        assert_eq!(SessionState::PendingConsent.on(SessionEvent::Connected), None);
    }

    #[test]
    fn revocar_cierra_la_sesion_activa() {
        assert_eq!(
            SessionState::Active.on(SessionEvent::Revoked),
            Some(SessionState::Closed)
        );
    }
}
