use rd_proto::Permissions;

#[derive(Debug, Clone)]
pub struct ConsentRequest {
    pub session_id: String,
    pub requester: String,
    pub requested: Permissions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Permisos concedidos. Pueden ser un subconjunto de los solicitados.
    Allow(Permissions),
    Deny,
}

/// Decide si una solicitud de sesión o de emparejamiento se acepta.
/// Cualquier implementación debe bloquear hasta que el usuario local responda,
/// o denegar por defecto.
pub trait ConsentPolicy: Send + Sync {
    fn decide(&self, request: &ConsentRequest) -> Decision;

    /// Aprobación explícita en el host para emparejar un cliente nuevo.
    fn confirm_pairing(&self, _client_name: &str) -> bool {
        false
    }
}

/// Solo para builds de depuración y pruebas automatizadas: concede lo pedido sin
/// preguntar. Se activa con `RD_DEV_AUTO_CONSENT=1` y no existe en release.
#[cfg(debug_assertions)]
pub struct AutoApproveForTests;

#[cfg(debug_assertions)]
impl ConsentPolicy for AutoApproveForTests {
    fn decide(&self, request: &ConsentRequest) -> Decision {
        Decision::Allow(request.requested)
    }

    fn confirm_pairing(&self, _client_name: &str) -> bool {
        true
    }
}

/// Política por defecto: deniega todo.
pub struct DenyAll;

impl ConsentPolicy for DenyAll {
    fn decide(&self, _request: &ConsentRequest) -> Decision {
        Decision::Deny
    }
}

/// Diálogos nativos de Windows. Primero se pregunta por la vista; el control
/// se pregunta aparte y por defecto es «No». Si el usuario deniega la vista,
/// la sesión se rechaza entera.
#[cfg(windows)]
pub struct DialogConsent;

#[cfg(windows)]
impl ConsentPolicy for DialogConsent {
    fn decide(&self, request: &ConsentRequest) -> Decision {
        if request.requested.view {
            let text = format!(
                "«{}» quiere VER este equipo en tiempo real.\n\n¿Permitir la vista?",
                request.requester
            );
            if !crate::win::ask_yes_no("Petición de conexión remota", &text) {
                return Decision::Deny;
            }
        }
        let mut granted = Permissions {
            view: request.requested.view,
            ..Permissions::default()
        };
        if request.requested.control {
            let text = format!(
                "«{}» quiere CONTROLAR el ratón y el teclado de este equipo.\n\n¿Permitir el control?",
                request.requester
            );
            granted.control = crate::win::ask_yes_no("Permiso de control", &text);
        }
        if granted.is_empty() {
            Decision::Deny
        } else {
            Decision::Allow(granted)
        }
    }

    fn confirm_pairing(&self, client_name: &str) -> bool {
        let text = format!(
            "«{}» quiere emparejarse con este equipo para poder conectarse más adelante.\n\n¿Permitir el emparejamiento?",
            client_name
        );
        crate::win::ask_yes_no("Solicitud de emparejamiento", &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_all_deniega_todo() {
        let policy = DenyAll;
        let req = ConsentRequest {
            session_id: "s".into(),
            requester: "x".into(),
            requested: Permissions::view_and_control(),
        };
        assert_eq!(policy.decide(&req), Decision::Deny);
        assert!(!policy.confirm_pairing("x"));
    }
}
