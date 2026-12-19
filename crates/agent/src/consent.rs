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

/// Diálogo nativo de Windows: una sola aprobación clara por solicitud, con
/// «No permitir» por defecto y enfocado.
#[cfg(windows)]
pub struct DialogConsent;

#[cfg(windows)]
impl ConsentPolicy for DialogConsent {
    fn decide(&self, request: &ConsentRequest) -> Decision {
        let what = match (request.requested.view, request.requested.control) {
            (true, true) => crate::textos::QUIERE_VER_Y_CONTROLAR,
            (true, false) => crate::textos::QUIERE_VER,
            (false, true) => crate::textos::QUIERE_CONTROLAR,
            (false, false) if request.requested.clipboard => {
                crate::textos::QUIERE_PORTAPAPELES
            }
            (false, false) => return Decision::Deny,
        };
        let detail = if request.requested.clipboard
            && (request.requested.view || request.requested.control)
        {
            crate::textos::PORTAPAPELES_DETALLE
        } else {
            ""
        };
        let heading = crate::textos::titulo_quiere(&request.requester);
        if crate::win::ask_permission(
            crate::textos::TITULO_SOLICITUD,
            &heading,
            what,
            detail,
        ) {
            Decision::Allow(request.requested)
        } else {
            Decision::Deny
        }
    }

    fn confirm_pairing(&self, client_name: &str) -> bool {
        let heading = crate::textos::primera_vez_titulo(client_name);
        crate::win::ask_permission(
            crate::textos::TITULO_PRIMERA_VEZ,
            &heading,
            "",
            crate::textos::PRIMERA_VEZ_DETALLE,
        )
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
