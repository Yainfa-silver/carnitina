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

/// Pregunta al usuario por cada permiso pedido, por separado y en este orden:
/// ver la pantalla, controlar ratón y teclado, y portapapeles.
///
/// - Denegar «ver» deniega toda la solicitud sin preguntar lo demás.
/// - Permitir «ver» y denegar «controlar» concede solo vista.
/// - El portapapeles se pregunta aparte solo si se pidió.
///
/// `preguntar(titulo, encabezado, que, detalle)` devuelve `true` si el usuario
/// pulsa «Permitir».
pub fn decidir_por_separado(
    request: &ConsentRequest,
    preguntar: &mut dyn FnMut(&str, &str, &str, &str) -> bool,
) -> Decision {
    if request.requested.is_empty() {
        return Decision::Deny;
    }
    let encabezado = crate::textos::titulo_quiere(&request.requester);
    let mut concedidos = Permissions::default();
    if request.requested.view {
        if !preguntar(
            crate::textos::TITULO_SOLICITUD,
            &encabezado,
            crate::textos::QUIERE_VER,
            crate::textos::DETALLE_VER,
        ) {
            return Decision::Deny;
        }
        concedidos.view = true;
    }
    if request.requested.control
        && preguntar(
            crate::textos::TITULO_SOLICITUD,
            &encabezado,
            crate::textos::QUIERE_CONTROLAR,
            crate::textos::DETALLE_CONTROL,
        )
    {
        concedidos.control = true;
    }
    if request.requested.clipboard
        && preguntar(
            crate::textos::TITULO_SOLICITUD,
            &encabezado,
            crate::textos::QUIERE_PORTAPAPELES,
            crate::textos::PORTAPAPELES_DETALLE,
        )
    {
        concedidos.clipboard = true;
    }
    if concedidos.is_empty() {
        Decision::Deny
    } else {
        Decision::Allow(concedidos)
    }
}

/// Diálogos nativos de Windows: uno por permiso, con «No permitir» por defecto
/// y enfocado.
#[cfg(windows)]
pub struct DialogConsent;

#[cfg(windows)]
impl ConsentPolicy for DialogConsent {
    fn decide(&self, request: &ConsentRequest) -> Decision {
        decidir_por_separado(request, &mut |titulo, encabezado, que, detalle| {
            crate::win::ask_permission(titulo, encabezado, que, detalle)
        })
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

    fn solicitud(requested: Permissions) -> ConsentRequest {
        ConsentRequest {
            session_id: "s".into(),
            requester: "Ana".into(),
            requested,
        }
    }

    #[test]
    fn deny_all_deniega_todo() {
        let policy = DenyAll;
        let req = solicitud(Permissions::view_and_control());
        assert_eq!(policy.decide(&req), Decision::Deny);
        assert!(!policy.confirm_pairing("x"));
    }

    #[test]
    fn permite_ver_y_deniega_control() {
        let req = solicitud(Permissions::view_and_control());
        let mut respuestas = [true, false].into_iter();
        let mut preguntas: Vec<String> = Vec::new();
        let decision = decidir_por_separado(&req, &mut |_t, _h, que, _d| {
            preguntas.push(que.to_string());
            respuestas.next().unwrap()
        });
        assert_eq!(decision, Decision::Allow(Permissions::view_only()));
        assert_eq!(
            preguntas,
            vec![
                crate::textos::QUIERE_VER.to_string(),
                crate::textos::QUIERE_CONTROLAR.to_string()
            ]
        );
    }

    #[test]
    fn denegar_ver_deniega_todo_sin_preguntar_control() {
        let req = solicitud(Permissions::view_and_control());
        let mut llamadas = 0;
        let decision = decidir_por_separado(&req, &mut |_t, _h, _que, _d| {
            llamadas += 1;
            false
        });
        assert_eq!(decision, Decision::Deny);
        assert_eq!(llamadas, 1, "no se pregunta control si se denegó ver");
    }

    #[test]
    fn portapapeles_se_decide_aparte() {
        let mut req = solicitud(Permissions::view_and_control());
        req.requested.clipboard = true;
        let mut respuestas = [true, false, true].into_iter();
        let mut preguntas: Vec<String> = Vec::new();
        let decision = decidir_por_separado(&req, &mut |_t, _h, que, _d| {
            preguntas.push(que.to_string());
            respuestas.next().unwrap()
        });
        let mut esperado = Permissions::view_only();
        esperado.clipboard = true;
        assert_eq!(decision, Decision::Allow(esperado));
        assert_eq!(preguntas.len(), 3);
        assert_eq!(preguntas[2], crate::textos::QUIERE_PORTAPAPELES);
    }

    #[test]
    fn permitir_todo_concede_todo_lo_pedido() {
        let mut req = solicitud(Permissions::view_and_control());
        req.requested.clipboard = true;
        let mut respuestas = [true, true, true].into_iter();
        let decision = decidir_por_separado(&req, &mut |_t, _h, _que, _d| {
            respuestas.next().unwrap()
        });
        let mut esperado = Permissions::view_and_control();
        esperado.clipboard = true;
        assert_eq!(decision, Decision::Allow(esperado));
    }

    #[test]
    fn solicitud_vacia_se_deniega_sin_preguntar() {
        let req = solicitud(Permissions::default());
        let mut llamadas = 0;
        let decision = decidir_por_separado(&req, &mut |_t, _h, _que, _d| {
            llamadas += 1;
            true
        });
        assert_eq!(decision, Decision::Deny);
        assert_eq!(llamadas, 0);
    }
}
