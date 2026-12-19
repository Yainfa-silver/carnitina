//! Política de descarte de paquetes de vídeo.
//!
//! Un paquete **autocontenido** (fotograma clave H.264 o JPEG completo) permite
//! reanudar la decodificación sin nada anterior. Un paquete **dependiente**
//! (inter-frame H.264 o parche JPEG) necesita el estado previo del decodificador:
//! si se pierde un solo paquete, todo lo que dependa de él corrompe la imagen.
//!
//! El `VideoGate` decide, para cada paquete que sale del codificador, si puede
//! enviarse o debe descartarse, y cuándo hay que pedir al codificador un paquete
//! autocontenido (`CODECAPI_AVEncVideoForceKeyFrame` en H.264; fotograma completo
//! en JPEG).

/// Resultado de evaluar un paquete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateDecision {
    /// `true` si el paquete debe enviarse; `false` si se descarta.
    pub send: bool,
    /// `true` si hay que pedir un paquete autocontenido al codificador.
    pub request_keyframe: bool,
}

/// Máquina de estados del descarte de vídeo. Ver el módulo para el motivo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoGate {
    waiting_keyframe: bool,
}

impl VideoGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// `keyframe`: el paquete es autocontenido (clave H.264 / JPEG completo).
    /// `dropped_before`: se perdió algún paquete anterior desde la última llamada.
    pub fn check(&mut self, keyframe: bool, dropped_before: bool) -> GateDecision {
        let broken = self.waiting_keyframe || dropped_before;
        if keyframe {
            // Un paquete autocontenido resincroniza: lo perdido antes ya no importa.
            self.waiting_keyframe = false;
            GateDecision {
                send: true,
                request_keyframe: false,
            }
        } else if broken {
            // Un paquete dependiente sin sus referencias no puede enviarse: se
            // descarta y se insiste en pedir un paquete autocontenido.
            self.waiting_keyframe = true;
            GateDecision {
                send: false,
                request_keyframe: true,
            }
        } else {
            GateDecision {
                send: true,
                request_keyframe: false,
            }
        }
    }

    /// El paquete que se iba a enviar no salió (cola llena o cerrada). Se
    /// descarta el resto de la cadena hasta el siguiente paquete autocontenido.
    pub fn mark_dropped(&mut self) {
        self.waiting_keyframe = true;
    }

    /// La ruta cambió (p. ej. relay ↔ directo): el decodificador no tiene las
    /// referencias del flujo nuevo, así que el siguiente paquete debe ser completo.
    pub fn mark_path_changed(&mut self) {
        self.waiting_keyframe = true;
    }

    pub fn waiting_keyframe(&self) -> bool {
        self.waiting_keyframe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_normal_se_envia_todo() {
        let mut gate = VideoGate::new();
        assert_eq!(
            gate.check(true, false),
            GateDecision { send: true, request_keyframe: false }
        );
        assert_eq!(
            gate.check(false, false),
            GateDecision { send: true, request_keyframe: false }
        );
        assert_eq!(
            gate.check(false, false),
            GateDecision { send: true, request_keyframe: false }
        );
        assert!(!gate.waiting_keyframe());
    }

    #[test]
    fn cola_saturada_descarta_gop_hasta_keyframe() {
        // Simula que la cola de captura se llenó y se perdió un inter-frame:
        // el siguiente paquete llega con dropped_before = true.
        let mut gate = VideoGate::new();
        assert!(gate.check(true, false).send);
        assert!(gate.check(false, false).send);

        let d = gate.check(false, true);
        assert!(!d.send, "el inter-frame tras la pérdida no puede enviarse");
        assert!(d.request_keyframe, "hay que pedir un fotograma clave");

        // Mientras no llegue el clave, los inter-frames se siguen descartando.
        for _ in 0..4 {
            let d = gate.check(false, false);
            assert!(!d.send);
            assert!(d.request_keyframe);
            assert!(gate.waiting_keyframe());
        }

        // Llega el clave forzado: reanuda y el gate queda limpio.
        let d = gate.check(true, false);
        assert!(d.send);
        assert!(!d.request_keyframe);
        assert!(!gate.waiting_keyframe());
        let d = gate.check(false, false);
        assert!(d.send);
    }

    #[test]
    fn perder_un_keyframe_tambien_descarta_hasta_el_siguiente() {
        // Si el que se pierde es un clave, los inter-frames que dependen de él
        // tampoco sirven.
        let mut gate = VideoGate::new();
        gate.mark_dropped();
        let d = gate.check(false, false);
        assert!(!d.send && d.request_keyframe);
        let d = gate.check(true, false);
        assert!(d.send && !d.request_keyframe);
    }

    #[test]
    fn paquete_que_no_sale_marca_perdida() {
        // La cola del canal directo estaba llena y `try_send` rechazó el paquete.
        let mut gate = VideoGate::new();
        assert!(gate.check(true, false).send);
        gate.mark_dropped();
        let d = gate.check(false, false);
        assert!(!d.send && d.request_keyframe);
        // Un clave que llegue después sí pasa.
        assert!(gate.check(true, false).send);
    }

    #[test]
    fn cambio_de_ruta_exige_keyframe() {
        let mut gate = VideoGate::new();
        assert!(gate.check(false, false).send);
        gate.mark_path_changed();
        let d = gate.check(false, false);
        assert!(!d.send && d.request_keyframe);
        assert!(gate.check(true, false).send);
    }

    #[test]
    fn parche_jpeg_tras_perdida_espera_fotograma_completo() {
        let mut gate = VideoGate::new();
        assert!(gate.check(true, false).send); // completo inicial
        assert!(gate.check(false, false).send); // parche
        let d = gate.check(false, true); // se perdió un paquete
        assert!(!d.send && d.request_keyframe);
        let d = gate.check(false, false); // otro parche: se descarta
        assert!(!d.send && d.request_keyframe);
        let d = gate.check(true, false); // completo forzado
        assert!(d.send && !d.request_keyframe);
        assert!(!gate.waiting_keyframe());
        assert!(gate.check(false, false).send); // vuelven los parches
    }

    #[test]
    fn perder_un_fotograma_completo_descarta_los_parches() {
        let mut gate = VideoGate::new();
        gate.mark_dropped();
        let d = gate.check(false, false);
        assert!(!d.send && d.request_keyframe);
        assert!(gate.check(true, false).send);
        assert!(gate.check(false, false).send);
    }

    #[test]
    fn completo_siempre_pasa_y_limpia_la_espera() {
        let mut gate = VideoGate::new();
        gate.mark_dropped();
        // Un completo (o un JPEG suelto autocontenido) se acepta siempre y resincroniza.
        let d = gate.check(true, true);
        assert_eq!(d, GateDecision { send: true, request_keyframe: false });
        assert!(!gate.waiting_keyframe());
        let d = gate.check(true, false);
        assert_eq!(d, GateDecision { send: true, request_keyframe: false });
    }
}
