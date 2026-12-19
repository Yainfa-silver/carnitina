//! Servidor de señalización y relay.
//!
//! - Registra agentes verificando la firma de su identidad (Ed25519).
//! - Gestiona emparejamientos con código de un solo uso y aprobación en el host.
//! - Coordina sesiones con permisos negociados: el cliente pide, el agente concede.
//! - Reenvía los paquetes binarios cifrados entre ambos extremos sin poder leerlos.
//! - Limita la tasa de mensajes, las conexiones por IP y los intentos de emparejamiento,
//!   y registra todo en un log de auditoría con cadena de hashes.
//!
//! Estado en memoria: pensado para un único proceso.

pub mod rate;
pub mod store;
pub mod tls;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, State,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use rd_audit::AuditLog;
use rd_crypto::{
    device_id_from_public_key, is_valid_key_hex, random_code, random_hex, verify_hex,
};
use rd_proto::{
    register_payload, session_ready_payload, session_request_payload, DirectCandidateInfo,
    Permissions, SignalMessage, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use rate::TokenBucket;
use store::ServerStore;

/// Tamaño máximo de un mensaje WebSocket (un fotograma JPEG cifrado cabe de sobra).
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Tamaño máximo de un mensaje de señalización (texto JSON).
pub const MAX_SIGNAL_BYTES: usize = 64 * 1024;
/// Validez de un código de emparejamiento.
pub const PAIR_CODE_TTL_SECS: u64 = 300;
const MAX_PAIR_ATTEMPTS: u8 = 5;
const MAX_NAME_CHARS: usize = 64;
/// Conexiones simultáneas permitidas por IP.
pub const MAX_CONNS_PER_IP: u32 = 20;
/// Tiempo máximo para completar un registro o emparejamiento tras conectar.
pub const UNAUTHENTICATED_TIMEOUT: Duration = Duration::from_secs(20);
/// Infracciones de tasa consecutivas que cierran la conexión.
const MAX_RATE_VIOLATIONS: u32 = 200;
/// Intentos fallidos por IP a partir de los cuales se emite una alerta (cada N).
const PAIR_ALERT_EVERY: u32 = 5;

enum Out {
    Text(String),
    Binary(Vec<u8>),
    Close,
}

#[derive(Clone)]
enum Role {
    Agent { device_id: String, public_key: String },
    Client,
}

struct Conn {
    tx: UnboundedSender<Out>,
    role: Option<Role>,
    challenge: String,
    ip: IpAddr,
}

#[derive(Clone)]
struct PairCode {
    code: String,
    expires: Instant,
    attempts_left: u8,
}

struct PendingPair {
    agent: u64,
    client: u64,
    device_id: String,
    client_public_key: String,
    client_name: String,
}

struct Session {
    agent: u64,
    client: u64,
    token: String,
    client_ephemeral_public_key: String,
    requested: Permissions,
    active: bool,
}

#[derive(Default)]
struct Inner {
    conns: HashMap<u64, Conn>,
    agents: HashMap<String, u64>,
    codes: HashMap<String, PairCode>,
    pending_pairs: HashMap<String, PendingPair>,
    sessions: HashMap<String, Session>,
    session_of_conn: HashMap<u64, String>,
    conns_per_ip: HashMap<IpAddr, u32>,
    pair_buckets: HashMap<IpAddr, TokenBucket>,
    pair_failures: HashMap<IpAddr, u32>,
    /// IPs de servidores TURN configurados: únicas direcciones `relay` admitidas.
    relay_ips: Vec<IpAddr>,
    audit: Option<Arc<AuditLog>>,
    /// Base SQLite opcional: emparejamientos y espejo de auditoría persistentes.
    store: Option<Arc<ServerStore>>,
}

fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        "sin-nombre".to_string()
    } else {
        cleaned
    }
}

fn short(s: &str) -> &str {
    &s[..s.len().min(16)]
}

/// Política del servidor para reenviar un candidato directo ofrecido por un cliente
/// observado en `observed_ip`:
/// - la misma IP observada (incluido loopback en desarrollo) vale;
/// - una IP privada de red local vale aunque la observada sea pública (caso NAT: el
///   cliente ofrece su IP de LAN y el servidor solo ve la pública);
/// - una IP pública distinta de la observada se rechaza (evita que un cliente haga
///   que el agente envíe tráfico QUIC a terceros).
fn direct_candidate_allowed(candidate: IpAddr, observed_ip: IpAddr) -> bool {
    if candidate.is_unspecified() || candidate.is_multicast() {
        return false;
    }
    if candidate == observed_ip {
        return true;
    }
    if candidate.is_loopback() {
        return false;
    }
    rd_net::direct::is_private_candidate(candidate)
}

/// Número máximo de candidatos directos por oferta (evita trabajo y reenvío
/// amplificados por un cliente malicioso).
pub const MAX_DIRECT_CANDIDATES: usize = 8;

fn direct_candidate_info_allowed(
    info: &DirectCandidateInfo,
    observed_ip: IpAddr,
    relay_ips: &[IpAddr],
) -> bool {
    let Ok(addr) = info.addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if addr.port() == 0 {
        return false;
    }
    match info.kind.as_str() {
        "host" | "srflx" => direct_candidate_allowed(addr.ip(), observed_ip),
        "relay" => relay_ips.contains(&addr.ip())
            && !addr.ip().is_unspecified()
            && !addr.ip().is_multicast(),
        _ => false,
    }
}

impl Inner {
    fn audit(&self, kind: &str, data: Value) {
        if let Some(log) = &self.audit {
            match log.append_record(kind, data) {
                Ok(record) => {
                    if let Some(store) = &self.store {
                        if let Err(e) = store.record_audit(&record) {
                            tracing::error!("no se pudo replicar la auditoría en SQLite: {e}");
                        }
                    }
                }
                Err(e) => tracing::error!("no se pudo escribir en la auditoría: {e}"),
            }
        }
    }

    fn alert(&self, reason: &str, data: Value) {
        tracing::error!(%reason, "ALERTA DE SEGURIDAD");
        if let Some(log) = &self.audit {
            match log.alert_record(reason, data) {
                Ok(record) => {
                    if let Some(store) = &self.store {
                        if let Err(e) = store.record_audit(&record) {
                            tracing::error!("no se pudo replicar la alerta en SQLite: {e}");
                        }
                    }
                }
                Err(e) => tracing::error!("no se pudo escribir la alerta: {e}"),
            }
        }
    }

    fn send(&self, conn: u64, msg: &SignalMessage) {
        if let Some(c) = self.conns.get(&conn) {
            if let Ok(text) = serde_json::to_string(msg) {
                let _ = c.tx.send(Out::Text(text));
            }
        }
    }

    fn error(&self, conn: u64, code: &str, message: &str) {
        self.send(
            conn,
            &SignalMessage::Error {
                code: code.to_string(),
                message: message.to_string(),
            },
        );
    }

    /// Comprueba que el par hable la misma versión de protocolo. Si no coincide,
    /// audita y responde `version_incompatible`; el llamante no procesa el mensaje.
    fn check_version(&self, conn_id: u64, version: u16) -> bool {
        if version == PROTOCOL_VERSION {
            return true;
        }
        self.audit(
            "version_incompatible",
            json!({
                "ip": self.ip_of(conn_id).map(|i| i.to_string()),
                "received": version,
                "expected": PROTOCOL_VERSION,
            }),
        );
        self.error(
            conn_id,
            "version_incompatible",
            &format!(
                "versión de protocolo incompatible: recibida {version}, se espera {PROTOCOL_VERSION}; actualiza agente, cliente y servidor"
            ),
        );
        false
    }

    fn ip_of(&self, conn: u64) -> Option<IpAddr> {
        self.conns.get(&conn).map(|c| c.ip)
    }

    fn agent_device(&self, conn: u64) -> Option<(String, String)> {
        match &self.conns.get(&conn)?.role {
            Some(Role::Agent {
                device_id,
                public_key,
            }) => Some((device_id.clone(), public_key.clone())),
            _ => None,
        }
    }

    fn remove_session(&mut self, session_id: &str) -> Option<Session> {
        let s = self.sessions.remove(session_id)?;
        for conn in [s.agent, s.client] {
            let matches = self
                .session_of_conn
                .get(&conn)
                .map(|id| id.as_str() == session_id)
                .unwrap_or(false);
            if matches {
                self.session_of_conn.remove(&conn);
            }
        }
        Some(s)
    }

    fn on_register(
        &mut self,
        conn_id: u64,
        device_id: String,
        name: String,
        public_key: String,
        signature: String,
    ) {
        let Some(challenge) = self.conns.get(&conn_id).map(|c| c.challenge.clone()) else {
            return;
        };
        let valid = device_id_from_public_key(&public_key).as_deref() == Some(device_id.as_str())
            && verify_hex(&public_key, &register_payload(&challenge), &signature);
        if !valid {
            self.audit(
                "register_rejected",
                json!({ "ip": self.ip_of(conn_id).map(|i| i.to_string()) }),
            );
            self.error(conn_id, "register_failed", "identidad de dispositivo no válida");
            return;
        }
        let name = sanitize_name(&name);
        tracing::info!(%device_id, %name, "agente registrado");
        self.audit(
            "agent_registered",
            json!({ "device_id": device_id, "name": name, "ip": self.ip_of(conn_id).map(|i| i.to_string()) }),
        );
        if let Some(old) = self.agents.insert(device_id.clone(), conn_id) {
            if old != conn_id {
                self.close_conn(old, "reemplazado_por_otra_conexion");
            }
        }
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.role = Some(Role::Agent {
                device_id: device_id.clone(),
                public_key,
            });
        }
        self.send(conn_id, &SignalMessage::Registered { device_id });
    }

    fn on_create_pairing_code(&mut self, conn_id: u64) {
        let Some((device_id, _)) = self.agent_device(conn_id) else {
            self.error(conn_id, "forbidden", "solo el agente registrado");
            return;
        };
        let code = random_code(6);
        self.codes.insert(
            device_id,
            PairCode {
                code: code.clone(),
                expires: Instant::now() + Duration::from_secs(PAIR_CODE_TTL_SECS),
                attempts_left: MAX_PAIR_ATTEMPTS,
            },
        );
        self.send(
            conn_id,
            &SignalMessage::PairingCode {
                code,
                expires_in_secs: PAIR_CODE_TTL_SECS,
            },
        );
    }

    /// Busca el agente conectado cuyo código de emparejamiento activo coincide.
    /// Devuelve `None` si no hay ninguno o si hay ambigüedad entre varios.
    fn resolve_agent_by_code(&self, code: &str) -> Option<String> {
        if code.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut encontrado: Option<String> = None;
        for (device_id, entry) in &self.codes {
            if entry.expires > now
                && entry.attempts_left > 0
                && entry.code == code
                && self.agents.contains_key(device_id)
            {
                if encontrado.is_some() {
                    return None;
                }
                encontrado = Some(device_id.clone());
            }
        }
        encontrado
    }

    /// Registra un fallo de emparejamiento: auditoría y alerta periódica por IP.
    fn pairing_failed(&mut self, ip: Option<IpAddr>, device_id: &str) {
        let Some(ip) = ip else { return };
        let count = {
            let c = self.pair_failures.entry(ip).or_insert(0);
            *c += 1;
            *c
        };
        self.audit(
            "pair_failed",
            json!({ "ip": ip.to_string(), "device_id": device_id, "failures_from_ip": count }),
        );
        if count % PAIR_ALERT_EVERY == 0 {
            self.alert(
                "intentos_de_emparejamiento_fallidos",
                json!({ "ip": ip.to_string(), "failures": count }),
            );
        }
    }

    fn on_pair_request(
        &mut self,
        conn_id: u64,
        device_id: String,
        code: String,
        client_public_key: String,
        client_name: String,
    ) {
        let ip = self.ip_of(conn_id);
        if let Some(ip) = ip {
            let bucket = self
                .pair_buckets
                .entry(ip)
                .or_insert_with(|| TokenBucket::new(5, 5.0 / 60.0));
            if !bucket.take() {
                self.audit("pair_rate_limited", json!({ "ip": ip.to_string() }));
                self.error(conn_id, "rate_limited", "demasiados intentos, espera un momento");
                return;
            }
        }
        if !is_valid_key_hex(&client_public_key) {
            self.error(conn_id, "pairing_failed", "código o dispositivo no válido");
            return;
        }
        // La app de escritorio no pide el número de equipo: con `device_id`
        // vacío se resuelve el agente por su código activo (único). Si hay
        // colisión entre dos agentes o no hay coincidencia, se rechaza.
        let device_id = if device_id.is_empty() {
            match self.resolve_agent_by_code(&code) {
                Some(id) => id,
                None => {
                    self.pairing_failed(ip, "");
                    self.error(conn_id, "pairing_failed", "código o dispositivo no válido");
                    return;
                }
            }
        } else {
            device_id
        };
        let Some(&agent_conn) = self.agents.get(&device_id) else {
            self.error(conn_id, "agent_offline", "el dispositivo no está conectado");
            return;
        };
        let now = Instant::now();
        let mut ok = false;
        let mut discard_code = false;
        if let Some(entry) = self.codes.get_mut(&device_id) {
            if now < entry.expires && entry.attempts_left > 0 {
                if entry.code == code {
                    ok = true;
                } else {
                    entry.attempts_left = entry.attempts_left.saturating_sub(1);
                    discard_code = entry.attempts_left == 0;
                }
            } else {
                discard_code = true;
            }
        }
        if discard_code {
            self.codes.remove(&device_id);
        }
        if !ok {
            self.pairing_failed(ip, &device_id);
            self.error(conn_id, "pairing_failed", "código o dispositivo no válido");
            return;
        }
        // Un solo uso.
        self.codes.remove(&device_id);

        let request_id = random_hex(8);
        let client_name = sanitize_name(&client_name);
        self.pending_pairs.insert(
            request_id.clone(),
            PendingPair {
                agent: agent_conn,
                client: conn_id,
                device_id,
                client_public_key: client_public_key.clone(),
                client_name: client_name.clone(),
            },
        );
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.role = Some(Role::Client);
        }
        self.send(
            agent_conn,
            &SignalMessage::PairingRequest {
                request_id,
                client_public_key,
                client_name,
            },
        );
    }

    fn on_pair_response(&mut self, conn_id: u64, request_id: String, accept: bool) {
        let Some((_, agent_public_key)) = self.agent_device(conn_id) else {
            self.error(conn_id, "forbidden", "solo el agente registrado");
            return;
        };
        let Some(p) = self.pending_pairs.get(&request_id) else {
            return;
        };
        if p.agent != conn_id {
            return;
        }
        let Some(p) = self.pending_pairs.remove(&request_id) else {
            return;
        };
        self.audit(
            if accept { "pair_accepted" } else { "pair_denied_by_host" },
            json!({ "device_id": p.device_id, "client_key": short(&p.client_public_key), "client_name": p.client_name }),
        );
        if accept {
            if let Some(store) = &self.store {
                if let Err(e) = store.record_pairing(
                    &p.device_id,
                    &agent_public_key,
                    &p.client_public_key,
                    &p.client_name,
                ) {
                    tracing::error!("no se pudo persistir el emparejamiento: {e}");
                }
            }
            self.send(
                p.client,
                &SignalMessage::PairOutcome {
                    request_id,
                    accepted: true,
                    device_id: p.device_id,
                    agent_public_key,
                    reason: None,
                },
            );
            self.send(
                p.agent,
                &SignalMessage::PairingCompleted {
                    client_public_key: p.client_public_key,
                    client_name: p.client_name,
                },
            );
        } else {
            self.send(
                p.client,
                &SignalMessage::PairOutcome {
                    request_id,
                    accepted: false,
                    device_id: p.device_id,
                    agent_public_key: String::new(),
                    reason: Some("rechazado en el host".into()),
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_session_request(
        &mut self,
        conn_id: u64,
        request_id: String,
        device_id: String,
        client_public_key: String,
        client_name: String,
        ephemeral_public_key: String,
        permissions: Permissions,
        signature: String,
    ) {
        let valid = is_valid_key_hex(&client_public_key)
            && is_valid_key_hex(&ephemeral_public_key)
            && !permissions.is_empty()
            && verify_hex(
                &client_public_key,
                &session_request_payload(
                    &request_id,
                    &device_id,
                    &client_public_key,
                    &ephemeral_public_key,
                    permissions,
                ),
                &signature,
            );
        if !valid {
            self.audit(
                "session_request_invalid",
                json!({ "ip": self.ip_of(conn_id).map(|i| i.to_string()) }),
            );
            self.send(
                conn_id,
                &SignalMessage::SessionRejected {
                    session_id: String::new(),
                    reason: "solicitud_no_valida".into(),
                },
            );
            return;
        }
        if let Some(store) = &self.store {
            if !store.is_paired(&device_id, &client_public_key) {
                self.audit(
                    "session_unauthorized",
                    json!({
                        "device_id": device_id,
                        "client_key": short(&client_public_key),
                        "reason": "cliente_no_emparejado_en_servidor",
                    }),
                );
                self.send(
                    conn_id,
                    &SignalMessage::SessionRejected {
                        session_id: String::new(),
                        reason: "no_autorizado".into(),
                    },
                );
                return;
            }
        }
        let Some(&agent_conn) = self.agents.get(&device_id) else {
            self.send(
                conn_id,
                &SignalMessage::SessionRejected {
                    session_id: String::new(),
                    reason: "agente_desconectado".into(),
                },
            );
            return;
        };
        if agent_conn == conn_id {
            return;
        }
        let session_id = random_hex(8);
        let token = random_hex(16);
        let client_name = sanitize_name(&client_name);
        self.audit(
            "session_requested",
            json!({
                "session_id": session_id,
                "device_id": device_id,
                "client_key": short(&client_public_key),
                "client_name": client_name,
                "permissions": permissions.to_wire(),
            }),
        );
        self.sessions.insert(
            session_id.clone(),
            Session {
                agent: agent_conn,
                client: conn_id,
                token: token.clone(),
                client_ephemeral_public_key: ephemeral_public_key.clone(),
                requested: permissions,
                active: false,
            },
        );
        if let Some(c) = self.conns.get_mut(&conn_id) {
            c.role = Some(Role::Client);
        }
        self.send(
            agent_conn,
            &SignalMessage::SessionIncoming {
                session_id,
                token,
                request_id,
                device_id,
                client_public_key,
                client_name,
                ephemeral_public_key,
                permissions,
                signature,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn on_session_response(
        &mut self,
        conn_id: u64,
        session_id: String,
        accept: bool,
        agent_ephemeral_public_key: Option<String>,
        granted: Permissions,
        signature: Option<String>,
        reason: Option<String>,
    ) {
        let Some((_, agent_public_key)) = self.agent_device(conn_id) else {
            return;
        };
        let Some(s) = self.sessions.get(&session_id) else {
            return;
        };
        if s.agent != conn_id {
            return;
        }
        let requested = s.requested;
        let reject = |this: &mut Self, reason: String| {
            if let Some(s) = this.remove_session(&session_id) {
                this.audit("session_rejected", json!({ "session_id": session_id, "reason": reason }));
                this.send(
                    s.client,
                    &SignalMessage::SessionRejected {
                        session_id: session_id.clone(),
                        reason,
                    },
                );
            }
        };
        if !accept {
            reject(
                self,
                reason.unwrap_or_else(|| "denegado_por_el_host".into()),
            );
            return;
        }
        // El agente nunca puede conceder más de lo que se pidió.
        if granted.is_empty() || !granted.is_subset_of(requested) {
            reject(self, "permisos_no_validos".into());
            return;
        }
        let (Some(agent_eph), Some(sig)) = (agent_ephemeral_public_key, signature) else {
            reject(self, "respuesta_no_valida".into());
            return;
        };
        let valid = match self.sessions.get(&session_id) {
            Some(s) => {
                is_valid_key_hex(&agent_eph)
                    && verify_hex(
                        &agent_public_key,
                        &session_ready_payload(
                            &session_id,
                            &s.token,
                            &s.client_ephemeral_public_key,
                            &agent_eph,
                            granted,
                        ),
                        &sig,
                    )
            }
            None => false,
        };
        if !valid {
            reject(self, "respuesta_no_valida".into());
            return;
        }
        let Some(s) = self.sessions.get_mut(&session_id) else {
            return;
        };
        s.active = true;
        let client_conn = s.client;
        let token = s.token.clone();
        self.session_of_conn.insert(conn_id, session_id.clone());
        self.session_of_conn.insert(client_conn, session_id.clone());
        tracing::info!(%session_id, "sesión activa (relay cifrado)");
        self.audit(
            "session_started",
            json!({ "session_id": session_id, "permissions": granted.to_wire() }),
        );
        self.send(
            client_conn,
            &SignalMessage::SessionReady {
                session_id,
                token,
                agent_public_key,
                ephemeral_public_key: agent_eph,
                permissions: granted,
                signature: sig,
            },
        );
    }

    /// El servidor valida y reenvía al agente los candidatos directos ofrecidos
    /// por el cliente de una sesión activa (host/srflx/relay).
    ///
    /// - Solo se acepta del cliente de la sesión activa y como máximo
    ///   `MAX_DIRECT_CANDIDATES`.
    /// - `host`/`srflx`: la IP debe ser la observada, una privada de LAN o
    ///   loopback observado (desarrollo); una pública ajena se rechaza.
    /// - `relay`: solo se admite si la IP es de un servidor TURN configurado.
    /// - Se rechazan los candidatos no permitidos individualmente; si no queda
    ///   ninguno se responde `invalid_candidate`. Se añade al agente la IP
    ///   observada del cliente para que aplique su política.
    fn on_direct_offer(
        &mut self,
        conn_id: u64,
        session_id: String,
        candidates: Vec<DirectCandidateInfo>,
    ) {
        let Some(s) = self.sessions.get(&session_id) else {
            return;
        };
        if !s.active || s.client != conn_id {
            self.audit(
                "direct_offer_rejected",
                json!({ "session_id": session_id, "ip": self.ip_of(conn_id).map(|i| i.to_string()), "reason": "no_es_el_cliente_de_la_sesion" }),
            );
            return;
        }
        let agent_conn = s.agent;
        let Some(observed_ip) = self.ip_of(conn_id) else {
            self.error(conn_id, "invalid_candidate", "candidato directo no válido");
            return;
        };
        if candidates.is_empty() || candidates.len() > MAX_DIRECT_CANDIDATES {
            self.error(conn_id, "invalid_candidate", "candidato directo no válido");
            return;
        }
        let mut allowed = Vec::new();
        let mut rejected = Vec::new();
        for info in candidates {
            if direct_candidate_info_allowed(&info, observed_ip, &self.relay_ips) {
                if !allowed.contains(&info) {
                    allowed.push(info);
                }
            } else {
                rejected.push(info);
            }
        }
        if !rejected.is_empty() {
            self.audit(
                "direct_offer_rejected",
                json!({
                    "session_id": session_id,
                    "ip": observed_ip.to_string(),
                    "rejected": rejected.iter().map(|c| json!({ "kind": c.kind, "addr": c.addr })).collect::<Vec<_>>(),
                    "reason": "candidate_no_permitido",
                }),
            );
        }
        if allowed.is_empty() {
            self.error(conn_id, "invalid_candidate", "candidato directo no permitido");
            return;
        }
        self.send(
            agent_conn,
            &SignalMessage::DirectCandidate {
                session_id,
                candidates: allowed,
                client_ip: observed_ip.to_string(),
            },
        );
    }

    fn on_end_session(&mut self, conn_id: u64, session_id: String) {
        let Some(s) = self.sessions.get(&session_id) else {
            return;
        };
        if s.agent != conn_id && s.client != conn_id {
            return;
        }
        let other = if s.agent == conn_id { s.client } else { s.agent };
        let Some(s) = self.remove_session(&session_id) else {
            return;
        };
        self.audit(
            "session_ended",
            json!({ "session_id": session_id, "by": if s.agent == conn_id { "agent" } else { "client" } }),
        );
        if s.active {
            self.send(
                other,
                &SignalMessage::PeerDisconnected {
                    session_id,
                    reason: "finalizada_por_el_otro_extremo".into(),
                },
            );
        }
        for c in [conn_id, other] {
            if let Some(conn) = self.conns.get(&c) {
                let _ = conn.tx.send(Out::Close);
            }
        }
    }

    fn close_conn(&mut self, conn_id: u64, reason: &str) {
        let Some(c) = self.conns.remove(&conn_id) else {
            return;
        };
        let _ = c.tx.send(Out::Close);
        if let Some(Role::Agent { device_id, .. }) = &c.role {
            if self.agents.get(device_id) == Some(&conn_id) {
                self.agents.remove(device_id);
            }
            self.codes.remove(device_id);
            tracing::info!(%device_id, "agente desconectado");
            self.audit("agent_disconnected", json!({ "device_id": device_id, "reason": reason }));
        }
        let pending: Vec<String> = self
            .pending_pairs
            .iter()
            .filter(|(_, p)| p.agent == conn_id || p.client == conn_id)
            .map(|(k, _)| k.clone())
            .collect();
        for rid in pending {
            if let Some(p) = self.pending_pairs.remove(&rid) {
                if p.agent == conn_id {
                    self.send(
                        p.client,
                        &SignalMessage::PairOutcome {
                            request_id: rid,
                            accepted: false,
                            device_id: p.device_id,
                            agent_public_key: String::new(),
                            reason: Some("agente_desconectado".into()),
                        },
                    );
                } else {
                    self.send(
                        p.agent,
                        &SignalMessage::Error {
                            code: "pairing_cancelled".into(),
                            message: "el cliente canceló el emparejamiento".into(),
                        },
                    );
                }
            }
        }
        let sids: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.agent == conn_id || s.client == conn_id)
            .map(|(k, _)| k.clone())
            .collect();
        for sid in sids {
            if let Some(s) = self.remove_session(&sid) {
                self.audit("session_ended", json!({ "session_id": sid, "reason": reason }));
                let other = if s.agent == conn_id { s.client } else { s.agent };
                if !self.conns.contains_key(&other) {
                    continue;
                }
                if s.active {
                    self.send(
                        other,
                        &SignalMessage::PeerDisconnected {
                            session_id: sid,
                            reason: reason.to_string(),
                        },
                    );
                } else if s.agent == conn_id {
                    self.send(
                        other,
                        &SignalMessage::SessionRejected {
                            session_id: sid,
                            reason: "agente_desconectado".into(),
                        },
                    );
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Mutex<Inner>>,
    next_conn: Arc<AtomicU64>,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
            next_conn: Arc::new(AtomicU64::new(1)),
            heartbeat_interval: Duration::from_secs(15),
            heartbeat_timeout: Duration::from_secs(45),
        }
    }

    /// Configura el Ping WebSocket periódico del relay y el tiempo máximo sin
    /// actividad/Pong antes de cerrar una conexión medio abierta (P5).
    pub fn with_heartbeat(mut self, interval: Duration, timeout: Duration) -> Self {
        self.heartbeat_interval = interval;
        self.heartbeat_timeout = timeout;
        self
    }

    /// Estado con registro de auditoría persistente.
    pub fn with_audit(audit: Arc<AuditLog>) -> Self {
        let state = Self::new();
        state.lock().audit = Some(audit);
        state
    }

    /// Configura las IPs de servidores TURN cuyos candidatos `relay` se admiten.
    pub fn with_relay_ips(self, relay_ips: Vec<IpAddr>) -> Self {
        self.lock().relay_ips = relay_ips;
        self
    }

    /// Activa la persistencia SQLite: emparejamientos y espejo de auditoría.
    pub fn with_store(self, store: Arc<ServerStore>) -> Self {
        self.lock().store = Some(store);
        self
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn try_acquire_conn(&self, ip: IpAddr) -> bool {
        let mut inner = self.lock();
        let count = inner.conns_per_ip.entry(ip).or_insert(0);
        if *count >= MAX_CONNS_PER_IP {
            inner.audit("conn_limit", json!({ "ip": ip.to_string() }));
            return false;
        }
        *count += 1;
        true
    }

    fn release_conn(&self, ip: IpAddr) {
        let mut inner = self.lock();
        if let Some(count) = inner.conns_per_ip.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.conns_per_ip.remove(&ip);
            }
        }
    }

    fn register(&self, ip: IpAddr) -> (u64, UnboundedReceiver<Out>, String) {
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = unbounded_channel();
        let challenge = random_hex(16);
        self.lock().conns.insert(
            id,
            Conn {
                tx,
                role: None,
                challenge: challenge.clone(),
                ip,
            },
        );
        (id, rx, challenge)
    }

    fn is_authenticated(&self, conn_id: u64) -> bool {
        self.lock()
            .conns
            .get(&conn_id)
            .map(|c| c.role.is_some())
            .unwrap_or(false)
    }

    fn disconnect(&self, conn_id: u64, reason: &str) {
        self.lock().close_conn(conn_id, reason);
    }

    fn reply_error(&self, conn_id: u64, code: &str, message: &str) {
        self.lock().error(conn_id, code, message);
    }

    fn on_text(&self, conn_id: u64, text: &str) {
        if text.len() > MAX_SIGNAL_BYTES {
            self.reply_error(conn_id, "too_large", "mensaje demasiado grande");
            return;
        }
        let Ok(msg) = serde_json::from_str::<SignalMessage>(text) else {
            self.reply_error(conn_id, "invalid_message", "JSON no válido");
            return;
        };
        let mut inner = self.lock();
        if !inner.conns.contains_key(&conn_id) {
            return;
        }
        match msg {
            SignalMessage::RegisterDevice {
                device_id,
                name,
                public_key,
                signature,
                protocol_version,
            } => {
                if inner.check_version(conn_id, protocol_version) {
                    inner.on_register(conn_id, device_id, name, public_key, signature)
                }
            }
            SignalMessage::CreatePairingCode => inner.on_create_pairing_code(conn_id),
            SignalMessage::PairRequest {
                device_id,
                code,
                client_public_key,
                client_name,
                protocol_version,
            } => {
                if inner.check_version(conn_id, protocol_version) {
                    inner.on_pair_request(conn_id, device_id, code, client_public_key, client_name)
                }
            }
            SignalMessage::PairResponse { request_id, accept } => {
                inner.on_pair_response(conn_id, request_id, accept)
            }
            SignalMessage::SessionRequest {
                request_id,
                device_id,
                client_public_key,
                client_name,
                ephemeral_public_key,
                permissions,
                signature,
                protocol_version,
            } => {
                if inner.check_version(conn_id, protocol_version) {
                    inner.on_session_request(
                        conn_id,
                        request_id,
                        device_id,
                        client_public_key,
                        client_name,
                        ephemeral_public_key,
                        permissions,
                        signature,
                    )
                }
            }
            SignalMessage::SessionResponse {
                session_id,
                accept,
                agent_ephemeral_public_key,
                granted,
                signature,
                reason,
            } => inner.on_session_response(
                conn_id,
                session_id,
                accept,
                agent_ephemeral_public_key,
                granted,
                signature,
                reason,
            ),
            SignalMessage::EndSession { session_id } => inner.on_end_session(conn_id, session_id),
            SignalMessage::DirectOffer {
                session_id,
                candidates,
            } => inner.on_direct_offer(conn_id, session_id, candidates),
            _ => inner.error(conn_id, "unexpected_message", "mensaje no permitido"),
        }
    }

    fn on_binary(&self, conn_id: u64, data: &[u8]) {
        if data.len() > MAX_MESSAGE_BYTES {
            return;
        }
        let inner = self.lock();
        let Some(sid) = inner.session_of_conn.get(&conn_id) else {
            return;
        };
        let Some(s) = inner.sessions.get(sid) else {
            return;
        };
        if !s.active {
            return;
        }
        let peer = if s.agent == conn_id {
            s.client
        } else if s.client == conn_id {
            s.agent
        } else {
            return;
        };
        if let Some(c) = inner.conns.get(&peer) {
            let _ = c.tx.send(Out::Binary(data.to_vec()));
        }
    }
}

/// Libera el cupo de conexiones de una IP al cerrarse la conexión, pase lo que pase.
struct ConnGuard {
    state: AppState,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.release_conn(self.ip);
    }
}

pub fn app() -> Router {
    app_with_state(AppState::new())
}

pub fn app_with_state(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/ws", get(ws_handler))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    peer: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    let ip = peer
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::from([127, 0, 0, 1]));
    if !state.try_acquire_conn(ip) {
        return (StatusCode::TOO_MANY_REQUESTS, "demasiadas conexiones desde esta IP").into_response();
    }
    let guard = ConnGuard {
        state: state.clone(),
        ip,
    };
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state, ip, guard))
        .into_response()
}

async fn handle_socket(mut socket: WebSocket, state: AppState, ip: IpAddr, _guard: ConnGuard) {
    let (conn_id, mut rx, challenge) = state.register(ip);
    let hello = SignalMessage::Hello {
        challenge,
        protocol_version: PROTOCOL_VERSION,
    };
    let Ok(text) = serde_json::to_string(&hello) else {
        state.disconnect(conn_id, "error_interno");
        return;
    };
    if socket.send(Message::Text(text)).await.is_err() {
        state.disconnect(conn_id, "error_de_envio");
        return;
    }

    let mut text_bucket = TokenBucket::new(50, 25.0);
    let mut binary_bucket = TokenBucket::new(4000, 2000.0);
    let mut violations: u32 = 0;
    let deadline = tokio::time::sleep(UNAUTHENTICATED_TIMEOUT);
    tokio::pin!(deadline);
    let mut last_seen = Instant::now();
    let hb_interval = state.heartbeat_interval.max(Duration::from_millis(10));
    let hb_timeout = state.heartbeat_timeout.max(hb_interval);
    let mut heartbeat = tokio::time::interval(hb_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let authenticated = state.is_authenticated(conn_id);
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        last_seen = Instant::now();
                        if !text_bucket.take() {
                            violations += 1;
                            state.reply_error(conn_id, "rate_limited", "demasiados mensajes");
                            if violations > MAX_RATE_VIOLATIONS { break; }
                            continue;
                        }
                        violations = 0;
                        state.on_text(conn_id, &text);
                    }
                    Some(Ok(Message::Binary(data))) => {
                        last_seen = Instant::now();
                        if !binary_bucket.take() {
                            violations += 1;
                            if violations > MAX_RATE_VIOLATIONS { break; }
                            continue;
                        }
                        violations = 0;
                        state.on_binary(conn_id, &data);
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_seen = Instant::now();
                        // Si tungstenite no respondió ya, contestar el Ping evita
                        // que un cliente legítimo pierda la conexión por el heartbeat.
                        if socket.send(Message::Pong(payload)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_seen = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
            outgoing = rx.recv() => {
                match outgoing {
                    Some(Out::Text(text)) => {
                        if socket.send(Message::Text(text)).await.is_err() { break; }
                    }
                    Some(Out::Binary(data)) => {
                        if socket.send(Message::Binary(data)).await.is_err() { break; }
                    }
                    Some(Out::Close) | None => {
                        let _ = socket.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            _ = &mut deadline, if !authenticated => {
                state.lock().audit("unauthenticated_timeout", json!({ "ip": ip.to_string() }));
                break;
            }
            _ = heartbeat.tick() => {
                if last_seen.elapsed() > hb_timeout {
                    state.lock().audit(
                        "conn_timeout",
                        json!({ "conn_id": conn_id, "ip": ip.to_string() }),
                    );
                    break;
                }
                if socket.send(Message::Ping(Vec::new())).await.is_err() {
                    break;
                }
            }
        }
    }
    state.disconnect(conn_id, "desconectado");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[tokio::test]
    async fn healthz_responde_ok() {
        let req = Request::builder().uri("/healthz").body(Body::empty()).unwrap();
        let res = app().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[test]
    fn nombre_saneado() {
        assert_eq!(sanitize_name("  "), "sin-nombre");
        assert_eq!(sanitize_name(" pc\nmalo "), "pcmalo");
        assert!(sanitize_name(&"a".repeat(200)).chars().count() <= MAX_NAME_CHARS);
    }

    #[test]
    fn politica_de_candidatos_directos() {
        let observed_public: IpAddr = "203.0.113.10".parse().unwrap();
        let observed_loopback: IpAddr = "127.0.0.1".parse().unwrap();
        // Misma IP observada: vale (incluido loopback de desarrollo).
        assert!(direct_candidate_allowed(observed_public, observed_public));
        assert!(direct_candidate_allowed(observed_loopback, observed_loopback));
        // Privadas de LAN: valen aunque lo observado sea pública (NAT).
        for c in ["10.0.0.8", "172.16.4.2", "172.31.255.1", "192.168.0.10", "fd12::1"] {
            let c: IpAddr = c.parse().unwrap();
            assert!(direct_candidate_allowed(c, observed_public), "{c}");
        }
        // Pública ajena: rechazada (el caso que pide el plan).
        assert!(!direct_candidate_allowed(
            "8.8.8.8".parse().unwrap(),
            observed_public
        ));
        assert!(!direct_candidate_allowed(
            "203.0.113.11".parse().unwrap(),
            observed_public
        ));
        // Loopback con observada pública: rechazado.
        assert!(!direct_candidate_allowed(
            "127.0.0.1".parse().unwrap(),
            observed_public
        ));
        // No especificadas / multicast / rangos no privados.
        assert!(!direct_candidate_allowed(
            "0.0.0.0".parse().unwrap(),
            observed_public
        ));
        assert!(!direct_candidate_allowed(
            "224.0.0.1".parse().unwrap(),
            observed_public
        ));
        assert!(!direct_candidate_allowed(
            "169.254.1.1".parse().unwrap(),
            observed_public
        ));
    }

    #[test]
    fn politica_de_candidatos_por_tipo_y_relay_configurado() {
        let observed: IpAddr = "203.0.113.10".parse().unwrap();
        let relay_ips = vec!["198.51.100.7".parse::<IpAddr>().unwrap()];
        assert!(direct_candidate_info_allowed(
            &DirectCandidateInfo::host("192.168.1.5:4000"),
            observed,
            &relay_ips
        ));
        assert!(direct_candidate_info_allowed(
            &DirectCandidateInfo::srflx("203.0.113.10:4000"),
            observed,
            &relay_ips
        ));
        assert!(!direct_candidate_info_allowed(
            &DirectCandidateInfo::srflx("203.0.113.11:4000"),
            observed,
            &relay_ips
        ));
        // Relay: solo la IP del TURN configurado, y nunca sin configurar.
        assert!(direct_candidate_info_allowed(
            &DirectCandidateInfo::relay("198.51.100.7:3478"),
            observed,
            &relay_ips
        ));
        assert!(direct_candidate_info_allowed(
            &DirectCandidateInfo::relay("198.51.100.7:40000"),
            observed,
            &relay_ips
        ));
        assert!(!direct_candidate_info_allowed(
            &DirectCandidateInfo::relay("198.51.100.8:3478"),
            observed,
            &relay_ips
        ));
        assert!(!direct_candidate_info_allowed(
            &DirectCandidateInfo::relay("198.51.100.7:3478"),
            observed,
            &[]
        ));
        // Tipo desconocido, puerto 0 o dirección inválida.
        assert!(!direct_candidate_info_allowed(
            &DirectCandidateInfo { kind: "otro".into(), addr: "203.0.113.10:4000".into() },
            observed,
            &relay_ips
        ));
        assert!(!direct_candidate_info_allowed(
            &DirectCandidateInfo::host("192.168.1.5:0"),
            observed,
            &relay_ips
        ));
        assert!(!direct_candidate_info_allowed(
            &DirectCandidateInfo::host("no-es-direccion"),
            observed,
            &relay_ips
        ));
    }

    #[test]
    fn limite_de_conexiones_por_ip() {
        let state = AppState::new();
        let ip: IpAddr = [10, 0, 0, 7].into();
        for _ in 0..MAX_CONNS_PER_IP {
            assert!(state.try_acquire_conn(ip));
        }
        assert!(!state.try_acquire_conn(ip));
        state.release_conn(ip);
        assert!(state.try_acquire_conn(ip));
    }
}
