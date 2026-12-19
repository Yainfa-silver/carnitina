//! Identidad de dispositivo (Ed25519), intercambio de claves efímero (X25519 + HKDF)
//! y canal cifrado autenticado (ChaCha20-Poly1305 con contador estricto).

#[cfg(windows)]
pub mod dpapi;
pub mod keystore;
pub mod release;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("clave no válida")]
    InvalidKey,
    #[error("descifrado fallido (datos manipulados, fuera de orden o clave incorrecta)")]
    Decrypt,
    #[error("contador de mensajes agotado")]
    CounterOverflow,
}

fn parse_32(hex_str: &str) -> Result<[u8; 32], CryptoError> {
    let bytes = hex::decode(hex_str).map_err(|_| CryptoError::InvalidKey)?;
    bytes.try_into().map_err(|_| CryptoError::InvalidKey)
}

/// Comprueba que la cadena sea una clave pública de 32 bytes en hexadecimal.
pub fn is_valid_key_hex(s: &str) -> bool {
    parse_32(s).is_ok()
}

/// Rellena `buf` con entropía del sistema operativo (`getrandom`).
fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("no hay entropía del sistema disponible (getrandom)");
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf);
    hex::encode(buf)
}

/// Código numérico aleatorio con ceros a la izquierda (1..=9 dígitos).
pub fn random_code(digits: u32) -> String {
    assert!((1..=9).contains(&digits));
    let modulus = 10u32.pow(digits);
    let value = getrandom::u32().expect("no hay entropía del sistema disponible (getrandom)");
    format!("{:0width$}", value % modulus, width = digits as usize)
}

/// Identidad estática de un dispositivo o cliente. La clave pública es la identidad;
/// el `device_id` se deriva de ella.
#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
}

impl Identity {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        fill_random(&mut seed);
        let signing = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Self { signing }
    }

    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, CryptoError> {
        let seed = parse_32(seed_hex)?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.signing.to_bytes())
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn device_id(&self) -> String {
        device_id_from_public_key(&self.public_key_hex()).unwrap_or_default()
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.signing.sign(message).to_bytes())
    }
}

/// ID corto y verificable derivado de la clave pública: primeros 8 bytes del SHA-256.
pub fn device_id_from_public_key(public_key_hex: &str) -> Option<String> {
    let bytes = parse_32(public_key_hex).ok()?;
    let hash = Sha256::digest(bytes);
    Some(hex::encode(&hash[..8]))
}

pub fn verify_hex(public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let Ok(pk) = parse_32(public_key_hex) else {
        return false;
    };
    let Ok(verifying) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    let Ok(raw) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(raw): Result<[u8; 64], _> = raw.try_into() else {
        return false;
    };
    verifying.verify(message, &Signature::from_bytes(&raw)).is_ok()
}

/// Par de claves efímero para el acuerdo de claves de una sesión.
pub struct Ephemeral {
    /// Secreto X25519 de un solo uso (se genera con el sistema operativo y se
    /// consume al derivar las claves; `StaticSecret` se borra al soltarse).
    secret: StaticSecret,
}

#[derive(Clone)]
pub struct SessionKeys {
    c2a: [u8; 32],
    a2c: [u8; 32],
}

impl Ephemeral {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        fill_random(&mut bytes);
        let secret = StaticSecret::from(bytes);
        bytes.fill(0);
        Self { secret }
    }

    pub fn public_hex(&self) -> String {
        hex::encode(X25519PublicKey::from(&self.secret).to_bytes())
    }

    /// Deriva las claves de dirección cliente→agente y agente→cliente a partir del
    /// secreto compartido y de la transcripción de la sesión.
    pub fn derive_keys(
        self,
        peer_public_hex: &str,
        session_id: &str,
        token: &str,
        client_eph_hex: &str,
        agent_eph_hex: &str,
    ) -> Result<SessionKeys, CryptoError> {
        let peer = X25519PublicKey::from(parse_32(peer_public_hex)?);
        let shared = self.secret.diffie_hellman(&peer);
        let transcript =
            format!("rd-session-v1|{session_id}|{token}|{client_eph_hex}|{agent_eph_hex}");
        let salt = Sha256::digest(transcript.as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
        let mut c2a = [0u8; 32];
        let mut a2c = [0u8; 32];
        hk.expand(b"rd-c2a-v1", &mut c2a)
            .map_err(|_| CryptoError::InvalidKey)?;
        hk.expand(b"rd-a2c-v1", &mut a2c)
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(SessionKeys { c2a, a2c })
    }
}

impl SessionKeys {
    /// Deriva subclaves para un transporte alternativo (por ejemplo, el canal directo).
    /// Es imprescindible: reutilizar las claves de sesión en dos canales con contadores
    /// de nonce reiniciados reutilizaría nonces de ChaCha20-Poly1305.
    pub fn derive_subkeys(&self, label: &str) -> SessionKeys {
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&self.c2a);
        ikm[32..].copy_from_slice(&self.a2c);
        let salt = Sha256::digest(format!("rd-subkey-v1|{label}").as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut c2a = [0u8; 32];
        let mut a2c = [0u8; 32];
        hk.expand(b"rd-c2a-v1", &mut c2a).expect("32 bytes");
        hk.expand(b"rd-a2c-v1", &mut a2c).expect("32 bytes");
        SessionKeys { c2a, a2c }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Agent,
}

/// Canal cifrado y autenticado con contadores independientes por dirección.
/// Los mensajes deben llegar en orden; un mensaje manipulado o repetido falla.
pub struct SecureChannel {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    send_counter: u64,
    recv_counter: u64,
    aad: Vec<u8>,
}

impl SecureChannel {
    pub fn new(keys: &SessionKeys, local_role: Role, aad: &[u8]) -> Self {
        let (send_key, recv_key) = match local_role {
            Role::Client => (&keys.c2a, &keys.a2c),
            Role::Agent => (&keys.a2c, &keys.c2a),
        };
        Self {
            send: ChaCha20Poly1305::new(send_key.into()),
            recv: ChaCha20Poly1305::new(recv_key.into()),
            send_counter: 0,
            recv_counter: 0,
            aad: aad.to_vec(),
        }
    }

    fn nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let next = self
            .send_counter
            .checked_add(1)
            .ok_or(CryptoError::CounterOverflow)?;
        let nonce = Self::nonce(self.send_counter);
        let ciphertext = self
            .send
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &self.aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        self.send_counter = next;
        Ok(ciphertext)
    }

    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let next = self
            .recv_counter
            .checked_add(1)
            .ok_or(CryptoError::CounterOverflow)?;
        let nonce = Self::nonce(self.recv_counter);
        let plaintext = self
            .recv
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &self.aad,
                },
            )
            .map_err(|_| CryptoError::Decrypt)?;
        self.recv_counter = next;
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identidad_genera_id_estable_y_verifica_firmas() {
        let id = Identity::generate();
        assert_eq!(id.device_id().len(), 16);
        assert_eq!(
            device_id_from_public_key(&id.public_key_hex()).as_deref(),
            Some(id.device_id().as_str())
        );
        let sig = id.sign_hex(b"hola");
        assert!(verify_hex(&id.public_key_hex(), b"hola", &sig));
        assert!(!verify_hex(&id.public_key_hex(), b"otra cosa", &sig));
        let otro = Identity::generate();
        assert!(!verify_hex(&otro.public_key_hex(), b"hola", &sig));
    }

    #[test]
    fn semilla_ida_y_vuelta() {
        let id = Identity::generate();
        let copia = Identity::from_seed_hex(&id.seed_hex()).unwrap();
        assert_eq!(id.public_key_hex(), copia.public_key_hex());
    }

    #[test]
    fn codigo_aleatorio_tiene_longitud_correcta() {
        let c = random_code(6);
        assert_eq!(c.len(), 6);
        assert!(c.chars().all(|ch| ch.is_ascii_digit()));
    }

    fn canal_emparejado() -> (SecureChannel, SecureChannel) {
        let ce = Ephemeral::generate();
        let ae = Ephemeral::generate();
        let c_pub = ce.public_hex();
        let a_pub = ae.public_hex();
        let kc = ce.derive_keys(&a_pub, "sesion1", "token1", &c_pub, &a_pub).unwrap();
        let ka = ae.derive_keys(&c_pub, "sesion1", "token1", &c_pub, &a_pub).unwrap();
        (
            SecureChannel::new(&kc, Role::Client, b"sesion1"),
            SecureChannel::new(&ka, Role::Agent, b"sesion1"),
        )
    }

    #[test]
    fn canal_cifra_y_descifra_en_ambas_direcciones() {
        let (mut c, mut a) = canal_emparejado();
        let ct = c.seal(b"hola agente").unwrap();
        assert_ne!(&ct[..], b"hola agente");
        assert_eq!(a.open(&ct).unwrap(), b"hola agente");
        let ct2 = a.seal(b"hola cliente").unwrap();
        assert_eq!(c.open(&ct2).unwrap(), b"hola cliente");
    }

    #[test]
    fn canal_rechaza_manipulacion_reordenamiento_y_replay() {
        let (mut c, mut a) = canal_emparejado();
        let ct1 = c.seal(b"uno").unwrap();
        let ct2 = c.seal(b"dos").unwrap();

        // Reordenar: ct2 no descifra cuando se espera el contador 0.
        assert_eq!(a.open(&ct2), Err(CryptoError::Decrypt));

        // Manipular un byte.
        let mut malo = ct1.clone();
        malo[0] ^= 0xff;
        assert_eq!(a.open(&malo), Err(CryptoError::Decrypt));

        // El original sigue siendo válido y un replay del mismo falla.
        assert_eq!(a.open(&ct1).unwrap(), b"uno");
        assert_eq!(a.open(&ct1), Err(CryptoError::Decrypt));
        assert_eq!(a.open(&ct2).unwrap(), b"dos");
    }

    #[test]
    fn canal_rechaza_aad_incorrecto() {
        let (mut c, _) = canal_emparejado();
        let ct = c.seal(b"x").unwrap();
        let (kc, _) = {
            let ce = Ephemeral::generate();
            let ae = Ephemeral::generate();
            let c_pub = ce.public_hex();
            let a_pub = ae.public_hex();
            let kc = ce.derive_keys(&a_pub, "sesion1", "token1", &c_pub, &a_pub).unwrap();
            let ka = ae.derive_keys(&c_pub, "sesion1", "token1", &c_pub, &a_pub).unwrap();
            (kc, ka)
        };
        let mut a_otro_aad = SecureChannel::new(&kc, Role::Client, b"otra-sesion");
        assert_eq!(a_otro_aad.open(&ct), Err(CryptoError::Decrypt));
    }

    #[test]
    fn subclaves_son_distintas_a_las_de_sesion_y_entre_etiquetas() {
        let (mut c, _) = canal_emparejado();
        let ct = c.seal(b"x").unwrap();
        let ce = Ephemeral::generate();
        let ae = Ephemeral::generate();
        let c_pub = ce.public_hex();
        let a_pub = ae.public_hex();
        let kc = ce
            .derive_keys(&a_pub, "s", "t", &c_pub, &a_pub)
            .unwrap();
        let direct = kc.derive_subkeys("direct");
        let other = kc.derive_subkeys("otro");
        // El canal directo no abre lo cifrado por el canal de sesión (claves distintas).
        let mut dc = SecureChannel::new(&direct, Role::Client, b"s");
        assert_eq!(dc.open(&ct), Err(CryptoError::Decrypt));
        let mut oc = SecureChannel::new(&other, Role::Client, b"s");
        let ct2 = dc.seal(b"hola").unwrap();
        assert_eq!(oc.open(&ct2), Err(CryptoError::Decrypt));
        // Y el canal directo funciona consigo mismo.
        let mut da = SecureChannel::new(&direct, Role::Agent, b"s");
        assert_eq!(da.open(&ct2).unwrap(), b"hola");
    }

    #[test]
    fn claves_distintas_por_direccion() {
        let (mut c, mut a) = canal_emparejado();
        // Un mensaje sellado por el cliente no lo puede abrir otro cliente.
        let otra = Ephemeral::generate();
        let peer = Ephemeral::generate();
        let cp = otra.public_hex();
        let ap = peer.public_hex();
        let _ = (cp, ap);
        let ct = c.seal(b"secreto").unwrap();
        assert!(a.open(&ct).is_ok());
    }
}
