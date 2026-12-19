# Plan: aplicación de escritorio remoto (tipo AnyDesk)

Documento de planificación. Define arquitectura, seguridad, objetivos de latencia y hoja de ruta. Aún no hay código.

---

## 1. Objetivos

| Requisito | Objetivo concreto |
|---|---|
| Latencia | Captura → pantalla del cliente: **30–60 ms** en LAN o misma región; **80–150 ms** por internet. Entrada (ratón/teclado) → efecto en host: **< 20 ms** de overhead propio. |
| Seguridad | Cifrado extremo a extremo, consentimiento explícito, autenticación fuerte, mínimos privilegios y auditoría completa. |
| Plataforma inicial | Windows (host y cliente). Después macOS y Linux. |

La latencia depende sobre todo de la red y del codificador de vídeo, por eso la arquitectura prioriza WebRTC/UDP, codificación por hardware y ningún buffer innecesario.

---

## 2. Arquitectura general

```
 ┌──────────────┐        ┌────────────────────┐        ┌──────────────┐
 │  Cliente     │◄──────►│ Servidor de        │◄──────►│   Agente     │
 │  (viewer)    │  WS/TLS│ señalización + API │  WS/TLS│   (host)     │
 └──────┬───────┘        │ (auth, sesiones)   │        └──────┬───────┘
        │                └────────────────────┘               │
        │        Media + input (WebRTC, DTLS-SRTP, E2E)       │
        └─────────────────────────────────────────────────────┘
                  ▲ P2P directo (ICE/STUN)  o  relay TURN (fallback)
```

### 2.1 Componentes

**Agente (host)**: se ejecuta en el PC controlado. Escrito en **Rust**.
- *Servicio de Windows (SYSTEM)*: mantiene el agente activo, gestiona el login y el escritorio seguro (UAC, pantalla de bloqueo).
- *Helper de sesión de usuario*: captura la pantalla e inyecta la entrada en la sesión activa.
- *Módulo de captura*: **DXGI Desktop Duplication API**. Entrega solo las regiones cambiadas (dirty rects).
- *Módulo de codificación*: **H.264 por hardware** (NVENC, Intel Quick Sync, AMD AMF vía Media Foundation). Opcionalmente H.265/AV1.
- *Módulo de entrada*: `SendInput` con teclas, rueda, atajos especiales (Ctrl+Alt+Del vía servicio).
- *Canal WebRTC*: transporte de vídeo, audio y datos.
- *Gestor de consentimiento*: overlay "Este equipo está siendo controlado" y botón de corte inmediato.

**Cliente (viewer)**: aplicación de escritorio nativa.
- Decodificación por hardware (D3D11VA).
- Render con **wgpu/Direct3D**, sincronizado con VSync.
- Captura local de entrada y envío inmediato.
- Cursor local predictivo para que la respuesta se sienta instantánea.
- Stack recomendado: **Rust + Tauri** para la UI, núcleo de vídeo en Rust nativo. Alternativa: C++/Qt si se busca el máximo rendimiento.

**Servidor de señalización y API**
- Lenguaje: **Go** o **Rust (Axum)**.
- Gestiona cuentas, dispositivos, emparejamiento, tokens de sesión e intercambio SDP/ICE.
- **No ve el contenido** de la sesión; solo coordina.
- Base de datos: **PostgreSQL**. Caché y rate limiting: **Redis**.

**Servidores TURN/relay** (coturn o propio)
- Solo se usan cuando no es posible P2P (NAT estricto, firewalls corporativos).
- Desplegados en varias regiones; se elige el más cercano.

**Servicio de auditoría**
- Registro de eventos inmutable con cadena de hashes, separado del resto del backend.

---

## 3. Transporte y latencia

**Protocolo: WebRTC** (DTLS-SRTP para medios, SCTP sobre DTLS para datos).
- Incluye cifrado, ICE (NAT traversal), control de congestión (GCC) y jitter buffer adaptativo.
- Alternativa avanzada: QUIC con stack propio (más control, más trabajo).

**Configuración del codificador para mínima latencia**
- Sin B-frames.
- GOP corto o *intra-refresh* (evita picos de tamaño de frame).
- Rate control CBR o VBR de baja latencia.
- Slices para paralelizar.
- Resolución y FPS adaptativos según el ancho de banda medido.

**Canales de datos separados**
- Entrada de ratón: canal **no fiable y sin orden** (solo importa la última posición).
- Teclas y clics: canal **fiable y ordenado**.
- Portapapeles y transferencia de archivos: canal fiable separado para no bloquear la entrada.

**Presupuesto de latencia típico (LAN)**

| Etapa | Tiempo aproximado |
|---|---|
| Captura | ~2 ms |
| Codificación HW | ~3–5 ms |
| Red | ~1–5 ms |
| Decodificación | ~2–4 ms |
| Render/VSync | ~8–16 ms |

**Control de calidad**: si baja el ancho de banda, reducir resolución o FPS antes que añadir buffer. La interactividad siempre prima sobre la calidad visual.

---

## 4. Seguridad

### 4.1 Identidad y autenticación
- Cuentas con **MFA obligatoria** (passkeys/WebAuthn preferidas, TOTP como alternativa).
- **OIDC/SSO** para entornos B2B.
- Contraseñas con **Argon2id**. Nunca en texto plano ni con hashes rápidos.
- Protección contra fuerza bruta: rate limiting por IP y por cuenta, bloqueo progresivo, CAPTCHA tras fallos repetidos.

### 4.2 Identidad de dispositivos
- Cada agente genera un **par de claves Ed25519** al instalarse. La clave privada se protege con **DPAPI** o **TPM**.
- El ID del dispositivo se deriva de la clave pública, no de un número aleatorio.
- Emparejamiento: código de un solo uso mostrado en el host y aprobación explícita.

### 4.3 Autorización de sesiones
- El servidor emite **tokens de sesión de vida corta** (≈60 s) firmados, con: dispositivo objetivo, permisos, expiración y nonce.
- Tokens de un solo uso, validados también en el agente.
- **Permisos granulares por sesión**: solo ver, control, portapapeles, transferencia de archivos, audio. Por defecto, todo denegado salvo lo necesario.

### 4.4 Consentimiento
- **Modo atendido**: el host aprueba cada conexión con un diálogo.
- **Modo desatendido** (opcional): acceso configurado por el propietario, contraseña fuerte y lista blanca de cuentas.
- Indicador visual permanente mientras haya control remoto.
- Botón de corte inmediato en el host que cierra la sesión y revoca tokens.
- Bloqueo automático de la estación al terminar, si el host lo configura.

Esto también protege contra las **estafas de soporte técnico falso**, un vector de ataque habitual con este tipo de herramientas.

### 4.5 Cifrado y MITM
- Medios y datos cifrados **extremo a extremo** (DTLS-SRTP).
- **Fingerprint del certificado DTLS vinculado a la clave del dispositivo**: el servidor de señalización no puede hacer MITM sin detección.
- Opcional: código de verificación corto (SAS) que el usuario compara en ambos lados.
- El relay TURN solo reenvía paquetes cifrados.
- TLS 1.3 en todas las conexiones al backend, HSTS y certificate pinning en cliente y agente.

### 4.6 Endurecimiento del agente (componente más crítico)
- **Sin puertos de escucha entrantes**: solo conexiones salientes.
- Rust para evitar corrupción de memoria. Parsers de mensajes con **fuzzing continuo** (cargo-fuzz).
- **Mínimos privilegios**: el helper de usuario no tiene privilegios de SYSTEM salvo lo imprescindible. IPC autenticado entre procesos.
- **Firma de código** (certificado EV de Authenticode) en todos los binarios.
- **Actualizaciones firmadas** con verificación previa e instalación con rollback (esquema tipo TUF).
- Lista blanca de acciones permitidas. Logs locales que no se borren sin privilegios.
- Protección anti-tampering básica del servicio.

### 4.7 Auditoría y detección
- Registro de: login, emparejamiento, inicio/fin de sesión, permisos concedidos, transferencias de archivos, cambios de configuración.
- Registro **append-only con cadena de hashes** para detectar manipulaciones.
- Alertas: logins desde ubicaciones nuevas, muchos fallos, sesiones fuera de horario, dispositivos nuevos.
- Grabación de sesión **opcional y explícita**, cifrada en reposo, con aviso a ambas partes.

### 4.8 Infraestructura y secretos
- Secretos en un gestor dedicado (Vault, Azure Key Vault o AWS KMS). Claves de firma de tokens en **HSM** o KMS.
- Rotación automática de claves.
- Comunicación entre servicios con **mTLS** (zero trust).
- WAF y protección DDoS en el borde.
- Backups cifrados con pruebas de restauración periódicas.
- El servidor de señalización no tiene acceso directo a datos de sesiones.

### 4.9 Privacidad y cumplimiento
- Minimización de datos: el servidor no guarda contenido de pantallas ni teclas pulsadas.
- GDPR si hay usuarios en la UE: retención limitada de logs, derecho de borrado, DPA con proveedores.
- Política de divulgación de vulnerabilidades; bug bounty en fases posteriores.

### 4.10 Desarrollo seguro
- SAST (Semgrep, clippy con reglas estrictas), análisis de dependencias (cargo-audit, Dependabot) y SBOM en cada build.
- Revisión de código obligatoria y commits firmados.
- Pentest externo antes del lanzamiento público y tras cambios mayores.
- Threat modeling (STRIDE) documentado antes de la Fase 2.

---

## 5. Stack tecnológico

| Capa | Tecnología |
|---|---|
| Agente (host) | Rust, windows-rs, DXGI, Media Foundation / FFmpeg HW, webrtc-rs o libwebrtc |
| Cliente (viewer) | Rust + Tauri (UI), wgpu/D3D11 para render, decodificación HW |
| Señalización/API | Go o Rust (Axum), WebSocket / gRPC |
| Base de datos | PostgreSQL + Redis |
| Relay | coturn en varias regiones |
| Secretos/claves | HashiCorp Vault o KMS en la nube; HSM para claves de firma |
| Observabilidad | OpenTelemetry, Prometheus, Grafana (sin contenido sensible) |
| CI/CD | GitHub Actions con firma de binarios y escaneo de dependencias |
| Despliegue | Contenedores (Kubernetes o similar), 2+ regiones |

---

## 6. Estructura de repositorio propuesta

```
remote-desktop/
├── agent/            # Agente host (Rust)
│   ├── service/      # Servicio Windows (SYSTEM)
│   ├── helper/       # Helper de sesión de usuario
│   ├── capture/      # DXGI Desktop Duplication
│   ├── encode/       # Codificación HW H.264
│   ├── input/        # SendInput
│   └── transport/    # WebRTC, canales de datos
├── client/           # Viewer (Tauri + Rust)
├── server/           # Señalización y API
├── relay/            # Configuración coturn
├── proto/            # Esquemas de mensajes compartidos
├── infra/            # IaC, despliegue, secretos
├── fuzz/             # Harness de fuzzing
└── docs/             # Threat model, ADRs, especificación
```

---

## 7. Hoja de ruta

**Fase 0: Prototipo técnico (2–3 semanas)**
- Captura DXGI + codificación H.264 HW + WebRTC entre dos PCs en LAN.
- Medir latencia real con método objetivo (cámara de alta velocidad o reloj visible).

**Fase 1: MVP funcional (6–8 semanas)**
- Agente Windows con servicio y helper de sesión.
- Cliente de escritorio con control de ratón y teclado.
- Señalización, login con MFA, emparejamiento de dispositivos.
- Sesiones P2P con fallback TURN.
- Indicador de control y botón de corte.

**Fase 2: Seguridad y robustez (4–6 semanas)**
- Permisos granulares, auditoría con cadena de hashes, rate limiting, alertas.
- Actualizaciones firmadas, firma de código, fuzzing.
- Threat model y primera revisión de seguridad externa.

**Fase 3: Funciones de producto**
- Portapapeles, transferencia de archivos, audio, multimonitor, modo desatendido.
- Pantalla de login y UAC (requiere servicio SYSTEM bien integrado).
- Panel de administración para empresas.

**Fase 4: Multiplataforma y escala**
- macOS (ScreenCaptureKit, permisos de accesibilidad) y Linux (PipeWire/X11/Wayland).
- Relays en más regiones, medición continua de latencia.
- Pentest final, bug bounty y certificaciones si son necesarias.

---

## 8. Riesgos principales

1. **Escritorio seguro y UAC en Windows**: controlar la pantalla de login requiere servicio SYSTEM y manejo de sesiones. Es la parte más compleja.
2. **Wayland en Linux**: captura e inyección de entrada muy restrictivas; los portales requieren interacción del usuario.
3. **Uso malicioso**: software de doble uso, usado también por estafadores. El consentimiento visible y los controles antiabuso no son opcionales.
4. **Firewalls corporativos**: sin TURN con TCP/TLS de fallback, algunas redes no funcionarán.
5. **Firma de código**: un certificado EV es caro y tarda en ganar reputación en SmartScreen.
6. **Ancho de banda en vídeo de alta resolución**: equilibrar calidad y latencia con adaptación agresiva.

---

## 9. Decisiones pendientes

- [ ] **Modelo de negocio**: uso personal, empresas (B2B) o producto público.
- [ ] **Plataformas iniciales**: solo Windows o también macOS/Linux desde el inicio.
- [ ] **Lenguaje**: Rust (recomendado) u otro (C++ / C#).
- [ ] **Infraestructura**: servidores propios o nube (AWS, Azure, GCP).
- [ ] **Modo desatendido** en la primera versión: sí / no.
- [ ] **Equipo y presupuesto**: trabajo en solitario o en equipo.
