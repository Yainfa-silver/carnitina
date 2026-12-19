//! Enumeración de las IPs locales IPv4 para mostrarlas en «Compartir este equipo».

use std::{net::IpAddr, net::UdpSocket};

/// IPs IPv4 locales de interfaces activas, sin loopback, ordenadas y sin
/// duplicados. Si la enumeración no devuelve nada, prueba la ruta por defecto.
pub fn ips_locales() -> Vec<IpAddr> {
    let mut ips = enumerar();
    if ips.is_empty() {
        if let Some(ip) = ip_de_ruta_por_defecto() {
            if !ip.is_loopback() {
                ips.push(ip);
            }
        }
    }
    limpiar(ips)
}

fn limpiar(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = ips
        .into_iter()
        .filter(|ip| matches!(ip, IpAddr::V4(_)) && !ip.is_loopback() && !ip.is_unspecified())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// La IP local que usaría el sistema para salir hacia internet (no envía tráfico
/// porque es un `connect` de UDP). Sirve de respaldo si la API falla.
fn ip_de_ruta_por_defecto() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn enumerar() -> Vec<IpAddr> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let familia = u32::from(AF_INET.0);
    let mut tamano: u32 = 0;
    // SAFETY: la primera llamada solo consulta el tamaño necesario; no hay
    // punteros de salida salvo `tamano`, que es local y válido.
    let codigo = unsafe { GetAdaptersAddresses(familia, flags, None, None, &mut tamano) };
    if codigo != ERROR_BUFFER_OVERFLOW.0 || tamano == 0 {
        return Vec::new();
    }
    let palabras = (tamano as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buffer = vec![0u64; palabras];
    let cabecera = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: `buffer` tiene al menos `tamano` bytes, está alineado a 8 bytes y
    // se mantiene vivo hasta terminar de recorrer la lista enlazada que rellena
    // Windows dentro de él.
    let codigo = unsafe { GetAdaptersAddresses(familia, flags, None, Some(cabecera), &mut tamano) };
    if codigo != NO_ERROR.0 {
        return Vec::new();
    }
    let mut salida = Vec::new();
    let mut actual = cabecera;
    // SAFETY: cada nodo pertenece al buffer anterior y `Next` se recorre hasta
    // null; `OperStatus` y `FirstUnicastAddress` son campos del nodo válido.
    unsafe {
        while !actual.is_null() {
            let adaptador = &*actual;
            if adaptador.OperStatus == IfOperStatusUp {
                let mut unicast = adaptador.FirstUnicastAddress;
                while !unicast.is_null() {
                    let u = &*unicast;
                    let sa = u.Address.lpSockaddr;
                    if !sa.is_null() && (*sa).sa_family == AF_INET {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                        salida.push(IpAddr::from(bytes));
                    }
                    unicast = u.Next;
                }
            }
            actual = adaptador.Next;
        }
    }
    salida
}

#[cfg(not(windows))]
fn enumerar() -> Vec<IpAddr> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limpia_descarta_loopback_y_duplicados() {
        let ips = limpiar(vec![
            "192.168.1.20".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "10.0.0.5".parse().unwrap(),
            "192.168.1.20".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            "::1".parse().unwrap(),
        ]);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0].to_string(), "10.0.0.5");
        assert_eq!(ips[1].to_string(), "192.168.1.20");
    }

    #[cfg(windows)]
    #[test]
    fn enumera_sin_panico_y_sin_loopback() {
        let ips = ips_locales();
        assert!(ips.iter().all(|ip| !ip.is_loopback()));
        for par in ips.windows(2) {
            assert!(par[0] < par[1], "las IPs deben ir ordenadas y sin duplicados");
        }
    }
}
