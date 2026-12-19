//! Traducción de teclas lógicas de egui a códigos de escaneo (scan codes) de Windows.
//!
//! Limitación conocida de la Fase 1: los símbolos que requieren Mayús/AltGr en la
//! distribución del teclado (por ejemplo `:` o `@`) no se traducen; letras, dígitos,
//! flechas, Intro, Tabulador, Retroceso, Escape, Supr, Inicio/Fin, RePág/AvPág y F1–F12 sí.

use eframe::egui::Key;

pub fn scan_code(key: Key) -> Option<(u16, bool)> {
    use Key::*;
    Some(match key {
        Escape => (0x01, false),
        Num1 => (0x02, false),
        Num2 => (0x03, false),
        Num3 => (0x04, false),
        Num4 => (0x05, false),
        Num5 => (0x06, false),
        Num6 => (0x07, false),
        Num7 => (0x08, false),
        Num8 => (0x09, false),
        Num9 => (0x0A, false),
        Num0 => (0x0B, false),
        Minus => (0x0C, false),
        Equals | Plus => (0x0D, false),
        Backspace => (0x0E, false),
        Tab => (0x0F, false),
        Q => (0x10, false),
        W => (0x11, false),
        E => (0x12, false),
        R => (0x13, false),
        T => (0x14, false),
        Y => (0x15, false),
        U => (0x16, false),
        I => (0x17, false),
        O => (0x18, false),
        P => (0x19, false),
        OpenBracket => (0x1A, false),
        CloseBracket => (0x1B, false),
        Enter => (0x1C, false),
        A => (0x1E, false),
        S => (0x1F, false),
        D => (0x20, false),
        F => (0x21, false),
        G => (0x22, false),
        H => (0x23, false),
        J => (0x24, false),
        K => (0x25, false),
        L => (0x26, false),
        Semicolon => (0x27, false),
        Quote => (0x28, false),
        Backtick => (0x29, false),
        Backslash | Pipe => (0x2B, false),
        Z => (0x2C, false),
        X => (0x2D, false),
        C => (0x2E, false),
        V => (0x2F, false),
        B => (0x30, false),
        N => (0x31, false),
        M => (0x32, false),
        Comma => (0x33, false),
        Period => (0x34, false),
        Slash | Questionmark => (0x35, false),
        Space => (0x39, false),
        F1 => (0x3B, false),
        F2 => (0x3C, false),
        F3 => (0x3D, false),
        F4 => (0x3E, false),
        F5 => (0x3F, false),
        F6 => (0x40, false),
        F7 => (0x41, false),
        F8 => (0x42, false),
        F9 => (0x43, false),
        F10 => (0x44, false),
        F11 => (0x57, false),
        F12 => (0x58, false),
        ArrowUp => (0x48, true),
        ArrowLeft => (0x4B, true),
        ArrowRight => (0x4D, true),
        ArrowDown => (0x50, true),
        Home => (0x47, true),
        End => (0x4F, true),
        PageUp => (0x49, true),
        PageDown => (0x51, true),
        Insert => (0x52, true),
        Delete => (0x53, true),
        _ => return None,
    })
}

/// Scan codes de los modificadores izquierdos: Mayús, Ctrl, Alt.
pub const MODIFIER_SCAN_CODES: [u16; 3] = [0x2A, 0x1D, 0x38];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teclas_conocidas_y_desconocidas() {
        assert_eq!(scan_code(Key::A), Some((0x1E, false)));
        assert_eq!(scan_code(Key::F12), Some((0x58, false)));
        assert_eq!(scan_code(Key::ArrowUp), Some((0x48, true)));
        assert_eq!(scan_code(Key::Delete), Some((0x53, true)));
        assert_eq!(scan_code(Key::Cut), None);
    }
}
