//! Runner nativo de fuzzing por mutación (sin libFuzzer), para poder ejecutar
//! campañas reales en Windows, donde `cargo fuzz run` no está soportado.
//!
//! Uso: `native_fuzz <objetivo> [segundos]` (por defecto 30 s).
//! - Lee/escribe el corpus en `native-corpus/<objetivo>/`.
//! - Si una entrada provoca pánico, la guarda en `native-artifacts/<objetivo>/`
//!   y termina con código 1.
//! - `RD_FUZZ_SEED=<u64>` fija la semilla del generador (reproducible).
//!
//! El fuzzing guiado por cobertura (libFuzzer) se ejecuta en CI con `cargo fuzz`.

use std::{
    collections::HashSet,
    env, fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::PathBuf,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn mutate(rng: &mut u64, input: &[u8], max_len: usize) -> Vec<u8> {
    let mut out = input.to_vec();
    let ops = 1 + (xorshift(rng) % 4) as usize;
    for _ in 0..ops {
        if out.is_empty() || xorshift(rng) % 8 == 0 {
            // Insertar bytes aleatorios.
            let pos = if out.is_empty() {
                0
            } else {
                (xorshift(rng) as usize) % (out.len() + 1)
            };
            let count = 1 + (xorshift(rng) % 8) as usize;
            let bytes: Vec<u8> = (0..count).map(|_| xorshift(rng) as u8).collect();
            out.splice(pos..pos, bytes);
            continue;
        }
        match xorshift(rng) % 5 {
            0 => {
                // Invertir un bit.
                let i = (xorshift(rng) as usize) % out.len();
                let bit = 1u8 << (xorshift(rng) % 8);
                out[i] ^= bit;
            }
            1 => {
                // Sustituir un byte.
                let i = (xorshift(rng) as usize) % out.len();
                out[i] = xorshift(rng) as u8;
            }
            2 => {
                // Borrar un tramo.
                let i = (xorshift(rng) as usize) % out.len();
                let n = (1 + (xorshift(rng) % 8) as usize).min(out.len() - i);
                out.drain(i..i + n);
            }
            3 => {
                // Duplicar un tramo en otra posición.
                let i = (xorshift(rng) as usize) % out.len();
                let n = (1 + (xorshift(rng) % 16) as usize).min(out.len() - i);
                let chunk: Vec<u8> = out[i..i + n].to_vec();
                let pos = (xorshift(rng) as usize) % (out.len() + 1);
                out.splice(pos..pos, chunk);
            }
            _ => {
                // Truncar.
                let i = (xorshift(rng) as usize) % out.len();
                out.truncate(i + 1);
            }
        }
    }
    if out.len() > max_len {
        out.truncate(max_len);
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let target = match args.get(1) {
        Some(t) if rd_fuzz::is_known_target(t) => t.clone(),
        _ => {
            eprintln!(
                "uso: native_fuzz <channel_frame|signal_message|h264_decode|direct_frame> [segundos]"
            );
            std::process::exit(2);
        }
    };
    let seconds: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(30);
    let max_len = rd_fuzz::max_input_len(&target);

    let seed = env::var("RD_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9E37_79B9_7F4A_7C15)
        });
    let mut rng = seed | 1;

    let seeds = rd_fuzz::seed_corpus(&target);
    let mut corpus: Vec<Vec<u8>> = seeds.clone();
    let corpus_dir = PathBuf::from("native-corpus").join(&target);
    if let Ok(entries) = fs::read_dir(&corpus_dir) {
        for entry in entries.flatten() {
            if let Ok(bytes) = fs::read(entry.path()) {
                if !bytes.is_empty() && bytes.len() <= max_len {
                    corpus.push(bytes);
                }
            }
        }
    }
    let mut seen: HashSet<u64> = corpus.iter().map(|c| fnv1a(c)).collect();
    let artifact_dir = PathBuf::from("native-artifacts").join(&target);

    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);
    let mut last_report = Instant::now();
    let mut execs: u64 = 0;
    let mut panics = 0usize;

    'campaign: while Instant::now() < deadline {
        for _ in 0..1024 {
            let base = if corpus.is_empty() || xorshift(&mut rng) % 5 == 0 {
                let len = (xorshift(&mut rng) % 128) as usize;
                (0..len).map(|_| xorshift(&mut rng) as u8).collect()
            } else {
                corpus[(xorshift(&mut rng) as usize) % corpus.len()].clone()
            };
            let input = mutate(&mut rng, &base, max_len);
            let h = fnv1a(&input);
            if corpus.len() < 4096 && seen.insert(h) {
                corpus.push(input.clone());
            }
            execs += 1;
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                rd_fuzz::run_target(&target, &input)
            })) {
                panics += 1;
                let _ = fs::create_dir_all(&artifact_dir);
                let path = artifact_dir.join(format!("crash-{execs}-{h:016x}.bin"));
                let _ = fs::write(&path, &input);
                let msg = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("pánico");
                eprintln!(
                    "[{target}] PÁNICO en la ejecución {execs}: {msg}; entrada guardada en {}",
                    path.display()
                );
                if panics >= 5 {
                    break 'campaign;
                }
            }
        }
        if last_report.elapsed() >= Duration::from_secs(5) {
            println!(
                "[{target}] {execs} ejecuciones, corpus {} entradas, {:.1} s",
                corpus.len(),
                start.elapsed().as_secs_f64()
            );
            last_report = Instant::now();
        }
    }

    // Persistir hasta 256 entradas nuevas (las semillas ya están en código).
    let existing = fs::read_dir(&corpus_dir).map(|d| d.count()).unwrap_or(0);
    if existing < 256 {
        let _ = fs::create_dir_all(&corpus_dir);
        for c in corpus
            .iter()
            .skip(seeds.len())
            .take(256usize.saturating_sub(existing))
        {
            let _ = fs::write(corpus_dir.join(format!("id-{:016x}.bin", fnv1a(c))), c);
        }
    }

    println!(
        "[{target}] fin: {execs} ejecuciones en {:.1} s, corpus {} entradas, pánicos {}",
        start.elapsed().as_secs_f64(),
        corpus.len(),
        panics
    );
    if panics > 0 {
        std::process::exit(1);
    }
}
