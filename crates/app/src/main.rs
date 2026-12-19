#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use tracing_subscriber::EnvFilter;

fn main() -> eframe::Result<()> {
    rd_app::salida::redirigir_salida_a_nul();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1080.0, 760.0])
            .with_min_inner_size([820.0, 560.0])
            .with_title(rd_app::textos::TITULO),
        ..Default::default()
    };
    eframe::run_native(
        rd_app::textos::TITULO,
        options,
        Box::new(|cc| Ok(Box::new(rd_app::ui::AppUnica::new(cc)))),
    )
}
