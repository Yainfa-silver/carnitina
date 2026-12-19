mod app;
mod decode;
mod keys;
mod net;
mod resilience;
mod store;
mod textos;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 800.0])
            .with_min_inner_size([800.0, 500.0])
            .with_title(textos::APP_TITLE),
        ..Default::default()
    };
    eframe::run_native(
        textos::APP_TITLE,
        options,
        Box::new(|cc| Ok(Box::new(app::ClientApp::new(cc)))),
    )
}
