#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod ui;

use eframe::egui;

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_app_id("local.zibens")
        .with_inner_size([620.0, 460.0])
        .with_min_inner_size([380.0, 320.0]);
    if let Ok(icon) =
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/icons/zibens-256.png"))
    {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    let result = eframe::run_native(
        "Zibens",
        options,
        Box::new(|creation| Ok(Box::new(ui::Desktop::new(&creation.egui_ctx)))),
    );
    if let Err(error) = &result {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Zibens could not open")
            .set_description(error.to_string())
            .show();
    }
    result
}
