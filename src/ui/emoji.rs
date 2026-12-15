use eframe::egui::{self, TextureHandle, Ui};
use zibens::session::VerificationCode;

// Match the stable spoken names, independent of the order of the verification alphabet.
macro_rules! glyphs {
    ($($name:literal),+ $(,)?) => {
        const GLYPHS: &[(&str, &[u8])] = &[
            $(($name, include_bytes!(concat!("../../assets/emoji/", $name, ".png")))),+
        ];
    };
}

#[rustfmt::skip]
glyphs!(
    "Apple", "Anchor", "Balloon", "Bell", "Bicycle", "Book", "Butterfly", "Cactus",
    "Camera", "Candle", "Carrot", "Cat", "Cloud", "Coffee", "Compass", "Crown",
    "Dog", "Fish", "Flower", "Frog", "Guitar", "Key", "Lemon", "Moon",
    "Mountain", "Panda", "Rocket", "Sailboat", "Star", "Sun", "Tree", "Umbrella",
);

fn texture(ui: &Ui, name: &str) -> Option<TextureHandle> {
    let id = egui::Id::new(("verification-emoji", name));
    if let Some(texture) = ui.data(|data| data.get_temp(id)) {
        return Some(texture);
    }
    let (_, bytes) = GLYPHS.iter().find(|(key, _)| *key == name)?;
    let icon = eframe::icon_data::from_png_bytes(bytes).ok()?;
    let size = [icon.width as usize, icon.height as usize];
    let image = egui::ColorImage::from_rgba_unmultiplied(size, &icon.rgba);
    let texture = ui
        .ctx()
        .load_texture(name, image, egui::TextureOptions::LINEAR);
    ui.data_mut(|data| data.insert_temp(id, texture.clone()));
    Some(texture)
}

pub(super) fn verification_code(ui: &mut Ui, code: &VerificationCode) {
    ui.strong("Compare these symbols in order");
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal(|ui| {
            let gap = 6.0;
            ui.spacing_mut().item_spacing.x = gap;
            let count = code.len() as f32;
            let width = ((ui.available_width() - gap * (count - 1.0)) / count).clamp(20.0, 52.0);
            for &symbol in code {
                let name = symbol.split_once(' ').map_or(symbol, |(_, name)| name);
                if let Some(image) = texture(ui, name) {
                    ui.add(
                        egui::Image::new(&image)
                            .fit_to_exact_size(image.size_vec2() * (width / image.size_vec2().x))
                            .alt_text(name),
                    );
                } else {
                    // A missing glyph must never silently shorten the verification code.
                    ui.label(name);
                }
            }
        });
    });
}

#[test]
fn verification_glyphs_are_distinct_color_images() {
    let mut images = std::collections::HashSet::new();
    for &(name, png) in GLYPHS {
        let icon = eframe::icon_data::from_png_bytes(png).unwrap();
        assert!(
            icon.rgba
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] > 0 && (p[0] != p[1] || p[1] != p[2])),
            "{name}"
        );
        assert!(images.insert(icon.rgba), "{name}");
    }
    assert_eq!(images.len(), 32);
}

#[test]
fn narrow_window_keeps_six_emoji_in_order_including_repeats() {
    let code = [
        "🍎 Apple",
        "⚓ Anchor",
        "🍎 Apple",
        "🐼 Panda",
        "🌙 Moon",
        "🚀 Rocket",
    ];
    let ctx = egui::Context::default();
    let input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(380., 320.),
        )),
        ..Default::default()
    };
    let output = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| verification_code(ui, &code));
    });
    let row: Vec<_> = output
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r) => Some((r.brush.as_ref()?.fill_texture_id, r.rect)),
            _ => None,
        })
        .collect();
    assert_eq!(row.len(), 6);
    assert_eq!(row[0].0, row[2].0);
    assert_ne!(row[0].0, row[1].0);
    assert!(
        row.windows(2)
            .all(|w| w[0].1.right() <= w[1].1.left() && w[0].1.top() == w[1].1.top())
    );
    assert!(row[5].1.right() <= 380.0);
}
