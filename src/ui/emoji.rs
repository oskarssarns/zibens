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
            let width = ((ui.available_width() - gap * (count - 1.0)) / count).clamp(1.0, 52.0);
            for &symbol in code {
                let name = symbol.split_once(' ').map_or(symbol, |(_, name)| name);
                if let Some(image) = texture(ui, name) {
                    ui.add(egui::Image::new(&image).max_width(width).alt_text(name));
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
    use super::{Desktop, Peer, State};
    use std::time::{Duration, Instant};

    let code = [
        "🍎 Apple",
        "⚓ Anchor",
        "🍎 Apple",
        "🐼 Panda",
        "🌙 Moon",
        "🚀 Rocket",
    ];
    let offer = State::Offering {
        link: "test".into(),
        local_only: true,
        expires_at: Instant::now() + Duration::from_secs(900),
        peer: Some(Peer { id: 1, code }),
    };
    for state in [State::Verifying { code }, offer] {
        for zoom in [1.0, 1.25, 1.5, 2.0] {
            let ctx = egui::Context::default();
            let mut app = Desktop::new(&ctx);
            ctx.set_pixels_per_point(zoom);
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(380., 320.) / zoom);
            let mut visible = false;
            for step in 0..50 {
                let mut input = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                if step > 1 {
                    input
                        .events
                        .push(egui::Event::PointerMoved(screen.center()));
                    input.events.push(egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        delta: egui::vec2(0., -16.),
                        modifiers: egui::Modifiers::NONE,
                    });
                }
                let output = ctx.run(input, |ctx| app.show(ctx, state.clone()));
                if step == 0 {
                    continue;
                }
                let row: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Rect(r)
                            if screen.intersect(s.clip_rect).contains_rect(r.rect) =>
                        {
                            Some((r.brush.as_ref()?.fill_texture_id, r.rect))
                        }
                        _ => None,
                    })
                    .collect();
                if row.len() != code.len() {
                    continue;
                }
                assert_eq!(row[0].0, row[2].0);
                assert_ne!(row[0].0, row[1].0);
                assert!(
                    row.windows(2)
                        .all(|w| w[0].1.right() <= w[1].1.left() && w[0].1.top() == w[1].1.top())
                );
                assert!((row[0].1.aspect_ratio() - 136.0 / 128.0).abs() < 0.01);
                // Leave the panel padding and both 16-point app margins intact.
                assert!(row[0].1.left() >= 24.0 && row[5].1.right() <= screen.right() - 24.0);
                assert!(row[0].1.width() * zoom >= 32.0);
                visible = true;
                break;
            }
            assert!(
                visible,
                "clipped at {zoom}x, sender: {}",
                matches!(state, State::Offering { .. })
            );
        }
    }
}
