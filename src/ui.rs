mod emoji;
mod stats;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Button, Color32, FontId, RichText, Ui};
use rfd::FileDialog;
use zibens::session::{ListenOptions, Network, addresses};
use zibens::session::{Peer, Progress, Session, State};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Draft {
    Home,
    Receive,
}

const ACCENT: Color32 = Color32::from_rgb(36, 112, 175);

pub struct Desktop {
    icon: Option<egui::TextureHandle>,
    session: Session,
    stats: Option<stats::TransferStats>,
    network: Network,
    port_mapping: bool,
    reverse: bool,
    firewall: Option<bool>,
    asking: bool,
    preference_error: bool,
    routed: bool,
    adapters: Option<std::io::Result<Vec<(String, std::net::IpAddr)>>>,
    draft: Draft,
    invitation: String,
    destination: Option<PathBuf>,
    displayed_peer: Option<u64>,
    decision_sent: bool,
    link_copied: bool,
}

impl Desktop {
    pub fn new(ctx: &egui::Context) -> Self {
        ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(10.0, 10.0);
            style.spacing.button_padding = egui::vec2(14.0, 8.0);
            style
                .text_styles
                .insert(egui::TextStyle::Body, FontId::proportional(16.0));
            style
                .text_styles
                .insert(egui::TextStyle::Button, FontId::proportional(16.0));
            style
                .text_styles
                .insert(egui::TextStyle::Heading, FontId::proportional(28.0));
        });
        let wake = ctx.clone();
        let icon =
            eframe::icon_data::from_png_bytes(include_bytes!("../assets/icons/zibens-256.png"))
                .ok()
                .map(|icon| {
                    let size = [icon.width as usize, icon.height as usize];
                    let image = egui::ColorImage::from_rgba_unmultiplied(size, &icon.rgba);
                    ctx.load_texture("zibens", image, egui::TextureOptions::LINEAR)
                });
        Self {
            icon,
            session: Session::new(move || wake.request_repaint()),
            stats: None,
            network: Network::Automatic,
            port_mapping: true,
            reverse: false,
            firewall: dirs::config_dir().and_then(|dir| firewall_choice(&dir)),
            asking: false,
            preference_error: false,
            routed: false,
            adapters: None,
            draft: Draft::Home,
            invitation: String::new(),
            destination: dirs::download_dir(),
            displayed_peer: None,
            decision_sent: false,
            link_copied: false,
        }
    }

    fn choose_files(&mut self) {
        if let Some(paths) = FileDialog::new()
            .set_title("Select files to share")
            .pick_files()
        {
            self.session.select(paths);
        }
    }

    fn home(&mut self, ui: &mut Ui) {
        ui.heading("Send or receive files");
        ui.label(
            "Share files directly with one person, or receive files using their invitation link.",
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.add(primary("Share files")).clicked() {
                self.choose_files();
            }
            if ui.button("Receive files").clicked() {
                self.draft = Draft::Receive;
                ui.memory_mut(|memory| memory.request_focus(egui::Id::new("invitation")));
            }
        });
        ui.add_space(8.0);
        ui.weak(concat!("Zibens v", env!("CARGO_PKG_VERSION")));
    }

    fn listen_options(&self) -> ListenOptions {
        ListenOptions {
            network: self.network.clone(),
            port_mapping: self.port_mapping,
            temporary_firewall: cfg!(target_os = "linux")
                && self.port_mapping
                && self.firewall == Some(true),
        }
    }

    fn connection_settings(&mut self, ui: &mut Ui, receiving: bool) {
        let alternative = match (receiving, self.reverse) {
            (true, false) => "No link? Create a receive link",
            (true, true) => "Use the sender’s link instead",
            (false, false) => "Use a receive link",
            (false, true) => "Create a share link instead",
        };
        if ui.link(alternative).clicked() {
            self.reverse = !self.reverse;
            self.routed = false;
            self.invitation.clear();
        }
        if receiving != self.reverse {
            let label = ui.label("Invitation link");
            let input = ui
                .add(
                    egui::TextEdit::singleline(&mut self.invitation)
                        .id(egui::Id::new("invitation"))
                        .hint_text(if self.reverse {
                            "Paste a zibens-receive: link"
                        } else {
                            "Paste a zibens: link"
                        })
                        .desired_width(f32::INFINITY)
                        // Leave room for the parser to reject an oversized paste.
                        .char_limit(4096),
                )
                .labelled_by(label.id);
            if ui.button("Paste from clipboard").clicked() {
                input.request_focus();
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
            }
            ui.collapsing("Advanced network settings", |ui| {
                ui.checkbox(&mut self.routed, "Use other private subnets");
                ui.small(
                    "Only for trusted VPN links. Uses system routes and does not enforce a VPN.",
                );
            });
            if self.routed {
                ui.label("Other private subnets enabled");
            }
            return;
        }
        self.network_settings(ui);
        if self.port_mapping {
            ui.small("This link may open a temporary router port and share your public IP.");
        } else if self.network == Network::Automatic {
            ui.small("This link may include your public IP.");
        }
    }

    fn create_link(&mut self) {
        if cfg!(target_os = "linux") && self.port_mapping && self.firewall.is_none() {
            self.asking = true;
            return;
        }
        let options = self.listen_options();
        match self.draft {
            Draft::Home => self.session.share(options),
            Draft::Receive => {
                if let Some(path) = self.destination.clone() {
                    self.session.receive_link(path, options);
                }
            }
        }
    }

    fn set_firewall(&mut self, enabled: bool) {
        self.firewall = Some(enabled);
        self.preference_error =
            dirs::config_dir().is_none_or(|dir| remember_firewall(&dir, enabled).is_err());
    }

    fn ask_firewall(&mut self, ui: &mut Ui) {
        ui.heading("Help others connect?");
        ui.label("When you create a link, Zibens can ask your Linux firewall to let the other person connect.");
        ui.label(FIREWALL_DETAILS);
        ui.label("Zibens remembers your choice. You can change it in Advanced network settings.");
        ui.horizontal_wrapped(|ui| {
            if ui.add(primary("Enable and create link")).clicked() {
                self.set_firewall(true);
            }
            if ui.button("Continue without it").clicked() {
                self.set_firewall(false);
            }
            if ui.button("Back").clicked() {
                self.asking = false;
            }
        });
        if self.firewall.is_some() {
            self.asking = false;
            self.create_link();
        }
    }

    fn receive_form(&mut self, ui: &mut Ui) {
        ui.heading("Receive files");
        self.connection_settings(ui, true);
        ui.strong("Save files to");
        if let Some(path) = &self.destination {
            ui.label(path.display().to_string());
        }
        if ui.button("Choose folder…").clicked() {
            let mut dialog = FileDialog::new().set_title("Choose where to save the files");
            if let Some(path) = &self.destination {
                dialog = dialog.set_directory(path);
            }
            if let Some(path) = dialog.pick_folder() {
                self.destination = Some(path);
            }
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            let ready =
                self.destination.is_some() && (self.reverse || !self.invitation.trim().is_empty());
            if ui
                .add_enabled(
                    ready,
                    primary(if self.reverse {
                        "Create receive link"
                    } else {
                        "Connect"
                    }),
                )
                .clicked()
                && let Some(path) = self.destination.clone()
            {
                if self.reverse {
                    self.create_link();
                } else {
                    self.session.connect_routed(
                        std::mem::take(&mut self.invitation),
                        path,
                        std::mem::take(&mut self.routed),
                    );
                }
            }
            if ui.button("Back").clicked() {
                self.routed = false;
                self.invitation.clear();
                self.reverse = false;
                self.draft = Draft::Home;
            }
        });
    }

    fn network_settings(&mut self, ui: &mut Ui) {
        let label = match &self.network {
            Network::Automatic if self.port_mapping => String::new(),
            Network::Automatic => "Automatic · router mapping off".to_owned(),
            Network::Local(name, ip) => format!("Local only · {name} · {ip}"),
            Network::Specific(name, ip) => format!("{name} · {ip}"),
        };
        if !label.is_empty() {
            ui.label(label);
        }
        ui.collapsing("Advanced network settings", |ui| {
            let previous = self.network.clone();
            ui.radio_value(&mut self.network, Network::Automatic, "Automatic");
            ui.label("Uses the current internet route. For VPN sharing, select its address below.");
            ui.collapsing("Choose a network adapter", |ui| {
                if self.adapters.is_none() || ui.button("Refresh addresses").clicked() {
                    self.adapters = Some(addresses());
                }
                match &self.adapters {
                    Some(Ok(list)) => {
                        for (name, ip) in list {
                            let label = format!("{name} · {ip}");
                            let private = match ip {
                                std::net::IpAddr::V4(v) => v.is_private(),
                                std::net::IpAddr::V6(v) => v.is_unique_local(),
                            };
                            if private {
                                ui.radio_value(
                                    &mut self.network,
                                    Network::Local(name.clone(), *ip),
                                    format!("Local network only · {label}"),
                                );
                            }
                            ui.radio_value(
                                &mut self.network,
                                Network::Specific(name.clone(), *ip),
                                format!("Specific interface · {label}"),
                            );
                        }
                    }
                    Some(Err(error)) => {
                        ui.label(error.to_string());
                    }
                    None => {}
                }
            });
            if self.network != previous {
                self.port_mapping = self.network == Network::Automatic;
            }
            let private_v4 = matches!(
                &self.network, Network::Specific(_, std::net::IpAddr::V4(ip)) if ip.is_private()
            );
            if self.network == Network::Automatic || private_v4 {
                ui.checkbox(&mut self.port_mapping, "Temporary router port mapping");
                ui.small("Leave off for VPN sharing.");
            }
            if cfg!(target_os = "linux") && self.port_mapping {
                let mut enabled = self.firewall == Some(true);
                if ui
                    .checkbox(&mut enabled, "Temporary firewall access")
                    .changed()
                {
                    self.set_firewall(enabled);
                }
                ui.small(FIREWALL_DETAILS);
            }
        });
    }

    fn review_files(&mut self, ui: &mut Ui, files: &[(String, u64)], total: u64) {
        ui.heading("Review files");
        ui.label(format!(
            "{} selected · {} total",
            file_count(files.len()),
            bytes(total)
        ));
        file_list(ui, "selected_files", files);
        self.connection_settings(ui, false);
        ui.horizontal_wrapped(|ui| {
            if self.reverse {
                if ui
                    .add_enabled(
                        !self.invitation.trim().is_empty(),
                        primary("Connect to receiver"),
                    )
                    .clicked()
                {
                    self.session.send_to(
                        std::mem::take(&mut self.invitation),
                        std::mem::take(&mut self.routed),
                    );
                }
            } else if ui.add(primary("Create link")).clicked() {
                self.create_link();
            }
            if ui.button("Change files…").clicked() {
                self.choose_files();
            }
            self.cancel_button(ui);
        });
    }

    fn review_incoming(
        &mut self,
        ui: &mut Ui,
        files: &[(String, u64)],
        total: u64,
        destination: &Path,
    ) {
        ui.heading("Review incoming files");
        ui.label(format!(
            "{} · {} total",
            file_count(files.len()),
            bytes(total)
        ));
        ui.label(format!("Save to {}", destination.display()));
        file_list(ui, "incoming_files", files);
        ui.horizontal_wrapped(|ui| {
            if ui.add(primary("Accept and save")).clicked() {
                self.session.accept_incoming();
            }
            self.cancel_button(ui);
        });
    }

    fn offer(
        &mut self,
        ui: &mut Ui,
        link: &str,
        local_only: bool,
        expires: Instant,
        peer: Option<&Peer>,
    ) {
        let remaining = expires.saturating_duration_since(Instant::now());
        let seconds = remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() > 0));
        if self.reverse {
            ui.heading("Share your receive link");
            ui.label("Ask the sender to select files and choose “Use a receive link”.");
        } else {
            ui.heading("Share your invitation");
        }
        ui.label("Send the link in a conversation you trust. It contains your connection address and invitation secret.");
        ui.horizontal_wrapped(|ui| {
            let caption = if self.link_copied {
                "Copy link again"
            } else {
                "Copy link"
            };
            if ui
                .add_enabled(!remaining.is_zero(), primary(caption))
                .clicked()
            {
                ui.ctx().copy_text(link.to_owned());
                self.link_copied = true;
            }
            ui.label(format!("Expires in {}m {:02}s", seconds / 60, seconds % 60));
        });
        if local_only {
            ui.label("This link has only private addresses. Use a shared VPN or local network, or ask the other person to create the link.");
        }
        ui.separator();
        if remaining.is_zero() {
            ui.label("This link has expired. Create a new link to try again.");
        } else if let Some(peer) = peer {
            self.request(ui, peer);
        } else if self.displayed_peer.is_some() {
            ui.label("The previous request has ended. Waiting for a connection…");
        } else {
            ui.label("Waiting for a connection…");
        }
        self.cancel_button(ui);
        if !remaining.is_zero() {
            ui.ctx()
                .request_repaint_after(remaining.min(Duration::from_secs(1)));
        }
    }

    fn request(&mut self, ui: &mut Ui, peer: &Peer) {
        // Keep the code on screen bound to one connection across repaints.
        // A replacement always needs a separate gesture before it is displayed.
        if self
            .displayed_peer
            .is_some_and(|previous| previous != peer.id)
        {
            ui.label("The previous request has ended. A different person is waiting.");
            if ui.button("View new request").clicked() {
                self.displayed_peer = Some(peer.id);
                self.decision_sent = false;
            }
            return;
        }
        self.displayed_peer = Some(peer.id);
        ui.push_id(("receiver", peer.id), |ui| {
            emoji::verification_code(ui, &peer.code);
            ui.label("Approve only when the other person confirms the entire sequence matches.");
            ui.add_enabled_ui(!self.decision_sent, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(primary(if self.reverse {
                            "Approve connection"
                        } else {
                            "Approve and send"
                        }))
                        .clicked()
                    {
                        self.decision_sent = self.session.decide(peer.id, true);
                    }
                    if ui.button("Reject request").clicked() {
                        self.decision_sent = self.session.decide(peer.id, false);
                    }
                });
            });
        });
    }

    fn transferring(&mut self, ui: &mut Ui, progress: Option<&Progress>) {
        ui.horizontal(|ui| {
            if let Some(icon) = &self.icon {
                ui.image((icon.id(), egui::vec2(28.0, 28.0)));
            }
            ui.heading(if self.draft == Draft::Receive {
                "Receiving files"
            } else {
                "Sending files"
            });
        });
        if let Some(p) = progress {
            ui.add(egui::Label::new(RichText::new(&p.name).strong()).truncate())
                .on_hover_text(&p.name);
            if p.file_count > 1 {
                ui.label(format!(
                    "File {} of {} · {} of {}",
                    p.file_number,
                    p.file_count,
                    bytes(p.file_bytes),
                    bytes(p.file_size)
                ));
            }
            let fraction = if p.total_size == 0 {
                0.0
            } else {
                p.total_bytes as f64 / p.total_size as f64
            };
            ui.add(
                egui::ProgressBar::new(fraction.clamp(0.0, 1.0) as f32)
                    .fill(ACCENT)
                    .text(format!(
                        "{} of {} total",
                        bytes(p.total_bytes),
                        bytes(p.total_size)
                    )),
            );
            let now = Instant::now();
            self.stats
                .get_or_insert_with(|| stats::TransferStats::new(now, p.total_bytes))
                .show(ui, now, p.total_bytes, p.total_size);
        } else {
            ui.label(if self.draft == Draft::Receive {
                "Waiting for the sender’s file list…"
            } else {
                "Waiting for the receiver to accept the files…"
            });
        }
    }

    fn cancel_button(&mut self, ui: &mut Ui) {
        if ui.button("Cancel").clicked() {
            self.session.cancel();
        }
    }

    fn screen(&mut self, ui: &mut Ui, state: State) {
        if self.preference_error {
            ui.label("Couldn’t save your firewall choice. It applies until you close Zibens.");
        }
        if self.asking {
            self.ask_firewall(ui);
            return;
        }
        if !matches!(state, State::Transferring { progress: Some(_) }) {
            self.stats = None;
        }
        match state {
            State::Idle if self.draft == Draft::Receive => self.receive_form(ui),
            State::Idle => self.home(ui),
            State::Preparing | State::Opening | State::Connecting => {
                // These stages run off the UI thread and can be cancelled.
                ui.heading(match state {
                    State::Opening => "Creating link…",
                    State::Connecting => "Connecting…",
                    _ => "Preparing to share",
                });
                if cfg!(any(target_os = "windows", target_os = "macos"))
                    && matches!(state, State::Opening)
                {
                    ui.label("If prompted, allow Zibens on your current network.");
                }
                if matches!(state, State::Opening) && self.listen_options().temporary_firewall {
                    ui.label("Check for a firewalld approval prompt.");
                }
                self.cancel_button(ui);
            }
            State::Ready { files, total_bytes } => self.review_files(ui, &files, total_bytes),
            State::Offering {
                link,
                local_only,
                expires_at,
                peer,
            } => {
                self.offer(ui, &link, local_only, expires_at, peer.as_ref());
            }
            State::Verifying { code } => {
                ui.heading("Verify the connection");
                emoji::verification_code(ui, &code);
                ui.label("Compare all six symbols over a trusted channel. Wait for the other person to approve the connection.");
                self.cancel_button(ui);
            }
            State::ConfirmSend { code } => {
                ui.heading("Confirm sending");
                emoji::verification_code(ui, &code);
                ui.label("Send only if the receiver confirms that all six symbols match.");
                ui.push_id("confirm_send", |ui| {
                    if ui.add(primary("Approve and send")).clicked() {
                        self.session.confirm_send();
                    }
                });
                self.cancel_button(ui);
            }
            State::ReviewIncoming {
                files,
                total_bytes,
                destination,
            } => self.review_incoming(ui, &files, total_bytes, &destination),
            State::Transferring { progress } => self.transferring(ui, progress.as_ref()),
            State::Cancelling => {
                ui.heading("Cancelling…");
            }
            State::Finished { message, success } => {
                ui.heading(if success {
                    "Transfer complete"
                } else {
                    "Session ended"
                });
                ui.label(message);
                if success
                    && self.draft == Draft::Receive
                    && let Some(folder) = &self.destination
                {
                    ui.label(format!("Destination folder: {}", folder.display()));
                }
                if ui.add(primary("Done")).clicked() {
                    self.session.reset();
                    self.invitation.clear();
                    self.routed = false;
                    self.reverse = false;
                    self.draft = Draft::Home;
                    self.displayed_peer = None;
                    self.decision_sent = false;
                    self.link_copied = false;
                }
            }
        }
    }
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(ctx, self.session.snapshot());
    }
}

impl Desktop {
    fn show(&mut self, ctx: &egui::Context, state: State) {
        if matches!(state, State::Transferring { .. }) {
            egui::TopBottomPanel::bottom("transfer_actions").show(ctx, |ui| {
                egui::Frame::NONE.inner_margin(8).show(ui, |ui| {
                    self.cancel_button(ui);
                });
            });
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::Frame::NONE.inner_margin(16).show(ui, |ui| {
                    self.screen(ui, state);
                });
            });
            return;
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("desktop")
                .show(ui, |ui| {
                    egui::Frame::NONE.inner_margin(16).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        self.screen(ui, state);
                    });
                });
        });
    }
}

fn file_list(ui: &mut Ui, id: &str, files: &[(String, u64)]) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        egui::ScrollArea::vertical()
            .id_salt(id)
            .max_height(156.0)
            .auto_shrink([false, true])
            .show_rows(
                ui,
                ui.text_style_height(&egui::TextStyle::Body),
                files.len(),
                |ui, rows| {
                    for index in rows {
                        let (name, size) = &files[index];
                        ui.horizontal(|ui| {
                            ui.weak(bytes(*size));
                            ui.add(egui::Label::new(name.as_str()).truncate())
                                .on_hover_text(name);
                        });
                    }
                },
            );
    });
}

fn primary(text: &str) -> Button<'_> {
    Button::new(RichText::new(text).color(Color32::WHITE)).fill(ACCENT)
}

fn bytes(amount: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if amount < 1024 {
        return format!("{amount} B");
    }
    let mut unit = 0;
    let mut scaled = amount as f64;
    while scaled >= 1024.0 && unit + 1 < UNITS.len() {
        scaled /= 1024.0;
        unit += 1;
    }
    format!("{scaled:.1} {}", UNITS[unit])
}

fn file_count(count: usize) -> String {
    format!("{count} {}", if count == 1 { "file" } else { "files" })
}

const FIREWALL_DETAILS: &str = "With firewalld, any IP can reach one mapped TCP port for up to 15 minutes. Your system may ask for approval. You still approve each transfer.";

fn firewall_choice(dir: &Path) -> Option<bool> {
    let dir = dir.join("zibens");
    if dir.join("skip-temporary-firewalld").is_file() {
        Some(false)
    } else {
        dir.join("allow-temporary-firewalld")
            .is_file()
            .then_some(true)
    }
}

fn remember_firewall(dir: &Path, enabled: bool) -> std::io::Result<()> {
    let dir = dir.join("zibens");
    std::fs::create_dir_all(&dir)?;
    let allow = dir.join("allow-temporary-firewalld");
    let skip = dir.join("skip-temporary-firewalld");
    let (choice, other) = if enabled {
        (allow, skip)
    } else {
        (skip, allow)
    };
    if !choice.is_file() {
        std::fs::File::create_new(choice)?;
    }
    if other.try_exists()? {
        std::fs::remove_file(other)?;
    }
    Ok(())
}

#[test]
fn firewall_choice_remembers_both_answers() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(firewall_choice(dir.path()), None);
    for enabled in [false, true, true, false] {
        remember_firewall(dir.path(), enabled).unwrap();
        assert_eq!(firewall_choice(dir.path()), Some(enabled));
    }
}

#[test]
fn narrow_firewall_prompt_can_go_back_without_consent() {
    let ctx = egui::Context::default();
    let mut app = Desktop::new(&ctx);
    app.firewall = None;
    app.asking = true;
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(320., 540.));
    let mut frame = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                events,
                ..Default::default()
            },
            |ctx| app.show(ctx, State::Idle),
        )
    };
    let _ = frame(vec![]);
    let output = frame(vec![]);
    let mut back = None;
    for shape in output.shapes {
        if let egui::Shape::Text(t) = shape.shape {
            assert!(
                screen.contains_rect(t.visual_bounding_rect()),
                "{}",
                t.galley.text()
            );
            if t.galley.text() == "Back" {
                back = Some(t.visual_bounding_rect().center());
            }
        }
    }
    let pos = back.unwrap();
    for pressed in [true, false] {
        let _ = frame(vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            },
        ]);
    }
    assert!(!app.asking);
    assert_eq!(app.firewall, None);
}
