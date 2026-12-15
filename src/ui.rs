mod stats;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Button, Color32, FontId, RichText, Ui};
use rfd::FileDialog;
use zibens::session::{Network, addresses};
use zibens::session::{Peer, Progress, Session, State, VerificationCode};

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
    }

    fn receive_form(&mut self, ui: &mut Ui) {
        ui.heading("Receive files");
        let label = ui.label("Invitation link");
        let input = ui
            .add(
                egui::TextEdit::singleline(&mut self.invitation)
                    .id(egui::Id::new("invitation"))
                    .hint_text("Paste a zibens: link")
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
        ui.add_space(4.0);
        ui.checkbox(
            &mut self.routed,
            "Allow other private subnets for this connection",
        );
        if self.routed {
            ui.label("Only for trusted VPN links. Uses OS routes and does not enforce a VPN.");
        }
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
            let ready = self.destination.is_some() && !self.invitation.trim().is_empty();
            if ui.add_enabled(ready, primary("Connect")).clicked()
                && let Some(path) = self.destination.clone()
            {
                self.session.connect_routed(
                    std::mem::take(&mut self.invitation),
                    path,
                    std::mem::take(&mut self.routed),
                );
            }
            if ui.button("Back").clicked() {
                self.routed = false;
                self.invitation.clear();
                self.draft = Draft::Home;
            }
        });
    }

    fn network_settings(&mut self, ui: &mut Ui) {
        let label = match &self.network {
            Network::Automatic => "Automatic".to_owned(),
            Network::Local(name, ip) => format!("Local only · {name} · {ip}"),
            Network::Specific(name, ip) => format!("{name} · {ip}"),
        };
        ui.label(format!("Network: {label}"));
        ui.collapsing("Advanced network settings", |ui| {
            let previous = self.network.clone();
            ui.radio_value(&mut self.network, Network::Automatic, "Automatic");
            ui.label("Uses the current internet route. For VPN sharing, select its address below.");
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
            if self.network != previous {
                self.port_mapping = self.network == Network::Automatic;
            }
            if self.network == Network::Automatic || matches!(&self.network, Network::Specific(_, std::net::IpAddr::V4(ip)) if ip.is_private()) {
                ui.checkbox(&mut self.port_mapping, "Allow temporary router port mapping");
                ui.label("Opens a router port and may reveal your public IP. Leave off for VPN.");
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
        self.network_settings(ui);
        if self.port_mapping {
            ui.strong("May open a temporary router port and share your public IP.");
        } else if self.network == Network::Automatic {
            ui.label("The link may include a public IP address.");
        }
        ui.horizontal_wrapped(|ui| {
            if ui.add(primary("Create link")).clicked() {
                self.session
                    .create_offer_on(self.network.clone(), self.port_mapping);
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
        ui.heading("Share your invitation");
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
            ui.label("No public address found. Use the same LAN or a shared VPN.");
        }
        ui.separator();
        if remaining.is_zero() {
            ui.label("Invitation expired.");
        } else if let Some(peer) = peer {
            self.request(ui, peer);
        } else if self.displayed_peer.is_some() {
            ui.label("The previous request has ended. Waiting for a receiver…");
        } else {
            ui.label("Waiting for a receiver…");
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
            ui.label("The previous request has ended. A different receiver is waiting.");
            if ui.button("View new request").clicked() {
                self.displayed_peer = Some(peer.id);
                self.decision_sent = false;
            }
            return;
        }
        self.displayed_peer = Some(peer.id);
        ui.push_id(("receiver", peer.id), |ui| {
            verification_code(ui, &peer.code);
            ui.label("Approve only when the receiver confirms the entire sequence matches.");
            ui.add_enabled_ui(!self.decision_sent, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Approve and send")).clicked() {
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
                "Preparing the transfer…"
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
        if !matches!(state, State::Transferring { progress: Some(_) }) {
            self.stats = None;
        }
        match state {
            State::Idle if self.draft == Draft::Receive => self.receive_form(ui),
            State::Idle => self.home(ui),
            State::Preparing | State::Opening | State::Connecting => {
                // These stages run off the UI thread and can be cancelled.
                ui.heading(match self.draft {
                    Draft::Home => "Preparing to share",
                    Draft::Receive => "Connecting to the sender",
                });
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
                verification_code(ui, &code);
                ui.label("Compare the sequence with the sender over a trusted channel. You can review the files after the sender approves.");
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
                if self.draft == Draft::Receive
                    && let Some(folder) = &self.destination
                {
                    ui.label(format!("Destination folder: {}", folder.display()));
                }
                if ui.add(primary("Done")).clicked() {
                    self.session.reset();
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
        let state = self.session.snapshot();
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

fn verification_code(ui: &mut Ui, code: &VerificationCode) {
    ui.strong("Compare these symbols in order");
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for &pair in code {
                ui.label(RichText::new(pair).size(19.0).strong());
            }
        });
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
