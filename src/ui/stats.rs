use std::collections::VecDeque;
use std::time::{Duration, Instant};

use eframe::egui::{self, Ui};

use super::{ACCENT, bytes};

const INTERVAL: Duration = Duration::from_secs(1);
const HISTORY: Duration = Duration::from_secs(60);

struct Sample {
    at: Instant,
    speed: f64,
}

pub(super) struct TransferStats {
    started: Instant,
    last: Instant,
    transferred: u64,
    peak: f64,
    samples: VecDeque<Sample>,
}

impl TransferStats {
    pub(super) fn new(now: Instant, transferred: u64) -> Self {
        Self {
            started: now,
            last: now,
            transferred,
            peak: 0.0,
            samples: VecDeque::new(),
        }
    }

    fn sample(&mut self, now: Instant, total: u64) {
        let elapsed = now.duration_since(self.last);
        if elapsed < INTERVAL {
            return;
        }

        // Total bytes span file boundaries. A repaint without progress records a stall.
        let speed = total.saturating_sub(self.transferred) as f64 / elapsed.as_secs_f64();
        self.transferred = total;
        self.last = now;
        self.peak = self.peak.max(speed);
        self.samples.retain(|s| now.duration_since(s.at) <= HISTORY);
        self.samples.push_back(Sample { at: now, speed });
    }

    fn eta(&self, remaining: u64) -> Option<u64> {
        if remaining == 0 {
            return Some(0);
        }
        if self.samples.back()?.speed == 0.0 {
            return None;
        }
        let recent = self.samples.iter().rev().take(5);
        let mean = recent.clone().map(|s| s.speed).sum::<f64>() / recent.count() as f64;
        Some((remaining as f64 / mean).ceil() as u64)
    }

    pub(super) fn show(&mut self, ui: &mut Ui, now: Instant, total: u64, size: u64) {
        self.sample(now, total);
        ui.ctx()
            .request_repaint_after(INTERVAL.saturating_sub(now.duration_since(self.last)));

        let current = self.samples.back().map(|s| rate(s.speed));
        let remaining = self.eta(size.saturating_sub(total)).map(clock);
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("Speed {}", current.as_deref().unwrap_or("—")));
            ui.label(format!("ETA {}", remaining.as_deref().unwrap_or("—")));
        });

        egui::ScrollArea::vertical()
            .id_salt("transfer_details")
            .min_scrolled_height(0.0)
            .show(ui, |ui| {
                ui.collapsing("Details", |ui| {
                    let elapsed = clock((now - self.started).as_secs());
                    let peak = self.samples.back().map(|_| rate(self.peak));
                    ui.horizontal_wrapped(|ui| {
                        ui.weak(format!("Elapsed {elapsed}"));
                        ui.weak(format!("Peak {}", peak.as_deref().unwrap_or("—")));
                    });
                    ui.small("Speed · last 60 seconds");
                    self.graph(ui);
                });
            });
    }

    fn graph(&self, ui: &mut Ui) {
        let size = egui::vec2(ui.available_width(), 60.0);
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
        let plot = rect.shrink(4.0);
        let color = ACCENT;
        let scale = self.samples.iter().map(|s| s.speed).fold(1.0, f64::max);
        let point = |s: &Sample| {
            let age = (self.last - s.at).as_secs_f32() / HISTORY.as_secs_f32();
            egui::pos2(
                plot.right() - age * plot.width(),
                plot.bottom() - (s.speed / scale) as f32 * plot.height(),
            )
        };

        let Some(latest) = self.samples.back() else {
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Measuring speed…",
                egui::TextStyle::Small.resolve(ui.style()),
                ui.visuals().weak_text_color(),
            );
            return;
        };
        let points = self.samples.iter().map(point).collect();
        painter.add(egui::Shape::line(points, egui::Stroke::new(2.0_f32, color)));
        painter.circle_filled(point(latest), 3.0, color);

        if let Some(pos) = response.hover_pos()
            && let Some(first) = self.samples.front()
            && pos.x >= point(first).x - 5.0
            && let Some(sample) = self.samples.iter().min_by(|a, b| {
                let distance = |s: &Sample| (point(s).x - pos.x).abs();
                distance(a).total_cmp(&distance(b))
            })
        {
            let p = point(sample);
            painter.vline(p.x, plot.y_range(), (1.0, color));
            painter.circle_filled(p, 3.0, color);
            let ago = (self.last - sample.at).as_secs_f32().round() as u64;
            response.on_hover_text(format!("{} · {ago}s ago", rate(sample.speed)));
        }
    }
}

fn rate(speed: f64) -> String {
    format!("{}/s", bytes(speed.round() as u64))
}

fn clock(seconds: u64) -> String {
    let minutes = seconds / 60;
    let seconds = seconds % 60;
    if minutes < 60 {
        format!("{minutes}:{seconds:02}")
    } else {
        format!("{}:{:02}:{seconds:02}", minutes / 60, minutes % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_counts_bytes_since_first_observation_and_uses_actual_time() {
        let start = Instant::now();
        let mut stats = TransferStats::new(start, 100);
        stats.sample(start + Duration::from_millis(500), 200);
        assert_eq!(stats.eta(500), None);
        stats.sample(start + Duration::from_secs(2), 500);
        assert_eq!(stats.peak, 200.0);
        assert_eq!(stats.eta(501), Some(3));
    }

    #[test]
    fn stall_hides_eta_until_progress_resumes() {
        let start = Instant::now();
        let mut stats = TransferStats::new(start, 0);
        assert_eq!(stats.eta(0), Some(0));
        stats.sample(start + INTERVAL, 300);
        stats.sample(start + INTERVAL * 2, 300);
        assert_eq!(stats.samples.back().unwrap().speed, 0.0);
        assert_eq!(stats.eta(400), None);
        stats.sample(start + INTERVAL * 3, 600);
        assert_eq!(stats.eta(400), Some(2));
    }

    #[test]
    fn eta_and_graph_use_recent_samples_but_peak_spans_the_session() {
        let start = Instant::now();
        let mut stats = TransferStats::new(start, 0);
        stats.sample(start + INTERVAL, 1000);
        for i in 2..=62 {
            stats.sample(start + INTERVAL * i, 1000 + u64::from(i - 1) * 10);
            if i == 6 {
                assert_eq!(stats.eta(100), Some(10));
            }
        }
        assert_eq!(stats.samples.len(), 61);
        assert_eq!(stats.peak, 1000.0);
        assert_eq!(clock(3661), "1:01:01");
    }
}
