//! `POLYTUNNEL_FRAMES=<file>`: writes one line per frame (the milliseconds since the previous
//! frame began, the milliseconds this frame's own work took, the window width, and the
//! milliseconds eframe says the previous frame took in all, painting included), to check
//! how smoothly the window redraws, for example while it is being resized.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

pub struct FrameLog {
    out: BufWriter<File>,
    began: Option<Instant>,
    previous: Option<Instant>,
    previous_cpu: Option<f32>,
}

impl FrameLog {
    pub fn from_env() -> Option<Self> {
        let path = std::env::var_os("POLYTUNNEL_FRAMES")?;
        let file = File::create(path).ok()?;
        Some(FrameLog {
            out: BufWriter::new(file),
            began: None,
            previous: None,
            previous_cpu: None,
        })
    }

    /// `previous_cpu`: eframe's measure of the previous frame (its painting included).
    pub fn begin(&mut self, previous_cpu: Option<f32>) {
        self.began = Some(Instant::now());
        self.previous_cpu = previous_cpu;
    }

    pub fn end(&mut self, width: f32) {
        let Some(began) = self.began.take() else {
            return;
        };
        let work = began.elapsed().as_secs_f64() * 1000.0;
        let since = self
            .previous
            .map_or(0.0, |p| (began - p).as_secs_f64() * 1000.0);
        self.previous = Some(began);
        let cpu = self.previous_cpu.map_or(0.0, |s| f64::from(s) * 1000.0);
        let _ = writeln!(self.out, "{since:.2} {work:.2} {width:.0} {cpu:.2}");
        let _ = self.out.flush();
    }
}

/// Debug builds: `POLYTUNNEL_SHOT=<file.bmp>` saves the window as drawn once it has settled
/// (popups shown, animations done), then exits. It works with the screen locked, for checking
/// screens with the `POLYTUNNEL_SCREEN`, `POLYTUNNEL_STATE` and similar switches.
pub struct Shot {
    path: std::path::PathBuf,
    sent: bool,
}

impl Shot {
    pub fn from_env() -> Option<Self> {
        if !cfg!(debug_assertions) {
            return None;
        }
        Some(Shot {
            path: std::env::var_os("POLYTUNNEL_SHOT")?.into(),
            sent: false,
        })
    }

    /// Called every frame.
    pub fn update(&mut self, ctx: &eframe::egui::Context) {
        if self.sent {
            return;
        }
        if ctx.input(|i| i.time) < 0.8 || ctx.cumulative_frame_nr() < 4 {
            ctx.request_repaint();
            return;
        }
        self.sent = true;
        let path = self.path.clone();
        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Screenshot(
            eframe::egui::ScreenshotCallback::new(move |image| {
                std::process::exit(i32::from(write_bmp(&path, &image).is_err()));
            }),
        ));
    }
}

/// A 32-bit, top-down BMP: no encoder needed.
fn write_bmp(path: &std::path::Path, image: &eframe::egui::ColorImage) -> std::io::Result<()> {
    let [w, h] = image.resolution();
    let (w, h) = (w as u32, h as u32);
    let data = w * h * 4;
    let mut out = Vec::with_capacity(54 + data as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&(54 + data).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(-(h as i32)).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&data.to_le_bytes());
    out.extend_from_slice(&[0; 16]);
    for pixel in image.pixels() {
        let [r, g, b, a] = pixel.to_srgba_unmultiplied();
        out.extend_from_slice(&[b, g, r, a]);
    }
    std::fs::write(path, out)
}
