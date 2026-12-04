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
