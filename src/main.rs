#![windows_subsystem = "windows"]
use chrono::Local;
use eframe::egui::{self, *};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::Duration,
};
mod firewall;
mod native;
mod tracing;
mod ui;
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Entry {
    time: i64,
    kind: String,
    app: String,
    pid: u32,
    op: String,
    target: String,
    result: String,
    detail: String,
    #[serde(skip)]
    alert: bool,
}
impl Entry {
    fn new(kind: &str, app: &str, pid: u32, op: &str, target: String, result: &str) -> Self {
        Self {
            time: Local::now().timestamp_millis(),
            kind: kind.into(),
            app: app.into(),
            pid,
            op: op.into(),
            target,
            result: result.into(),
            detail: String::new(),
            alert: false,
        }
    }
    fn stamp(&self, full: bool) -> String {
        chrono::DateTime::from_timestamp_millis(self.time)
            .unwrap_or_default()
            .with_timezone(&Local)
            .format(if full {
                "%Y-%m-%d %H:%M:%S%.3f %:z"
            } else {
                "%H:%M:%S%.3f"
            })
            .to_string()
    }
}
type Processes = HashMap<u32, (String, u32)>;
enum Msg {
    Warning(String),
    Event(Entry),
    Status(usize, String),
    Snapshot(Processes),
}
fn main() -> eframe::Result {
    let image = image::load_from_memory(include_bytes!("../assets/Trace.png"))
        .expect("embedded icon")
        .into_rgba8();
    let icon = IconData {
        width: image.width(),
        height: image.height(),
        rgba: image.into_raw(),
    };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_icon(icon)
            .with_inner_size([1380., 880.])
            .with_min_inner_size([1020., 660.]),
        ..Default::default()
    };
    eframe::run_native(
        "Trace  •  Windows activity monitor",
        options,
        Box::new(|cc| Ok(Box::new(ui::Desk::new(cc)))),
    )
}
