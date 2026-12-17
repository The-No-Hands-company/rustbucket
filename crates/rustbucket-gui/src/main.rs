#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "windows")]
mod win_drop;

use eframe::egui;
use rustbucket_core::{
    ArchiveDiff, ArchiveEntry, ArchiveInfo, BenchmarkRow, CreateOptions, EntryKind, ExtractOptions,
    FileHashes, ProgressEvent, RustBucket, TestReport, compute_file_hashes, join_files,
    run_benchmark, secure_wipe, split_file,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};

fn build_app_icon() -> egui::IconData {
    let w = 32usize;
    let h = 32usize;
    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;
            let dx = x as i32 - 16;
            let dy = y as i32 - 16;
            let in_box = dx.abs() <= 12 && dy.abs() <= 12;
            let on_rim = in_box && (dx.abs() >= 10 || dy.abs() >= 10);
            let on_stripe = in_box && (-7..=-4).contains(&dy);
            let (r, g, b, a) = if on_rim {
                (70, 82, 96, 255)
            } else if on_stripe {
                (235, 130, 52, 255)
            } else if in_box {
                (196, 92, 36, 255)
            } else {
                (0, 0, 0, 0)
            };
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }
    egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    }
}

fn main() -> eframe::Result<()> {
    let initial_file = std::env::args_os().nth(1).map(PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 720.0])
            .with_min_inner_size([760.0, 500.0])
            .with_icon(Arc::new(build_app_icon()))
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "RustBucket Archive Manager",
        options,
        Box::new(move |_cc| Ok(Box::new(RustBucketApp::new(initial_file)))),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilterPreset {
    All,
    LargeOnly,
    ImagesOnly,
    CodeTextOnly,
}

#[derive(Serialize, Deserialize)]
struct GuiConfig {
    dark_mode: bool,
    compression_level: u32,
    tree_mode: bool,
    show_tree_panel: bool,
    recent_archives: Vec<PathBuf>,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            dark_mode: true,
            compression_level: 6,
            tree_mode: true,
            show_tree_panel: true,
            recent_archives: Vec::new(),
        }
    }
}

fn config_file_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("RustBucket").join("config.json"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|p| p.join("Library").join("Application Support").join("RustBucket").join("config.json"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|p| p.join("rustbucket").join("config.json"))
    }
}

fn load_gui_config() -> GuiConfig {
    config_file_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Type,
    Size,
    Packed,
    Path,
}

enum WorkerResult {
    Opened {
        path: PathBuf,
        info: ArchiveInfo,
        entries: Vec<ArchiveEntry>,
    },
    Extracted {
        count: usize,
        dest: PathBuf,
    },
    Created {
        archive: PathBuf,
        count: usize,
    },
    Converted {
        dest: PathBuf,
        count: usize,
    },
    Hashed {
        path: PathBuf,
        hashes: FileHashes,
    },
    Diffed {
        first: PathBuf,
        second: PathBuf,
        diff: ArchiveDiff,
    },
    SplitDone {
        parts: usize,
        dest_dir: PathBuf,
    },
    Joined {
        dest: PathBuf,
        bytes: u64,
    },
    BatchExtracted {
        archives: usize,
        entries: usize,
        dest_dir: PathBuf,
    },
    Benchmarked(Vec<BenchmarkRow>),
    Previewed {
        path: String,
        bytes: Vec<u8>,
    },
    Tested(TestReport),
    Wiped(PathBuf),
    StatusInfo(String),
    Error(String),
}

#[derive(Clone)]
struct ArchiveTab {
    path: PathBuf,
    info: ArchiveInfo,
    entries: Vec<ArchiveEntry>,
    selected: HashSet<String>,
    current_dir: String,
    filter: String,
}

struct RustBucketApp {
    bucket: RustBucket,
    current_archive: Option<PathBuf>,
    info: Option<ArchiveInfo>,
    entries: Vec<ArchiveEntry>,
    selected: HashSet<String>,
    filter: String,
    password: String,
    compression_level: u32,
    sort_col: SortColumn,
    sort_asc: bool,
    tree_mode: bool,
    current_dir: String,
    last_hashes: Option<(PathBuf, FileHashes)>,
    show_hashes: bool,
    last_diff: Option<(PathBuf, PathBuf, ArchiveDiff)>,
    show_diff: bool,
    bench_rows: Vec<BenchmarkRow>,
    show_bench: bool,
    preview_data: Option<(String, String)>,
    preview_raw: Option<(String, Vec<u8>)>,
    preview_hex: bool,
    preview_texture: Option<(String, egui::TextureHandle)>,
    show_preview: bool,
    show_tree_panel: bool,
    tabs: Vec<ArchiveTab>,
    active_tab: usize,
    pending_drop_create: Option<Vec<PathBuf>>,
    show_split_dialog: bool,
    split_mb_input: u64,
    show_par2_create_dialog: bool,
    par2_slice_size: u64,
    par2_recovery_count: usize,
    pending_wipe_path: Option<PathBuf>,
    nav_stack: Vec<PathBuf>,
    recent_archives: Vec<PathBuf>,
    initial_open: Option<PathBuf>,
    filter_preset: FilterPreset,
    dark_mode: bool,
    theme_applied: bool,
    format_filter: String,
    progress: Option<ProgressEvent>,
    progress_rx: Option<Receiver<ProgressEvent>>,
    status: String,
    is_busy: bool,
    cancel_flag: Arc<AtomicBool>,
    show_formats: bool,
    rx: Option<Receiver<WorkerResult>>,
}

impl RustBucketApp {
    fn new(initial_open: Option<PathBuf>) -> Self {
        let bucket = RustBucket::new();
        let cfg = load_gui_config();
        let ext_count: usize = bucket
            .registry()
            .all()
            .iter()
            .map(|f| f.extensions.len())
            .sum();
        Self {
            bucket,
            current_archive: None,
            info: None,
            entries: Vec::new(),
            selected: HashSet::new(),
            filter: String::new(),
            password: String::new(),
            compression_level: cfg.compression_level,
            sort_col: SortColumn::Path,
            sort_asc: true,
            tree_mode: cfg.tree_mode,
            current_dir: String::new(),
            last_hashes: None,
            show_hashes: false,
            last_diff: None,
            show_diff: false,
            bench_rows: Vec::new(),
            show_bench: false,
            preview_data: None,
            preview_raw: None,
            preview_hex: false,
            preview_texture: None,
            show_preview: false,
            show_tree_panel: cfg.show_tree_panel,
            tabs: Vec::new(),
            active_tab: 0,
            pending_drop_create: None,
            show_split_dialog: false,
            split_mb_input: 10,
            show_par2_create_dialog: false,
            par2_slice_size: 4096,
            par2_recovery_count: 4,
            pending_wipe_path: None,
            nav_stack: Vec::new(),
            recent_archives: cfg.recent_archives,
            initial_open,
            filter_preset: FilterPreset::All,
            dark_mode: cfg.dark_mode,
            theme_applied: false,
            format_filter: String::new(),
            progress: None,
            progress_rx: None,
            status: format!("Ready — {ext_count} extensions supported. Drop an archive here to open."),
            is_busy: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            show_formats: false,
            rx: None,
        }
    }

    fn save_config(&self) {
        if let Some(p) = config_file_path() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let cfg = GuiConfig {
                dark_mode: self.dark_mode,
                compression_level: self.compression_level,
                tree_mode: self.tree_mode,
                show_tree_panel: self.show_tree_panel,
                recent_archives: self.recent_archives.clone(),
            };
            if let Ok(json) = serde_json::to_string_pretty(&cfg) {
                let _ = std::fs::write(p, json);
            }
        }
    }

    fn opt_password(&self) -> Option<String> {
        if self.password.is_empty() {
            None
        } else {
            Some(self.password.clone())
        }
    }

    fn spawn_task<F>(&mut self, ctx: &egui::Context, status_msg: &str, task: F)
    where
        F: FnOnce() -> WorkerResult + Send + 'static,
    {
        let (tx, rx) = channel();
        let ctx_clone = ctx.clone();
        self.cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel_flag.clone();
        self.rx = Some(rx);
        self.is_busy = true;
        self.status = status_msg.to_string();

        std::thread::spawn(move || {
            let result = task();
            if !cancel.load(Ordering::Relaxed) {
                let _ = tx.send(result);
            }
            ctx_clone.request_repaint();
        });
    }

    fn open_archive(&mut self, ctx: &egui::Context, path: PathBuf) {
        let pw = self.opt_password();
        self.spawn_task(
            ctx,
            &format!("Opening {}...", path.display()),
            move || {
                let bucket = RustBucket::new();
                match (
                    bucket.info_with_password(&path, pw.as_deref()),
                    bucket.list_with_password(&path, pw.as_deref()),
                ) {
                    (Ok(info), Ok(entries)) => WorkerResult::Opened {
                        path,
                        info,
                        entries,
                    },
                    (Err(e), _) | (_, Err(e)) => WorkerResult::Error(e.to_string()),
                }
            },
        );
    }

    fn create_from_inputs(&mut self, ctx: &egui::Context, inputs: Vec<PathBuf>, dest: PathBuf) {
        let pw = self.opt_password();
        let level = self.compression_level;
        self.spawn_task(
            ctx,
            &format!("Creating {}...", dest.display()),
            move || {
                let bucket = RustBucket::new();
                let refs: Vec<&std::path::Path> = inputs.iter().map(|p| p.as_path()).collect();
                let opts = CreateOptions {
                    level,
                    password: pw,
                    ..Default::default()
                };
                match bucket.create(&dest, &refs, &opts) {
                    Ok(count) => WorkerResult::Created {
                        archive: dest,
                        count,
                    },
                    Err(e) => WorkerResult::Error(e.to_string()),
                }
            },
        );
    }

    fn sort_entries(&mut self) {
        let asc = self.sort_asc;
        let col = self.sort_col;
        self.entries.sort_by(|a, b| {
            let ord = match col {
                SortColumn::Type => (a.kind as u8).cmp(&(b.kind as u8)),
                SortColumn::Size => a.size.cmp(&b.size),
                SortColumn::Packed => a.compressed_size.unwrap_or(0).cmp(&b.compressed_size.unwrap_or(0)),
                SortColumn::Path => a.path.to_ascii_lowercase().cmp(&b.path.to_ascii_lowercase()),
            };
            if asc { ord } else { ord.reverse() }
        });
    }

    fn poll_worker(&mut self) {
        if let Some(prx) = &self.progress_rx {
            while let Ok(ev) = prx.try_recv() {
                self.status = match ev.total {
                    Some(t) => format!("Working: {}/{} — {}", ev.completed, t, ev.current_item),
                    None => format!("Working: {} — {}", ev.completed, ev.current_item),
                };
                self.progress = Some(ev);
            }
        }
        let Some(rx) = &self.rx else { return };
        if let Ok(result) = rx.try_recv() {
            self.is_busy = false;
            self.rx = None;
            self.progress_rx = None;
            self.progress = None;
            match result {
                WorkerResult::Opened {
                    path,
                    info,
                    entries,
                } => {
                    self.status = format!(
                        "Opened {} ({}, {} entries)",
                        path.display(),
                        info.format_name,
                        info.entry_count
                    );
                    if !path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("rustbucket_nested_"))
                    {
                        self.recent_archives.retain(|p| p != &path);
                        self.recent_archives.insert(0, path.clone());
                        self.recent_archives.truncate(8);
                        self.save_config();
                    }
                    self.current_archive = Some(path.clone());
                    self.info = Some(info.clone());
                    self.entries = entries.clone();
                    self.selected.clear();
                    self.current_dir.clear();
                    self.sort_entries();
                    if let Some(idx) = self.tabs.iter().position(|t| t.path == path) {
                        self.tabs[idx].info = info;
                        self.tabs[idx].entries = self.entries.clone();
                        self.tabs[idx].selected.clear();
                        self.tabs[idx].current_dir.clear();
                        self.active_tab = idx;
                    } else {
                        self.tabs.push(ArchiveTab {
                            path,
                            info,
                            entries: self.entries.clone(),
                            selected: HashSet::new(),
                            current_dir: String::new(),
                            filter: String::new(),
                        });
                        self.active_tab = self.tabs.len() - 1;
                    }
                }
                WorkerResult::Extracted { count, dest } => {
                    self.status = format!("Extracted {count} entries to {}", dest.display());
                }
                WorkerResult::Created { archive, count } => {
                    self.status = format!("Created {} ({count} entries)", archive.display());
                }
                WorkerResult::Converted { dest, count } => {
                    self.status = format!("Converted to {} ({count} entries)", dest.display());
                }
                WorkerResult::Hashed { path, hashes } => {
                    self.status = format!(
                        "CRC32: {:08X} | SHA256: {}",
                        hashes.crc32, hashes.sha256
                    );
                    self.last_hashes = Some((path, hashes));
                    self.show_hashes = true;
                }
                WorkerResult::Diffed {
                    first,
                    second,
                    diff,
                } => {
                    self.status = format!(
                        "Diff: {} identical, {} only in 1st, {} only in 2nd, {} modified",
                        diff.identical_count,
                        diff.only_in_first.len(),
                        diff.only_in_second.len(),
                        diff.modified.len()
                    );
                    self.last_diff = Some((first, second, diff));
                    self.show_diff = true;
                }
                WorkerResult::SplitDone { parts, dest_dir } => {
                    self.status = format!("Split into {parts} part(s) in {}", dest_dir.display());
                }
                WorkerResult::Joined { dest, bytes } => {
                    self.status = format!(
                        "Joined {} into {}",
                        format_bytes(bytes),
                        dest.display()
                    );
                }
                WorkerResult::BatchExtracted {
                    archives,
                    entries,
                    dest_dir,
                } => {
                    self.status = format!(
                        "Batch extracted {archives} archive(s) ({entries} entries) into {}",
                        dest_dir.display()
                    );
                }
                WorkerResult::Benchmarked(rows) => {
                    self.status = format!("Benchmark complete ({} codecs)", rows.len());
                    self.bench_rows = rows;
                    self.show_bench = true;
                }
                WorkerResult::Previewed { path, bytes } => {
                    let text = match String::from_utf8(bytes.clone()) {
                        Ok(s) => s,
                        Err(_) => {
                            let preview_hex: Vec<String> =
                                bytes.iter().take(512).map(|b| format!("{b:02X}")).collect();
                            format!(
                                "[Binary file: {} bytes — first {} bytes hex]\n\n{}",
                                bytes.len(),
                                preview_hex.len(),
                                preview_hex.join(" ")
                            )
                        }
                    };
                    self.status = format!("Previewing {path}");
                    self.preview_raw = Some((path.clone(), bytes));
                    self.preview_texture = None;
                    self.preview_data = Some((path, text));
                    self.show_preview = true;
                }
                WorkerResult::Tested(report) => {
                    if report.ok {
                        self.status = format!(
                            "Integrity check PASSED: {} ({} entries verified)",
                            report.format_id, report.entries_checked
                        );
                    } else {
                        self.status = format!(
                            "Integrity check FAILED: {} errors ({})",
                            report.errors.len(),
                            report.errors.first().map(String::as_str).unwrap_or("")
                        );
                    }
                }
                WorkerResult::Wiped(p) => {
                    self.status = format!("Securely wiped {}", p.display());
                }
                WorkerResult::StatusInfo(msg) => {
                    self.status = msg;
                }
                WorkerResult::Error(msg) => {
                    self.status = format!("Error: {msg}");
                }
            }
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}

impl RustBucketApp {
    fn apply_theme(&self, ctx: &egui::Context) {
        let mut visuals = if self.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.selection.bg_fill = egui::Color32::from_rgb(212, 102, 34);
        visuals.selection.stroke =
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(245, 148, 72));
        visuals.widgets.active.bg_fill = egui::Color32::from_rgb(196, 92, 36);
        visuals.widgets.hovered.bg_stroke =
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(235, 130, 52));
        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(8.0, 4.0);
        style.visuals = visuals;
        ctx.set_style(style);
    }
}

impl eframe::App for RustBucketApp {

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.theme_applied {
            self.apply_theme(ctx);
            self.theme_applied = true;
        }
        if let Some(init_path) = self.initial_open.take() {
            self.open_archive(ctx, init_path);
        }
        self.poll_worker();

        // Keyboard shortcuts
        if !self.is_busy {
            let open_sc = ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::O));
            let select_all_sc = ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::A));
            let clear_sc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
            let refresh_sc = ctx.input(|i| i.key_pressed(egui::Key::F5));
            let back_sc = ctx.input(|i| {
                i.key_pressed(egui::Key::Backspace) && !ctx.wants_keyboard_input()
            });

            if open_sc && let Some(path) = rfd::FileDialog::new().pick_file() {
                self.nav_stack.clear();
                self.open_archive(ctx, path);
            } else if select_all_sc && !self.entries.is_empty() && !ctx.wants_keyboard_input() {
                for e in &self.entries {
                    self.selected.insert(e.path.clone());
                }
            } else if clear_sc && !self.selected.is_empty() {
                self.selected.clear();
            } else if refresh_sc && let Some(cur) = self.current_archive.clone() {
                self.open_archive(ctx, cur);
            } else if back_sc && self.tree_mode && !self.current_dir.is_empty() {
                self.current_dir = self
                    .current_dir
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default();
            }
        }

        // Handle dropped files (open archive or offer Drop-to-Archive)
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() && !self.is_busy {
            if dropped.len() == 1
                && !dropped[0].is_dir()
                && self.bucket.registry().detect(&dropped[0]).is_some()
            {
                self.open_archive(ctx, dropped.into_iter().next().unwrap());
            } else {
                self.pending_drop_create = Some(dropped);
            }
        }

        // Top toolbar
        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.heading("RustBucket");
                ui.separator();

                if ui
                    .add_enabled(!self.is_busy, egui::Button::new("Open"))
                    .on_hover_text("Open an archive (Ctrl+O)")
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new().pick_file()
                {
                    self.nav_stack.clear();
                    self.open_archive(ctx, path);
                }

                if !self.recent_archives.is_empty() {
                    ui.menu_button("Recent", |ui| {
                        let recents = self.recent_archives.clone();
                        for p in recents {
                            let label = p
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("archive")
                                .to_string();
                            if ui
                                .button(label)
                                .on_hover_text(p.display().to_string())
                                .clicked()
                            {
                                ui.close_menu();
                                self.nav_stack.clear();
                                self.open_archive(ctx, p);
                            }
                        }
                    });
                }

                if !self.nav_stack.is_empty()
                    && ui
                        .add_enabled(!self.is_busy, egui::Button::new("Back"))
                        .clicked()
                    && let Some(parent) = self.nav_stack.pop()
                {
                    self.open_archive(ctx, parent);
                }

                let has_archive = self.current_archive.is_some();
                if ui
                    .add_enabled(
                        !self.is_busy && has_archive,
                        egui::Button::new("Extract All"),
                    )
                    .clicked()
                    && let (Some(archive), Some(dest)) = (
                        self.current_archive.clone(),
                        rfd::FileDialog::new().pick_folder(),
                    )
                {
                    let pw = self.opt_password();
                    let (ptx, prx) = channel();
                    self.progress_rx = Some(prx);
                    self.spawn_task(
                        ctx,
                        &format!("Extracting to {}...", dest.display()),
                        move || {
                            let bucket = RustBucket::new();
                            let opts = ExtractOptions {
                                password: pw,
                                progress_tx: Some(ptx),
                                ..Default::default()
                            };
                            match bucket.extract(&archive, &dest, &opts) {
                                Ok(count) => WorkerResult::Extracted { count, dest },
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        },
                    );
                }

                let has_selection = !self.selected.is_empty();
                if ui
                    .add_enabled(
                        !self.is_busy && has_archive && has_selection,
                        egui::Button::new(format!("Extract Selected ({})", self.selected.len())),
                    )
                    .clicked()
                    && let (Some(archive), Some(dest)) = (
                        self.current_archive.clone(),
                        rfd::FileDialog::new().pick_folder(),
                    )
                {
                    let pw = self.opt_password();
                    let only: Vec<String> = self.selected.iter().cloned().collect();
                    let (ptx, prx) = channel();
                    self.progress_rx = Some(prx);
                    self.spawn_task(
                        ctx,
                        &format!("Extracting {} selected entries...", only.len()),
                        move || {
                            let bucket = RustBucket::new();
                            let opts = ExtractOptions {
                                password: pw,
                                only_entries: Some(only),
                                progress_tx: Some(ptx),
                                ..Default::default()
                            };
                            match bucket.extract(&archive, &dest, &opts) {
                                Ok(count) => WorkerResult::Extracted { count, dest },
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        },
                    );
                }

                let drag_resp = ui
                    .add_enabled(
                        !self.is_busy && has_archive,
                        egui::Button::new("Drag Out").sense(egui::Sense::click_and_drag()),
                    )
                    .on_hover_text(
                        "Drag directly into Windows Explorer (native COM DoDragDrop), or click to extract to temp folder",
                    );

                #[cfg(target_os = "windows")]
                if drag_resp.drag_started()
                    && let Some(archive) = self.current_archive.clone()
                {
                    let stem = archive
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("archive");
                    let dest = std::env::temp_dir().join(format!("rustbucket_dragout_{stem}"));
                    let _ = std::fs::remove_dir_all(&dest);
                    let _ = std::fs::create_dir_all(&dest);
                    let pw = self.opt_password();
                    let only = if self.selected.is_empty() {
                        None
                    } else {
                        Some(self.selected.iter().cloned().collect())
                    };
                    let opts = ExtractOptions {
                        password: pw,
                        only_entries: only,
                        overwrite: true,
                        ..Default::default()
                    };
                    if self.bucket.extract(&archive, &dest, &opts).is_ok() {
                        let mut files = Vec::new();
                        if let Ok(rd) = std::fs::read_dir(&dest) {
                            for e in rd.flatten() {
                                files.push(e.path());
                            }
                        }
                        if let Err(err) = win_drop::start_file_drag(&files) {
                            self.status = err;
                        } else {
                            self.status = format!("Dragged {} item(s) via OLE DoDragDrop", files.len());
                        }
                    }
                }

                if drag_resp.clicked()
                    && let Some(archive) = self.current_archive.clone()
                {
                    let stem = archive
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("archive");
                    let dest = std::env::temp_dir().join(format!("rustbucket_dragout_{stem}"));
                    let _ = std::fs::create_dir_all(&dest);
                    let pw = self.opt_password();
                    let only = if self.selected.is_empty() {
                        None
                    } else {
                        Some(self.selected.iter().cloned().collect())
                    };
                    let (ptx, prx) = channel();
                    self.progress_rx = Some(prx);
                    self.spawn_task(ctx, "Extracting to temp folder for drag-out...", move || {
                        let bucket = RustBucket::new();
                        let opts = ExtractOptions {
                            password: pw,
                            only_entries: only,
                            overwrite: true,
                            progress_tx: Some(ptx),
                            ..Default::default()
                        };
                        match bucket.extract(&archive, &dest, &opts) {
                            Ok(count) => {
                                #[cfg(target_os = "windows")]
                                let _ = std::process::Command::new("explorer.exe").arg(&dest).spawn();
                                #[cfg(target_os = "macos")]
                                let _ = std::process::Command::new("open").arg(&dest).spawn();
                                #[cfg(target_os = "linux")]
                                let _ = std::process::Command::new("xdg-open").arg(&dest).spawn();
                                WorkerResult::Extracted { count, dest }
                            }
                            Err(e) => WorkerResult::Error(e.to_string()),
                        }
                    });
                }

                if ui
                    .add_enabled(!self.is_busy, egui::Button::new("Archive Files"))
                    .clicked()
                    && let Some(inputs) = rfd::FileDialog::new().pick_files()
                    && !inputs.is_empty()
                    && let Some(dest) = rfd::FileDialog::new()
                        .set_file_name("archive.tar.zst")
                        .save_file()
                {
                    self.create_from_inputs(ctx, inputs, dest);
                }

                if ui
                    .add_enabled(!self.is_busy, egui::Button::new("Archive Folder"))
                    .clicked()
                    && let Some(folder) = rfd::FileDialog::new().pick_folder()
                    && let Some(dest) = rfd::FileDialog::new()
                        .set_file_name("archive.tar.zst")
                        .save_file()
                {
                    self.create_from_inputs(ctx, vec![folder], dest);
                }

                if ui
                    .add_enabled(!self.is_busy && has_archive, egui::Button::new("Test"))
                    .on_hover_text("Verify archive integrity")
                    .clicked()
                    && let Some(archive) = self.current_archive.clone()
                {
                    let pw = self.opt_password();
                    self.spawn_task(ctx, "Testing archive integrity...", move || {
                        let bucket = RustBucket::new();
                        match bucket.test_with_password(&archive, pw.as_deref()) {
                            Ok(rep) => WorkerResult::Tested(rep),
                            Err(e) => WorkerResult::Error(e.to_string()),
                        }
                    });
                }

                let is_writable = self
                    .current_archive
                    .as_deref()
                    .and_then(|p| self.bucket.registry().detect(p))
                    .is_some_and(|d| {
                        d.capabilities.write && d.capabilities.read && d.capabilities.multi_file
                    });
                if ui
                    .add_enabled(!self.is_busy && is_writable, egui::Button::new("Add Files"))
                    .on_hover_text("Add files to this writable archive")
                    .clicked()
                    && let (Some(archive), Some(inputs)) = (
                        self.current_archive.clone(),
                        rfd::FileDialog::new().pick_files(),
                    )
                    && !inputs.is_empty()
                {
                    let opts = CreateOptions {
                        level: self.compression_level,
                        password: self.opt_password(),
                        ..Default::default()
                    };
                    self.spawn_task(ctx, "Adding files to archive...", move || {
                        let bucket = RustBucket::new();
                        let refs: Vec<&std::path::Path> =
                            inputs.iter().map(|p| p.as_path()).collect();
                        match bucket.add_to_archive(&archive, &refs, &opts) {
                            Ok(_) => match (
                                bucket.info_with_password(&archive, opts.password.as_deref()),
                                bucket.list_with_password(&archive, opts.password.as_deref()),
                            ) {
                                (Ok(info), Ok(entries)) => WorkerResult::Opened {
                                    path: archive,
                                    info,
                                    entries,
                                },
                                (Err(e), _) | (_, Err(e)) => WorkerResult::Error(e.to_string()),
                            },
                            Err(e) => WorkerResult::Error(e.to_string()),
                        }
                    });
                }
                if ui
                    .add_enabled(
                        !self.is_busy && is_writable && has_selection,
                        egui::Button::new("Delete"),
                    )
                    .on_hover_text("Delete selected entries from this writable archive")
                    .clicked()
                    && let Some(archive) = self.current_archive.clone()
                {
                    let dels: Vec<String> = self.selected.iter().cloned().collect();
                    let opts = CreateOptions {
                        level: self.compression_level,
                        password: self.opt_password(),
                        ..Default::default()
                    };
                    self.spawn_task(ctx, "Deleting selected entries...", move || {
                        let bucket = RustBucket::new();
                        match bucket.delete_from_archive(&archive, &dels, &opts) {
                            Ok(_) => match (
                                bucket.info_with_password(&archive, opts.password.as_deref()),
                                bucket.list_with_password(&archive, opts.password.as_deref()),
                            ) {
                                (Ok(info), Ok(entries)) => WorkerResult::Opened {
                                    path: archive,
                                    info,
                                    entries,
                                },
                                (Err(e), _) | (_, Err(e)) => WorkerResult::Error(e.to_string()),
                            },
                            Err(e) => WorkerResult::Error(e.to_string()),
                        }
                    });
                }

                if ui
                    .add_enabled(!self.is_busy && has_archive, egui::Button::new("Convert"))
                    .clicked()
                    && let (Some(src), Some(dest)) = (
                        self.current_archive.clone(),
                        rfd::FileDialog::new()
                            .set_file_name("converted.tar.zst")
                            .save_file(),
                    )
                {
                    let pw = self.opt_password();
                    let level = self.compression_level;
                    self.spawn_task(
                        ctx,
                        &format!("Converting to {}...", dest.display()),
                        move || {
                            let bucket = RustBucket::new();
                            let extract_opts = ExtractOptions {
                                password: pw.clone(),
                                ..Default::default()
                            };
                            let create_opts = CreateOptions {
                                level,
                                password: pw,
                                ..Default::default()
                            };
                            match bucket.convert(&src, &dest, &extract_opts, &create_opts) {
                                Ok(count) => WorkerResult::Converted { dest, count },
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        },
                    );
                }

                if ui
                    .add_enabled(!self.is_busy && has_archive, egui::Button::new("Test"))
                    .clicked()
                    && let Some(archive) = self.current_archive.clone()
                {
                    let pw = self.opt_password();
                    self.spawn_task(ctx, "Testing archive integrity...", move || {
                        let bucket = RustBucket::new();
                        match bucket.test_with_password(&archive, pw.as_deref()) {
                            Ok(report) => WorkerResult::Tested(report),
                            Err(e) => WorkerResult::Error(e.to_string()),
                        }
                    });
                }

                ui.separator();
                ui.label("Level:");
                ui.add(egui::Slider::new(&mut self.compression_level, 0..=9).show_value(true));

                ui.label("Password:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(true)
                        .desired_width(100.0)
                        .hint_text("optional"),
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Formats").clicked() {
                        self.show_formats = !self.show_formats;
                    }
                    ui.add_enabled_ui(!self.is_busy, |ui| {
                        ui.menu_button("Tools", |ui| {
                            if ui.button("File Checksums...").clicked() {
                                ui.close_menu();
                                let target = self
                                    .current_archive
                                    .clone()
                                    .or_else(|| rfd::FileDialog::new().pick_file());
                                if let Some(path) = target {
                                    self.spawn_task(
                                        ctx,
                                        &format!("Hashing {}...", path.display()),
                                        move || match compute_file_hashes(&path) {
                                            Ok(hashes) => WorkerResult::Hashed { path, hashes },
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        },
                                    );
                                }
                            }

                            if ui
                                .add_enabled(has_archive, egui::Button::new("Compare with Archive..."))
                                .clicked()
                            {
                                ui.close_menu();
                                if let (Some(first), Some(second)) = (
                                    self.current_archive.clone(),
                                    rfd::FileDialog::new().pick_file(),
                                ) {
                                    self.spawn_task(ctx, "Comparing archives...", move || {
                                        let bucket = RustBucket::new();
                                        match bucket.diff(&first, &second) {
                                            Ok(diff) => WorkerResult::Diffed {
                                                first,
                                                second,
                                                diff,
                                            },
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        }
                                    });
                                }
                            }

                            if ui.button("Split File...").clicked() {
                                ui.close_menu();
                                self.show_split_dialog = true;
                            }

                            if ui.button("Create PAR2 Parity...").clicked() {
                                ui.close_menu();
                                self.show_par2_create_dialog = true;
                            }

                            if ui.button("PAR2 Verify & Repair...").clicked() {
                                ui.close_menu();
                                if let Some(par2_path) = rfd::FileDialog::new()
                                    .add_filter("PAR2 Parity", &["par2"])
                                    .pick_file()
                                {
                                    self.spawn_task(ctx, "Verifying & repairing PAR2 set...", move || {
                                        match rustbucket_core::repair_par2(&par2_path) {
                                            Ok(rep) => WorkerResult::Tested(TestReport {
                                                format_id: "par2".into(),
                                                entries_checked: rep.files.len(),
                                                ok: rep.all_ok,
                                                errors: if rep.all_ok {
                                                    Vec::new()
                                                } else {
                                                    vec![format!(
                                                        "{} damaged slice(s) remain",
                                                        rep.damaged_slices
                                                    )]
                                                },
                                            }),
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        }
                                    });
                                }
                            }

                            if ui.button("Secure Wipe File...").clicked() {
                                ui.close_menu();
                                if let Some(p) = rfd::FileDialog::new().pick_file() {
                                    self.pending_wipe_path = Some(p);
                                }
                            }

                            #[cfg(target_os = "windows")]
                            ui.menu_button("Windows Shell Menu", |ui| {
                                if ui.button("Install Context Menu & Associations").clicked() {
                                    ui.close_menu();
                                    self.spawn_task(ctx, "Installing Windows shell integration...", || {
                                        let rb = std::env::current_exe()
                                            .ok()
                                            .and_then(|p| p.parent().map(|d| d.join("rb.exe")))
                                            .filter(|p| p.exists())
                                            .unwrap_or_else(|| PathBuf::from("rb.exe"));
                                        match std::process::Command::new(rb).arg("shell-install").status() {
                                            Ok(s) if s.success() => WorkerResult::StatusInfo(
                                                "Installed Windows Explorer context menu & file associations.".into(),
                                            ),
                                            Ok(s) => WorkerResult::Error(format!("rb shell-install exited with {s}")),
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        }
                                    });
                                }
                                if ui.button("Uninstall Context Menu & Associations").clicked() {
                                    ui.close_menu();
                                    self.spawn_task(ctx, "Removing Windows shell integration...", || {
                                        let rb = std::env::current_exe()
                                            .ok()
                                            .and_then(|p| p.parent().map(|d| d.join("rb.exe")))
                                            .filter(|p| p.exists())
                                            .unwrap_or_else(|| PathBuf::from("rb.exe"));
                                        match std::process::Command::new(rb).arg("shell-uninstall").status() {
                                            Ok(s) if s.success() => WorkerResult::StatusInfo(
                                                "Removed Windows Explorer context menu & file associations.".into(),
                                            ),
                                            Ok(s) => WorkerResult::Error(format!("rb shell-uninstall exited with {s}")),
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        }
                                    });
                                }
                            });

                            if ui.button("Join Parts (.001)...").clicked() {
                                ui.close_menu();
                                if let (Some(first_part), Some(dest)) = (
                                    rfd::FileDialog::new().pick_file(),
                                    rfd::FileDialog::new().save_file(),
                                ) {
                                    self.spawn_task(ctx, "Joining parts...", move || {
                                        match join_files(&first_part, &dest) {
                                            Ok(bytes) => WorkerResult::Joined { dest, bytes },
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        }
                                    });
                                }
                            }

                            ui.separator();

                            if ui.button("Batch Extract Archives...").clicked() {
                                ui.close_menu();
                                if let (Some(archives), Some(dest_dir)) = (
                                    rfd::FileDialog::new().pick_files(),
                                    rfd::FileDialog::new().pick_folder(),
                                ) && !archives.is_empty()
                                {
                                    let pw = self.opt_password();
                                    self.spawn_task(ctx, "Batch extracting archives...", move || {
                                        let bucket = RustBucket::new();
                                        let refs: Vec<&std::path::Path> =
                                            archives.iter().map(|p| p.as_path()).collect();
                                        let opts = ExtractOptions {
                                            password: pw,
                                            ..Default::default()
                                        };
                                        match bucket.batch_extract(&refs, &dest_dir, true, &opts) {
                                            Ok(res) => {
                                                let entries = res.iter().map(|(_, c)| *c).sum();
                                                WorkerResult::BatchExtracted {
                                                    archives: res.len(),
                                                    entries,
                                                    dest_dir,
                                                }
                                            }
                                            Err(e) => WorkerResult::Error(e.to_string()),
                                        }
                                    });
                                }
                            }

                            if ui.button("Benchmark Codecs (256 KiB)").clicked() {
                                ui.close_menu();
                                self.spawn_task(ctx, "Running codec benchmark...", || {
                                    match run_benchmark(256) {
                                        Ok(rows) => WorkerResult::Benchmarked(rows),
                                        Err(e) => WorkerResult::Error(e.to_string()),
                                    }
                                });
                            }
                        });
                    });
                    if ui
                        .button(if self.dark_mode { "Light" } else { "Dark" })
                        .on_hover_text("Toggle Light / Dark theme")
                        .clicked()
                    {
                        self.dark_mode = !self.dark_mode;
                        self.apply_theme(ctx);
                        self.save_config();
                    }
                    if self.is_busy {
                        if ui.button("Cancel").clicked() {
                            self.cancel_flag.store(true, Ordering::Relaxed);
                            self.is_busy = false;
                            self.rx = None;
                            self.status = "Operation cancelled.".into();
                        }
                        ui.spinner();
                    }
                });
            });
            ui.add_space(4.0);
        });

        // Bottom status bar
        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.label(&self.status);
                if !self.entries.is_empty() {
                    let sel_bytes: u64 = self
                        .entries
                        .iter()
                        .filter(|e| self.selected.contains(&e.path))
                        .map(|e| e.size)
                        .sum();
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.selected.is_empty() {
                            ui.label(format!(
                                "Selected: {} ({})",
                                self.selected.len(),
                                format_bytes(sel_bytes)
                            ));
                        } else {
                            ui.label(format!("{} total items", self.entries.len()));
                        }
                    });
                }
                if self.is_busy {
                    let frac = match &self.progress {
                        Some(ProgressEvent {
                            completed,
                            total: Some(t),
                            ..
                        }) if *t > 0 => (*completed as f32 / *t as f32).clamp(0.0, 1.0),
                        _ => ((ctx.input(|i| i.time) % 2.0) / 2.0) as f32,
                    };
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(160.0)
                            .show_percentage()
                            .animate(self.progress.is_none()),
                    );
                    ctx.request_repaint();
                }
            });
            ui.add_space(3.0);
        });

        // Supported Formats window
        if self.show_formats {
            let mut open = self.show_formats;
            egui::Window::new("Supported Formats")
                .open(&mut open)
                .default_size([740.0, 460.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Search:");
                        ui.text_edit_singleline(&mut self.format_filter);
                        if !self.format_filter.is_empty() && ui.button("Clear").clicked() {
                            self.format_filter.clear();
                        }
                    });
                    ui.separator();
                    let q = self.format_filter.to_ascii_lowercase();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        egui::Grid::new("formats_grid")
                            .striped(true)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                ui.strong("ID");
                                ui.strong("Name");
                                ui.strong("R/W/T");
                                ui.strong("Extensions");
                                ui.end_row();

                                for f in self.bucket.registry().all() {
                                    if !q.is_empty()
                                        && !f.id.as_str().to_ascii_lowercase().contains(&q)
                                        && !f.name.to_ascii_lowercase().contains(&q)
                                        && !f
                                            .extensions
                                            .iter()
                                            .any(|e| e.to_ascii_lowercase().contains(&q))
                                    {
                                        continue;
                                    }
                                    ui.monospace(f.id.as_str());
                                    ui.label(&f.name);
                                    ui.monospace(format!(
                                        "{}/{}/{}",
                                        if f.capabilities.read { 'R' } else { '-' },
                                        if f.capabilities.write { 'W' } else { '-' },
                                        if f.capabilities.test { 'T' } else { '-' },
                                    ));
                                    ui.label(f.extensions.join(", "));
                                    ui.end_row();
                                }
                            });
                    });
                });
            self.show_formats = open;
        }

        // Checksums window
        if self.show_hashes
            && let Some((path, hashes)) = &self.last_hashes
        {
            let mut open = self.show_hashes;
            egui::Window::new("File Checksums")
                .open(&mut open)
                .default_size([560.0, 150.0])
                .show(ctx, |ui| {
                    ui.label(format!("File: {}", path.display()));
                    ui.label(format!("Size: {} ({} bytes)", format_bytes(hashes.size), hashes.size));
                    ui.horizontal(|ui| {
                        ui.strong("CRC32:");
                        ui.monospace(format!("{:08X}", hashes.crc32));
                    });
                    ui.horizontal(|ui| {
                        ui.strong("SHA-256:");
                        ui.monospace(&hashes.sha256);
                    });
                });
            self.show_hashes = open;
        }

        // Archive Comparison window
        if self.show_diff
            && let Some((first, second, diff)) = &self.last_diff
        {
            let mut open = self.show_diff;
            egui::Window::new("Archive Comparison")
                .open(&mut open)
                .default_size([620.0, 400.0])
                .show(ctx, |ui| {
                    ui.label(format!("1st: {}", first.display()));
                    ui.label(format!("2nd: {}", second.display()));
                    ui.separator();
                    ui.label(format!(
                        "Identical: {} | Only in 1st: {} | Only in 2nd: {} | Modified: {}",
                        diff.identical_count,
                        diff.only_in_first.len(),
                        diff.only_in_second.len(),
                        diff.modified.len()
                    ));
                    ui.separator();
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for p in &diff.only_in_first {
                            ui.colored_label(egui::Color32::LIGHT_RED, format!("- {p}"));
                        }
                        for p in &diff.only_in_second {
                            ui.colored_label(egui::Color32::LIGHT_GREEN, format!("+ {p}"));
                        }
                        for p in &diff.modified {
                            ui.colored_label(egui::Color32::YELLOW, format!("~ {p}"));
                        }
                    });
                });
            self.show_diff = open;
        }

        // Codec Benchmark window
        if self.show_bench && !self.bench_rows.is_empty() {
            let mut open = self.show_bench;
            egui::Window::new("Codec Benchmark")
                .open(&mut open)
                .default_size([480.0, 320.0])
                .show(ctx, |ui| {
                    egui::Grid::new("bench_grid")
                        .striped(true)
                        .spacing([18.0, 6.0])
                        .show(ui, |ui| {
                            ui.strong("Format");
                            ui.strong("Compress (MiB/s)");
                            ui.strong("Decompress (MiB/s)");
                            ui.strong("Ratio");
                            ui.end_row();

                            for r in &self.bench_rows {
                                ui.monospace(&r.format_id);
                                ui.monospace(format!("{:.2}", r.compress_mb_s));
                                ui.monospace(format!("{:.2}", r.decompress_mb_s));
                                ui.monospace(format!("{:.1}%", r.ratio_pct));
                                ui.end_row();
                            }
                        });
                });
            self.show_bench = open;
        }

        // Split File size dialog
        if self.show_split_dialog {
            let mut open = self.show_split_dialog;
            let mut close_now = false;
            egui::Window::new("Split File")
                .open(&mut open)
                .default_size([360.0, 180.0])
                .show(ctx, |ui| {
                    ui.label("Choose part size (MiB):");
                    ui.horizontal(|ui| {
                        for (label, mb) in [
                            ("10 MiB", 10u64),
                            ("100 MiB", 100),
                            ("700 MiB", 700),
                            ("4.7 GiB", 4812),
                        ] {
                            if ui.selectable_label(self.split_mb_input == mb, label).clicked() {
                                self.split_mb_input = mb;
                            }
                        }
                    });
                    ui.add(egui::DragValue::new(&mut self.split_mb_input).range(1..=65536).suffix(" MiB"));
                    ui.add_space(8.0);
                    if ui.button("Select File & Output Folder...").clicked()
                        && let (Some(src), Some(dest_dir)) = (
                            rfd::FileDialog::new().pick_file(),
                            rfd::FileDialog::new().pick_folder(),
                        )
                    {
                        let part_bytes = self.split_mb_input.max(1) * 1024 * 1024;
                        close_now = true;
                        self.spawn_task(ctx, "Splitting file...", move || {
                            match split_file(&src, &dest_dir, part_bytes) {
                                Ok(parts) => WorkerResult::SplitDone {
                                    parts: parts.len(),
                                    dest_dir,
                                },
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        });
                    }
                });
            self.show_split_dialog = open && !close_now;
        }

        // Create PAR2 dialog
        if self.show_par2_create_dialog {
            let mut open = self.show_par2_create_dialog;
            let mut close_now = false;
            egui::Window::new("Create PAR2 Parity Set")
                .open(&mut open)
                .default_size([360.0, 180.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Slice Size (bytes):");
                        ui.add(egui::DragValue::new(&mut self.par2_slice_size).range(64..=1_048_576));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Recovery Slices:");
                        ui.add(egui::DragValue::new(&mut self.par2_recovery_count).range(1..=256));
                    });
                    ui.add_space(8.0);
                    if ui.button("Pick Input Files & Save .par2...").clicked()
                        && let Some(inputs) = rfd::FileDialog::new().pick_files()
                        && !inputs.is_empty()
                        && let Some(par2_path) = rfd::FileDialog::new()
                            .set_file_name("parity.par2")
                            .save_file()
                    {
                        let slice_sz = self.par2_slice_size;
                        let rec_cnt = self.par2_recovery_count;
                        close_now = true;
                        self.spawn_task(ctx, "Creating PAR2 parity file...", move || {
                            let refs: Vec<&std::path::Path> =
                                inputs.iter().map(|p| p.as_path()).collect();
                            match rustbucket_core::create_par2(&par2_path, &refs, slice_sz, rec_cnt) {
                                Ok(()) => WorkerResult::StatusInfo(format!(
                                    "Created PAR2 parity {} ({rec_cnt} recovery slices)",
                                    par2_path.display()
                                )),
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        });
                    }
                });
            self.show_par2_create_dialog = open && !close_now;
        }

        // Secure Wipe confirmation dialog
        if let Some(wipe_target) = self.pending_wipe_path.clone() {
            let mut keep_open = true;
            egui::Window::new("Confirm Secure Wipe")
                .open(&mut keep_open)
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.colored_label(
                        egui::Color32::LIGHT_RED,
                        "This permanently overwrites and deletes the file:",
                    );
                    ui.monospace(wipe_target.display().to_string());
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Wipe Permanently").clicked() {
                            self.pending_wipe_path = None;
                            let p = wipe_target.clone();
                            self.spawn_task(ctx, "Securely wiping file...", move || {
                                match secure_wipe(&p, 1) {
                                    Ok(_) => WorkerResult::Wiped(p),
                                    Err(e) => WorkerResult::Error(e.to_string()),
                                }
                            });
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_wipe_path = None;
                        }
                    });
                });
            if !keep_open {
                self.pending_wipe_path = None;
            }
        }

        // Drop-to-Archive dialog
        if let Some(dropped_items) = self.pending_drop_create.clone() {
            let mut keep_open = true;
            egui::Window::new("Create Archive from Dropped Items")
                .open(&mut keep_open)
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.label(format!("Archive {} dropped item(s)?", dropped_items.len()));
                    for item in dropped_items.iter().take(5) {
                        ui.monospace(item.display().to_string());
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Create Archive...").clicked()
                            && let Some(dest) = rfd::FileDialog::new()
                                .set_file_name("archive.tar.zst")
                                .save_file()
                        {
                            self.pending_drop_create = None;
                            self.create_from_inputs(ctx, dropped_items.clone(), dest);
                        }
                        if ui.button("Try Open First as Archive").clicked() {
                            let first = dropped_items[0].clone();
                            self.pending_drop_create = None;
                            self.open_archive(ctx, first);
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_drop_create = None;
                        }
                    });
                });
            if !keep_open {
                self.pending_drop_create = None;
            }
        }

        // Multi-tab bar
        if !self.tabs.is_empty() {
            egui::TopBottomPanel::top("tabs_bar").show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let mut switch_to: Option<usize> = None;
                    let mut close_idx: Option<usize> = None;
                    for (idx, tab) in self.tabs.iter().enumerate() {
                        let name = tab
                            .path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("archive");
                        let is_act = idx == self.active_tab;
                        if ui.selectable_label(is_act, name).clicked() {
                            switch_to = Some(idx);
                        }
                        if ui.small_button("x").clicked() {
                            close_idx = Some(idx);
                        }
                        ui.separator();
                    }
                    if let Some(idx) = switch_to {
                        if self.active_tab < self.tabs.len() {
                            self.tabs[self.active_tab].selected = self.selected.clone();
                            self.tabs[self.active_tab].current_dir = self.current_dir.clone();
                            self.tabs[self.active_tab].filter = self.filter.clone();
                        }
                        self.active_tab = idx;
                        let t = &self.tabs[idx];
                        self.current_archive = Some(t.path.clone());
                        self.info = Some(t.info.clone());
                        self.entries = t.entries.clone();
                        self.selected = t.selected.clone();
                        self.current_dir = t.current_dir.clone();
                        self.filter = t.filter.clone();
                    }
                    if let Some(idx) = close_idx {
                        self.tabs.remove(idx);
                        if self.tabs.is_empty() {
                            self.current_archive = None;
                            self.info = None;
                            self.entries.clear();
                            self.selected.clear();
                            self.current_dir.clear();
                            self.active_tab = 0;
                        } else {
                            self.active_tab = self.active_tab.min(self.tabs.len() - 1);
                            let t = &self.tabs[self.active_tab];
                            self.current_archive = Some(t.path.clone());
                            self.info = Some(t.info.clone());
                            self.entries = t.entries.clone();
                            self.selected = t.selected.clone();
                            self.current_dir = t.current_dir.clone();
                            self.filter = t.filter.clone();
                        }
                    }
                });
            });
        }

        // Collapsible left Folder Tree sidebar
        if self.show_tree_panel && self.info.is_some() {
            egui::SidePanel::left("folder_tree")
                .default_width(210.0)
                .resizable(true)
                .show(ctx, |ui| {
                    ui.strong("Folders");
                    ui.separator();
                    if ui
                        .selectable_label(self.current_dir.is_empty(), "Root /")
                        .clicked()
                    {
                        self.current_dir.clear();
                        self.tree_mode = true;
                    }
                    let mut all_dirs = BTreeSet::new();
                    for e in &self.entries {
                        let norm = e.path.replace('\\', "/");
                        let parts: Vec<&str> = norm.trim_matches('/').split('/').collect();
                        let max_depth = if e.kind == EntryKind::Directory {
                            parts.len()
                        } else {
                            parts.len().saturating_sub(1)
                        };
                        let mut acc = String::new();
                        for p in parts.into_iter().take(max_depth) {
                            if p.is_empty() {
                                continue;
                            }
                            if !acc.is_empty() {
                                acc.push('/');
                            }
                            acc.push_str(p);
                            all_dirs.insert(acc.clone());
                        }
                    }
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for d in all_dirs {
                            let depth = d.matches('/').count();
                            let label = d.rsplit('/').next().unwrap_or(&d);
                            let indent = "  ".repeat(depth);
                            if ui
                                .selectable_label(
                                    self.current_dir == d,
                                    format!("{indent}{label}/"),
                                )
                                .clicked()
                            {
                                self.current_dir = d;
                                self.tree_mode = true;
                            }
                        }
                    });
                });
        }

        // Docked right Preview Inspector (Text, Hex, Image)
        if self.show_preview
            && let Some((path, content)) = &self.preview_data
        {
            let path = path.clone();
            let content = content.clone();
            egui::SidePanel::right("preview_inspector")
                .default_width(360.0)
                .resizable(true)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("Inspector");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Close").clicked() {
                                self.show_preview = false;
                            }
                            if ui.selectable_label(self.preview_hex, "Hex").clicked() {
                                self.preview_hex = !self.preview_hex;
                            }
                        });
                    });
                    ui.label(&path);
                    if let Some(meta) = self.entries.iter().find(|e| e.path == path) {
                        ui.weak(format!(
                            "Size: {} | Packed: {} | CRC: {}",
                            format_bytes(meta.size),
                            meta.compressed_size
                                .map(format_bytes)
                                .unwrap_or_else(|| "-".into()),
                            meta.crc32
                                .map(|c| format!("{c:08X}"))
                                .unwrap_or_else(|| "-".into()),
                        ));
                    }
                    ui.separator();

                    let lower = path.to_ascii_lowercase();
                    let is_img = lower.ends_with(".png")
                        || lower.ends_with(".jpg")
                        || lower.ends_with(".jpeg")
                        || lower.ends_with(".gif")
                        || lower.ends_with(".bmp")
                        || lower.ends_with(".webp");

                    if is_img
                        && !self.preview_hex
                        && let Some((raw_path, raw_bytes)) = &self.preview_raw
                        && raw_path == &path
                    {
                        let need_load = self
                            .preview_texture
                            .as_ref()
                            .is_none_or(|(tp, _)| tp != &path);
                        if need_load && let Ok(img) = image::load_from_memory(raw_bytes) {
                            let rgba = img.to_rgba8();
                            let size = [rgba.width() as usize, rgba.height() as usize];
                            let cimg = egui::ColorImage::from_rgba_unmultiplied(
                                size,
                                rgba.as_flat_samples().as_slice(),
                            );
                            let tex = ctx.load_texture(
                                format!("preview_{path}"),
                                cimg,
                                egui::TextureOptions::LINEAR,
                            );
                            self.preview_texture = Some((path.clone(), tex));
                        }
                        if let Some((tp, tex)) = &self.preview_texture
                            && tp == &path
                        {
                            egui::ScrollArea::both().show(ui, |ui| {
                                let max_w = ui.available_width().max(64.0);
                                let sz = tex.size_vec2();
                                let scale = (max_w / sz.x.max(1.0)).min(1.0);
                                ui.image(egui::load::SizedTexture::new(tex.id(), sz * scale));
                            });
                            return;
                        }
                    }

                    egui::ScrollArea::both().show(ui, |ui| {
                        if self.preview_hex
                            && let Some((raw_path, raw_bytes)) = &self.preview_raw
                            && raw_path == &path
                        {
                            let mut hex_str = String::new();
                            for (row, chunk) in raw_bytes.iter().take(2048).collect::<Vec<_>>().chunks(16).enumerate() {
                                hex_str.push_str(&format!("{:08X}: ", row * 16));
                                for b in chunk {
                                    hex_str.push_str(&format!("{b:02X} "));
                                }
                                hex_str.push('\n');
                            }
                            ui.monospace(hex_str);
                        } else {
                            ui.monospace(content);
                        }
                    });
                });
        }

        // Main central panel
        egui::CentralPanel::default().show(ctx, |ui| {
            if let Some(info) = &self.info {
                ui.horizontal(|ui| {
                    ui.strong(&info.format_name);
                    ui.separator();
                    ui.label(format!(
                        "{} entries ({} files, {} dirs)",
                        info.entry_count, info.file_count, info.dir_count
                    ));
                    ui.separator();
                    let ratio = if info.total_uncompressed_size > 0 {
                        (100.0
                            - (info.archive_file_size as f64 / info.total_uncompressed_size as f64)
                                * 100.0)
                            .clamp(-999.0, 100.0)
                    } else {
                        0.0
                    };
                    ui.label(format!(
                        "Uncompressed: {} | Archive: {} ({ratio:.1}% saved)",
                        format_bytes(info.total_uncompressed_size),
                        format_bytes(info.archive_file_size)
                    ));
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Filter:");
                    ui.text_edit_singleline(&mut self.filter);
                    if ui.selectable_label(self.show_tree_panel, "Tree").clicked() {
                        self.show_tree_panel = !self.show_tree_panel;
                    }
                    if ui.selectable_label(self.tree_mode, "Folder View").clicked() {
                        self.tree_mode = !self.tree_mode;
                    }
                    if ui.button("Select All").clicked() {
                        let filter_lower = self.filter.to_ascii_lowercase();
                        for e in &self.entries {
                            if filter_lower.is_empty()
                                || e.path.to_ascii_lowercase().contains(&filter_lower)
                            {
                                self.selected.insert(e.path.clone());
                            }
                        }
                    }
                    if ui.button("Clear").clicked() {
                        self.selected.clear();
                    }
                    ui.separator();
                    for (preset, label) in [
                        (FilterPreset::All, "All"),
                        (FilterPreset::LargeOnly, ">1 MiB"),
                        (FilterPreset::ImagesOnly, "Images"),
                        (FilterPreset::CodeTextOnly, "Code/Text"),
                    ] {
                        if ui
                            .selectable_label(self.filter_preset == preset, label)
                            .clicked()
                        {
                            self.filter_preset = preset;
                        }
                    }
                });

                if self.tree_mode && self.filter.is_empty() {
                    ui.horizontal(|ui| {
                        if ui.button("Root").clicked() {
                            self.current_dir.clear();
                        }
                        let mut accum = String::new();
                        let parts: Vec<String> = self
                            .current_dir
                            .split('/')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                        for part in parts {
                            ui.label("/");
                            if !accum.is_empty() {
                                accum.push('/');
                            }
                            accum.push_str(&part);
                            let target = accum.clone();
                            if ui.button(&part).clicked() {
                                self.current_dir = target;
                            }
                        }
                    });
                }
                ui.separator();

                let mut resort_col: Option<SortColumn> = None;
                let mut navigate_dir: Option<String> = None;
                let mut preview_entry: Option<String> = None;
                let mut nested_entry: Option<String> = None;
                let mut row_drag_entry: Option<String> = None;
                let filter_lower = self.filter.to_ascii_lowercase();

                // In tree_mode (when filter is empty), collect immediate child folders & files under `current_dir`.
                let mut child_dirs: BTreeSet<String> = BTreeSet::new();
                let mut visible_entries: Vec<&ArchiveEntry> = Vec::new();

                if self.tree_mode
                    && filter_lower.is_empty()
                    && self.filter_preset == FilterPreset::All
                {
                    let prefix = if self.current_dir.is_empty() {
                        String::new()
                    } else {
                        format!("{}/", self.current_dir)
                    };
                    for entry in &self.entries {
                        let norm = entry.path.replace('\\', "/");
                        let trimmed = norm.trim_end_matches('/');
                        let Some(rest) = trimmed.strip_prefix(&prefix) else {
                            continue;
                        };
                        if rest.is_empty() {
                            continue;
                        }
                        if let Some((first_seg, _)) = rest.split_once('/') {
                            child_dirs.insert(first_seg.to_string());
                        } else if entry.kind == EntryKind::Directory {
                            child_dirs.insert(rest.to_string());
                        } else {
                            visible_entries.push(entry);
                        }
                    }
                } else {
                    for entry in &self.entries {
                        let name_ok = filter_lower.is_empty()
                            || entry.path.to_ascii_lowercase().contains(&filter_lower);
                        let lower = entry.path.to_ascii_lowercase();
                        let preset_ok = match self.filter_preset {
                            FilterPreset::All => true,
                            FilterPreset::LargeOnly => entry.size >= 1024 * 1024,
                            FilterPreset::ImagesOnly => {
                                lower.ends_with(".png")
                                    || lower.ends_with(".jpg")
                                    || lower.ends_with(".jpeg")
                                    || lower.ends_with(".gif")
                                    || lower.ends_with(".bmp")
                                    || lower.ends_with(".webp")
                            }
                            FilterPreset::CodeTextOnly => {
                                lower.ends_with(".rs")
                                    || lower.ends_with(".py")
                                    || lower.ends_with(".js")
                                    || lower.ends_with(".ts")
                                    || lower.ends_with(".json")
                                    || lower.ends_with(".toml")
                                    || lower.ends_with(".md")
                                    || lower.ends_with(".txt")
                                    || lower.ends_with(".xml")
                            }
                        };
                        if name_ok && preset_ok {
                            visible_entries.push(entry);
                        }
                    }
                }

                egui::ScrollArea::both().show(ui, |ui| {
                    egui::Grid::new("entries_grid")
                        .striped(true)
                        .spacing([14.0, 4.0])
                        .show(ui, |ui| {
                            ui.strong("");
                            if ui.button("Type").clicked() {
                                resort_col = Some(SortColumn::Type);
                            }
                            if ui.button("Size").clicked() {
                                resort_col = Some(SortColumn::Size);
                            }
                            if ui.button("Packed").clicked() {
                                resort_col = Some(SortColumn::Packed);
                            }
                            ui.strong("CRC32");
                            if ui.button("Path").clicked() {
                                resort_col = Some(SortColumn::Path);
                            }
                            ui.end_row();

                            if self.tree_mode && filter_lower.is_empty() && !self.current_dir.is_empty() {
                                ui.label("");
                                ui.monospace("DIR");
                                ui.monospace("-");
                                ui.monospace("-");
                                ui.monospace("-");
                                if ui.button(".. (up)").clicked() {
                                    let parent = self
                                        .current_dir
                                        .rsplit_once('/')
                                        .map(|(p, _)| p.to_string())
                                        .unwrap_or_default();
                                    navigate_dir = Some(parent);
                                }
                                ui.end_row();
                            }

                            for dir_name in &child_dirs {
                                let full_dir = if self.current_dir.is_empty() {
                                    dir_name.clone()
                                } else {
                                    format!("{}/{}", self.current_dir, dir_name)
                                };
                                let mut is_sel = self.selected.contains(&full_dir);
                                if ui.checkbox(&mut is_sel, "").changed() {
                                    if is_sel {
                                        self.selected.insert(full_dir.clone());
                                    } else {
                                        self.selected.remove(&full_dir);
                                    }
                                }
                                ui.monospace("DIR");
                                ui.monospace("-");
                                ui.monospace("-");
                                ui.monospace("-");
                                if ui.button(format!("{dir_name}/")).clicked() {
                                    navigate_dir = Some(full_dir);
                                }
                                ui.end_row();
                            }

                            for entry in visible_entries {
                                let mut is_sel = self.selected.contains(&entry.path);
                                if ui.checkbox(&mut is_sel, "").changed() {
                                    if is_sel {
                                        self.selected.insert(entry.path.clone());
                                    } else {
                                        self.selected.remove(&entry.path);
                                    }
                                }
                                let kind = match entry.kind {
                                    EntryKind::Directory => "DIR",
                                    EntryKind::File => "FILE",
                                    EntryKind::Symlink => "LINK",
                                    EntryKind::Other => "OTHER",
                                };
                                ui.monospace(kind);
                                ui.monospace(format_bytes(entry.size));
                                ui.monospace(
                                    entry
                                        .compressed_size
                                        .map(format_bytes)
                                        .unwrap_or_else(|| "-".into()),
                                );
                                ui.monospace(
                                    entry
                                        .crc32
                                        .map(|c| format!("{c:08X}"))
                                        .unwrap_or_else(|| "-".into()),
                                );
                                if entry.kind == EntryKind::File {
                                    let is_nested = self
                                        .bucket
                                        .registry()
                                        .detect_by_extension(std::path::Path::new(&entry.path))
                                        .is_some();
                                    ui.horizontal(|ui| {
                                        let btn = ui.add(
                                            egui::Button::new(&entry.path)
                                                .sense(egui::Sense::click_and_drag()),
                                        );
                                        if btn.clicked() {
                                            preview_entry = Some(entry.path.clone());
                                        }
                                        #[cfg(target_os = "windows")]
                                        if btn.drag_started() {
                                            row_drag_entry = Some(entry.path.clone());
                                        }
                                        btn.context_menu(|ui| {
                                            if ui.button("Preview File").clicked() {
                                                ui.close_menu();
                                                preview_entry = Some(entry.path.clone());
                                            }
                                            if is_nested && ui.button("Open Nested Archive").clicked() {
                                                ui.close_menu();
                                                nested_entry = Some(entry.path.clone());
                                            }
                                            if ui.button("Copy Path").clicked() {
                                                ui.close_menu();
                                                ctx.copy_text(entry.path.clone());
                                                self.status = format!("Copied path: {}", entry.path);
                                            }
                                            if ui.button("Toggle Select").clicked() {
                                                ui.close_menu();
                                                if !self.selected.remove(&entry.path) {
                                                    self.selected.insert(entry.path.clone());
                                                }
                                            }
                                        });
                                        if is_nested && ui.small_button("Open").clicked() {
                                            nested_entry = Some(entry.path.clone());
                                        }
                                    });
                                } else {
                                    ui.label(&entry.path);
                                }
                                ui.end_row();
                            }
                        });
                });

                if let Some(dir) = navigate_dir {
                    self.current_dir = dir;
                }
                #[cfg(target_os = "windows")]
                if let Some(entry_path) = row_drag_entry
                    && let Some(archive) = self.current_archive.clone()
                {
                    let dest = std::env::temp_dir().join("rustbucket_row_dragout");
                    let _ = std::fs::remove_dir_all(&dest);
                    let _ = std::fs::create_dir_all(&dest);
                    let opts = ExtractOptions {
                        password: self.opt_password(),
                        only_entries: Some(vec![entry_path.clone()]),
                        overwrite: true,
                        ..Default::default()
                    };
                    if self.bucket.extract(&archive, &dest, &opts).is_ok()
                        && let Ok(rel) = rustbucket_core::types::sanitize_entry_path(&entry_path)
                    {
                        let file_p = dest.join(rel);
                        if file_p.exists() {
                            let _ = win_drop::start_file_drag(&[file_p]);
                        }
                    }
                }
                #[cfg(not(target_os = "windows"))]
                let _ = row_drag_entry;
                if let Some(entry_path) = nested_entry
                    && let Some(archive) = self.current_archive.clone()
                    && !self.is_busy
                {
                    let pw = self.opt_password();
                    self.nav_stack.push(archive.clone());
                    self.spawn_task(
                        ctx,
                        &format!("Opening nested archive {entry_path}..."),
                        move || {
                            let bucket = RustBucket::new();
                            match bucket.read_entry(&archive, &entry_path, pw.as_deref()) {
                                Ok(bytes) => {
                                    let fname = std::path::Path::new(&entry_path)
                                        .file_name()
                                        .map(|n| n.to_string_lossy().to_string())
                                        .unwrap_or_else(|| "nested.bin".into());
                                    let tmp = std::env::temp_dir().join(format!(
                                        "rustbucket_nested_{}_{}",
                                        std::process::id(),
                                        fname
                                    ));
                                    if let Err(e) = std::fs::write(&tmp, bytes) {
                                        return WorkerResult::Error(e.to_string());
                                    }
                                    match (
                                        bucket.info_with_password(&tmp, pw.as_deref()),
                                        bucket.list_with_password(&tmp, pw.as_deref()),
                                    ) {
                                        (Ok(info), Ok(entries)) => WorkerResult::Opened {
                                            path: tmp,
                                            info,
                                            entries,
                                        },
                                        (Err(e), _) | (_, Err(e)) => {
                                            WorkerResult::Error(e.to_string())
                                        }
                                    }
                                }
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        },
                    );
                }
                if let Some(entry_path) = preview_entry
                    && let Some(archive) = self.current_archive.clone()
                    && !self.is_busy
                {
                    let pw = self.opt_password();
                    self.spawn_task(
                        ctx,
                        &format!("Loading preview for {entry_path}..."),
                        move || {
                            let bucket = RustBucket::new();
                            match bucket.read_entry(&archive, &entry_path, pw.as_deref()) {
                                Ok(bytes) => WorkerResult::Previewed {
                                    path: entry_path,
                                    bytes,
                                },
                                Err(e) => WorkerResult::Error(e.to_string()),
                            }
                        },
                    );
                }

                if let Some(col) = resort_col {
                    if self.sort_col == col {
                        self.sort_asc = !self.sort_asc;
                    } else {
                        self.sort_col = col;
                        self.sort_asc = true;
                    }
                    self.sort_entries();
                }
            } else {
                ui.vertical_centered(|ui| {
                    ui.add_space(60.0);
                    egui::Frame::group(ui.style())
                        .inner_margin(egui::Margin::same(28))
                        .corner_radius(10.0)
                        .show(ui, |ui| {
                            ui.set_max_width(520.0);
                            ui.heading("Welcome to RustBucket");
                            ui.add_space(4.0);
                            ui.label(
                                "109 Format Handlers  •  602 Supported Extensions  •  AES-256  •  PAR2 Repair",
                            );
                            ui.add_space(16.0);
                            ui.horizontal(|ui| {
                                if ui.button("Open Archive (Ctrl+O)").clicked()
                                    && let Some(path) = rfd::FileDialog::new().pick_file()
                                {
                                    self.nav_stack.clear();
                                    self.open_archive(ctx, path);
                                }
                                if ui.button("Supported Formats").clicked() {
                                    self.show_formats = true;
                                }
                            });
                            if !self.recent_archives.is_empty() {
                                ui.add_space(16.0);
                                ui.separator();
                                ui.strong("Recent Archives");
                                ui.add_space(4.0);
                                let recents = self.recent_archives.clone();
                                for p in recents {
                                    if ui
                                        .button(p.display().to_string())
                                        .clicked()
                                    {
                                        self.nav_stack.clear();
                                        self.open_archive(ctx, p);
                                    }
                                }
                            } else {
                                ui.add_space(12.0);
                                ui.weak("Tip: Drag and drop any archive file into this window.");
                            }
                        });
                });
            }
        });
    }
}
