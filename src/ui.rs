use crate::bloom::{self, Bloom};
use crate::catalog::{self, Cat, Src};
use crate::net::{self, Engine, Job, Msg, Phase, Task};
use crate::scripts::{self, Script, State as ScriptState};
use crate::theme as th;
use eframe::egui::{self, Align, Color32, Layout, Pos2, Rect, Rounding, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub struct App {
    cats: Vec<Cat>,
    eng: Engine,
    jobs: HashMap<String, Job>,
    sel: usize,
    search: String,
    root: PathBuf,
    petals: th::Petals,
    t0: std::time::Instant,
    last: f32,
    toast: Vec<(String, Color32, f32)>,
    focus_search: bool,
    scripts: ScriptState,
    script_rx: Option<std::sync::mpsc::Receiver<ScriptState>>,
    scripts_cat: usize,

    confirm_delete: Option<Vec<PathBuf>>,

    intro: Option<Bloom>,
}

enum Ent<'a> {
    Tool(&'a catalog::Tool),
    Script(&'a Script),
}

impl Ent<'_> {
    fn name(&self) -> &str {
        match self {
            Ent::Tool(t) => t.name,
            Ent::Script(s) => &s.name,
        }
    }
    fn desc(&self) -> &str {
        match self {
            Ent::Tool(t) => t.desc,
            Ent::Script(s) => &s.desc,
        }
    }
}

fn key(c: &Cat, t: &catalog::Tool) -> String {
    format!("{}\u{1}{}", c.name, t.name)
}

impl App {
    pub fn new() -> Self {
        let root = pick_root();
        Self {
            cats: catalog::categories(),
            eng: Engine::new(),
            jobs: HashMap::new(),
            sel: 0,
            search: String::new(),
            root,
            petals: th::Petals::new(34),
            t0: std::time::Instant::now(),
            last: 0.0,
            toast: Vec::new(),
            focus_search: false,
            scripts: ScriptState::Loading,
            script_rx: Some(scripts::spawn()),
            confirm_delete: None,
            intro: (!std::env::args().any(|a| a == "--no-intro")).then(Bloom::new),
            scripts_cat: catalog::categories()
                .iter()
                .position(|c| c.name == "Scripts")
                .unwrap_or(usize::MAX),
        }
    }

    fn ents(&self, ci: usize) -> Vec<Ent<'_>> {
        if ci == self.scripts_cat {
            return match &self.scripts {
                ScriptState::Ready(v) => v.iter().map(Ent::Script).collect(),
                _ => Vec::new(),
            };
        }
        self.cats[ci].tools.iter().map(Ent::Tool).collect()
    }

    fn dest(&self, c: &Cat, _t: &catalog::Tool) -> PathBuf {
        self.root.join(c.folder)
    }

    fn run_script(&mut self, idx: usize) {
        let ScriptState::Ready(v) = &self.scripts else { return };
        let Some(sc) = v.get(idx) else { return };
        let (key, name, url) = (sc.key(), sc.name.clone(), sc.url.clone());

        let cwd = self.root.clone();
        let _ = std::fs::create_dir_all(&cwd);

        net::run_remote(&url, &cwd);
        self.jobs.insert(
            key,
            Job {
                phase: Phase::Done,
                got: 0,
                total: 0,
                note: "running from GitHub".into(),
            },
        );
        self.say(format!("{name} started"), th::OK);
    }

    fn queue(&mut self, ci: usize, ti: usize) {
        self.queue_run(ci, ti, false)
    }

    fn queue_run(&mut self, ci: usize, ti: usize, run_after: bool) {
        if ci == self.scripts_cat {
            self.run_script(ti);
            return;
        }
        let c = &self.cats[ci];
        let t = &c.tools[ti];
        if let Src::Web(u) = t.src {
            net::open(u);
            self.say(format!("opened {}", t.name), th::PINK);
            return;
        }
        if matches!(t.src, Src::Soon) {
            self.say(format!("{} is not out yet", t.name), th::TEXT_DIM);
            return;
        }
        let k = key(c, t);
        if matches!(
            self.jobs.get(&k).map(|j| j.phase),
            Some(Phase::Queued | Phase::Resolving | Phase::Downloading | Phase::Extracting)
        ) {
            return;
        }
        let task = Task {
            key: k.clone(),
            name: t.name.to_string(),
            src: t.src,
            dest: self.dest(c, t),
            run_after,
        };
        self.jobs.insert(
            k.clone(),
            Job { phase: Phase::Queued, got: 0, total: 0, note: "waiting".into() },
        );
        self.eng.push(task);
    }

    fn queue_cat(&mut self, ci: usize) {
        if ci == self.scripts_cat {
            self.say("scripts run one at a time — click the one you want".into(), th::WARN);
            return;
        }
        let n = self.cats[ci].tools.len();
        let mut started = 0;
        for ti in 0..n {
            if self.cats[ci].tools[ti].src.downloadable() {
                self.queue(ci, ti);
                started += 1;
            }
        }
        self.say(format!("queued {started} downloads"), th::PINK);
    }

    fn say(&mut self, msg: String, col: Color32) {
        self.toast.push((msg, col, self.now() + 3.4));
        if self.toast.len() > 4 {
            self.toast.remove(0);
        }
    }

    fn now(&self) -> f32 {
        self.t0.elapsed().as_secs_f32()
    }

    fn drain(&mut self) {
        if let Some(rx) = &self.script_rx {
            if let Ok(st) = rx.try_recv() {
                if let ScriptState::Failed(e) = &st {
                    self.say(format!("script list: {e}"), th::ERR);
                }
                self.scripts = st;
                self.script_rx = None;
            }
        }
        while let Ok(m) = self.eng.rx.try_recv() {
            match m {
                Msg::Phase(k, p, note) => {
                    if let Some(j) = self.jobs.get_mut(&k) {
                        j.phase = p;
                        j.note = note.clone();
                        if p == Phase::Failed {
                            let name = k.split('\u{1}').nth(1).unwrap_or(&k).to_string();
                            self.say(format!("{name}: {note}"), th::ERR);
                        }
                    }
                }
                Msg::Bytes(k, got, total) => {
                    if let Some(j) = self.jobs.get_mut(&k) {
                        j.got = got;
                        j.total = total;
                        j.phase = Phase::Downloading;
                    }
                }
            }
        }
        self.eng.pump();
    }

    fn visible(&self) -> Vec<(usize, Vec<usize>)> {
        let q = self.search.trim().to_ascii_lowercase();
        if q.is_empty() {
            return vec![(self.sel, (0..self.ents(self.sel).len()).collect())];
        }
        let terms: Vec<&str> = q.split_whitespace().collect();
        let mut out = Vec::new();
        for ci in 0..self.cats.len() {
            let cname = self.cats[ci].name;
            let hits: Vec<usize> = self
                .ents(ci)
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    let hay =
                        format!("{} {} {}", e.name(), e.desc(), cname).to_ascii_lowercase();
                    terms.iter().all(|w| hay.contains(w))
                })
                .map(|(i, _)| i)
                .collect();
            if !hits.is_empty() {
                out.push((ci, hits));
            }
        }
        out
    }
}

fn ss_folders(root: &Path) -> Vec<PathBuf> {
    let Some(base) = root.parent() else { return Vec::new() };
    let mut v: Vec<(u32, PathBuf)> = Vec::new();
    let Ok(rd) = std::fs::read_dir(base) else { return Vec::new() };
    for e in rd.flatten() {
        if !e.path().is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        let Some(num) = name.strip_prefix("SS").or_else(|| name.strip_prefix("ss")) else {
            continue;
        };
        if let Ok(n) = num.parse::<u32>() {
            v.push((n, e.path()));
        }
    }
    v.sort_by_key(|(n, _)| *n);
    v.into_iter().map(|(_, p)| p).collect()
}

fn count_files(d: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(d) else { return 0 };
    rd.flatten()
        .map(|e| {
            let p = e.path();
            if p.is_dir() { count_files(&p) } else { 1 }
        })
        .sum()
}

fn pick_root() -> PathBuf {
    let base = if cfg!(windows) {
        PathBuf::from("C:\\")
    } else {
        dirs_home()
    };
    for n in 1..1000 {
        let p = base.join(format!("SS{n}"));
        if !p.exists() {
            return p;
        }
        let empty = std::fs::read_dir(&p)
            .map(|mut d| d.next().is_none())
            .unwrap_or(false);
        if empty {
            return p;
        }
    }
    base.join("SS1")
}

fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        self.drain();
        let t = self.now();
        let dt = (t - self.last).clamp(0.0, 0.1);
        self.last = t;
        self.toast.retain(|(_, _, end)| *end > t);

        if self.intro.is_some() {
            ctx.request_repaint();
            let skip = ctx.input(|i| {
                i.pointer.any_click() || i.events.iter().any(|e| matches!(e, egui::Event::Key { pressed: true, .. }))
            });
            let mut over = skip;
            egui::CentralPanel::default()
                .frame(egui::Frame::none().fill(Color32::BLACK))
                .show(ctx, |ui| {
                    let r = ui.max_rect();
                    if let Some(b) = self.intro.as_mut() {
                        over |= b.show(ui, r, t);
                    }
                });
            if over || t >= bloom::DURATION {
                self.intro = None;

                self.t0 = std::time::Instant::now();
                self.last = 0.0;
            }
            return;
        }

        let busy = self.eng.running.load(Ordering::SeqCst) > 0;

        let active = busy || ctx.input(|i| i.pointer.has_pointer());
        ctx.request_repaint_after(std::time::Duration::from_millis(if active { 16 } else { 33 }));

        if ctx.input(|i| i.key_pressed(egui::Key::F) && i.modifiers.ctrl) {
            self.focus_search = true;
        }

        self.header(ctx);
        self.sidebar(ctx);
        self.status(ctx);
        self.body(ctx, t, dt);
        self.footer(ctx, t);
        self.toasts(ctx, t);
        self.confirm(ctx);
    }
}

impl App {
    fn header(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("hd")
            .exact_height(70.0)
            .frame(
                egui::Frame::none()
                    .fill(th::BG_SOFT)
                    .inner_margin(egui::Margin::symmetric(18.0, 0.0))
                    .stroke(Stroke::new(1.0_f32, th::LINE)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let (rc, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                    blossom(ui, rc.center(), 13.0, self.now());
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.add_space(13.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("SSTool")
                                    .size(22.0)
                                    .strong()
                                    .color(th::PINK),
                            );
                            ui.label(
                                egui::RichText::new("sakura")
                                    .size(11.0)
                                    .color(th::TEXT_FAINT),
                            );
                        });
                        ui.label(
                            egui::RichText::new("forensic tool downloader")
                                .size(10.5)
                                .color(th::TEXT_FAINT),
                        );
                    });

                    ui.add_space(22.0);

                    let w = (ui.available_width() - 330.0).clamp(180.0, 460.0);
                    egui::Frame::none()
                        .fill(th::CARD)
                        .rounding(th::r(9.0))
                        .stroke(Stroke::new(
                            1.0_f32,
                            if self.search.is_empty() { th::LINE } else { th::PINK_DIM },
                        ))
                        .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("🔍").size(13.0).color(th::PINK_DIM));
                                let r = ui.add(
                                    egui::TextEdit::singleline(&mut self.search)
                                        .desired_width(w)
                                        .frame(false)
                                        .hint_text("search every tool…  (ctrl+F)"),
                                );
                                if self.focus_search {
                                    r.request_focus();
                                    self.focus_search = false;
                                }
                                if !self.search.is_empty() && clear_btn(ui) {
                                    self.search.clear();
                                }
                            });
                        });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if pill(ui, "Open folder", th::CARD, th::TEXT).clicked() {
                            let _ = std::fs::create_dir_all(&self.root);
                            net::open(&self.root.to_string_lossy());
                        }
                        if pill(ui, "Download all", th::PINK_DEEP, Color32::WHITE).clicked() {
                            let n = self.cats.len();
                            for ci in 0..n {
                                if !self.cats[ci].folder.is_empty() {
                                    let tn = self.cats[ci].tools.len();
                                    for ti in 0..tn {
                                        if self.cats[ci].tools[ti].src.downloadable() {
                                            self.queue(ci, ti);
                                        }
                                    }
                                }
                            }
                            self.say("queued everything — this will take a while".into(), th::PINK);
                        }
                        if pill(ui, "Delete all", th::CARD, th::ERR).clicked() {
                            let found = ss_folders(&self.root);
                            if found.is_empty() {
                                self.say("nothing downloaded yet".into(), th::TEXT_DIM);
                            } else {
                                self.confirm_delete = Some(found);
                            }
                        }
                        if pill(ui, "Change root", th::CARD, th::TEXT_DIM).clicked() {
                            if let Some(p) = rfd::FileDialog::new()
                                .set_title("Pick where tools get saved")
                                .set_directory(&self.root)
                                .pick_folder()
                            {
                                self.root = p;
                            }
                        }
                    });
                });
            });
    }

    fn sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sb")
            .exact_width(216.0)
            .resizable(false)
            .frame(
                egui::Frame::none()
                    .fill(th::PANEL)
                    .inner_margin(egui::Margin::symmetric(10.0, 12.0))
                    .stroke(Stroke::new(1.0_f32, th::LINE)),
            )
            .show(ctx, |ui| {
                ui.label(
                    egui::RichText::new("CATEGORIES")
                        .size(9.5)
                        .color(th::TEXT_FAINT)
                        .strong(),
                );
                ui.add_space(8.0);

                egui::ScrollArea::vertical().show(ui, |ui| {
                    for i in 0..self.cats.len() {
                        let active = self.sel == i && self.search.is_empty();
                        let (name, rgb) = (self.cats[i].name, self.cats[i].rgb);
                        let n = self.ents(i).len();
                        let acc = Color32::from_rgb(rgb.0, rgb.1, rgb.2);

                        let (rect, resp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 34.0),
                            Sense::click(),
                        );
                        let p = ui.painter();
                        if active {
                            p.rect_filled(rect, th::r(8.0), th::CARD_HOVER);
                            p.rect_filled(
                                Rect::from_min_size(rect.left_top(), Vec2::new(3.0, rect.height())),
                                th::r(2.0),
                                th::PINK,
                            );
                        } else if resp.hovered() {
                            p.rect_filled(rect, th::r(8.0), th::CARD);
                        }
                        let col = if active { th::PINK } else if resp.hovered() { th::TEXT } else { th::TEXT_DIM };

                        let sw = Rect::from_center_size(
                            rect.left_center() + Vec2::new(17.0, 0.0),
                            Vec2::splat(9.0),
                        );
                        p.rect_filled(
                            sw,
                            th::r(3.0),
                            if active || resp.hovered() { acc } else { acc.linear_multiply(0.55) },
                        );
                        p.text(
                            rect.left_center() + Vec2::new(34.0, 0.0),
                            egui::Align2::LEFT_CENTER,
                            name,
                            egui::FontId::proportional(13.5),
                            col,
                        );
                        p.text(
                            rect.right_center() - Vec2::new(10.0, 0.0),
                            egui::Align2::RIGHT_CENTER,
                            n.to_string(),
                            egui::FontId::proportional(11.0),
                            if active { th::PINK_DIM } else { th::TEXT_FAINT },
                        );
                        if resp.clicked() {
                            self.sel = i;
                            self.search.clear();
                        }
                        ui.add_space(2.0);
                    }
                });
            });
    }

    fn status(&mut self, ctx: &egui::Context) {
        let run = self.eng.running.load(Ordering::SeqCst);
        let waiting = self.eng.queue.lock().unwrap().len();
        let bytes = self.eng.done_bytes.load(Ordering::Relaxed);
        let done = self.jobs.values().filter(|j| j.phase == Phase::Done).count();
        let fail = self.jobs.values().filter(|j| j.phase == Phase::Failed).count();

        egui::TopBottomPanel::bottom("st")
            .exact_height(30.0)
            .frame(
                egui::Frame::none()
                    .fill(th::BG_SOFT)
                    .inner_margin(egui::Margin::symmetric(16.0, 0.0))
                    .stroke(Stroke::new(1.0_f32, th::LINE)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let (dot, msg) = if run > 0 {
                        (th::PINK, format!("{run} downloading · {waiting} queued"))
                    } else if waiting > 0 {
                        (th::WARN, format!("{waiting} queued"))
                    } else {
                        (th::OK, "idle".to_string())
                    };
                    let (rc, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    ui.painter().circle_filled(rc.center(), 3.5, dot);
                    ui.label(egui::RichText::new(msg).size(11.0).color(th::TEXT_DIM));
                    sep(ui);
                    ui.label(
                        egui::RichText::new(format!("{done} done"))
                            .size(11.0)
                            .color(if done > 0 { th::OK } else { th::TEXT_FAINT }),
                    );
                    if fail > 0 {
                        sep(ui);
                        ui.label(
                            egui::RichText::new(format!("{fail} failed")).size(11.0).color(th::ERR),
                        );
                    }
                    if bytes > 0 {
                        sep(ui);
                        ui.label(
                            egui::RichText::new(net::human(bytes))
                                .size(11.0)
                                .color(th::TEXT_FAINT),
                        );
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(self.root.to_string_lossy())
                                .size(11.0)
                                .color(th::TEXT_FAINT),
                        );
                        ui.label(egui::RichText::new("saving to").size(11.0).color(th::TEXT_FAINT.linear_multiply(0.7)));
                    });
                });
            });
    }

    fn body(&mut self, ctx: &egui::Context, t: f32, dt: f32) {
        let groups = self.visible();
        let searching = !self.search.trim().is_empty();

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(th::BG))
            .show(ctx, |ui| {
                let full = ui.max_rect();
                self.petals.draw(ui, full, t, dt);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(16.0);

                        if groups.is_empty() {
                            ui.add_space(70.0);
                            ui.vertical_centered(|ui| {
                                let (rc, _) =
                                    ui.allocate_exact_size(Vec2::splat(46.0), Sense::hover());
                                blossom(ui, rc.center(), 19.0, t);
                                ui.add_space(6.0);
                                ui.label(
                                    egui::RichText::new("nothing matches that")
                                        .size(14.0)
                                        .color(th::TEXT_DIM),
                                );
                            });
                            return;
                        }

                        let mut clicked: Option<(usize, usize)> = None;
                        let mut cat_all: Option<usize> = None;
                        let mut retry_scripts = false;

                        for (gi, (ci, tools)) in groups.iter().enumerate() {
                            let c = &self.cats[*ci];
                            if gi > 0 {
                                ui.add_space(22.0);
                            }

                            ui.horizontal(|ui| {
                                ui.add_space(20.0);
                                let (sr, _) =
                                    ui.allocate_exact_size(Vec2::splat(11.0), Sense::hover());
                                ui.painter().rect_filled(
                                    sr,
                                    th::r(3.0),
                                    Color32::from_rgb(c.rgb.0, c.rgb.1, c.rgb.2),
                                );
                                ui.label(
                                    egui::RichText::new(c.name)
                                        .size(16.5)
                                        .strong()
                                        .color(th::TEXT),
                                );
                                ui.label(
                                    egui::RichText::new(format!("{}", tools.len()))
                                        .size(11.0)
                                        .color(th::PINK_DIM),
                                );
                                if !searching && !c.folder.is_empty() && *ci != self.scripts_cat
                                {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.add_space(20.0);
                                        if pill(ui, "Get all", th::CARD, th::PINK).clicked() {
                                            cat_all = Some(*ci);
                                        }
                                    });
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.add_space(20.0);
                                ui.label(
                                    egui::RichText::new(c.blurb).size(11.0).color(th::TEXT_FAINT),
                                );
                            });
                            ui.add_space(12.0);

                            if *ci == self.scripts_cat && tools.is_empty() {
                                ui.horizontal(|ui| {
                                    ui.add_space(20.0);
                                    match &self.scripts {
                                        ScriptState::Loading => {
                                            spinner(ui, t);
                                            ui.label(
                                                egui::RichText::new("fetching the script list…")
                                                    .size(12.0)
                                                    .color(th::TEXT_DIM),
                                            );
                                        }
                                        ScriptState::Failed(e) => {
                                            ui.label(
                                                egui::RichText::new(format!("couldn't load: {e}"))
                                                    .size(12.0)
                                                    .color(th::ERR),
                                            );
                                            if pill(ui, "Retry", th::CARD, th::PINK).clicked() {
                                                retry_scripts = true;
                                            }
                                        }
                                        ScriptState::Ready(_) => {
                                            ui.label(
                                                egui::RichText::new("no scripts found")
                                                    .size(12.0)
                                                    .color(th::TEXT_DIM),
                                            );
                                        }
                                    }
                                });
                                ui.add_space(14.0);
                                continue;
                            }

                            let avail = ui.available_width() - 52.0;
                            let cols = ((avail / 300.0).floor() as usize).clamp(1, 4);
                            let gap = 12.0;
                            let cw = (avail - gap * (cols as f32 - 1.0)) / cols as f32;

                            for row in tools.chunks(cols) {
                                ui.horizontal(|ui| {
                                    ui.add_space(20.0);
                                    for (n, ti) in row.iter().enumerate() {
                                        if n > 0 {
                                            ui.add_space(gap);
                                        }
                                        let ents = self.ents(*ci);
                                        let Some(e) = ents.get(*ti) else { continue };

                                        let k = match e {
                                            Ent::Tool(tool) => key(&self.cats[*ci], tool),
                                            Ent::Script(sc) => sc.key(),
                                        };
                                        let info = match e {
                                            Ent::Tool(tool) => CardInfo {
                                                id: &k,
                                                name: tool.name,
                                                desc: tool.desc,
                                                badge: tool.src.badge(),
                                                page: tool.src.page(),
                                                soon: matches!(tool.src, Src::Soon),
                                                web: matches!(tool.src, Src::Web(_)),
                                                idle_hint: "click to download",
                                            },
                                            Ent::Script(sc) => CardInfo {
                                                id: &k,
                                                name: &sc.name,
                                                desc: &sc.desc,
                                                badge: sc.label,
                                                page: Some(sc.url.clone()),
                                                soon: false,
                                                web: false,
                                                idle_hint: "click to run from GitHub",
                                            },
                                        };
                                        let job = self.jobs.get(&k);
                                        if card(ui, cw, &info, job, t) {
                                            clicked = Some((*ci, *ti));
                                        }
                                    }
                                });
                                ui.add_space(gap);
                            }
                        }

                        if retry_scripts {
                            self.scripts = ScriptState::Loading;
                            self.script_rx = Some(scripts::spawn());
                        }
                        if let Some(ci) = cat_all {
                            self.queue_cat(ci);
                        }
                        if let Some((ci, ti)) = clicked {
                            self.queue_run(ci, ti, true);
                        }
                        ui.add_space(26.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("made with care  ·  sakura build")
                                    .size(10.5)
                                    .color(th::TEXT_FAINT),
                            );
                        });
                        ui.add_space(14.0);
                    });
            });
    }

    fn footer(&mut self, ctx: &egui::Context, t: f32) {
        egui::Area::new("footer".into())
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -42.0))
            .show(ctx, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = "discord.gg/meowtools";
                    let gal = ui.painter().layout_no_wrap(
                        label.to_string(),
                        egui::FontId::proportional(12.0),
                        Color32::WHITE,
                    );
                    let size = Vec2::new(gal.size().x + 48.0, 34.0);
                    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
                    let k = ui.ctx().animate_bool_with_time(
                        egui::Id::new("dc_hover"),
                        resp.hovered(),
                        0.17,
                    );
                    const BLURPLE: Color32 = Color32::from_rgb(0x58, 0x65, 0xF2);
                    const BLURPLE_HI: Color32 = Color32::from_rgb(0x6D, 0x79, 0xF6);
                    let bg = th::mix(BLURPLE, BLURPLE_HI, k);
                    let p = ui.painter();
                    p.rect_filled(rect, th::r(9.0), bg);
                    let mark = Rect::from_min_size(
                        Pos2::new(rect.left() + 11.0, rect.center().y - 9.0),
                        Vec2::splat(18.0),
                    );
                    crate::discord::draw(p, mark, Color32::WHITE, bg);
                    p.galley(
                        Pos2::new(rect.left() + 36.0, rect.center().y - gal.size().y / 2.0),
                        gal,
                        Color32::WHITE,
                    );
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        net::open("https://discord.gg/meowtools");
                    }
                    resp.on_hover_text("https://discord.gg/meowtools");

                    ui.add_space(10.0);

                    let made = "made for ";
                    let site = "sstiers.cc";
                    let g1 = ui.painter().layout_no_wrap(
                        made.to_string(),
                        egui::FontId::proportional(11.5),
                        th::TEXT_FAINT,
                    );
                    let g2 = ui.painter().layout_no_wrap(
                        site.to_string(),
                        egui::FontId::new(11.5, th::bold()),
                        th::PINK,
                    );
                    let (w1, w2) = (g1.size().x, g2.size().x);
                    let w = w1 + w2 + 4.0;
                    let (r2, resp2) = ui.allocate_exact_size(Vec2::new(w, 34.0), Sense::click());
                    let p = ui.painter();
                    let y = r2.center().y - g1.size().y / 2.0;
                    p.galley(Pos2::new(r2.left(), y), g1, th::TEXT_FAINT);
                    let hot = resp2.hovered();
                    let sx = r2.left() + w1 + 4.0;
                    p.galley(
                        Pos2::new(sx, y),
                        g2,
                        if hot { th::PINK } else { th::PINK_DIM },
                    );
                    if hot {
                        let uy = y + 14.0;
                        p.line_segment(
                            [Pos2::new(sx, uy), Pos2::new(r2.right(), uy)],
                            Stroke::new(1.0_f32, th::PINK),
                        );
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp2.clicked() {
                        net::open("https://sstiers.cc");
                    }
                    let _ = (t, w2);
                });
            });
    }

    fn confirm(&mut self, ctx: &egui::Context) {
        let Some(list) = self.confirm_delete.clone() else { return };
        let mut close = false;
        let mut go = false;
        let mut drop_one: Option<PathBuf> = None;

        egui::Area::new("dim".into())
            .fixed_pos(Pos2::ZERO)
            .order(egui::Order::Middle)
            .show(ctx, |ui| {
                let r = ctx.screen_rect();
                ui.painter().rect_filled(r, th::r(0.0), Color32::from_black_alpha(190));
                ui.allocate_rect(r, Sense::click());
            });

        egui::Window::new("delete-all")
            .title_bar(false)
            .resizable(false)
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                egui::Frame::none()
                    .fill(th::BG_SOFT)
                    .stroke(Stroke::new(1.0_f32, th::ERR.linear_multiply(0.7)))
                    .rounding(th::r(12.0))
                    .inner_margin(egui::Margin::symmetric(22.0, 18.0)),
            )
            .show(ctx, |ui| {
                ui.set_max_width(430.0);
                ui.label(
                    egui::RichText::new("Delete everything SSTool downloaded?")
                        .size(15.0)
                        .family(th::bold())
                        .color(th::TEXT),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("These folders will be removed for good:")
                        .size(11.5)
                        .color(th::TEXT_DIM),
                );
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .max_height(240.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for d in &list {
                            ui.horizontal(|ui| {
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(d.to_string_lossy().to_string())
                                        .size(11.5)
                                        .color(th::WARN),
                                );
                                ui.label(
                                    egui::RichText::new(format!("({} files)", count_files(d)))
                                        .size(10.5)
                                        .color(th::TEXT_FAINT),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.add_space(2.0);
                                    if trash_btn(ui, d.to_string_lossy().as_ref()) {
                                        drop_one = Some(d.clone());
                                    }
                                });
                            });
                            ui.add_space(3.0);
                        }
                    });
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    let all = if list.len() == 1 { "Delete it" } else { "Delete all of them" };
                    if pill(ui, all, th::ERR.linear_multiply(0.35), Color32::WHITE).clicked() {
                        go = true;
                    }
                    if pill(ui, "Cancel", th::CARD, th::TEXT).clicked() {
                        close = true;
                    }
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("or remove one with its bin icon")
                            .size(10.5)
                            .color(th::TEXT_FAINT),
                    );
                });
            });

        if let Some(d) = drop_one {
            let name = d
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| d.to_string_lossy().to_string());
            match std::fs::remove_dir_all(&d) {
                Ok(()) => self.say(format!("{name} deleted"), th::OK),
                Err(e) => self.say(format!("{name}: {e}"), th::ERR),
            }
            let left: Vec<PathBuf> = list.into_iter().filter(|p| *p != d).collect();
            self.jobs.clear();
            self.root = pick_root();
            self.confirm_delete = if left.is_empty() { None } else { Some(left) };
            return;
        }
        if go {
            let mut gone = 0;
            for d in &list {
                if std::fs::remove_dir_all(d).is_ok() {
                    gone += 1;
                }
            }
            self.jobs.clear();
            self.root = pick_root();
            self.say(format!("{gone} folder(s) deleted"), th::OK);
            close = true;
        }
        if close {
            self.confirm_delete = None;
        }
    }

    fn toasts(&mut self, ctx: &egui::Context, t: f32) {
        if self.toast.is_empty() {
            return;
        }
        let items: Vec<(String, Color32, f32)> = self.toast.clone();
        egui::Area::new("toasts".into())
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -44.0))
            .interactable(false)
            .show(ctx, |ui| {
                ui.with_layout(Layout::bottom_up(Align::Max), |ui| {
                    for (msg, col, end) in items.iter().rev() {
                        let fade = ((end - t) / 0.6).clamp(0.0, 1.0);
                        egui::Frame::none()
                            .fill(th::CARD.linear_multiply(fade))
                            .stroke(Stroke::new(1.0_f32, col.linear_multiply(fade * 0.7)))
                            .rounding(th::r(9.0))
                            .inner_margin(egui::Margin::symmetric(13.0, 8.0))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(msg)
                                        .size(12.0)
                                        .color(col.linear_multiply(fade)),
                                );
                            });
                        ui.add_space(6.0);
                    }
                });
            });
    }
}

fn spinner(ui: &mut egui::Ui, t: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
    let c = rect.center();
    let p = ui.painter();
    for i in 0..8 {
        let a = t * 3.0 + i as f32 / 8.0 * std::f32::consts::TAU;
        let fade = 1.0 - i as f32 / 8.0;
        p.circle_filled(
            c + Vec2::new(a.cos(), a.sin()) * 6.0,
            1.7,
            th::PINK.linear_multiply(fade * 0.9),
        );
    }
}

fn trash_btn(ui: &mut egui::Ui, id: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(26.0, 22.0), Sense::click());
    let k = ui
        .ctx()
        .animate_bool_with_time(egui::Id::new(("trash", id)), resp.hovered(), 0.12);
    let p = ui.painter();
    if k > 0.0 {
        p.rect_filled(rect, th::r(6.0), th::ERR.linear_multiply(0.18 * k));
    }
    let col = th::mix(th::TEXT_DIM, th::ERR, k);
    let st = Stroke::new(1.3_f32, col);

    let s = 1.0;
    let o = rect.center() - Vec2::new(8.0 * s, 8.0 * s);
    let at = |x: f32, y: f32| Pos2::new(o.x + x * s, o.y + y * s);
    let lift = -1.2 * k;

    p.line_segment([at(6.0, 3.4 + lift), at(6.0, 2.0 + lift)], st);
    p.line_segment([at(6.0, 2.0 + lift), at(10.0, 2.0 + lift)], st);
    p.line_segment([at(10.0, 2.0 + lift), at(10.0, 3.4 + lift)], st);
    p.line_segment([at(2.6, 3.9 + lift), at(13.4, 3.9 + lift)], st);

    p.line_segment([at(3.9, 5.2), at(4.8, 13.8)], st);
    p.line_segment([at(12.1, 5.2), at(11.2, 13.8)], st);
    p.line_segment([at(4.8, 13.8), at(11.2, 13.8)], st);

    p.line_segment([at(6.6, 6.8), at(6.8, 12.2)], st);
    p.line_segment([at(9.4, 6.8), at(9.2, 12.2)], st);

    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let hit = resp.clicked();
    resp.on_hover_text("delete just this folder");
    hit
}

fn clear_btn(ui: &mut egui::Ui) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::click());
    let c = rect.center();
    let k = 3.5;
    let col = if resp.hovered() { th::PINK } else { th::TEXT_FAINT };
    let p = ui.painter();
    if resp.hovered() {
        p.circle_filled(c, 8.0, th::PINK_DEEP.linear_multiply(0.22));
    }
    let st = Stroke::new(1.4_f32, col);
    p.line_segment([c + Vec2::new(-k, -k), c + Vec2::new(k, k)], st);
    p.line_segment([c + Vec2::new(k, -k), c + Vec2::new(-k, k)], st);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn sep(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(1.0, 12.0), Sense::hover());
    ui.painter().rect_filled(r, th::r(0.0), th::LINE);
}

fn pill(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) -> egui::Response {
    let gal = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(12.0),
        fg,
    );
    let size = Vec2::new(gal.size().x + 24.0, 28.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let hov = resp.hovered();
    let p = ui.painter();
    p.rect_filled(
        rect,
        th::r(8.0),
        if hov { bg.linear_multiply(1.35) } else { bg },
    );
    p.rect_stroke(
        rect,
        th::r(8.0),
        Stroke::new(1.0_f32, if hov { th::PINK_DIM } else { th::LINE }),
    );
    p.galley(
        rect.center() - gal.size() / 2.0,
        gal,
        fg,
    );
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub struct CardInfo<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub desc: &'a str,
    pub badge: &'a str,
    pub page: Option<String>,
    pub soon: bool,
    pub web: bool,

    pub idle_hint: &'a str,
}

fn card(ui: &mut egui::Ui, w: f32, info: &CardInfo, job: Option<&Job>, t: f32) -> bool {
    let h = 104.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
    let hov = resp.hovered();

    let k = ui
        .ctx()
        .animate_bool_with_time(egui::Id::new(("cardhover", info.id)), hov, 0.17);
    let phase = job.map(|j| j.phase).unwrap_or(Phase::Idle);
    let p = ui.painter_at(rect);

    let (accent, label) = match phase {
        Phase::Done => (th::OK, "done"),
        Phase::Failed => (th::ERR, "failed"),
        Phase::Queued => (th::WARN, "queued"),
        Phase::Resolving => (th::PINK, "resolving"),
        Phase::Downloading => (th::PINK, "downloading"),
        Phase::Extracting => (th::PINK, "extracting"),
        Phase::Skipped => (th::TEXT_FAINT, "skipped"),
        Phase::Idle => (th::TEXT_FAINT, ""),
    };
    let soon = info.soon;
    let live = matches!(phase, Phase::Resolving | Phase::Downloading | Phase::Extracting);

    let warm = if soon { k * 0.35 } else { k };
    let bg = th::mix(th::CARD, th::CARD_HOVER, warm);
    p.rect_filled(rect, th::r(11.0), bg);
    let edge = if live {
        let b = 0.55 + 0.45 * (t * 3.0).sin();
        th::PINK.linear_multiply(b)
    } else if phase == Phase::Done {
        th::mix(th::OK.linear_multiply(0.55), th::OK, warm)
    } else if phase == Phase::Failed {
        th::mix(th::ERR.linear_multiply(0.6), th::ERR, warm)
    } else {
        th::mix(th::LINE, th::LINE_HOT, warm)
    };
    p.rect_stroke(rect, th::r(11.0), Stroke::new(1.0_f32, edge));

    let pad = 13.0;
    let x = rect.left() + pad;
    let mut y = rect.top() + 12.0;

    let title_col = if soon {
        th::TEXT_FAINT
    } else {
        th::mix(th::TEXT_DIM, th::TEXT, warm)
    };
    let gal = p.layout(
        info.name.to_string(),
        egui::FontId::proportional(14.0),
        title_col,
        w - pad * 2.0 - 76.0,
    );
    p.galley(Pos2::new(x, y), gal, title_col);

    let b = info.badge;
    let bgal = p.layout_no_wrap(
        b.to_uppercase(),
        egui::FontId::proportional(9.0),
        Color32::WHITE,
    );
    let brect = Rect::from_min_size(
        Pos2::new(rect.right() - pad - bgal.size().x - 16.0, y + 1.0),
        Vec2::new(bgal.size().x + 16.0, 17.0),
    );
    p.rect_filled(brect, Rounding::same(8.5), th::BADGE_BG);
    p.rect_stroke(
        brect,
        Rounding::same(8.5),
        Stroke::new(
            1.0_f32,
            th::mix(
                th::PINK_DEEP.linear_multiply(if soon { 0.45 } else { 0.8 }),
                th::LINE_HOT,
                warm,
            ),
        ),
    );
    p.galley(
        Pos2::new(brect.left() + 8.0, brect.top() + 3.0),
        bgal,
        if soon { th::TEXT_DIM } else { Color32::WHITE },
    );

    y += 24.0;

    let desc_col = th::mix(th::TEXT_FAINT, th::TEXT_DIM, warm);
    let dgal = p.layout(
        info.desc.to_string(),
        egui::FontId::proportional(11.5),
        desc_col,
        w - pad * 2.0,
    );
    p.galley(Pos2::new(x, y), dgal, desc_col);

    let fy = rect.bottom() - 26.0;
    let bar = Rect::from_min_size(Pos2::new(x, fy), Vec2::new(w - pad * 2.0, 4.0));

    if live {
        let frac = job.and_then(|j| j.frac());
        p.rect_filled(bar, Rounding::same(2.0), th::LINE);
        match frac {
            Some(f) => {
                p.rect_filled(
                    Rect::from_min_size(bar.min, Vec2::new(bar.width() * f, bar.height())),
                    Rounding::same(2.0),
                    th::PINK,
                );
            }
            None => {
                let ww = bar.width() * 0.3;
                let off = ((t * 0.55).fract()) * (bar.width() + ww) - ww;
                let a = bar.left() + off.max(0.0);
                let bx = (bar.left() + off + ww).min(bar.right());
                if bx > a {
                    p.rect_filled(
                        Rect::from_min_max(Pos2::new(a, bar.top()), Pos2::new(bx, bar.bottom())),
                        Rounding::same(2.0),
                        th::PINK,
                    );
                }
            }
        }
        let note = job.map(|j| j.note.clone()).unwrap_or_default();
        let pct = job
            .and_then(|j| j.frac())
            .map(|f| format!("{:.0}%", f * 100.0))
            .unwrap_or_else(|| label.to_string());
        p.text(
            Pos2::new(x, fy + 8.0),
            egui::Align2::LEFT_TOP,
            trim(&note, 30),
            egui::FontId::proportional(10.0),
            th::TEXT_FAINT,
        );
        p.text(
            Pos2::new(rect.right() - pad, fy + 8.0),
            egui::Align2::RIGHT_TOP,
            pct,
            egui::FontId::proportional(10.0),
            th::PINK,
        );
    } else {
        let msg = match phase {
            Phase::Done => job.map(|j| j.note.clone()).unwrap_or_else(|| "done".into()),
            Phase::Failed => job.map(|j| j.note.clone()).unwrap_or_else(|| "failed".into()),
            Phase::Queued => "waiting for a slot".into(),
            _ if soon => "coming soon".into(),
            _ if info.web => "opens in your browser".into(),
            _ if hov => info.idle_hint.to_string(),
            _ => String::new(),
        };
        let col = match phase {
            Phase::Done => th::OK,
            Phase::Failed => th::ERR,
            Phase::Queued => th::WARN,
            _ if hov => th::PINK_DIM,
            _ => th::TEXT_FAINT,
        };
        if !msg.is_empty() {
            p.text(
                Pos2::new(x, fy + 2.0),
                egui::Align2::LEFT_TOP,
                trim(&msg, 46),
                egui::FontId::proportional(10.5),
                col,
            );
        }
        if !label.is_empty() && phase != Phase::Idle {
            p.text(
                Pos2::new(rect.right() - pad, fy + 2.0),
                egui::Align2::RIGHT_TOP,
                label,
                egui::FontId::proportional(10.0),
                accent,
            );
        }
    }

    if hov && !soon {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if resp.clicked() && ui.input(|i| i.modifiers.ctrl) {
        if let Some(u) = &info.page {
            net::open(u);
        }
        return false;
    }
    if let Some(u) = &info.page {
        resp.clone().on_hover_text(u.clone());
    }

    resp.clicked()
}

fn trim(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n.saturating_sub(1)).collect::<String>() + "…"
    }
}

fn blossom(ui: &egui::Ui, c: Pos2, r: f32, t: f32) {
    let p = ui.painter();
    let spin = t * 0.22;

    let n = 9;
    let mut local: Vec<(f32, f32)> = Vec::with_capacity(n * 2 + 1);
    for i in 0..=n {
        let u = i as f32 / n as f32;
        local.push(((std::f32::consts::PI * u * 0.94).sin().powf(0.62) * 0.42, -u));
    }
    local.push((0.0, -0.80));
    for i in (0..=n).rev() {
        let u = i as f32 / n as f32;
        local.push((-(std::f32::consts::PI * u * 0.94).sin().powf(0.62) * 0.42, -u));
    }

    for k in 0..5 {
        let a = spin + k as f32 / 5.0 * std::f32::consts::TAU;
        let (ca, sa) = (a.cos(), a.sin());
        let pts: Vec<Pos2> = local
            .iter()
            .map(|(lx, ly)| {
                let (x, y) = (lx * r, ly * r);
                Pos2::new(c.x + x * ca - y * sa, c.y + x * sa + y * ca)
            })
            .collect();
        p.add(egui::Shape::Path(egui::epaint::PathShape {
            points: pts,
            closed: true,
            fill: th::PETAL.linear_multiply(0.92),
            stroke: Stroke::new(1.0_f32, th::PINK_DEEP.linear_multiply(0.55)).into(),
        }));
    }
    p.circle_filled(c, r * 0.19, th::WARN);
    p.circle_filled(c, r * 0.09, Color32::from_rgb(0xFF, 0xF0, 0xC0));
}
