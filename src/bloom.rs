use crate::theme as th;
use eframe::egui::{self, text::LayoutJob, Align2, Color32, FontId, Pos2, Rect, TextFormat};

pub const DURATION: f32 = 9.2;
const BLOW: f32 = 6.9;
const TYPED: &str = "sstiers()";
const TITLE: &str = "S S T I E R S";
const SUB: &str = "forensic toolkit";
const MESSAGE: &[u8] = b"sstiers ";
const RAMP: &[u8] = b".:;=+*xo%#&@";
const GLITCH: &[u8] = b"01<>{}[]#$%&*+=?!/\\|";

const U: usize = 34;
const V: usize = 21;
const NC: usize = 900;
const ELEV: f32 = 0.959_931;

const BANDS: [Color32; 8] = [
    Color32::from_rgb(0x9c, 0x42, 0x6c),
    Color32::from_rgb(0xc2, 0x54, 0x88),
    Color32::from_rgb(0xdc, 0x6e, 0xa4),
    Color32::from_rgb(0xec, 0x86, 0xb0),
    Color32::from_rgb(0xfb, 0xa4, 0xc4),
    Color32::from_rgb(0xff, 0xc6, 0xdc),
    Color32::from_rgb(0xff, 0xea, 0xf4),
    Color32::from_rgb(0xff, 0xd9, 0x8a),
];
const GOLD: u8 = 7;

const LAYERS: [(usize, f32, f32, f32, f32, f32, f32, f32, f32); 4] = [
    (6, 1.00, 0.34, 80.0, 2.0, 5.0, 0.70, 0.0, 1.00),
    (6, 0.80, 0.30, 58.0, 2.3, 5.3, 0.50, 0.523_6, 0.95),
    (5, 0.62, 0.27, 40.0, 2.6, 5.6, 0.35, 0.30, 0.90),
    (4, 0.46, 0.24, 26.0, 2.9, 5.9, 0.20, 0.90, 0.85),
];

struct Rng(u32);
impl Rng {
    fn f(&mut self) -> f32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        (x >> 8) as f32 / 16_777_216.0
    }
    fn range(&mut self, a: f32, b: f32) -> f32 {
        a + (b - a) * self.f()
    }

    fn gauss(&mut self) -> f32 {
        (self.f() + self.f() + self.f() - 1.5) * 1.155
    }
}

struct Petal {
    ct: f32,
    st: f32,
    len: f32,
    wid: f32,
    open: f32,
    t0: f32,
    t1: f32,
    curl: f32,
    tint: f32,
    delay: f32,
    jit: Vec<[f32; 3]>,
    pid: Vec<u32>,
}

#[derive(Clone, Copy, Default)]
struct Cell {
    depth: f32,
    lum: f32,
    band: u8,
    flying: bool,
    pid: u32,
    on: bool,
}

pub struct Bloom {
    pet: Vec<Petal>,
    cpt: Vec<(f32, f32, f32, [f32; 3], u32)>,
    uu: Vec<f32>,
    vv: Vec<f32>,
    wprof: Vec<f32>,
    ao: Vec<Vec<f32>>,
    utone: Vec<f32>,
    cells: Vec<Cell>,
    cols: usize,
    rows: usize,
    rng: Rng,
    pub t: f32,
}

fn ss(a: f32, b: f32, x: f32) -> f32 {
    let k = ((x - a) / (b - a)).clamp(0.0, 1.0);
    k * k * (3.0 - 2.0 * k)
}

fn norm(v: [f32; 3]) -> [f32; 3] {
    let m = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt().max(1e-9);
    [v[0] / m, v[1] / m, v[2] / m]
}

impl Bloom {
    pub fn new() -> Self {
        let mut r = Rng(0x9E37_79B9);
        let mut pet = Vec::new();
        for (li, &(n, l, wd, op, t0, t1, curl, az, tint)) in LAYERS.iter().enumerate() {
            for k in 0..n {
                let th_ = az + std::f32::consts::TAU * k as f32 / n as f32 + r.range(-0.08, 0.08);
                pet.push(Petal {
                    ct: th_.cos(),
                    st: th_.sin(),
                    len: l * r.range(0.95, 1.05),
                    wid: wd,
                    open: op.to_radians(),
                    t0: t0 + r.range(-0.1, 0.1),
                    t1,
                    curl,
                    tint: tint * r.range(0.85, 1.1),
                    delay: BLOW + 0.22 * li as f32 + r.range(0.0, 0.35),
                    jit: (0..U * V)
                        .map(|_| [r.gauss() * 0.6, r.gauss() * 0.6, r.gauss() * 0.9])
                        .collect(),
                    pid: (0..U * V).map(|_| (r.f() * 10_000.0) as u32).collect(),
                });
            }
        }
        let cpt = (0..NC)
            .map(|k| {
                let rr = ((k as f32 + 0.5) / NC as f32).sqrt();
                let a = k as f32 * 2.399_963_2;
                (
                    rr,
                    a.cos(),
                    a.sin(),
                    [r.gauss() * 0.5, r.gauss() * 0.5, r.gauss() * 0.9],
                    (r.f() * 10_000.0) as u32,
                )
            })
            .collect();

        let uu: Vec<f32> = (0..U).map(|i| i as f32 / (U - 1) as f32).collect();
        let vv: Vec<f32> = (0..V).map(|i| -1.0 + 2.0 * i as f32 / (V - 1) as f32).collect();
        let wprof = uu
            .iter()
            .map(|u| (std::f32::consts::PI * u.powf(1.6)).sin().powf(0.7))
            .collect();
        let ao = uu
            .iter()
            .map(|u| {
                vv.iter()
                    .map(|v| (0.25 + 0.75 * u.powf(0.8)) * (1.0 - 0.35 * v.abs().powi(3)))
                    .collect()
            })
            .collect();
        let utone = uu.iter().map(|u| 0.30 + 0.70 * u).collect();

        Self {
            pet,
            cpt,
            uu,
            vv,
            wprof,
            ao,
            utone,
            cells: Vec::new(),
            cols: 0,
            rows: 0,
            rng: Rng(5),
            t: 0.0,
        }
    }

    fn build(&mut self, t: f32, w: f32, h: f32, cw: f32, ch: f32) {
        let (cols, rows) = (self.cols, self.rows);
        for c in self.cells.iter_mut() {
            c.on = false;
        }
        let s0 = ss(0.9, 2.4, t);
        if s0 <= 0.0 {
            return;
        }
        let s = s0 * (1.0 + 0.02 * (std::f32::consts::TAU * (t - 5.4) / 2.4).sin() * ss(5.4, 6.2, t));

        let yaw = 0.4 + 0.32 * t;
        let (cy_, sy_) = (yaw.cos(), yaw.sin());
        let (hw, cyy) = (w * 0.5, h * 0.56);
        let scale = w.min(h) * 0.34;
        let light = norm([-0.45, -0.75, 0.9]);
        let cam_d = [0.0, -ELEV.cos(), ELEV.sin()];
        let cam_u = [0.0, ELEV.sin(), ELEV.cos()];
        let half = norm([
            light[0] + cam_d[0],
            light[1] + cam_d[1],
            light[2] + cam_d[2],
        ]);
        let wind = [1.7f32, 0.0, 0.75];
        let du = 1.0 / (U - 1) as f32;

        for p in &self.pet {
            let prog = ss(p.t0, p.t1, t);
            let a0 = 6f32.to_radians();
            let alpha = a0 + (p.open - a0) * prog;
            let curl = p.curl * prog;
            let tau = (t - p.delay).max(0.0);
            let brk = (tau - 0.3).max(0.0);
            let fade = (1.0 - tau / 1.5).clamp(0.0, 1.0);
            if fade <= 0.0 {
                continue;
            }
            let flying = brk > 0.0;
            let wd = [
                wind[0] * tau * tau * 1.5,
                wind[1] * tau * tau * 1.5,
                wind[2] * tau * tau * 1.5,
            ];
            let jsc = brk.powf(1.5) * 0.9;

            let (mut rho, mut z) = (0.0f32, 0.0f32);
            for iu in 0..U {
                let u = self.uu[iu];
                let phi = alpha * (0.25 + 0.75 * u) + curl * u * u;
                let (sp, cp) = (phi.sin(), phi.cos());
                rho += sp * du * p.len;
                z += cp * du * p.len;
                let wv = p.wid * self.wprof[iu];
                let tone = self.utone[iu] * p.tint;
                let (nx0, ny0, nz0) = (-cp * p.ct, -cp * p.st, sp);

                for iv in 0..V {
                    let v = self.vv[iv];
                    let offt = v * wv;
                    let offn = 0.55 * v * v * wv;
                    let rr = 0.04 + rho - offn * cp;
                    let zz0 = z + offn * sp;
                    let mut x = (rr * p.ct - offt * p.st) * s;
                    let mut y = (rr * p.st + offt * p.ct) * s;
                    let mut zz = zz0 * s;
                    let (x2, y2) = (x * cy_ - y * sy_, x * sy_ + y * cy_);
                    x = x2;
                    y = y2;
                    let (mut nx, mut ny) = (nx0 * cy_ - ny0 * sy_, nx0 * sy_ + ny0 * cy_);
                    let mut nz = nz0;

                    let k = iu * V + iv;
                    let pid = p.pid[k];
                    if flying {
                        if pid % 9 != 0 {
                            continue;
                        }
                        let j = p.jit[k];
                        x += wd[0] + j[0] * jsc;
                        y += wd[1] + j[1] * jsc;
                        zz += wd[2] + j[2] * jsc + 0.1 * (tau * 5.0 + (pid % 7) as f32).sin() * brk;
                    }

                    let depth = x * cam_d[0] + y * cam_d[1] + zz * cam_d[2];

                    if !(depth < 4.5) {
                        continue;
                    }
                    let kk = 5.0 / (5.0 - depth);
                    let fx = (hw + x * kk * scale) / cw;
                    let sy2 = (x * cam_u[0] + y * cam_u[1] + zz * cam_u[2]) * kk;
                    let fy = (cyy - sy2 * scale) / ch;
                    if !fx.is_finite() || !fy.is_finite() {
                        continue;
                    }
                    let cx = fx as i32;
                    if cx < 0 || cx >= cols as i32 {
                        continue;
                    }
                    let ry = fy as i32;
                    if ry < 0 || ry >= rows as i32 {
                        continue;
                    }

                    let mut nd = nx * cam_d[0] + ny * cam_d[1] + nz * cam_d[2];
                    if nd < 0.0 {
                        nx = -nx;
                        ny = -ny;
                        nz = -nz;
                        nd = -nd;
                    }
                    let diff = (nx * light[0] + ny * light[1] + nz * light[2]).max(0.0);
                    let sp2 = nx * half[0] + ny * half[1] + nz * half[2];
                    let spec = if sp2 > 0.0 { sp2.powi(24) } else { 0.0 };
                    let rim = 1.0 - nd;
                    let mut lum = (0.30 + 0.95 * diff + 0.32 * rim * rim)
                        * (0.40 + 0.60 * self.ao[iu][iv]);
                    let dof = 0.62 + 0.38 * ((depth + 0.8) / 1.6).clamp(0.0, 1.0);
                    lum = ((lum + 0.45 * spec) * dof * fade).min(1.0);
                    if lum <= 0.04 {
                        continue;
                    }

                    let idx = ry as usize * cols + cx as usize;
                    let cell = &mut self.cells[idx];
                    if !cell.on || depth > cell.depth {
                        let b = (lum.powf(0.85) * 6.2 * (0.78 + 0.30 * tone)) as i32;
                        *cell = Cell {
                            depth,
                            lum,
                            band: b.clamp(0, 6) as u8,
                            flying,
                            pid,
                            on: true,
                        };
                    }
                }
            }
        }

        let ctau = (t - (BLOW + 1.15)).max(0.0);
        let cbrk = (ctau - 0.3).max(0.0);
        let cfade = (1.0 - ctau / 1.5).clamp(0.0, 1.0);
        if cfade > 0.0 {
            let rc = 0.19 * ss(2.8, 5.2, t) * s;
            let lift = 0.10 + 0.10 * ss(2.8, 5.2, t);
            let wd = [
                wind[0] * ctau * ctau * 1.5,
                wind[1] * ctau * ctau * 1.5,
                wind[2] * ctau * ctau * 1.5,
            ];
            let jsc = cbrk.powf(1.5) * 0.9;
            let flying = cbrk > 0.0;
            for &(rr, ca, sa, j, pid) in &self.cpt {
                if flying && pid % 9 != 0 {
                    continue;
                }
                let (mut x, mut y) = (rr * rc * ca, rr * rc * sa);
                let mut zz = lift * (1.0 - rr * rr) * s;
                let (x2, y2) = (x * cy_ - y * sy_, x * sy_ + y * cy_);
                x = x2;
                y = y2;
                if flying {
                    x += wd[0] + j[0] * jsc;
                    y += wd[1] + j[1] * jsc;
                    zz += wd[2] + j[2] * jsc;
                }
                let depth = x * cam_d[0] + y * cam_d[1] + zz * cam_d[2];
                if !(depth < 4.5) {
                    continue;
                }
                let kk = 5.0 / (5.0 - depth);
                let fx = (hw + x * kk * scale) / cw;
                let sy2 = (x * cam_u[0] + y * cam_u[1] + zz * cam_u[2]) * kk;
                let fy = (cyy - sy2 * scale) / ch;
                if !fx.is_finite() || !fy.is_finite() {
                    continue;
                }
                let (cx, ry) = (fx as i32, fy as i32);
                if cx < 0 || cx >= cols as i32 || ry < 0 || ry >= rows as i32 {
                    continue;
                }
                let idx = ry as usize * cols + cx as usize;
                let cell = &mut self.cells[idx];
                if !cell.on || depth > cell.depth {
                    *cell = Cell {
                        depth,
                        lum: 0.92 * cfade,
                        band: GOLD,
                        flying,
                        pid,
                        on: true,
                    };
                }
            }
        }
    }

    pub fn bench(&mut self, cols: usize, rows: usize, iters: usize) -> f32 {
        self.cols = cols;
        self.rows = rows;
        self.cells = vec![Cell::default(); cols * rows];
        let start = std::time::Instant::now();
        for i in 0..iters {
            let t = 1.0 + (i % 80) as f32 * 0.1;
            self.build(t, 1240.0, 820.0, 8.6, 20.0);
        }
        start.elapsed().as_secs_f32() * 1000.0 / iters as f32
    }

    pub fn show(&mut self, ui: &mut egui::Ui, rect: Rect, t: f32) -> bool {
        self.t = t;

        const TARGET_COLS: f32 = 142.0;
        let mut size = (rect.width() / TARGET_COLS / 0.62).clamp(8.0, 22.0);
        let mut font = FontId::monospace(size);
        let mut cw = ui.fonts(|f| f.glyph_width(&font, 'M')).max(1.0);

        size = (size * (rect.width() / TARGET_COLS) / cw).clamp(8.0, 22.0);
        font = FontId::monospace(size);
        let (cwm, ch) = ui.fonts(|f| {
            (
                f.glyph_width(&font, 'M').max(1.0),
                f.row_height(&font).max(1.0),
            )
        });
        cw = cwm;
        let cols = ((rect.width() / cw) as usize).clamp(20, 200);
        let rows = ((rect.height() / ch) as usize).clamp(12, 90);
        if cols != self.cols || rows != self.rows {
            self.cols = cols;
            self.rows = rows;
            self.cells = vec![Cell::default(); cols * rows];
        }

        let p = ui.painter_at(rect);
        p.rect_filled(rect, th::r(0.0), Color32::BLACK);
        self.build(t, rect.width(), rect.height(), cw, ch);

        let glitch_t = t < 2.6;
        let mlen = MESSAGE.len();
        let nramp = RAMP.len() - 1;

        for ry in 0..rows {
            let base = ry * cols;
            if !self.cells[base..base + cols].iter().any(|c| c.on) {
                continue;
            }
            let mut job = LayoutJob::default();
            let mut run = String::new();
            let mut run_band: i32 = -1;
            for cx in 0..cols {
                let c = self.cells[base + cx];
                let (ch_, band) = if !c.on {
                    (b' ', -1)
                } else {
                    let g = if c.flying {
                        let m = MESSAGE[(c.pid as usize) % mlen];
                        if m == b' ' { b'.' } else { m }
                    } else if c.lum > 0.90 {
                        let m = MESSAGE[(base + cx) % mlen];
                        if m == b' ' { RAMP[nramp] } else { m }
                    } else if glitch_t && self.rng.f() < 0.10 {
                        GLITCH[(self.rng.f() * GLITCH.len() as f32) as usize % GLITCH.len()]
                    } else {
                        RAMP[((c.lum * nramp as f32) as usize).min(nramp)]
                    };
                    (g, c.band as i32)
                };
                if band != run_band && !run.is_empty() {
                    push_run(&mut job, &run, run_band, &font);
                    run.clear();
                }
                run_band = band;
                run.push(ch_ as char);
            }
            if !run.is_empty() {
                push_run(&mut job, &run, run_band, &font);
            }
            let galley = ui.fonts(|f| f.layout_job(job));
            p.galley(
                Pos2::new(rect.left(), rect.top() + ry as f32 * ch),
                galley,
                Color32::WHITE,
            );
        }

        self.overlay(&p, rect, t, ch);
        t >= DURATION
    }

    fn overlay(&mut self, p: &egui::Painter, rect: Rect, t: f32, ch: f32) {
        let mid = Pos2::new(rect.center().x, rect.top() + rect.height() * 0.54);
        let blink = (t * 2.2) % 1.0 < 0.55;
        let line = if t < 0.30 {
            if blink { "_".to_string() } else { String::new() }
        } else if t < 0.95 {
            let n = (((t - 0.30) / 0.65) * TYPED.len() as f32) as usize + 1;
            format!("{}_", &TYPED[..n.min(TYPED.len())])
        } else if t < 1.45 {
            let f = 1.0 - (t - 0.95) / 0.5;
            let mut out = String::new();
            for c in TYPED.chars() {
                if self.rng.f() >= f + 0.25 {
                    continue;
                }
                out.push(if self.rng.f() < 0.6 {
                    GLITCH[(self.rng.f() * GLITCH.len() as f32) as usize % GLITCH.len()] as char
                } else {
                    c
                });
            }
            out
        } else {
            String::new()
        };
        if !line.is_empty() {
            p.text(
                mid,
                Align2::CENTER_CENTER,
                line,
                FontId::monospace(11.0),
                Color32::from_rgb(0xdc, 0xe6, 0xff),
            );
        }

        if t > BLOW + 0.5 {
            let k = ((t - BLOW - 0.5) / 1.1).min(1.0);
            let n = (k * TITLE.len() as f32) as usize;
            let y = rect.top() + rect.height() * 0.86;
            p.text(
                Pos2::new(rect.center().x, y),
                Align2::CENTER_CENTER,
                &TITLE[..n.min(TITLE.len())],
                FontId::new(22.0, th::bold()),
                th::PINK,
            );
            if k > 0.85 {
                p.text(
                    Pos2::new(rect.center().x, y + 26.0),
                    Align2::CENTER_CENTER,
                    SUB,
                    FontId::proportional(11.0),
                    th::TEXT_FAINT,
                );
            }
        }
        if t < DURATION - 0.9 {
            p.text(
                Pos2::new(rect.right() - 14.0, rect.bottom() - 12.0),
                Align2::RIGHT_BOTTOM,
                "click or press a key to skip",
                FontId::proportional(10.5),
                Color32::from_rgb(0x3b, 0x2b, 0x36),
            );
        }
        let _ = ch;
    }
}

fn push_run(job: &mut LayoutJob, run: &str, band: i32, font: &FontId) {
    let col = if band < 0 {
        Color32::TRANSPARENT
    } else {
        BANDS[band as usize]
    };
    job.append(
        run,
        0.0,
        TextFormat {
            font_id: font.clone(),
            color: col,
            ..Default::default()
        },
    );
}
