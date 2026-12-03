use egui::{epaint::PathShape, Color32, Context, Pos2, Rounding, Shape, Stroke, Vec2};

pub const BG: Color32 = Color32::BLACK;
pub const BG_SOFT: Color32 = Color32::from_rgb(0x06, 0x03, 0x05);
pub const PANEL: Color32 = Color32::from_rgb(0x09, 0x05, 0x08);

pub const CARD: Color32 = Color32::from_rgb(0x0B, 0x07, 0x09);
pub const CARD_HOVER: Color32 = Color32::from_rgb(0x5E, 0x34, 0x46);
pub const LINE: Color32 = Color32::from_rgb(0x33, 0x21, 0x2C);
pub const LINE_HOT: Color32 = Color32::from_rgb(0xFF, 0xA8, 0xC8);

pub const PINK: Color32 = Color32::from_rgb(0xFF, 0xA8, 0xC8);
pub const PINK_DEEP: Color32 = Color32::from_rgb(0xF0, 0x6C, 0xA0);
pub const PINK_DIM: Color32 = Color32::from_rgb(0xB8, 0x7D, 0x97);
pub const PETAL: Color32 = Color32::from_rgb(0xFF, 0xC2, 0xD8);
pub const BADGE_BG: Color32 = Color32::BLACK;

pub const TEXT: Color32 = Color32::from_rgb(0xFF, 0xF3, 0xF8);
pub const TEXT_DIM: Color32 = Color32::from_rgb(0xDC, 0xBD, 0xCB);
pub const TEXT_FAINT: Color32 = Color32::from_rgb(0x8E, 0x6D, 0x7E);

pub const OK: Color32 = Color32::from_rgb(0x9C, 0xEB, 0xBE);
pub const WARN: Color32 = Color32::from_rgb(0xFF, 0xD4, 0x93);
pub const ERR: Color32 = Color32::from_rgb(0xFF, 0x96, 0xA1);

pub fn r(v: f32) -> Rounding {
    Rounding::same(v)
}

pub fn mix(a: Color32, b: Color32, k: f32) -> Color32 {
    let k = k.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * k) as u8;
    Color32::from_rgb(
        f(a.r(), b.r()),
        f(a.g(), b.g()),
        f(a.b(), b.b()),
    )
}

pub fn fonts(ctx: &Context) {
    use egui::{FontData, FontDefinitions, FontFamily};
    let mut f = FontDefinitions::default();
    f.font_data.insert(
        "ui".into(),
        FontData::from_static(include_bytes!("../assets/Poppins-Regular.ttf")),
    );
    f.font_data.insert(
        "ui-bold".into(),
        FontData::from_static(include_bytes!("../assets/Poppins-Bold.ttf")),
    );

    f.families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "ui".into());
    f.families
        .insert(FontFamily::Name("bold".into()), vec!["ui-bold".into(), "ui".into()]);
    ctx.set_fonts(f);
}

pub fn bold() -> egui::FontFamily {
    egui::FontFamily::Name("bold".into())
}

pub fn apply(ctx: &Context) {
    use egui::{FontFamily::Proportional, FontId, TextStyle::*};

    fonts(ctx);
    let mut s = (*ctx.style()).clone();
    s.text_styles = [
        (Heading, FontId::new(19.0, Proportional)),
        (Body, FontId::new(12.5, Proportional)),
        (Monospace, FontId::new(12.5, egui::FontFamily::Monospace)),
        (Button, FontId::new(12.5, Proportional)),
        (Small, FontId::new(10.5, Proportional)),
    ]
    .into();

    let v = &mut s.visuals;
    v.dark_mode = true;
    v.panel_fill = BG;
    v.window_fill = BG_SOFT;
    v.extreme_bg_color = Color32::BLACK;
    v.faint_bg_color = CARD;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = PINK_DEEP.linear_multiply(0.45);
    v.selection.stroke = Stroke::new(1.0_f32, PINK);
    v.hyperlink_color = PINK;
    v.window_stroke = Stroke::new(1.0_f32, LINE);
    v.window_rounding = r(12.0);
    v.popup_shadow.color = Color32::from_black_alpha(140);
    v.window_shadow.color = Color32::from_black_alpha(160);

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = PANEL;
    w.noninteractive.weak_bg_fill = PANEL;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, LINE);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_DIM);
    w.noninteractive.rounding = r(10.0);

    w.inactive.bg_fill = CARD;
    w.inactive.weak_bg_fill = CARD;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, LINE);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.rounding = r(10.0);

    w.hovered.bg_fill = CARD_HOVER;
    w.hovered.weak_bg_fill = CARD_HOVER;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, PINK_DIM);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.rounding = r(10.0);
    w.hovered.expansion = 1.0;

    w.active.bg_fill = PINK_DEEP.linear_multiply(0.5);
    w.active.weak_bg_fill = PINK_DEEP.linear_multiply(0.5);
    w.active.bg_stroke = Stroke::new(1.0_f32, PINK);
    w.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    w.active.rounding = r(10.0);

    w.open.bg_fill = CARD_HOVER;
    w.open.bg_stroke = Stroke::new(1.0_f32, PINK_DIM);
    w.open.rounding = r(10.0);

    s.spacing.item_spacing = Vec2::new(10.0, 9.0);
    s.spacing.button_padding = Vec2::new(12.0, 6.0);
    s.spacing.menu_margin = egui::Margin::same(8.0);
    s.spacing.scroll.bar_width = 9.0;
    s.spacing.scroll.bar_inner_margin = 3.0;

    ctx.set_style(s);
}

#[derive(Clone, Copy)]
struct P {
    x: f32,
    y: f32,
    sz: f32,
    sp: f32,
    sway: f32,
    ph: f32,
    spin: f32,
    a: f32,
}

pub struct Petals {
    v: Vec<P>,
    seed: u32,
}

impl Petals {
    pub fn new(n: usize) -> Self {
        let mut s = Self { v: Vec::with_capacity(n), seed: 0x9E37_79B9 };
        for _ in 0..n {
            let p = s.spawn(true);
            s.v.push(p);
        }
        s
    }

    fn rnd(&mut self) -> f32 {
        let mut x = self.seed;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.seed = x;
        (x >> 8) as f32 / 16_777_216.0
    }

    fn spawn(&mut self, anywhere: bool) -> P {
        let (a, b, c, d, e, f, g) = (
            self.rnd(), self.rnd(), self.rnd(), self.rnd(), self.rnd(), self.rnd(), self.rnd(),
        );
        P {
            x: a,
            y: if anywhere { b } else { -0.05 - b * 0.2 },
            sz: 2.6 + c * 4.2,
            sp: 0.014 + d * 0.030,
            sway: 0.10 + e * 0.30,
            ph: f * 6.283,
            spin: 0.4 + g * 1.4,
            a: 0.12 + c * 0.30,
        }
    }

    pub fn draw(&mut self, ui: &egui::Ui, rect: egui::Rect, t: f32, dt: f32) {
        let painter = ui.painter_at(rect);
        let (w, h) = (rect.width(), rect.height());
        let mut respawn = Vec::new();

        for (i, p) in self.v.iter_mut().enumerate() {
            p.y += p.sp * dt * 1.6;
            if p.y > 1.12 {
                respawn.push(i);
                continue;
            }
            let drift = (t * p.spin + p.ph).sin() * p.sway * 0.045;
            let px = rect.left() + ((p.x + drift).rem_euclid(1.0)) * w;
            let py = rect.top() + p.y * h;

            let flip = (t * p.spin * 1.7 + p.ph).sin();
            let rx = p.sz * (0.30 + 0.70 * flip.abs());
            let ry = p.sz;
            let tilt = (t * p.spin * 0.5 + p.ph).sin() * 0.7;
            let col = PETAL.linear_multiply(p.a);

            let pts: Vec<Pos2> = (0..9)
                .map(|k| {
                    let a = k as f32 / 8.0 * std::f32::consts::TAU;

                    let notch = 1.0 - 0.33 * (a.cos().max(0.0)).powi(6);
                    let (ux, uy) = (a.sin() * rx * notch, -a.cos() * ry * notch);
                    let (cs, sn) = (tilt.cos(), tilt.sin());
                    Pos2::new(px + ux * cs - uy * sn, py + ux * sn + uy * cs)
                })
                .collect();
            painter.add(Shape::Path(PathShape::convex_polygon(
                pts,
                col,
                Stroke::NONE,
            )));
        }

        for i in respawn {
            self.v[i] = self.spawn(false);
        }
    }
}
