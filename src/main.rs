#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bloom;
mod catalog;
mod discord;
mod net;
mod scripts;
mod theme;
mod ui;

use eframe::egui;

fn main() -> eframe::Result<()> {
    elevate::ensure();

    if std::env::args().any(|a| a == "--benchintro") {
        let mut b = bloom::Bloom::new();
        println!("geometry pass: {:.3} ms/frame", b.bench(142, 41, 400));
        return Ok(());
    }
    if std::env::args().any(|a| a == "--selftest") {
        selftest();
        return Ok(());
    }

    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 820.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("SSTool — sakura")
            .with_icon(icon()),
        ..Default::default()
    };
    eframe::run_native(
        "SSTool",
        opts,
        Box::new(|cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(ui::App::new()))
        }),
    )
}

fn icon() -> egui::IconData {
    const S: usize = 64;
    let mut rgba = vec![0u8; S * S * 4];
    let c = S as f32 / 2.0 - 0.5;
    for y in 0..S {
        for x in 0..S {
            let (dx, dy) = (x as f32 - c, y as f32 - c);
            let r = (dx * dx + dy * dy).sqrt() / (S as f32 / 2.0);
            let a = dy.atan2(dx);

            let lobe = (a * 2.5).cos().abs().powf(0.55);
            let edge = 0.30 + 0.66 * lobe;
            let i = (y * S + x) * 4;
            if r < edge {
                let k = 1.0 - (r / edge) * 0.45;
                rgba[i] = (255.0 * k) as u8;
                rgba[i + 1] = (150.0 + 60.0 * (1.0 - k)) as u8;
                rgba[i + 2] = (190.0 + 40.0 * (1.0 - k)) as u8;
                rgba[i + 3] = 255;
            }
        }
    }
    egui::IconData { rgba, width: S as u32, height: S as u32 }
}

mod elevate {
    pub fn ensure() {
        #[cfg(windows)]
        {
            if is_elevated() || std::env::args().any(|a| a == "--elevated") {
                return;
            }
            if relaunch() {
                std::process::exit(0);
            }
        }
    }

    #[cfg(windows)]
    fn is_elevated() -> bool {
        use std::ffi::c_void;
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(p: *mut c_void, access: u32, tok: *mut *mut c_void) -> i32;
            fn GetTokenInformation(
                tok: *mut c_void,
                class: u32,
                info: *mut c_void,
                len: u32,
                ret: *mut u32,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut c_void;
            fn CloseHandle(h: *mut c_void) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION: u32 = 20;
        unsafe {
            let mut tok: *mut c_void = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                return false;
            }
            let mut elevated: u32 = 0;
            let mut ret: u32 = 0;
            let ok = GetTokenInformation(
                tok,
                TOKEN_ELEVATION,
                &mut elevated as *mut u32 as *mut c_void,
                4,
                &mut ret,
            );
            CloseHandle(tok);
            ok != 0 && elevated != 0
        }
    }

    #[cfg(windows)]
    fn relaunch() -> bool {
        use std::os::windows::process::CommandExt;
        let Ok(exe) = std::env::current_exe() else { return false };
        let path = exe.to_string_lossy().replace('\'', "''");
        let cmd = format!(
            "try {{ Start-Process -FilePath '{path}' -ArgumentList '--elevated' -Verb RunAs }} \
             catch {{ exit 1 }}"
        );
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &cmd])
            .creation_flags(0x0800_0000)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

fn selftest() {
    use net::{Phase, Task};
    let root = std::env::temp_dir().join("sstool_selftest");
    let _ = std::fs::remove_dir_all(&root);
    let cats = catalog::categories();
    let eng = net::Engine::new();

    let wanted = [
        ("MeowTonynoh", "MeowModAnalyzer"),
        ("OrbDiff", "BAMReveal"),
        ("Sysinternals", "Strings"),
    ];
    let mut n = 0;
    for (cn, tn) in wanted {
        let Some(c) = cats.iter().find(|c| c.name == cn) else { continue };
        let Some(t) = c.tools.iter().find(|t| t.name == tn) else { continue };
        eng.push(Task {
            key: format!("{cn}/{tn}"),
            name: t.name.into(),
            src: t.src,
            dest: if matches!(t.src, catalog::Src::Raw(_) | catalog::Src::GhDir(..) | catalog::Src::Bundled(..)) {
                root.join(c.folder)
            } else {
                root.join(c.folder).join(t.name)
            },
            run_after: false,
        });
        n += 1;
    }

    let mut left = n;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while left > 0 && std::time::Instant::now() < deadline {
        match eng.rx.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(net::Msg::Phase(k, p, note)) => {
                if matches!(p, Phase::Done | Phase::Failed) {
                    let mark = if p == Phase::Done { "OK  " } else { "FAIL" };
                    println!("{mark} {k}: {note}");
                    left -= 1;
                }
            }
            Ok(_) => {}
            Err(_) => eng.pump(),
        }
    }
    println!("--- files under {} ---", root.display());
    walk(&root, 0);

    println!("\n--- discovered scripts ---");
    let rx = scripts::spawn();
    match rx.recv_timeout(std::time::Duration::from_secs(120)) {
        Ok(scripts::State::Ready(v)) => {
            println!("{} scripts", v.len());
            if std::env::args().any(|a| a == "--dump") {
                for s in &v {
                    println!("      {}", s.url);
                }
            }
            for s in &v {
                println!("  [{}] {:<34} {}", s.label, s.name, s.desc);
            }
        }
        Ok(scripts::State::Failed(e)) => println!("FAILED: {e}"),
        Ok(_) => println!("still loading"),
        Err(e) => println!("timed out: {e}"),
    }
}

fn walk(d: &std::path::Path, depth: usize) {
    let Ok(rd) = std::fs::read_dir(d) else { return };
    let mut v: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    v.sort_by_key(|e| e.file_name());
    for e in v {
        let p = e.path();
        let pad = "  ".repeat(depth);
        if p.is_dir() {
            println!("{pad}{}/", e.file_name().to_string_lossy());
            walk(&p, depth + 1);
        } else {
            let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
            println!("{pad}{}  ({})", e.file_name().to_string_lossy(), net::human(sz));
        }
    }
}
