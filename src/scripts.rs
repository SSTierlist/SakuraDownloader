use std::io::{Cursor, Read};
use std::sync::mpsc;

pub const REPOS: &[(&str, &str, &str)] = &[
    ("lilith-ps", "praiselily/lilith-ps", ""),
    ("Tonynoh", "MeowTonynoh/Tonynoh-PS1", ""),
    ("AguaConGas17", "AguaConGas17/Powershells", ""),
    ("zedoonvm", "zedoonvm1/powershell-scripts", ""),
];

const PINNED: &[&str] = &["services.ps1"];

const KNOWN: &[(&str, &str)] = &[

    ("services.ps1", "Service artefact check — run this one first"),
    ("collector.ps1", "Downloads and sets up a tool collection (needs admin)"),
    ("commondirectories.ps1", "Scans the usual folders for non-Microsoft files"),
    ("doomsdayfinder.ps1", "Scans javaw prefetch for Doomsday client traces"),
    ("harddiskconverter.ps1", "Resolves \\Device\\Harddisk paths to drive letters"),
    ("ihatescreensharing.ps1", "All-in-one screenshare sweep (needs admin)"),
    ("schedulesv2.ps1", "Scheduled tasks: flags suspicious and unsigned entries"),
    ("service-enabler.ps1", "Re-enables the services the other checks rely on"),
    ("shellsearch.ps1", "Searches the PowerShell event logs for traces"),
    ("spokwn-collect.ps1", "Downloads spokwn's tools into C:\\Screenshare"),

    ("jvm-inspector.ps1", "JVM inspection for Minecraft screenshare forensics"),
    ("prefetchparameterscheck.ps1", "Checks the PrefetchParameters registry value"),

    ("aguascript.ps1", "General artefact sweep (needs admin)"),
    ("jarparser.ps1", "Parses JAR-related artefacts"),
    ("logfileparser.ps1", "Parses NTFS $LogFile entries"),
    ("pca-files.ps1", "Reads the PcaSvc executed-program files"),
    ("scheduledtasks.ps1", "Scheduled task inspection (needs admin)"),

    ("doomsdaydetector.ps1", "Detects traces of the Doomsday client"),
    ("marspixeldownloader.ps1", "Fetches the Mars Pixel dump analyzer"),
];

#[derive(Clone)]
pub struct Script {
    pub label: &'static str,
    pub name: String,
    pub desc: String,

    pub url: String,
}

impl Script {
    pub fn key(&self) -> String {
        format!("ps\u{1}{}\u{1}{}", self.label, self.name)
    }
}

pub enum State {
    Loading,
    Ready(Vec<Script>),
    Failed(String),
}

pub fn spawn() -> mpsc::Receiver<State> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let mut errs = Vec::new();
        for (label, repo, sub) in REPOS {
            match fetch_repo(label, repo, sub) {
                Ok(mut v) => all.append(&mut v),
                Err(e) => errs.push(format!("{repo}: {e}")),
            }
        }
        let _ = tx.send(if all.is_empty() && !errs.is_empty() {
            State::Failed(errs.join(" · "))
        } else {
            all.sort_by(|a, b| {
                let rank = |s: &Script| {
                    PINNED
                        .iter()
                        .position(|p| p.eq_ignore_ascii_case(&s.name))
                        .unwrap_or(PINNED.len())
                };
                rank(a)
                    .cmp(&rank(b))
                    .then_with(|| a.label.cmp(b.label))
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            State::Ready(all)
        });
    });
    rx
}

fn fetch_repo(
    label: &'static str,
    repo: &'static str,
    sub: &str,
) -> Result<Vec<Script>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(20))
        .user_agent(crate::net::UA)
        .build();

    let mut last = String::from("no response");
    for branch in ["main", "master"] {
        let url = format!("https://github.com/{repo}/archive/refs/heads/{branch}.zip");
        let resp = match agent.get(&url).call() {
            Ok(r) => r,
            Err(e) => {
                last = e.to_string();
                continue;
            }
        };
        let mut buf = Vec::new();
        if let Err(e) = resp.into_reader().read_to_end(&mut buf) {
            last = e.to_string();
            continue;
        }
        return read_zip(&buf, label, repo, sub, branch).map_err(|e| e.to_string());
    }
    Err(last.lines().next().unwrap_or("unreachable").to_string())
}

fn read_zip(
    bytes: &[u8],
    label: &'static str,
    repo: &'static str,
    sub: &str,
    branch: &str,
) -> Result<Vec<Script>, String> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for i in 0..z.len() {
        let mut f = match z.by_index(i) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if f.is_dir() {
            continue;
        }
        let Some(path) = f.enclosed_name() else { continue };

        let rel: std::path::PathBuf = path.components().skip(1).collect();
        let rels = rel.to_string_lossy().replace('\\', "/");
        if !rels.to_ascii_lowercase().ends_with(".ps1") {
            continue;
        }
        if !sub.is_empty() && !rels.starts_with(sub) {
            continue;
        }
        let mut body = String::new();
        if f.read_to_string(&mut body).is_err() {
            continue;
        }
        let name = rel
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or(rels.clone());
        let desc = describe(&body, &name);
        let url = format!("https://raw.githubusercontent.com/{repo}/{branch}/{rels}");
        out.push(Script { label, name, desc, url });
    }
    Ok(out)
}

fn describe(body: &str, name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if let Some((_, d)) = KNOWN.iter().find(|(n, _)| *n == lower) {
        return d.to_string();
    }

    if let Some(start) = body.find("<#") {
        if let Some(end) = body[start..].find("#>") {
            let blk = &body[start + 2..start + end];
            for tag in [".SYNOPSIS", ".DESCRIPTION"] {
                if let Some(p) = blk.find(tag) {
                    if let Some(line) = blk[p + tag.len()..]
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty() && !l.starts_with('.'))
                    {
                        return clip(line);
                    }
                }
            }
            if let Some(line) = blk.lines().map(str::trim).find(|l| usable(l)) {
                return clip(line);
            }
        }
    }

    for line in body.lines().take(12) {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix('#') {
            let rest = rest.trim_start_matches(['#', '-', '=', '*', ' ']).trim();
            if usable(rest) {
                return clip(rest);
            }
        }
    }

    from_name(name)
}

fn usable(s: &str) -> bool {
    const NOISE: &[&str] = &[
        "requires", "works on", "powershell 5", "powershell 7", "copyright",
        "license", "version", "author", "credits", "run via", "usage:", "param",
    ];
    let l = s.to_ascii_lowercase();
    let w = s.split_whitespace().count();
    s.len() > 8
        && w >= 2
        && !s.contains("://")
        && !NOISE.iter().any(|n| l.starts_with(n))
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

fn clip(s: &str) -> String {
    let s = s.trim().trim_end_matches(['.', ' ']);
    let mut out: String = s.chars().take(78).collect();
    if s.chars().count() > 78 {
        out.push('…');
    }
    out
}

fn from_name(name: &str) -> String {
    let stem = name.trim_end_matches(".ps1").trim_end_matches(".PS1");
    let ch: Vec<char> = stem.chars().collect();
    let mut words = String::new();
    for i in 0..ch.len() {
        let c = ch[i];
        if c == '_' || c == '-' || c == '.' {
            words.push(' ');
            continue;
        }
        if i > 0 && c.is_uppercase() {
            let prev = ch[i - 1];
            let next_lower = ch.get(i + 1).is_some_and(|n| n.is_lowercase());

            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_lower) {
                words.push(' ');
            }
        }
        words.push(c);
    }
    let joined = words.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.is_empty() {
        return "PowerShell script".into();
    }

    joined
}
