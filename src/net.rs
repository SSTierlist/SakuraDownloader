use crate::catalog::Src;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

pub const UA: &str = "SSTool/1.0 (+sakura)";

const BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

fn is_ps(ext: &str) -> bool {
    matches!(ext, "ps1" | "psm1" | "psd1")
}

pub fn write_script(path: &Path, text: &str) -> std::io::Result<()> {
    let b = text.as_bytes();
    if b.starts_with(BOM) {
        return std::fs::write(path, b);
    }
    let mut out = Vec::with_capacity(b.len() + 3);
    out.extend_from_slice(BOM);
    out.extend_from_slice(b);
    std::fs::write(path, out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Idle,
    Queued,
    Resolving,
    Downloading,
    Extracting,
    Done,
    Failed,
    #[allow(dead_code)]
    Skipped,
}

pub struct Job {
    pub phase: Phase,
    pub got: u64,
    pub total: u64,
    pub note: String,
}

impl Job {
    pub fn frac(&self) -> Option<f32> {
        (self.total > 0).then(|| (self.got as f32 / self.total as f32).clamp(0.0, 1.0))
    }
}

pub enum Msg {
    Phase(String, Phase, String),
    Bytes(String, u64, u64),
}

pub struct Engine {
    pub tx: mpsc::Sender<Msg>,
    pub rx: mpsc::Receiver<Msg>,
    pub queue: Arc<Mutex<Vec<Task>>>,
    pub running: Arc<AtomicUsize>,
    pub done_bytes: Arc<AtomicU64>,
    workers: usize,
}

#[derive(Clone)]
pub struct Task {
    pub key: String,
    pub name: String,
    pub src: Src,
    pub dest: PathBuf,

    pub run_after: bool,
}

pub enum Got {
    File(PathBuf),
    Folder(PathBuf),
    Nothing,
}

impl Engine {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            queue: Arc::new(Mutex::new(Vec::new())),
            running: Arc::new(AtomicUsize::new(0)),
            done_bytes: Arc::new(AtomicU64::new(0)),
            workers: 4,
        }
    }

    pub fn push(&self, task: Task) {
        self.queue.lock().unwrap().push(task);
        self.pump();
    }

    pub fn pump(&self) {
        loop {
            if self.running.load(Ordering::SeqCst) >= self.workers {
                return;
            }
            let Some(task) = self.queue.lock().unwrap().pop() else {
                return;
            };
            self.running.fetch_add(1, Ordering::SeqCst);
            let tx = self.tx.clone();
            let running = self.running.clone();
            let total = self.done_bytes.clone();
            std::thread::spawn(move || {
                let key = task.key.clone();
                let res = run(&task, &tx, &total);
                let _ = match res {
                    Ok((mut n, got)) => {
                        if task.run_after {
                            if let Some(extra) = launch(got) {
                                n = format!("{n} — {extra}");
                            }
                        }
                        tx.send(Msg::Phase(key, Phase::Done, n))
                    }
                    Err(e) => tx.send(Msg::Phase(key, Phase::Failed, e)),
                };
                running.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(20))
        .user_agent(UA)
        .build()
}

fn score(name: &str) -> i32 {
    let n = name.to_ascii_lowercase();
    let mut s = 0;
    if n.ends_with(".exe") { s += 100; }
    if n.ends_with(".zip") { s += 80; }
    if n.ends_with(".jar") { s += 70; }
    if n.ends_with(".msi") { s += 60; }
    if n.ends_with(".ps1") { s += 55; }
    if n.ends_with(".7z") { s += 40; }
    if n.contains("win") || n.contains("x64") || n.contains("amd64") { s += 30; }
    if n.contains("setup") || n.contains("install") { s += 5; }

    if n.contains("linux") || n.contains("darwin") || n.contains("macos")
        || n.contains("arm") || n.contains("x86") && !n.contains("x86_64") { s -= 60; }
    if n.ends_with(".sig") || n.ends_with(".asc") || n.ends_with(".sha256")
        || n.ends_with(".txt") || n.ends_with(".pdb") { s -= 200; }
    if n.contains("debug") || n.contains("symbol") || n.contains("source") { s -= 50; }
    s
}

fn get_json(url: &str) -> Result<serde_json::Value, String> {
    let r = agent().get(url).call().map_err(|e| short(&e.to_string()))?;
    r.into_json::<serde_json::Value>().map_err(|e| e.to_string())
}

fn resolve(src: &Src, name: &str) -> Result<Vec<(Vec<String>, String)>, String> {
    Ok(match src {
        Src::Direct(u) | Src::Raw(u) => {
            let f = u.rsplit('/').next().unwrap_or(name);
            let f = f.split(['?', '#']).next().unwrap_or(f);
            let mut urls = vec![u.to_string()];

            if u.contains("/main/") {
                urls.push(u.replacen("/main/", "/master/", 1));
            } else if u.contains("/master/") {
                urls.push(u.replacen("/master/", "/main/", 1));
            }
            vec![(urls, decode(f))]
        }

        Src::GhTag(repo, tag) => {
            let api = format!("https://api.github.com/repos/{repo}/releases/tags/{tag}");
            match get_json(&api).ok().and_then(|j| pick_asset(&j)) {
                Some((u, n)) => vec![(vec![u], n)],

                None => vec![(
                    vec![
                        format!("https://github.com/{repo}/archive/refs/tags/{tag}.zip"),
                        format!("https://github.com/{repo}/archive/refs/heads/{tag}.zip"),
                    ],
                    format!("{}-{tag}.zip", short_repo(repo)),
                )],
            }
        }

        Src::GhLatest(repo) => {
            let api = format!("https://api.github.com/repos/{repo}/releases/latest");
            match get_json(&api).ok().and_then(|j| pick_asset(&j)) {
                Some((u, n)) => vec![(vec![u], n)],
                None => resolve(&Src::GhRepo(repo), name)?,
            }
        }

        Src::GhRepo(repo) => {
            let branch = get_json(&format!("https://api.github.com/repos/{repo}"))
                .ok()
                .and_then(|j| j["default_branch"].as_str().map(str::to_string))
                .unwrap_or_else(|| "main".into());
            vec![(
                vec![
                    format!("https://github.com/{repo}/archive/refs/heads/{branch}.zip"),
                    format!("https://github.com/{repo}/archive/refs/heads/master.zip"),
                ],
                format!("{}-{branch}.zip", short_repo(repo)),
            )]
        }

        Src::GhDir(repo, path) => {
            let api = format!("https://api.github.com/repos/{repo}/contents/{path}");
            let j = get_json(&api)
                .map_err(|e| format!("could not list the repo folder — {e}"))?;
            let arr = j
                .as_array()
                .ok_or("GitHub did not return a file list for that folder")?;
            let mut out = Vec::new();
            for e in arr {
                let (Some(ty), Some(n), Some(dl)) = (
                    e["type"].as_str(),
                    e["name"].as_str(),
                    e["download_url"].as_str(),
                ) else { continue };
                if ty != "file" { continue; }
                let l = n.to_ascii_lowercase();
                if l.ends_with(".ps1") || l.ends_with(".psm1") || l.ends_with(".bat") || l.ends_with(".cmd") {
                    out.push((vec![dl.to_string()], n.to_string()));
                }
            }
            if out.is_empty() {
                return Err("no scripts found in that folder".into());
            }
            out
        }

        Src::Bundled(f, _) => vec![(vec![String::new()], f.to_string())],
        Src::Web(_) | Src::Soon => return Err("nothing to download".into()),
    })
}

fn pick_asset(j: &serde_json::Value) -> Option<(String, String)> {
    let best = j["assets"]
        .as_array()?
        .iter()
        .filter_map(|a| {
            let n = a["name"].as_str()?;
            let u = a["browser_download_url"].as_str()?;
            Some((score(n), n.to_string(), u.to_string()))
        })
        .max_by_key(|(s, _, _)| *s)?;
    (best.0 > -100).then(|| (best.2, best.1))
}

fn short_repo(repo: &str) -> &str {
    repo.rsplit('/').next().unwrap_or(repo)
}

fn decode(s: &str) -> String {
    s.replace("%20", " ").replace("%2B", "+")
}

fn short(e: &str) -> String {
    let line = e.lines().next().unwrap_or(e);
    let msg = if line.starts_with("http") {
        line.find(": ").map(|i| &line[i + 2..]).unwrap_or(line)
    } else {
        line
    };
    let msg = msg.trim();
    let msg = if msg.starts_with("status code ") {
        match msg.trim_start_matches("status code ").trim() {
            "404" => "not found (404) — the link may have moved",
            "403" => "blocked (403) — rate limited or needs a browser",
            "401" => "unauthorized (401)",
            c => return format!("server said {c}"),
        }
    } else {
        msg
    };
    msg.chars().take(120).collect()
}

fn run(task: &Task, tx: &mpsc::Sender<Msg>, acc: &Arc<AtomicU64>) -> Result<(String, Got), String> {
    let key = task.key.clone();

    if let Src::Bundled(fname, body) = task.src {
        std::fs::create_dir_all(&task.dest).map_err(|e| e.to_string())?;
        let p = task.dest.join(fname);
        write_script(&p, body).map_err(|e| e.to_string())?;
        return Ok((format!("{fname} written"), Got::File(p)));
    }

    let _ = tx.send(Msg::Phase(key.clone(), Phase::Resolving, "looking up source".into()));
    let targets = resolve(&task.src, &task.name)?;

    std::fs::create_dir_all(&task.dest).map_err(|e| e.to_string())?;
    let multi = targets.len() > 1;
    let mut saved = 0usize;
    let mut last = String::new();
    let mut got = Got::Nothing;

    for (i, (urls, fname)) in targets.iter().enumerate() {
        let label = if multi {
            format!("{} ({}/{})", fname, i + 1, targets.len())
        } else {
            fname.clone()
        };
        let _ = tx.send(Msg::Phase(key.clone(), Phase::Downloading, label));

        let mut resp = None;
        let mut last_err = String::from("no candidate url");
        for u in urls {
            match agent().get(u).call() {
                Ok(r) => { resp = Some(r); break; }
                Err(e) => last_err = short(&e.to_string()),
            }
        }
        let resp = resp.ok_or(last_err)?;
        let ctype = resp.header("content-type").unwrap_or("").to_ascii_lowercase();
        let total: u64 = resp
            .header("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        let binaryish = fname.rsplit('.').next().map(|e| {
            matches!(e.to_ascii_lowercase().as_str(),
                "exe" | "zip" | "msi" | "jar" | "7z" | "gz")
        }).unwrap_or(false);
        if binaryish && ctype.starts_with("text/html") {
            return Err("server returned a web page, not a file — open the page instead".into());
        }

        let mut rd = resp.into_reader();
        let mut buf = Vec::with_capacity(total.max(64 * 1024) as usize);
        let mut chunk = vec![0u8; 64 * 1024];
        let mut n_bytes = 0u64;
        loop {
            let n = rd.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 { break; }
            buf.extend_from_slice(&chunk[..n]);
            n_bytes += n as u64;
            acc.fetch_add(n as u64, Ordering::Relaxed);
            let _ = tx.send(Msg::Bytes(key.clone(), n_bytes, total));
        }
        if buf.is_empty() {
            return Err("empty response".into());
        }

        if looks_zip(&buf) && fname.to_ascii_lowercase().ends_with(".zip") {
            let _ = tx.send(Msg::Phase(key.clone(), Phase::Extracting, fname.clone()));

            let into = if zip_file_count(&buf) > 1 {
                task.dest.join(sanitize(&task.name))
            } else {
                task.dest.clone()
            };
            let (n, only) = unzip(&buf, &into)?;
            last = format!("{n} files extracted");
            got = match only {
                Some(f) if n == 1 => Got::File(f),
                _ => Got::Folder(into),
            };
        } else {
            let p = task.dest.join(sanitize(fname));
            let ext = fname
                .rsplit('.')
                .next()
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            if is_ps(&ext) && !buf.starts_with(BOM) && std::str::from_utf8(&buf).is_ok() {
                let mut out = Vec::with_capacity(buf.len() + 3);
                out.extend_from_slice(BOM);
                out.extend_from_slice(&buf);
                std::fs::write(&p, out).map_err(|e| e.to_string())?;
            } else {
                let mut f = std::fs::File::create(&p).map_err(|e| e.to_string())?;
                f.write_all(&buf).map_err(|e| e.to_string())?;
            }
            last = format!("{} ({})", fname, human(n_bytes));
            got = Got::File(p);
        }
        saved += 1;
    }

    if multi {
        got = Got::Folder(task.dest.clone());
        return Ok((format!("{saved} items saved"), got));
    }
    Ok((last, got))
}

pub fn launch(got: Got) -> Option<String> {
    match got {
        Got::Folder(d) => {
            open(&d.to_string_lossy());
            Some("folder opened".into())
        }
        Got::File(p) => {
            let ext = p
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let name = p
                .file_name()
                .map(|f| f.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let installer = name.contains("setup") || name.contains("install");
            match ext.as_str() {
                "msi" => {
                    shell_start(&[&p.to_string_lossy()]);
                    Some("started".into())
                }
                "exe" | "bat" | "cmd" | "com" if installer => {
                    shell_start(&[&p.to_string_lossy()]);
                    Some("started".into())
                }

                "exe" | "bat" | "cmd" | "com" => {
                    run_tool(&p);
                    Some("running".into())
                }
                "ps1" => {
                    run_ps1(&p);
                    Some("running".into())
                }
                "jar" => {
                    run_jar(&p);
                    Some("started".into())
                }
                _ => {
                    if let Some(d) = p.parent() {
                        open(&d.to_string_lossy());
                    }
                    Some("folder opened".into())
                }
            }
        }
        Got::Nothing => None,
    }
}

fn cmd_safe(s: &str) -> bool {
    !s.chars().any(|c| matches!(c, '"' | '|' | '&' | '<' | '>' | '^' | '%' | '\n' | '\r'))
}

#[cfg(windows)]
fn cmd_run(line: &str, cwd: Option<&Path>) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    let mut c = std::process::Command::new("cmd");
    c.raw_arg("/k");
    c.raw_arg(line);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    c.creation_flags(CREATE_NEW_CONSOLE);
    let _ = c.spawn();
}

#[cfg(not(windows))]
fn cmd_run(line: &str, cwd: Option<&Path>) {
    let _ = (line, cwd);
}

fn cmd_powershell(tail: &str, cwd: Option<&Path>) {
    cmd_run(
        &format!("powershell -NoLogo -NoProfile -ExecutionPolicy Bypass {tail}"),
        cwd,
    );
}

pub fn run_tool(path: &Path) {
    let p = path.to_string_lossy().to_string();
    if !cmd_safe(&p) {
        shell_start(&[&p]);
        return;
    }
    cmd_run(&format!("\"{p}\""), path.parent());
}

pub fn run_jar(path: &Path) {
    let p = path.to_string_lossy().to_string();
    if !cmd_safe(&p) {
        return;
    }
    cmd_run(&format!("java -jar \"{p}\""), path.parent());
}

pub fn run_ps1(path: &Path) {
    let p = path.to_string_lossy().to_string();
    if !cmd_safe(&p) {
        return;
    }
    cmd_powershell(&format!("-File \"{p}\""), path.parent());
}

pub fn run_remote(url: &str, cwd: &Path) {
    if !url.starts_with("https://") || !cmd_safe(url) || url.contains('\'') {
        return;
    }
    cmd_powershell(&format!("-Command \"irm '{url}' | iex\""), Some(cwd));
}

fn shell_start(args: &[&str]) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new("cmd");
        c.arg("/C").arg("start").arg("");
        for a in args {
            c.arg(a);
        }
        c.creation_flags(0x0800_0000);
        let _ = c.spawn();
    }
    #[cfg(not(windows))]
    {
        if let Some(first) = args.first() {
            let _ = std::process::Command::new("xdg-open").arg(first).spawn();
        }
    }
}

fn looks_zip(b: &[u8]) -> bool {
    b.len() > 4 && &b[..2] == b"PK"
}

fn zip_file_count(bytes: &[u8]) -> usize {
    match zip::ZipArchive::new(Cursor::new(bytes)) {
        Ok(mut z) => (0..z.len())
            .filter(|i| z.by_index(*i).map(|f| !f.is_dir()).unwrap_or(false))
            .count(),
        Err(_) => 2,
    }
}

fn unzip(bytes: &[u8], dest: &Path) -> Result<(usize, Option<PathBuf>), String> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| e.to_string())?;

    let mut roots = std::collections::HashSet::new();
    let mut all_nested = true;
    for i in 0..z.len() {
        if let Ok(f) = z.by_index(i) {
            if let Some(n) = f.enclosed_name() {
                let mut comps = n.components();
                if let Some(c) = comps.next() {
                    roots.insert(c.as_os_str().to_owned());
                }
                if !f.is_dir() && comps.next().is_none() {
                    all_nested = false;
                }
            }
        }
    }
    let strip = roots.len() == 1 && all_nested;

    let mut n = 0;
    let mut only = None;
    for i in 0..z.len() {
        let mut f = z.by_index(i).map_err(|e| e.to_string())?;
        let Some(raw) = f.enclosed_name() else { continue };
        let rel: PathBuf = if strip {
            raw.components().skip(1).collect()
        } else {
            raw.to_path_buf()
        };
        if rel.as_os_str().is_empty() { continue; }
        let out = dest.join(rel);
        if f.is_dir() {
            let _ = std::fs::create_dir_all(&out);
            continue;
        }
        if let Some(p) = out.parent() {
            std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        let mut w = std::fs::File::create(&out).map_err(|e| e.to_string())?;
        std::io::copy(&mut f, &mut w).map_err(|e| e.to_string())?;
        n += 1;
        only = Some(out);
    }
    Ok((n, only))
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| if "\\/:*?\"<>|".contains(c) { '_' } else { c })
        .collect()
}

pub fn human(b: u64) -> String {
    const U: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 3 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} B") } else { format!("{v:.1} {}", U[i]) }
}

pub fn open(target: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", target])
            .creation_flags(0x0800_0000)
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}
