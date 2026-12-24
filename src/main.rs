//! F.U.N.S. — Fast, Universal, Native, Secure.
//!
//! A single-binary Rust harness (std-only, zero dependencies):
//!   funs                 TUI dashboard (original brief: rewritten in Rust)
//!   funs doctor          index platform/toolchains/env names (values hidden)
//!   funs scan [path]     find projects (Cargo/npm/Python/Go/dotnet/Java/make)
//!   funs test [path]     detect stack, run its test command with confirmation
//!   funs commit ...      atomic commits: only the named paths, secrets refused
//!   funs audit verify    verify the hash-chained audit log (.funs/audit.jsonl)
//!   funs agent "..."     local task router over the confirmed tools above
//!
//! Security posture: no shell anywhere (argv lists only), secret redaction on
//! all output, workspace jail for paths, confirmation before test/commit,
//! every mutating action appended to a SHA-256 hash-chained audit log.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = "0.1.0";
const TOOLCHAINS: &[&str] = &[
    "git", "gh", "rustc", "cargo", "go", "node", "npm", "deno", "bun", "python3",
    "python", "java", "javac", "mvn", "dotnet", "gcc", "g++", "clang", "make",
    "codex", "claude", "opencode",
];
const LLM_ENV_KEYS: &[&str] = &[
    "FUN_API_KEY", "OPENAI_API_KEY", "CODEX_GATEWAY_API_KEY", "FREE_LLM_API_KEY",
    "ANTHROPIC_API_KEY",
];

// ---------------------------------------------------------------------------
// SHA-256 (implemented here so the audit log needs no external crate)
// ---------------------------------------------------------------------------

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(input: &str) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = input.as_bytes().to_vec();
    let bitlen = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

// ---------------------------------------------------------------------------
// Small utilities: redaction, JSON escaping, paths, prompts, subprocess
// ---------------------------------------------------------------------------

fn starts_at(chars: &[char], i: usize, pat: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    chars.len() >= i + p.len() && chars[i..i + p.len()] == p[..]
}

fn token_end(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '-') {
        i += 1;
    }
    i
}

fn redact(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        // Bearer <token>
        if (starts_at(&chars, i, "Bearer ") || starts_at(&chars, i, "bearer "))
            && token_end(&chars, i + 7) > i + 7
        {
            out.push_str("Bearer ***");
            i = token_end(&chars, i + 7);
            continue;
        }
        // known secret prefixes
        let mut matched_prefix: Option<&str> = None;
        for p in ["sk-", "ghp_", "gho_", "ghu_", "AKIA"] {
            if starts_at(&chars, i, p) {
                matched_prefix = Some(p);
                break;
            }
        }
        if let Some(p) = matched_prefix {
            let end = token_end(&chars, i);
            if end - i >= 8 {
                out.push_str(p);
                out.push_str("***");
                i = end;
                continue;
            }
        }
        // KEY=value / TOKEN: value assignments
        if chars[i].is_ascii_alphanumeric() || chars[i] == '_' {
            let end = token_end(&chars, i);
            let word: String = chars[i..end].iter().collect();
            let upper = word.to_uppercase();
            if end < chars.len()
                && (chars[end] == '=' || chars[end] == ':')
                && (upper.contains("KEY") || upper.contains("TOKEN")
                    || upper.contains("SECRET") || upper.contains("PASSWORD"))
            {
                let mut j = end + 1;
                while j < chars.len() && chars[j] == ' ' {
                    j += 1;
                }
                let vend = token_end(&chars, j);
                if vend > j {
                    out.push_str(&word);
                    out.push(chars[end]);
                    out.push_str("***");
                    i = vend;
                    continue;
                }
            }
            out.push_str(&word);
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
            Component::Prefix(pr) => out.push(pr.as_os_str()),
        }
    }
    out
}

fn safe_join(workspace: &Path, raw: &str) -> Result<PathBuf, String> {
    let root = fs::canonicalize(workspace).map_err(|e| e.to_string())?;
    let joined = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        root.join(raw)
    };
    let norm = normalize_lexical(&joined);
    if norm == root || norm.starts_with(&root) {
        Ok(norm)
    } else {
        Err(format!("path escapes the workspace: {raw:?}"))
    }
}

fn confirm(prompt: &str) -> bool {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(0) => false,
        Ok(_) => {
            let t = line.trim().to_lowercase();
            t == "y" || t == "yes"
        }
        Err(_) => false,
    }
}

fn prompt_line(label: &str) -> String {
    print!("{label}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().lock().read_line(&mut line) {
        Ok(_) => line.trim().to_string(),
        Err(_) => String::new(),
    }
}

fn cmd_output(argv: &[&str], cwd: Option<&Path>) -> (i32, String) {
    let mut c = Command::new(argv[0]);
    c.args(&argv[1..]);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    match c.output() {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.code().unwrap_or(-1), s)
        }
        Err(e) => (-1, e.to_string()),
    }
}

fn tail_chars(s: &str, max: usize) -> String {
    let cs: Vec<char> = s.chars().collect();
    if cs.len() <= max {
        s.to_string()
    } else {
        cs[cs.len() - max..].iter().collect()
    }
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Audit log: append-only, SHA-256 hash-chained, tamper-evident
// ---------------------------------------------------------------------------

fn audit_path(ws: &Path) -> PathBuf {
    ws.join(".funs").join("audit.jsonl")
}

fn audit_lines(ws: &Path) -> Vec<String> {
    match fs::read_to_string(audit_path(ws)) {
        Ok(s) => s.lines().map(|l| l.to_string()).collect(),
        Err(_) => Vec::new(),
    }
}

fn json_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = line.rfind(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn json_field_num(line: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = line.rfind(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find(|c: char| !(c.is_ascii_digit())).unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn append_audit(ws: &Path, action: &str, detail: &str) -> Result<String, String> {
    let detail: String = redact(detail)
        .replace('\n', " ")
        .chars()
        .take(300)
        .collect();
    let lines = audit_lines(ws);
    let seq = (lines.len() + 1) as u64;
    let prev = lines
        .last()
        .and_then(|l| json_field(l, "hash"))
        .unwrap_or_else(|| "0".repeat(64));
    let ts = now_epoch();
    let payload = format!("{prev}|{seq}|{ts}|{action}|{detail}");
    let hash = sha256_hex(&payload);
    let line = format!(
        "{{\"seq\":{seq},\"ts\":{ts},\"action\":\"{}\",\"detail\":\"{}\",\"prev\":\"{prev}\",\"hash\":\"{hash}\"}}\n",
        escape_json(action),
        escape_json(&detail)
    );
    let path = audit_path(ws);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    use std::io::Write as _;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    Ok(hash)
}

fn verify_audit(ws: &Path) -> Result<usize, String> {
    let lines = audit_lines(ws);
    let mut prev = "0".repeat(64);
    for (idx, line) in lines.iter().enumerate() {
        let seq = json_field_num(line, "seq").ok_or("bad seq")?;
        let ts = json_field_num(line, "ts").ok_or("bad ts")?;
        let action = json_field(line, "action").ok_or("bad action")?;
        let detail = json_field(line, "detail").ok_or("bad detail")?;
        let p = json_field(line, "prev").ok_or("bad prev")?;
        let hash = json_field(line, "hash").ok_or("bad hash")?;
        if seq != (idx + 1) as u64 {
            return Err(format!("line {}: seq gap", idx + 1));
        }
        if p != prev {
            return Err(format!("line {}: prev-hash mismatch (tampered?)", idx + 1));
        }
        let expect = sha256_hex(&format!("{p}|{seq}|{ts}|{action}|{detail}"));
        if expect != hash {
            return Err(format!("line {}: hash mismatch (tampered?)", idx + 1));
        }
        prev = hash;
    }
    Ok(lines.len())
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

fn tool_version(name: &str) -> String {
    let (_, out) = cmd_output(&[name, "--version"], None);
    redact(out.lines().next().unwrap_or("").trim()).chars().take(120).collect()
}

fn which(name: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|d| d.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() }))
            .find(|p| p.is_file())
    })
}

fn repo_info(cwd: &Path) -> Option<(String, String, usize, String)> {
    let (code, out) = cmd_output(&["git", "rev-parse", "--show-toplevel"], Some(cwd));
    if code != 0 {
        return None;
    }
    let root = out.trim().to_string();
    let rp = Path::new(&root);
    let (_, b) = cmd_output(&["git", "branch", "--show-current"], Some(rp));
    let (_, st) = cmd_output(&["git", "status", "--porcelain"], Some(rp));
    let dirty = st.lines().filter(|l| !l.trim().is_empty()).count();
    let (_, last) = cmd_output(&["git", "log", "-1", "--oneline"], Some(rp));
    Some((root, b.trim().to_string(), dirty, redact(last.trim())))
}

fn cmd_doctor(json: bool) -> i32 {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut tools: BTreeMap<String, (bool, String, String)> = BTreeMap::new();
    for name in TOOLCHAINS {
        match which(name) {
            Some(p) => tools.insert(
                name.to_string(),
                (true, p.display().to_string(), tool_version(name)),
            ),
            None => tools.insert(name.to_string(), (false, String::new(), String::new())),
        };
    }
    let mut api_key_names: Vec<String> = env::vars()
        .filter(|(k, v)| k.ends_with("_API_KEY") && !v.is_empty())
        .map(|(k, _)| k)
        .collect();
    api_key_names.sort();
    let repo = repo_info(&cwd);

    if json {
        let mut s = String::from("{\n");
        s.push_str(&format!("  \"funs\": \"{VERSION}\", \"in\": \"rust\",\n"));
        s.push_str(&format!(
            "  \"platform\": {{\"os\": \"{}\", \"arch\": \"{}\"}},\n",
            env::consts::OS, env::consts::ARCH
        ));
        s.push_str("  \"toolchains\": {\n");
        let items: Vec<String> = tools
            .iter()
            .map(|(n, (f, p, v))| {
                format!(
                    "    \"{n}\": {{\"found\": {f}, \"path\": \"{}\", \"version\": \"{}\"}}",
                    escape_json(p),
                    escape_json(v)
                )
            })
            .collect();
        s.push_str(&items.join(",\n"));
        s.push_str("\n  },\n");
        let llm: Vec<String> = LLM_ENV_KEYS
            .iter()
            .map(|n| format!("\"{n}\": {}", !env::var(n).unwrap_or_default().is_empty()))
            .collect();
        s.push_str(&format!("  \"llm_env\": {{{}}},\n", llm.join(", ")));
        let names: Vec<String> = api_key_names.iter().map(|n| format!("\"{n}\"")).collect();
        s.push_str(&format!("  \"api_key_env_names\": [{}],\n", names.join(", ")));
        match &repo {
            Some((root, branch, dirty, last)) => s.push_str(&format!(
                "  \"repo\": {{\"root\": \"{}\", \"branch\": \"{}\", \"dirty_files\": {dirty}, \"last_commit\": \"{}\"}}\n",
                escape_json(root),
                escape_json(branch),
                escape_json(last)
            )),
            None => s.push_str("  \"repo\": null\n"),
        }
        s.push_str("}\n");
        print!("{s}");
        return 0;
    }

    println!("F.U.N.S. doctor (funs {VERSION}, Rust)");
    println!("  platform : {} ({})", env::consts::OS, env::consts::ARCH);
    if let Some((_, _, pyv)) = tools.get("python3") {
        if !pyv.is_empty() {
            println!("  python3  : {pyv}");
        }
    }
    println!("  toolchains:");
    for (n, (found, p, v)) in &tools {
        let mark = if *found { "ok " } else { "-- " };
        println!("    [{mark}] {n:<10} {p} {v}");
    }
    let configured: Vec<&str> = LLM_ENV_KEYS
        .iter()
        .copied()
        .filter(|n| !env::var(n).unwrap_or_default().is_empty())
        .collect();
    println!(
        "  llm env keys configured (values hidden): {}",
        if configured.is_empty() { "none".to_string() } else { configured.join(", ") }
    );
    println!(
        "  *_API_KEY env names present: {}",
        if api_key_names.is_empty() { "none".to_string() } else { api_key_names.join(", ") }
    );
    match &repo {
        Some((root, branch, dirty, last)) => {
            println!("  repo     : {root}  branch={branch}  dirty={dirty}");
            println!("  last     : {last}");
        }
        None => println!("  repo     : not inside a git repository"),
    }
    0
}

// ---------------------------------------------------------------------------
// Project scanning: what stack is this, and how do its tests run?
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Project {
    path: PathBuf,
    kind: String,
    test_cmd: Option<Vec<String>>,
}

fn detect_project(dir: &Path) -> Option<Project> {
    let has = |name: &str| dir.join(name).is_file();
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_default();
    let mk = |kind: &str, test_cmd: Option<Vec<String>>| Project {
        path: dir.to_path_buf(),
        kind: kind.to_string(),
        test_cmd,
    };
    if has("Cargo.toml") {
        return Some(mk("rust", Some(vec!["cargo".into(), "test".into()])));
    }
    if has("package.json") {
        let pkg = read("package.json");
        let tc = if pkg.contains("\"test\"") {
            Some(vec!["npm".into(), "test".into()])
        } else {
            None
        };
        return Some(mk("node", tc));
    }
    if has("pyproject.toml") || has("setup.py") {
        let tc = if dir.join("tests").is_dir() {
            Some(vec!["python3".into(), "-m".into(), "unittest".into(), "discover".into(), "-s".into(), "tests".into()])
        } else {
            None
        };
        return Some(mk("python", tc));
    }
    if has("go.mod") {
        return Some(mk("go", Some(vec!["go".into(), "test".into(), "./...".into()])));
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().ends_with(".csproj") {
                return Some(mk("dotnet", Some(vec!["dotnet".into(), "test".into()])));
            }
        }
    }
    if has("pom.xml") {
        return Some(mk("java/maven", Some(vec!["mvn".into(), "-q".into(), "test".into()])));
    }
    if has("build.gradle") || has("build.gradle.kts") {
        return Some(mk("java/gradle", Some(vec!["gradle".into(), "test".into()])));
    }
    if has("Makefile") {
        let mf = read("Makefile");
        let tc = if mf.lines().any(|l| l.starts_with("test:")) {
            Some(vec!["make".into(), "test".into()])
        } else {
            None
        };
        return Some(mk("make", tc));
    }
    None
}

const SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", "build", "dist", "__pycache__", ".venv",
    "venv", ".next", ".cache", "vendor", "egg-info",
];

fn scan_into(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<Project>) {
    if out.len() >= 500 {
        return;
    }
    if let Some(p) = detect_project(dir) {
        out.push(p);
    }
    if depth >= max_depth {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut entries: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    entries.sort();
    for sub in entries {
        let name = sub.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if SKIP_DIRS.contains(&name.as_str())
            || name.ends_with(".egg-info")
            || (name.starts_with('.') && name.len() > 1)
        {
            continue;
        }
        scan_into(&sub, depth + 1, max_depth, out);
    }
}

fn scan_root(root: &Path, max_depth: usize) -> Vec<Project> {
    let mut out = Vec::new();
    scan_into(root, 0, max_depth, &mut out);
    out.sort_by_key(|p| p.path.to_string_lossy().to_string());
    out
}

fn default_scan_root() -> PathBuf {
    if let Ok(v) = env::var("FUNS_SCAN_ROOT") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(home) = env::var("HOME") {
        let d = Path::new(&home).join("Desktop");
        if d.is_dir() {
            return d;
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn cmd_scan(args: &[String]) -> i32 {
    let json = args.iter().any(|a| a == "--json");
    let mut depth = 2usize;
    let mut root: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--depth" && i + 1 < args.len() {
            depth = args[i + 1].parse().unwrap_or(2);
            i += 1;
        } else if !args[i].starts_with('-') {
            root = Some(PathBuf::from(&args[i]));
        }
        i += 1;
    }
    let root = root.unwrap_or_else(default_scan_root);
    let projects = scan_root(&root, depth);
    if json {
        let items: Vec<String> = projects
            .iter()
            .map(|p| {
                let tc = match &p.test_cmd {
                    Some(c) => format!(
                        "\"{}\"",
                        escape_json(&c.join(" "))
                    ),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"path\": \"{}\", \"kind\": \"{}\", \"test\": {tc}}}",
                    escape_json(&p.path.display().to_string()),
                    escape_json(&p.kind)
                )
            })
            .collect();
        println!("{{\"root\": \"{}\", \"projects\": [{}]}}",
            escape_json(&root.display().to_string()), items.join(", "));
        return 0;
    }
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for p in &projects {
        *kinds.entry(p.kind.clone()).or_insert(0) += 1;
    }
    let summary: Vec<String> = kinds.iter().map(|(k, n)| format!("{k}={n}")).collect();
    println!("scanned {}  ->  {} project(s) [{}]", root.display(), projects.len(), summary.join(", "));
    for p in &projects {
        let tc = p.test_cmd.as_ref().map(|c| c.join(" ")).unwrap_or_else(|| "-".into());
        println!("  {:<14} {:<40} tests: {}", p.kind, p.path.display(), tc);
    }
    0
}

// ---------------------------------------------------------------------------
// test: detect the stack at a path and run its tests (confirmed, audited)
// ---------------------------------------------------------------------------

fn find_project_at(target: &Path) -> Result<Project, String> {
    if let Some(p) = detect_project(target) {
        return Ok(p);
    }
    let found = scan_root(target, 1);
    match found.len() {
        1 => Ok(found[0].clone()),
        0 => Err(format!("no recognisable project at {}", target.display())),
        _ => {
            let list: Vec<String> = found.iter().map(|p| p.path.display().to_string()).collect();
            Err(format!(
                "multiple projects under {} - name one:\n  {}",
                target.display(),
                list.join("\n  ")
            ))
        }
    }
}

fn run_project_tests(project: &Project, ws: &Path, yes: bool) -> i32 {
    let cmd = match &project.test_cmd {
        Some(c) => c.clone(),
        None => {
            println!("{}: no auto-detected test command for {}", project.path.display(), project.kind);
            return 2;
        }
    };
    let label = cmd.join(" ");
    if !yes && !confirm(&format!("run `{label}` in {}? [y/N] ", project.path.display())) {
        println!("aborted (nothing run)");
        return 0;
    }
    let (code, out) = cmd_output(
        &cmd.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        Some(&project.path),
    );
    print!("{}", tail_chars(&redact(&out), 6000));
    let _ = append_audit(ws, "test", &format!("{} {} exit={code}", project.kind, label));
    if code != 0 {
        println!("tests FAILED (exit {code})");
        return if code > 0 { code } else { 2 };
    }
    println!("tests passed");
    0
}

fn cmd_test(args: &[String]) -> i32 {
    let yes = args.iter().any(|a| a == "-y" || a == "--yes");
    let target = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match find_project_at(&target) {
        Ok(p) => run_project_tests(&p, &ws, yes),
        Err(e) => {
            eprintln!("test: {e}");
            2
        }
    }
}

// ---------------------------------------------------------------------------
// atomic commit (same rules as funs.py): only named paths, secrets refused,
// index must be clean first.
// ---------------------------------------------------------------------------

fn is_secret_path(raw: &str) -> bool {
    let name = Path::new(raw)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if name == ".env.example" || name.ends_with(".example") {
        return false;
    }
    if name == ".env" || name.starts_with(".env.") {
        return true;
    }
    if name.ends_with(".pem") || name.ends_with(".key") || name.ends_with(".p12") {
        return true;
    }
    matches!(name.as_str(), "id_rsa" | "id_ed25519" | "credentials" | ".credentials")
}

struct CommitOpts {
    paths: Vec<String>,
    message: String,
    yes: bool,
    dry_run: bool,
    allow_secrets: bool,
}

fn do_atomic_commit(opts: &CommitOpts, ws: &Path) -> Result<String, String> {
    if opts.message.trim().is_empty() {
        return Err("commit message is empty".into());
    }
    if opts.paths.is_empty() {
        return Err("no paths given".into());
    }
    let secrets: Vec<&String> = opts.paths.iter().filter(|p| is_secret_path(p)).collect();
    if !secrets.is_empty() && !opts.allow_secrets {
        return Err(format!(
            "refusing to commit likely-secret file(s): {} (pass --allow-secrets if you really mean this)",
            secrets.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    for p in &opts.paths {
        safe_join(ws, p)?;
    }
    let (code, _) = cmd_output(&["git", "rev-parse", "--is-inside-work-tree"], Some(ws));
    if code != 0 {
        return Err("not inside a git repository".into());
    }
    let (_, already) = cmd_output(&["git", "diff", "--cached", "--name-only"], Some(ws));
    if !already.trim().is_empty() {
        return Err("the index already has staged changes. Commit or unstage them first - atomic means one change at a time.".into());
    }
    let mut add_argv: Vec<&str> = vec!["git", "add", "--"];
    add_argv.extend(opts.paths.iter().map(|s| s.as_str()));
    cmd_output(&add_argv, Some(ws));
    let (_, staged_out) = cmd_output(&["git", "diff", "--cached", "--name-only"], Some(ws));
    let files: Vec<String> = staged_out.lines().map(|l| l.to_string()).filter(|l| !l.is_empty()).collect();
    if files.is_empty() {
        return Err("nothing changed in those paths".into());
    }
    let (_, stat) = cmd_output(&["git", "diff", "--cached", "--stat"], Some(ws));
    let unstage = |ws: &Path, files: &[String]| {
        let mut v: Vec<&str> = vec!["git", "reset", "-q", "--"];
        v.extend(files.iter().map(|s| s.as_str()));
        cmd_output(&v, Some(ws));
    };
    if opts.dry_run {
        unstage(ws, &files);
        return Ok(format!(
            "dry run - would commit {} file(s):\n{}\n{}",
            files.len(),
            files.join("\n"),
            redact(stat.trim())
        ));
    }
    print!("{}", redact(stat.trim_end()));
    println!();
    if !opts.yes && !confirm(&format!("Commit {} file(s) as {:?}? [y/N] ", files.len(), opts.message)) {
        unstage(ws, &files);
        return Ok("aborted (nothing committed)".into());
    }
    let (code, out) = cmd_output(&["git", "commit", "-q", "-m", &opts.message], Some(ws));
    if code != 0 {
        return Err(redact(out.trim()).chars().take(500).collect());
    }
    let _ = append_audit(ws, "commit", &format!("{} files={}", opts.message, files.join(",")));
    let (_, head) = cmd_output(&["git", "log", "-1", "--oneline"], Some(ws));
    Ok(format!("committed {}", redact(head.trim())))
}

fn cmd_commit(args: &[String]) -> i32 {
    let mut opts = CommitOpts {
        paths: Vec::new(),
        message: String::new(),
        yes: false,
        dry_run: false,
        allow_secrets: false,
    };
    let mut i = 0;
    let mut no_more_flags = false;
    while i < args.len() {
        let a = &args[i];
        if !no_more_flags && a == "-m" && i + 1 < args.len() {
            opts.message = args[i + 1].clone();
            i += 1;
        } else if !no_more_flags && (a == "-y" || a == "--yes") {
            opts.yes = true;
        } else if !no_more_flags && a == "--dry-run" {
            opts.dry_run = true;
        } else if !no_more_flags && a == "--allow-secrets" {
            opts.allow_secrets = true;
        } else if a == "--" {
            no_more_flags = true;
        } else {
            opts.paths.push(a.clone());
        }
        i += 1;
    }
    if opts.message.is_empty() {
        opts.message = prompt_line("commit message: ");
    }
    let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match do_atomic_commit(&opts, &ws) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("commit: {e}");
            2
        }
    }
}

fn interactive_commit(ws: &Path) -> i32 {
    let raw = prompt_line("paths (comma separated): ");
    let paths: Vec<String> = raw.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    if paths.is_empty() {
        return 2;
    }
    let message = prompt_line("commit message: ");
    let opts = CommitOpts { paths, message, yes: false, dry_run: false, allow_secrets: false };
    match do_atomic_commit(&opts, ws) {
        Ok(m) => {
            println!("{m}");
            0
        }
        Err(e) => {
            eprintln!("commit: {e}");
            2
        }
    }
}

// ---------------------------------------------------------------------------
// agent: local task router over the confirmed tools (no LLM claims)
// ---------------------------------------------------------------------------

fn cmd_agent(task: &str, yes: bool) -> i32 {
    let lower = task.to_lowercase();
    let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    println!("agent plan for: {task}");
    if lower.contains("doctor") || lower.contains("env") || lower.contains("toolchain") {
        println!("  -> doctor");
        cmd_doctor(false)
    } else if lower.contains("scan") || lower.contains("project") || lower.contains("desktop") || lower.contains("stack") {
        println!("  -> scan {}", default_scan_root().display());
        cmd_scan(&[])
    } else if lower.contains("test") {
        println!("  -> detect project here and run its tests (confirmed unless -y)");
        let yes_args: Vec<String> = if yes { vec!["-y".to_string()] } else { Vec::new() };
        cmd_test(&yes_args)
    } else if lower.contains("commit") {
        println!("  -> atomic commit wizard");
        interactive_commit(&ws)
    } else if lower.contains("audit") {
        match verify_audit(&ws) {
            Ok(n) => {
                println!("audit chain OK ({n} entries)");
                0
            }
            Err(e) => {
                eprintln!("audit: {e}");
                2
            }
        }
    } else {
        println!("  -> no tool matched. I can: doctor, scan projects, test, commit, audit.");
        println!("     try: funs agent \"scan my desktop projects\"");
        2
    }
}

// ---------------------------------------------------------------------------
// TUI dashboard: raw single-key on Unix (via stty), line mode elsewhere.
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn raw_on() {
    let _ = Command::new("stty").arg("raw").arg("-echo").stdin(Stdio::inherit()).status();
}
#[cfg(not(unix))]
fn raw_on() {}

#[cfg(unix)]
fn raw_off() {
    let _ = Command::new("stty").arg("sane").stdin(Stdio::inherit()).status();
}
#[cfg(not(unix))]
fn raw_off() {}

fn read_key() -> Option<u8> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 1];
        match io::stdin().read(&mut buf) {
            Ok(1) => Some(buf[0]),
            _ => None,
        }
    }
    #[cfg(not(unix))]
    {
        let mut line = String::new();
        match io::stdin().lock().read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => line.trim().chars().next().map(|c| c as u8),
            Err(_) => None,
        }
    }
}

fn dashboard_text() -> String {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut s = String::new();
    s.push_str("\x1b[2J\x1b[H");
    s.push_str("=== F.U.N.S. (Rust) - Fast, Universal, Native, Secure ===\n\n");
    s.push_str(&format!("  workspace : {}\n", cwd.display()));
    s.push_str(&format!("  platform  : {} / {}\n", env::consts::OS, env::consts::ARCH));
    match repo_info(&cwd) {
        Some((root, branch, dirty, last)) => {
            s.push_str(&format!("  repo      : {} (branch {}, {} dirty)\n", root, branch, dirty));
            s.push_str(&format!("  last      : {}\n", last));
        }
        None => s.push_str("  repo      : not a git repository\n"),
    }
    let root = default_scan_root();
    let projects = scan_root(&root, 2);
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for p in &projects {
        *kinds.entry(p.kind.clone()).or_insert(0) += 1;
    }
    let summary: Vec<String> = kinds.iter().map(|(k, n)| format!("{k}={n}")).collect();
    s.push_str(&format!("  projects  : {} under {} [{}]\n", projects.len(), root.display(), summary.join(", ")));
    match verify_audit(&cwd) {
        Ok(n) => s.push_str(&format!("  audit     : chain OK, {} entries (.funs/audit.jsonl)\n", n)),
        Err(e) => s.push_str(&format!("  audit     : PROBLEM {e}\n")),
    }
    s.push_str("\n  keys:  1 doctor   2 scan   3 test here   4 atomic commit   5 agent task   6 audit verify   q quit\n");
    s
}

fn cmd_dashboard() -> i32 {
    raw_on();
    let mut code = 0;
    loop {
        print!("{}", dashboard_text());
        let _ = io::stdout().flush();
        let key = match read_key() {
            Some(k) => k,
            None => break,
        };
        if key == b'q' || key == 27 {
            break;
        }
        let action = match key {
            b'1' => Some("doctor"),
            b'2' => Some("scan"),
            b'3' => Some("test"),
            b'4' => Some("commit"),
            b'5' => Some("agent"),
            b'6' => Some("audit"),
            _ => None,
        };
        if let Some(kind) = action {
            raw_off();
            println!("\n--- {kind} ---");
            let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            code = match kind {
                "doctor" => cmd_doctor(false),
                "scan" => cmd_scan(&[]),
                "test" => cmd_test(&[]),
                "commit" => interactive_commit(&ws),
                "agent" => {
                    let task = prompt_line("task for the agent: ");
                    if task.is_empty() { 2 } else { cmd_agent(&task, false) }
                }
                "audit" => match verify_audit(&ws) {
                    Ok(n) => {
                        println!("audit chain OK ({n} entries)");
                        0
                    }
                    Err(e) => {
                        eprintln!("audit: {e}");
                        2
                    }
                },
                _ => 0,
            };
            print!("\n-- press Enter to return to dashboard --");
            let _ = io::stdout().flush();
            let mut l = String::new();
            let _ = io::stdin().lock().read_line(&mut l);
            raw_on();
        }
    }
    raw_off();
    println!("\x1b[2J\x1b[Hbye.");
    code
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn print_help() {
    println!("F.U.N.S. {VERSION} (Rust) - Fast, Universal, Native, Secure");
    println!();
    println!("usage:");
    println!("  funs                      TUI dashboard");
    println!("  funs doctor [--json]      index platform, toolchains, env names, repo");
    println!("  funs scan [path] [--json] find projects under a root (default: ~/Desktop)");
    println!("  funs test [path] [-y]     detect stack here and run its tests (confirmed)");
    println!("  funs commit <paths> -m <msg> [-y] [--dry-run] [--allow-secrets]");
    println!("  funs audit verify         verify the hash-chained audit log");
    println!("  funs agent \"<task>\" [-y]  local task router: doctor/scan/test/commit/audit");
    println!("  funs --version");
}

fn run() -> i32 {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return cmd_dashboard();
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            0
        }
        "-V" | "--version" | "version" => {
            println!("funs {VERSION} (rust)");
            0
        }
        "doctor" => cmd_doctor(args.iter().any(|a| a == "--json")),
        "scan" => cmd_scan(&args[1..]),
        "test" => cmd_test(&args[1..]),
        "commit" => cmd_commit(&args[1..]),
        "audit" => {
            let ws = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            match verify_audit(&ws) {
                Ok(n) => {
                    println!("audit chain OK ({n} entries) - {}", audit_path(&ws).display());
                    0
                }
                Err(e) => {
                    eprintln!("audit: {e}");
                    2
                }
            }
        }
        "agent" => {
            let yes = args.iter().any(|a| a == "-y" || a == "--yes");
            let mut task: Vec<String> = args[1..]
                .iter()
                .filter(|a| *a != "-y" && *a != "--yes")
                .cloned()
                .collect();
            if task.is_empty() {
                let t = prompt_line("task for the agent: ");
                if t.is_empty() {
                    eprintln!("agent: empty task");
                    return 2;
                }
                task.push(t);
            }
            cmd_agent(&task.join(" "), yes)
        }
        "dashboard" | "tui" | "menu" => cmd_dashboard(),
        other => {
            eprintln!("funs: unknown command '{other}'\n");
            print_help();
            2
        }
    }
}

fn main() {
    std::process::exit(run());
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_ws(tag: &str) -> PathBuf {
        let mut p = env::temp_dir();
        p.push(format!("funs-test-{}-{tag}-{}", std::process::id(), now_epoch()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn redacts_secrets_but_keeps_text() {
        let out = redact("key sk-abcdefgh12345678 tok ghp_abcdefgh123 MY_API_KEY=hunter2 keep=me");
        assert!(!out.contains("sk-abcdefgh12345678"));
        assert!(!out.contains("ghp_abcdefgh123"));
        assert!(!out.contains("hunter2"));
        assert!(out.contains("keep=me"));
    }

    #[test]
    fn jail_blocks_escape() {
        let ws = temp_ws("jail");
        assert!(safe_join(&ws, "a/b.txt").is_ok());
        assert!(safe_join(&ws, "../escape.txt").is_err());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn detects_project_kinds() {
        let ws = temp_ws("detect");
        fs::write(ws.join("Cargo.toml"), "[package]\n").unwrap();
        let p = detect_project(&ws).unwrap();
        assert_eq!(p.kind, "rust");
        assert_eq!(p.test_cmd.unwrap(), vec!["cargo", "test"]);
        let _ = fs::remove_dir_all(&ws);

        let ws = temp_ws("detect2");
        fs::write(ws.join("package.json"), "{\"scripts\": {\"test\": \"vitest\"}}").unwrap();
        let p = detect_project(&ws).unwrap();
        assert_eq!(p.kind, "node");
        assert!(p.test_cmd.is_some());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn audit_chain_appends_and_verifies() {
        let ws = temp_ws("audit");
        append_audit(&ws, "test", "cargo test exit=0").unwrap();
        append_audit(&ws, "commit", "feat(x): add a files=a.txt").unwrap();
        assert_eq!(verify_audit(&ws).unwrap(), 2);
        // tamper with the first line's detail: chain must break
        let path = audit_path(&ws);
        let content = fs::read_to_string(&path).unwrap().replace("cargo test", "cargo tesT");
        fs::write(&path, content).unwrap();
        assert!(verify_audit(&ws).is_err());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn secret_paths_flagged() {
        assert!(is_secret_path(".env"));
        assert!(is_secret_path("certs/prod.pem"));
        assert!(!is_secret_path(".env.example"));
        assert!(!is_secret_path("src/main.rs"));
    }
}
