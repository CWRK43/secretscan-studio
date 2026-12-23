//! SecretScan core scanner, shared logic extracted from the SecretScan CLI.
//! Standard library only. Secrets are never returned in full: findings
//! carry a masked preview plus byte ranges used only inside this crate
//! for redaction.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_SIZE: u64 = 10 * 1024 * 1024;
pub const DEFAULT_ENTROPY: f64 = 4.5;
pub const MAX_FILES: usize = 20_000;
pub const MAX_FINDINGS: usize = 5_000;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".svn",
    ".hg",
    "__pycache__",
];
const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "pdf", "zip", "gz", "tar", "xz", "7z", "rar",
    "exe", "dll", "so", "dylib", "bin", "class", "jar", "mp3", "mp4", "mov", "woff", "woff2",
    "ttf", "otf", "eot", "db", "sqlite",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub rule: String,
    pub severity: String,
    pub masked: String,
    start: usize,
    end: usize,
}

#[derive(Debug, Default)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub files_ignored: usize,
    pub errors: Vec<String>,
    pub truncated: bool,
}

pub fn severity_for(rule: &str) -> &'static str {
    match rule {
        "private-key-block"
        | "aws-access-key"
        | "stripe-secret-key"
        | "database-connection-string"
        | "azure-storage-key" => "critical",
        "high-entropy-string" | "stripe-test-key" => "low",
        "generic-credential-assignment" | "jwt" => "medium",
        _ => "high",
    }
}

// ---------- masking ----------

fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 20 {
        return format!("******** ({} chars)", chars.len());
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}…{tail} ({} chars)", chars.len())
}

// ---------- character helpers ----------

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

/// Length of the run of `pred` bytes starting at `start`.
fn run_len(bytes: &[u8], start: usize, pred: impl Fn(u8) -> bool) -> usize {
    let mut n = 0;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}

fn boundary_before(bytes: &[u8], start: usize) -> bool {
    start == 0 || !bytes[start - 1].is_ascii_alphanumeric()
}

// ---------- entropy ----------

fn shannon_entropy(s: &[u8]) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in s {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn looks_like_hash_or_uuid(tok: &str) -> bool {
    let b = tok.as_bytes();
    // UUID 8-4-4-4-12 hex
    if tok.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && b.iter()
            .enumerate()
            .all(|(i, &c)| [8, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit())
    {
        return true;
    }
    // pure hex of hash lengths (md5/sha1/sha256/sha512, git short/long)
    if matches!(tok.len(), 32 | 40 | 56 | 64 | 96 | 128) && b.iter().all(|c| c.is_ascii_hexdigit())
    {
        return true;
    }
    false
}

fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    [
        "example",
        "placeholder",
        "your_",
        "your-",
        "changeme",
        "change_me",
        "xxxx",
        "todo",
        "redacted",
        "dummy",
        "sample",
        "test1234",
        "password123",
        "letmein",
        "insert",
        "<",
        "${",
        "{{",
        "process.env",
        "os.environ",
        "env(",
        "getenv",
        "null",
        "none",
        "undefined",
        "true",
        "false",
        "default",
        "secret123",
    ]
    .iter()
    .any(|p| l.contains(p))
        || v.chars().all(|c| c == v.chars().next().unwrap_or(' '))
}

// ---------- detectors ----------

struct Hit {
    rule: &'static str,
    start: usize,
    end: usize,
}

/// Prefix detectors: (rule, prefix, min extra token chars, char predicate id)
fn prefix_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    // (rule, prefixes, min_tail, tail charset: 0=alnum 1=alnum_- 2=alnum_-.)
    let specs: &[(&str, &[&str], usize, u8)] = &[
        ("aws-access-key", &["AKIA", "ASIA", "ABIA", "ACCA"], 16, 0),
        ("gcp-api-key", &["AIza"], 35, 1),
        (
            "github-token",
            &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
            36,
            0,
        ),
        ("github-fine-grained-pat", &["github_pat_"], 59, 1),
        ("gitlab-token", &["glpat-"], 20, 1),
        (
            "slack-token",
            &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
            10,
            2,
        ),
        (
            "stripe-secret-key",
            &["sk_live_", "rk_live_", "whsec_"],
            16,
            0,
        ),
        ("stripe-test-key", &["sk_test_"], 16, 0),
        ("openai-api-key", &["sk-proj-"], 20, 1),
        ("anthropic-api-key", &["sk-ant-"], 20, 1),
        ("sendgrid-api-key", &["SG."], 22, 2),
        ("npm-token", &["npm_"], 36, 0),
        ("pypi-token", &["pypi-"], 50, 1),
        ("private-key-block", &["-----BEGIN"], 0, 0),
    ];
    let text = bytes;
    for (rule, prefixes, min_tail, charset) in specs {
        for prefix in *prefixes {
            let p = prefix.as_bytes();
            let mut from = 0;
            while let Some(pos) = find_subslice(&text[from..], p) {
                let start = from + pos;
                from = start + p.len();
                if !boundary_before(text, start) && *rule != "private-key-block" {
                    continue;
                }
                if *rule == "private-key-block" {
                    // require "... PRIVATE KEY-----"
                    let window_end = (start + 64).min(text.len());
                    let window = &text[start..window_end];
                    if let Some(k) = find_subslice(window, b"PRIVATE KEY-----") {
                        let mut end = start + k + 16;
                        if let Some(e) = find_subslice(&text[end..], b"-----END") {
                            let tail = &text[end + e..];
                            if let Some(nl) = tail.iter().position(|&c| c == b'\n') {
                                end = end + e + nl;
                            } else {
                                end = text.len();
                            }
                        }
                        hits.push(Hit { rule, start, end });
                    }
                    continue;
                }
                let tail_start = start + p.len();
                let pred = |c: u8| match charset {
                    0 => c.is_ascii_alphanumeric(),
                    1 => c.is_ascii_alphanumeric() || c == b'_' || c == b'-',
                    _ => c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'),
                };
                let tail = run_len(text, tail_start, pred);
                if tail >= *min_tail {
                    // AWS keys are exactly 20 chars; trim overlong runs
                    let end = if *rule == "aws-access-key" {
                        tail_start + 16
                    } else {
                        tail_start + tail
                    };
                    hits.push(Hit { rule, start, end });
                }
            }
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn jwt_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    let mut from = 0;
    while let Some(pos) = find_subslice(&bytes[from..], b"eyJ") {
        let start = from + pos;
        from = start + 3;
        if !boundary_before(bytes, start) {
            continue;
        }
        // three base64url segments separated by '.'
        let seg = |s: usize| {
            run_len(bytes, s, |c| {
                c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
            })
        };
        let l1 = seg(start);
        if l1 < 10 || bytes.get(start + l1) != Some(&b'.') {
            continue;
        }
        let s2 = start + l1 + 1;
        if !bytes[s2..].starts_with(b"eyJ") {
            continue;
        }
        let l2 = seg(s2);
        if l2 < 10 || bytes.get(s2 + l2) != Some(&b'.') {
            continue;
        }
        let s3 = s2 + l2 + 1;
        let l3 = seg(s3);
        if l3 >= 10 {
            hits.push(Hit {
                rule: "jwt",
                start,
                end: s3 + l3,
            });
        }
    }
}

fn telegram_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    // <8-10 digits>:AA<32 token chars>
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && boundary_before(bytes, i) {
            let digits = run_len(bytes, i, |c| c.is_ascii_digit());
            let colon = i + digits;
            if (8..=10).contains(&digits)
                && bytes.get(colon) == Some(&b':')
                && bytes[colon + 1..].starts_with(b"AA")
            {
                let tail = run_len(&bytes[colon + 1..], 0, |c| {
                    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
                });
                if tail >= 34 {
                    hits.push(Hit {
                        rule: "telegram-bot-token",
                        start: i,
                        end: colon + 1 + tail,
                    });
                    i = colon + 1 + tail;
                    continue;
                }
            }
            i += digits.max(1);
        } else {
            i += 1;
        }
    }
}

fn discord_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    // webhook URL
    let mut from = 0;
    while let Some(pos) = find_subslice(&bytes[from..], b"discord.com/api/webhooks/") {
        let start = from + pos;
        from = start + 1;
        let rest = start + "discord.com/api/webhooks/".len();
        let tail = run_len(bytes, rest, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'/')
        });
        if tail >= 30 {
            hits.push(Hit {
                rule: "discord-webhook",
                start,
                end: rest + tail,
            });
        }
    }
    // bot token: [MN][\w-]{23,}\.[\w-]{6}\.[\w-]{27,}
    let mut i = 0;
    while i + 50 < bytes.len() {
        if matches!(bytes[i], b'M' | b'N') && boundary_before(bytes, i) {
            let tok = |s: usize| {
                run_len(bytes, s, |c| {
                    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
                })
            };
            let l1 = tok(i);
            if l1 >= 24 && bytes.get(i + l1) == Some(&b'.') {
                let l2 = tok(i + l1 + 1);
                if l2 == 6 && bytes.get(i + l1 + 1 + l2) == Some(&b'.') {
                    let l3 = tok(i + l1 + 1 + l2 + 1);
                    if l3 >= 27 {
                        hits.push(Hit {
                            rule: "discord-bot-token",
                            start: i,
                            end: i + l1 + 1 + l2 + 1 + l3,
                        });
                        i += l1 + 1 + l2 + 1 + l3;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn connection_string_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    let schemes: &[&str] = &[
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "mssql://",
        "sqlserver://",
    ];
    for scheme in schemes {
        let mut from = 0;
        while let Some(pos) = find_subslice(&bytes[from..], scheme.as_bytes()) {
            let start = from + pos;
            from = start + scheme.len();
            let rest = start + scheme.len();
            // user:password@
            let chunk_end = rest
                + run_len(bytes, rest, |c| {
                    !c.is_ascii_whitespace() && c != b'"' && c != b'\''
                });
            let chunk = &bytes[rest..chunk_end];
            if let (Some(colon), Some(at)) = (
                chunk.iter().position(|&c| c == b':'),
                chunk.iter().position(|&c| c == b'@'),
            ) {
                if colon < at && at - colon > 1 {
                    let pass = String::from_utf8_lossy(&chunk[colon + 1..at]).into_owned();
                    if !is_placeholder(&pass) {
                        hits.push(Hit {
                            rule: "database-connection-string",
                            start,
                            end: chunk_end,
                        });
                    }
                }
            }
        }
    }
    // Azure storage connection string AccountKey=<base64 80+>
    let mut from = 0;
    while let Some(pos) = find_subslice(&bytes[from..], b"AccountKey=") {
        let start = from + pos;
        from = start + 1;
        let rest = start + "AccountKey=".len();
        let tail = run_len(bytes, rest, |c| {
            c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')
        });
        if tail >= 80 {
            hits.push(Hit {
                rule: "azure-storage-key",
                start,
                end: rest + tail,
            });
        }
    }
}

const ASSIGN_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "private_key",
    "client_secret",
    "aws_secret_access_key",
];

fn assignment_hits(bytes: &[u8], hits: &mut Vec<Hit>) {
    let lower: Vec<u8> = bytes.iter().map(|c| c.to_ascii_lowercase()).collect();
    for key in ASSIGN_KEYS {
        let mut from = 0;
        while let Some(pos) = find_subslice(&lower[from..], key.as_bytes()) {
            let kstart = from + pos;
            from = kstart + key.len();
            // skip spaces, require = or :, skip spaces and quote
            let mut i = kstart + key.len();
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'"' | b'\'') {
                i += 1;
            }
            if i >= bytes.len() || !matches!(bytes[i], b'=' | b':') {
                continue;
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let quote = if i < bytes.len() && matches!(bytes[i], b'"' | b'\'') {
                let q = bytes[i];
                i += 1;
                Some(q)
            } else {
                None
            };
            let vstart = i;
            let vend = match quote {
                Some(q) => {
                    let mut j = vstart;
                    while j < bytes.len() && bytes[j] != q && bytes[j] != b'\n' {
                        j += 1;
                    }
                    j
                }
                None => {
                    vstart
                        + run_len(bytes, vstart, |c| {
                            !c.is_ascii_whitespace() && c != b',' && c != b';'
                        })
                }
            };
            if vend - vstart >= 8 {
                let value = String::from_utf8_lossy(&bytes[vstart..vend]).into_owned();
                if !is_placeholder(&value) && !value.starts_with("http") {
                    hits.push(Hit {
                        rule: "generic-credential-assignment",
                        start: vstart,
                        end: vend,
                    });
                }
            }
        }
    }
}

fn entropy_hits(bytes: &[u8], threshold: f64, existing: &[Hit], hits: &mut Vec<Hit>) {
    let mut i = 0;
    while i < bytes.len() {
        if is_token_char(bytes[i]) {
            let len = run_len(bytes, i, is_token_char);
            let tok = &bytes[i..i + len];
            if (20..=512).contains(&len) {
                let s = String::from_utf8_lossy(tok).into_owned();
                let mixed = tok.iter().any(|c| c.is_ascii_lowercase())
                    && tok.iter().any(|c| c.is_ascii_uppercase())
                    && tok.iter().any(|c| c.is_ascii_digit());
                let overlaps = existing.iter().any(|h| i < h.end && i + len > h.start);
                if mixed
                    && !overlaps
                    && !looks_like_hash_or_uuid(&s)
                    && !is_placeholder(&s)
                    && !s.contains("://")
                    && shannon_entropy(tok) >= threshold
                {
                    hits.push(Hit {
                        rule: "high-entropy-string",
                        start: i,
                        end: i + len,
                    });
                }
            }
            i += len.max(1);
        } else {
            i += 1;
        }
    }
}

fn scan_content(content: &[u8], entropy: f64) -> Vec<Hit> {
    let mut hits = Vec::new();
    prefix_hits(content, &mut hits);
    jwt_hits(content, &mut hits);
    telegram_hits(content, &mut hits);
    discord_hits(content, &mut hits);
    connection_string_hits(content, &mut hits);
    assignment_hits(content, &mut hits);
    // de-duplicate overlaps: keep the longest / most specific (earliest rule wins on tie)
    hits.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut dedup: Vec<Hit> = Vec::new();
    for h in hits {
        if dedup
            .iter()
            .any(|d: &Hit| h.start < d.end && h.end > d.start)
        {
            continue;
        }
        dedup.push(h);
    }
    let mut extra = Vec::new();
    entropy_hits(content, entropy, &dedup, &mut extra);
    dedup.extend(extra);
    dedup.sort_by_key(|h| h.start);
    dedup
}

// ---------- file walking ----------

fn load_allowlist(root: &Path) -> Vec<String> {
    let path = {
        let p = root.join(".secretscanignore");
        if p.exists() {
            Some(p)
        } else {
            None
        }
    };
    match path {
        Some(p) => fs::read_to_string(&p)
            .map(|s| {
                s.lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

fn load_allowlist_chain(file: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut dir = file.parent();
    for _ in 0..8 {
        match dir {
            Some(d) => {
                out.extend(load_allowlist(d).into_iter().filter(|a| a.len() >= 8));
                dir = d.parent();
            }
            None => break,
        }
    }
    out
}

fn load_gitignore(dir: &Path) -> Vec<String> {
    fs::read_to_string(dir.join(".gitignore"))
        .map(|s| {
            s.lines()
                .map(|l| {
                    l.trim()
                        .trim_start_matches('/')
                        .trim_end_matches('/')
                        .to_string()
                })
                .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
                .collect()
        })
        .unwrap_or_default()
}

fn glob_match(pattern: &str, name: &str) -> bool {
    // simple * wildcard match
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let mut pos = 0;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match name[pos..].find(part) {
            Some(off) => {
                if idx == 0 && off != 0 {
                    return false;
                }
                pos += off + part.len();
            }
            None => return false,
        }
    }
    pattern.ends_with('*')
        || name[pos..].is_empty()
        || parts.last().map(|p| name.ends_with(p)).unwrap_or(false)
}

fn collect_files(
    path: &Path,
    gitignore: &[String],
    out: &mut Vec<PathBuf>,
    errors: &mut Vec<String>,
    ignored: &mut usize,
    is_root: bool,
) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            errors.push(format!("{}: {e}", path.display()));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        *ignored += 1;
        return; // never follow symlinks: avoids loops and escaping the tree
    }
    if meta.is_dir() {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !is_root && SKIP_DIRS.contains(&name.as_str()) {
            *ignored += 1;
            return;
        }
        let mut patterns = gitignore.to_vec();
        patterns.extend(load_gitignore(path));
        match fs::read_dir(path) {
            Ok(entries) => {
                let mut paths: Vec<PathBuf> =
                    entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
                paths.sort();
                for p in paths {
                    let fname = p
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if patterns
                        .iter()
                        .any(|pat| glob_match(pat, &fname) || glob_match(pat, &p.to_string_lossy()))
                    {
                        continue;
                    }
                    collect_files(&p, &patterns, out, errors, ignored, false);
                }
            }
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    } else if meta.is_file() {
        out.push(path.to_path_buf());
    }
}

fn line_col(content: &[u8], start: usize) -> (usize, usize) {
    let mut line = 1;
    let mut last_nl: Option<usize> = None;
    for (i, &b) in content.iter().enumerate().take(start) {
        if b == b'\n' {
            line += 1;
            last_nl = Some(i);
        }
    }
    let col = match last_nl {
        Some(nl) => {
            content[nl + 1..start]
                .iter()
                .filter(|&&b| (b & 0xC0) != 0x80)
                .count()
                + 1
        }
        None => {
            content[..start]
                .iter()
                .filter(|&&b| (b & 0xC0) != 0x80)
                .count()
                + 1
        }
    };
    (line, col)
}

fn scan_bytes(label: &str, content: &[u8], entropy: f64, allowlist: &[String]) -> Vec<Finding> {
    scan_content(content, entropy)
        .into_iter()
        .filter(|h| {
            let secret = String::from_utf8_lossy(&content[h.start..h.end]).into_owned();
            !allowlist
                .iter()
                .any(|a| secret.contains(a.as_str()) || label.contains(a.as_str()))
        })
        .map(|h| {
            let (line, column) = line_col(content, h.start);
            Finding {
                path: label.to_string(),
                line,
                column,
                severity: severity_for(h.rule).to_string(),
                rule: h.rule.to_string(),
                masked: mask(&String::from_utf8_lossy(&content[h.start..h.end])),
                start: h.start,
                end: h.end,
            }
        })
        .collect()
}

fn redact_file(path: &Path, content: &[u8], findings: &[Finding]) -> io::Result<()> {
    let mut ranges: Vec<(usize, usize)> = findings.iter().map(|f| (f.start, f.end)).collect();
    ranges.sort();
    let mut out: Vec<u8> = Vec::with_capacity(content.len());
    let mut pos = 0;
    for (s, e) in ranges {
        if s < pos {
            continue;
        }
        out.extend_from_slice(&content[pos..s]);
        out.extend_from_slice(b"***REDACTED***");
        pos = e;
    }
    out.extend_from_slice(&content[pos..]);
    // Unique backup name; never overwrite or follow an existing path.
    // WARNING: the backup contains the original secrets.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut backup = None;
    for n in 0..100 {
        let cand = path.with_extension(
            path.extension()
                .map(|e| format!("{}.bak{}-{}", e.to_string_lossy(), stamp, n))
                .unwrap_or_else(|| format!("bak{}-{}", stamp, n)),
        );
        if fs::symlink_metadata(&cand).is_err() {
            backup = Some(cand);
            break;
        }
    }
    let backup =
        backup.ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "backup exists"))?;
    fs::write(&backup, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(path) {
            let _ =
                fs::set_permissions(&backup, fs::Permissions::from_mode(m.permissions().mode()));
        }
    }
    fs::write(path, out)
}

/// Scan files/directories. `progress(done, total, current_path)` is called
/// as files are processed. Symlinks are never followed; binary and
/// oversized files are skipped and counted.
pub fn scan_paths(roots: &[String], mut progress: impl FnMut(usize, usize, &str)) -> ScanReport {
    let mut report = ScanReport::default();
    let mut files: Vec<PathBuf> = Vec::new();
    for root in roots {
        let path = Path::new(root);
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() => {
                report.errors.push(format!("{root}: symlink skipped"));
            }
            Ok(m) if m.is_file() => files.push(path.to_path_buf()),
            Ok(m) if m.is_dir() => {
                collect_files(
                    path,
                    &[],
                    &mut files,
                    &mut report.errors,
                    &mut report.files_ignored,
                    true,
                );
            }
            Ok(_) => report
                .errors
                .push(format!("{root}: not a file or directory")),
            Err(e) => report.errors.push(format!("{root}: {e}")),
        }
    }
    files.sort();
    files.dedup();
    if files.len() > MAX_FILES {
        report.truncated = true;
        files.truncate(MAX_FILES);
    }
    let total = files.len();
    for (idx, file) in files.iter().enumerate() {
        progress(idx, total, &file.to_string_lossy());
        let ext = file
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if BINARY_EXTS.contains(&ext.as_str()) {
            report.files_skipped += 1;
            continue;
        }
        let meta = match fs::metadata(file) {
            Ok(m) => m,
            Err(e) => {
                report.errors.push(format!("{}: {e}", file.display()));
                continue;
            }
        };
        if meta.len() > DEFAULT_MAX_SIZE {
            report.files_skipped += 1;
            continue;
        }
        let content = match fs::read(file) {
            Ok(c) => c,
            Err(e) => {
                report.errors.push(format!("{}: {e}", file.display()));
                continue;
            }
        };
        if content[..content.len().min(8192)].contains(&0) {
            report.files_skipped += 1;
            continue;
        }
        report.files_scanned += 1;
        let allowlist = file.parent().map(load_allowlist).unwrap_or_default();
        let label = file.to_string_lossy().into_owned();
        report
            .findings
            .extend(scan_bytes(&label, &content, DEFAULT_ENTROPY, &allowlist));
        if report.findings.len() >= MAX_FINDINGS {
            report.truncated = true;
            report.findings.truncate(MAX_FINDINGS);
            break;
        }
    }
    progress(total, total, "");
    report
}

/// Re-scan one file and redact whatever is found now (ranges are never
/// trusted from the UI). Writes a `.bak` backup first. Returns count.
pub fn redact_path(path_str: &str) -> Result<usize, String> {
    let path = Path::new(path_str);
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > DEFAULT_MAX_SIZE {
        return Err("file too large".into());
    }
    let content = fs::read(path).map_err(|e| e.to_string())?;
    if content[..content.len().min(8192)].contains(&0) {
        return Err("binary file".into());
    }
    let allowlist = load_allowlist_chain(path);
    let findings = scan_bytes(path_str, &content, DEFAULT_ENTROPY, &allowlist);
    if findings.is_empty() {
        return Ok(0);
    }
    let n = findings.len();
    redact_file(path, &content, &findings).map_err(|e: io::Error| e.to_string())?;
    Ok(n)
}

pub fn mask_preview(secret: &str) -> String {
    mask(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(content: &str) -> Vec<&'static str> {
        scan_content(content.as_bytes(), DEFAULT_ENTROPY)
            .iter()
            .map(|h| h.rule)
            .collect()
    }

    #[test]
    fn detects_patterns_and_severity() {
        assert!(rules("key = AKIAIOSFODNN7REALKEY").contains(&"aws-access-key"));
        assert!(
            rules(concat!("AIza", "SyA1234567890abcdefghijklmnopqrstuv")).contains(&"gcp-api-key")
        );
        assert!(
            rules(concat!("123456789:", "AAE1234567890abcdefghijklmnopqrstuv"))
                .contains(&"telegram-bot-token")
        );
        assert_eq!(severity_for("private-key-block"), "critical");
        assert_eq!(severity_for("github-token"), "high");
        assert_eq!(severity_for("high-entropy-string"), "low");
    }

    #[test]
    fn negatives_and_masking() {
        assert!(rules("id = 550e8400-e29b-41d4-a716-446655440000").is_empty());
        assert!(rules("password = \"your_password_here\"").is_empty());
        let m = mask("ghp_1234567890abcdefghij1234567890abcdef");
        assert!(!m.contains("1234567890abcdefghij"));
    }

    #[test]
    fn scan_and_redact_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sss-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.txt");
        fs::write(&f, "token = ghp_1234567890abcdefghij1234567890abcdef\n").unwrap();
        fs::write(dir.join("b.png"), [0u8, 1, 2]).unwrap();
        let report = scan_paths(&[dir.to_string_lossy().into_owned()], |_, _, _| {});
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.files_skipped, 1);
        assert_eq!(report.findings.len(), 1);
        assert!(!report.findings[0].masked.contains("1234567890abcdefghij"));
        let n = redact_path(&f.to_string_lossy()).unwrap();
        assert_eq!(n, 1);
        let after = fs::read_to_string(&f).unwrap();
        assert!(after.contains("***REDACTED***"));
        assert!(fs::read_dir(&dir).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".bak")));
        // second redact is a no-op
        assert_eq!(redact_path(&f.to_string_lossy()).unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlink_root_rejected() {
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("sss-link-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let target = dir.join("real.txt");
            fs::write(&target, "x").unwrap();
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let report = scan_paths(&[link.to_string_lossy().into_owned()], |_, _, _| {});
            assert_eq!(report.files_scanned, 0);
            assert_eq!(report.errors.len(), 1);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
