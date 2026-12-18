//! clipguard: zero-dependency reversible local privacy redaction engine.
//!
//! Masks IPs, API keys/tokens, emails, phone numbers, home directory paths,
//! and custom sensitive terms into deterministic placeholders (`<IP_1>`, `<SECRET_1>`, ...)
//! and restores them losslessly from a local 0600-protected vault.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Category {
    Custom,
    Secret,
    Email,
    HomePath,
    Ip,
    Phone,
}

impl Category {
    pub fn tag(self) -> &'static str {
        match self {
            Category::Custom => "CUSTOM",
            Category::Secret => "SECRET",
            Category::Email => "EMAIL",
            Category::HomePath => "HOME",
            Category::Ip => "IP",
            Category::Phone => "PHONE",
        }
    }

    pub fn priority(self) -> u8 {
        match self {
            Category::Custom => 0,
            Category::Secret => 1,
            Category::Email => 2,
            Category::HomePath => 3,
            Category::Ip => 4,
            Category::Phone => 5,
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "CUSTOM" => Some(Category::Custom),
            "SECRET" => Some(Category::Secret),
            "EMAIL" => Some(Category::Email),
            "HOME" => Some(Category::HomePath),
            "IP" => Some(Category::Ip),
            "PHONE" => Some(Category::Phone),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchSpan {
    pub start: usize,
    pub end: usize,
    pub category: Category,
    pub raw: String,
}

#[derive(Debug, Clone, Default)]
pub struct MaskOptions {
    pub include_loopback: bool,
    pub extra_terms: Vec<String>,
    pub env_file: bool,
}

#[derive(Debug, Clone, Default)]
pub struct MaskStats {
    pub total_replacements: usize,
    pub unique_items: usize,
    pub by_category: BTreeMap<Category, usize>,
}

#[derive(Debug, Clone, Default)]
pub struct Vault {
    /// placeholder (e.g. "<SECRET_1>") -> original value
    pub to_original: BTreeMap<String, String>,
    /// original value -> placeholder
    pub to_placeholder: HashMap<String, String>,
    /// next index per category tag
    pub counters: BTreeMap<String, usize>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn default_path() -> PathBuf {
        if let Ok(custom) = std::env::var("CLIPGUARD_VAULT") {
            if !custom.trim().is_empty() {
                return PathBuf::from(custom);
            }
        }
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".clipguard").join("session.json")
    }

    pub fn get_or_insert(&mut self, category: Category, raw: &str) -> String {
        if let Some(existing) = self.to_placeholder.get(raw) {
            return existing.clone();
        }
        let tag = category.tag().to_string();
        let next = self.counters.entry(tag.clone()).or_insert(0);
        *next += 1;
        let placeholder = format!("<{}_{}>", tag, *next);
        self.to_original
            .insert(placeholder.clone(), raw.to_string());
        self.to_placeholder
            .insert(raw.to_string(), placeholder.clone());
        placeholder
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let content = fs::read_to_string(path)?;
        parse_vault_json(&content)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let serialized = serialize_vault_json(self);
        fs::write(path, serialized.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    pub fn clear_file(path: &Path) -> io::Result<bool> {
        if !path.exists() {
            return Ok(false);
        }
        // Overwrite with zeros before unlinking
        if let Ok(meta) = fs::metadata(path) {
            let len = meta.len().min(1024 * 1024) as usize;
            let _ = fs::write(path, vec![0u8; len]);
        }
        fs::remove_file(path)?;
        Ok(true)
    }

    pub fn counts_by_category(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for placeholder in self.to_original.keys() {
            if let Some(inner) = placeholder.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                if let Some((tag, _)) = inner.rsplit_once('_') {
                    *counts.entry(tag.to_string()).or_insert(0) += 1;
                }
            }
        }
        counts
    }
}

/// Mask all sensitive spans in `input`, recording reversible mappings into `vault`.
pub fn mask_text(input: &str, vault: &mut Vault, opts: &MaskOptions) -> (String, MaskStats) {
    let spans = find_sensitive_spans(input, opts);
    if spans.is_empty() {
        return (input.to_string(), MaskStats::default());
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut stats = MaskStats::default();
    let mut seen_placeholders = std::collections::HashSet::new();

    for sp in spans {
        if sp.start < cursor {
            continue;
        }
        out.push_str(&input[cursor..sp.start]);
        let placeholder = vault.get_or_insert(sp.category, &sp.raw);
        out.push_str(&placeholder);
        cursor = sp.end;
        stats.total_replacements += 1;
        *stats.by_category.entry(sp.category).or_insert(0) += 1;
        seen_placeholders.insert(placeholder);
    }
    out.push_str(&input[cursor..]);
    stats.unique_items = seen_placeholders.len();
    (out, stats)
}

/// Restore `<CATEGORY_N>` placeholders in `input` back to their original values from `vault`.
/// Single-pass scanner prevents cascading replacements even if an original value contains `<...>`.
pub fn unmask_text(input: &str, vault: &Vault) -> (String, usize) {
    if vault.to_original.is_empty() || !input.contains('<') {
        return (input.to_string(), 0);
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut restored = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Find matching '>' within reasonable placeholder length (<= 32 bytes)
            let limit = (i + 32).min(bytes.len());
            if let Some(rel_end) = bytes[i + 1..limit].iter().position(|&b| b == b'>') {
                let end = i + 1 + rel_end + 1;
                let candidate = &input[i..end];
                if let Some(orig) = vault.to_original.get(candidate) {
                    out.push_str(orig);
                    restored += 1;
                    i = end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, restored)
}

/// Safe preview for `scan` output (never reveals full raw secret).
pub fn safe_preview(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 6 {
        return "***".to_string();
    }
    let head: String = chars[..3].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{}***{}", head, tail)
}

/// Scan `input` and return sorted, non-overlapping sensitive spans.
pub fn find_sensitive_spans(input: &str, opts: &MaskOptions) -> Vec<MatchSpan> {
    let mut candidates: Vec<MatchSpan> = Vec::new();

    // 1. Custom exact literal terms
    for term in &opts.extra_terms {
        let t = term.trim();
        if t.len() < 2 {
            continue;
        }
        let mut search_from = 0usize;
        while let Some(pos) = input[search_from..].find(t) {
            let start = search_from + pos;
            let end = start + t.len();
            candidates.push(MatchSpan {
                start,
                end,
                category: Category::Custom,
                raw: input[start..end].to_string(),
            });
            search_from = end;
        }
    }

    // 2. Known high-confidence API keys, tokens, JWTs
    scan_known_tokens(input, &mut candidates);

    // 2b. Database / broker connection URL credentials (postgres://user:pass@host)
    scan_connection_url_creds(input, &mut candidates);

    // 3. Bearer / Key=Value secret assignments (and optional full .env value mode)
    scan_auth_and_kv_secrets(input, &mut candidates);
    if opts.env_file {
        scan_env_file_values(input, &mut candidates);
    }

    // 4. Emails
    scan_emails(input, &mut candidates);

    // 5. Home directory prefixes (/Users/<name>, /home/<name>, C:\Users\<name>)
    scan_home_paths(input, &mut candidates);

    // 6. IPv4 addresses
    scan_ipv4(input, opts.include_loopback, &mut candidates);

    // 7. Mainland China 11-digit mobile numbers
    scan_cn_phones(input, &mut candidates);

    // Deduplicate & resolve overlaps: higher priority first, then longer span, then earlier start
    candidates.sort_by(|a, b| {
        a.category
            .priority()
            .cmp(&b.category.priority())
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut chosen: Vec<MatchSpan> = Vec::new();
    for c in candidates {
        if is_already_placeholder(&c.raw) {
            continue;
        }
        let overlaps = chosen
            .iter()
            .any(|x| !(c.end <= x.start || c.start >= x.end));
        if !overlaps {
            chosen.push(c);
        }
    }

    chosen.sort_by_key(|x| x.start);
    chosen
}

fn is_already_placeholder(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix('<').and_then(|x| x.strip_suffix('>')) {
        if let Some((tag, num)) = inner.rsplit_once('_') {
            return Category::from_tag(tag).is_some()
                && !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn prev_is_ident(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_')
}

fn scan_known_tokens(input: &str, out: &mut Vec<MatchSpan>) {
    let bytes = input.as_bytes();
    let prefixes: &[(&str, usize)] = &[
        ("sk-ant-", 20),
        ("sk-proj-", 20),
        ("sk-or-v1-", 20),
        ("sk_live_", 16),
        ("sk_test_", 16),
        ("pk_live_", 16),
        ("rk_live_", 16),
        ("whsec_", 16),
        ("sk-", 20),
        ("github_pat_", 24),
        ("ghp_", 24),
        ("gho_", 24),
        ("ghu_", 24),
        ("ghs_", 24),
        ("ghr_", 24),
        ("AIza", 24),
        ("AKIA", 20),
        ("ASIA", 20),
        ("hf_", 20),
        ("gsk_", 20),
        ("sbp_", 20),
        ("xoxb-", 16),
        ("xoxp-", 16),
        ("xoxa-", 16),
        ("xoxr-", 16),
        ("xoxs-", 16),
    ];

    let mut i = 0usize;
    while i < bytes.len() {
        // Check JWT: eyJ... . eyJ... . ...
        if bytes[i..].starts_with(b"eyJ") && !prev_is_ident(bytes, i) {
            let mut end = i;
            while end < bytes.len() && is_jwt_char(bytes[end]) {
                end += 1;
            }
            let slice = &input[i..end];
            let segs: Vec<&str> = slice.split('.').collect();
            if segs.len() == 3 && segs[0].len() >= 10 && segs[1].starts_with("eyJ") && segs[2].len() >= 6 {
                out.push(MatchSpan {
                    start: i,
                    end,
                    category: Category::Secret,
                    raw: slice.to_string(),
                });
                i = end;
                continue;
            }
        }

        let mut matched = false;
        if !prev_is_ident(bytes, i) {
            for &(pfx, min_len) in prefixes {
                if bytes[i..].starts_with(pfx.as_bytes()) {
                    let mut end = i + pfx.len();
                    while end < bytes.len() && is_token_char(bytes[end]) {
                        end += 1;
                    }
                    if end - i >= min_len {
                        out.push(MatchSpan {
                            start: i,
                            end,
                            category: Category::Secret,
                            raw: input[i..end].to_string(),
                        });
                        i = end;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            i += 1;
        }
    }
}

fn is_dummy_secret_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "true" | "false" | "null" | "none" | "undefined" | "changeme" | "xxx" | "todo" | "example"
    ) || lower.starts_with("your_")
        || lower.starts_with("<")
        || lower.contains("placeholder")
}

fn scan_connection_url_creds(input: &str, out: &mut Vec<MatchSpan>) {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let schemes = [
        "postgresql://",
        "postgres://",
        "mysql://",
        "mariadb://",
        "rediss://",
        "redis://",
        "mongodb+srv://",
        "mongodb://",
        "amqps://",
        "amqp://",
    ];
    for scheme in schemes {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(scheme) {
            let start = pos + rel + scheme.len();
            let mut end = start;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'"' | b'\'' | b',' | b')' | b'>' | b';')
            {
                end += 1;
            }
            let authority_and_rest = &input[start..end];
            if let Some(at_rel) = authority_and_rest.find('@') {
                let cred = &authority_and_rest[..at_rel];
                if !cred.is_empty() && !cred.contains('/') && !is_dummy_secret_value(cred) {
                    out.push(MatchSpan {
                        start,
                        end: start + at_rel,
                        category: Category::Secret,
                        raw: cred.to_string(),
                    });
                }
            }
            pos = end.max(start);
        }
    }
}

fn scan_env_file_values(input: &str, out: &mut Vec<MatchSpan>) {
    let safe_env_scalars = [
        "true",
        "false",
        "0",
        "1",
        "development",
        "production",
        "staging",
        "test",
        "debug",
        "info",
        "warn",
        "error",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "utf-8",
        "utf8",
    ];
    let mut offset = 0usize;
    for raw_line in input.split_inclusive('\n') {
        let line_no_nl = raw_line.trim_end_matches(&['\r', '\n'][..]);
        let trimmed = line_no_nl.trim_start();
        let lead_ws = line_no_nl.len() - trimmed.len();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let work = trimmed.strip_prefix("export ").unwrap_or(trimmed);
            let export_shift = trimmed.len() - work.len();
            if let Some(eq_idx) = work.find('=') {
                let key = work[..eq_idx].trim();
                let key_valid = !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                if key_valid {
                    let val_raw = &work[eq_idx + 1..];
                    let val_trim_start = val_raw.trim_start();
                    let ws_after_eq = val_raw.len() - val_trim_start.len();
                    let val_clean = val_trim_start.trim_end();
                    let (vstart_rel, vend_rel) = if val_clean.len() >= 2
                        && ((val_clean.starts_with('"') && val_clean.ends_with('"'))
                            || (val_clean.starts_with('\'') && val_clean.ends_with('\'')))
                    {
                        (1usize, val_clean.len() - 1)
                    } else {
                        (0usize, val_clean.len())
                    };
                    if vend_rel > vstart_rel {
                        let inner = &val_clean[vstart_rel..vend_rel];
                        let lower = inner.to_ascii_lowercase();
                        let is_port = inner.len() <= 5 && inner.bytes().all(|b| b.is_ascii_digit());
                        let is_safe = safe_env_scalars.contains(&lower.as_str())
                            || is_port
                            || is_dummy_secret_value(inner)
                            || inner.starts_with("http://localhost")
                            || inner.starts_with("http://127.0.0.1");
                        if !is_safe && inner.len() >= 4 {
                            let abs_start = offset + lead_ws + export_shift + eq_idx + 1 + ws_after_eq + vstart_rel;
                            let abs_end = abs_start + (vend_rel - vstart_rel);
                            // Don't mask whole URL if it's a DB URL (let connection-url + IP masks handle parts cleanly)
                            let is_db_url = lower.starts_with("postgres://")
                                || lower.starts_with("postgresql://")
                                || lower.starts_with("mysql://")
                                || lower.starts_with("redis://")
                                || lower.starts_with("rediss://")
                                || lower.starts_with("mongodb://")
                                || lower.starts_with("mongodb+srv://");
                            if !is_db_url {
                                out.push(MatchSpan {
                                    start: abs_start,
                                    end: abs_end,
                                    category: Category::Secret,
                                    raw: inner.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
        offset += raw_line.len();
    }
}

fn scan_auth_and_kv_secrets(input: &str, out: &mut Vec<MatchSpan>) {
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lb = lower.as_bytes();

    // A) "Bearer <token>"
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("bearer ") {
        let idx = pos + rel;
        if !prev_is_ident(lb, idx) {
            let mut vstart = idx + 7;
            while vstart < bytes.len() && bytes[vstart] == b' ' {
                vstart += 1;
            }
            let mut vend = vstart;
            while vend < bytes.len()
                && !bytes[vend].is_ascii_whitespace()
                && !matches!(bytes[vend], b'"' | b'\'' | b',' | b'}' | b']' | b')' | b';')
            {
                vend += 1;
            }
            if vend - vstart >= 10 {
                let raw = &input[vstart..vend];
                if !is_dummy_secret_value(raw) {
                    out.push(MatchSpan {
                        start: vstart,
                        end: vend,
                        category: Category::Secret,
                        raw: raw.to_string(),
                    });
                }
            }
            pos = vend.max(idx + 7);
        } else {
            pos = idx + 7;
        }
    }

    // B) Key-Value assignments (API_KEY=..., password: "...", client_secret="...")
    let keywords = [
        "api_key",
        "apikey",
        "api-key",
        "access_key",
        "secret_key",
        "client_secret",
        "private_key",
        "auth_token",
        "access_token",
        "refresh_token",
        "password",
        "passwd",
        "secret",
        "token",
    ];

    for kw in keywords {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(kw) {
            let kstart = search + rel;
            let kend = kstart + kw.len();
            search = kend;

            // Allow prefixes like OPENAI_API_KEY, but require delimiter after keyword (or closing quote)
            let mut p = kend;
            if p < bytes.len() && matches!(bytes[p], b'"' | b'\'') {
                p += 1;
            }
            while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                p += 1;
            }
            if p >= bytes.len() || !matches!(bytes[p], b'=' | b':') {
                continue;
            }
            p += 1;
            while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
                p += 1;
            }
            if p >= bytes.len() {
                continue;
            }

            let quote = if matches!(bytes[p], b'"' | b'\'') {
                let q = bytes[p];
                p += 1;
                Some(q)
            } else {
                None
            };
            let vstart = p;
            let mut vend = vstart;
            while vend < bytes.len() {
                let b = bytes[vend];
                if let Some(q) = quote {
                    if b == q {
                        break;
                    }
                    if b == b'\n' || b == b'\r' {
                        vend = vstart;
                        break;
                    }
                } else if b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']' | b')' | b';' | b'"' | b'\'') {
                    break;
                }
                vend += 1;
            }
            if vend > vstart && vend - vstart >= 6 {
                let raw = &input[vstart..vend];
                // Skip if value starts with "Bearer " (handled by Bearer rule above)
                if raw.to_ascii_lowercase().starts_with("bearer ") {
                    continue;
                }
                if !is_dummy_secret_value(raw) && !raw.contains(' ') {
                    out.push(MatchSpan {
                        start: vstart,
                        end: vend,
                        category: Category::Secret,
                        raw: raw.to_string(),
                    });
                }
            }
        }
    }
}

fn scan_emails(input: &str, out: &mut Vec<MatchSpan>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            // Walk left for local part
            let mut l = i;
            while l > 0 && (bytes[l - 1].is_ascii_alphanumeric() || matches!(bytes[l - 1], b'.' | b'_' | b'%' | b'+' | b'-')) {
                l -= 1;
            }
            // Walk right for domain
            let mut r = i + 1;
            while r < bytes.len() && (bytes[r].is_ascii_alphanumeric() || matches!(bytes[r], b'.' | b'-')) {
                r += 1;
            }
            while r > i + 1 && bytes[r - 1] == b'.' {
                r -= 1;
            }
            let local = &input[l..i];
            let domain = &input[i + 1..r];
            if !local.is_empty()
                && !local.starts_with('.')
                && !local.ends_with('.')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
            {
                if let Some(tld) = domain.rsplit('.').next() {
                    if tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                        out.push(MatchSpan {
                            start: l,
                            end: r,
                            category: Category::Email,
                            raw: input[l..r].to_string(),
                        });
                        i = r;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn scan_home_paths(input: &str, out: &mut Vec<MatchSpan>) {
    let bytes = input.as_bytes();
    let prefixes = ["/Users/", "/home/"];
    for pfx in prefixes {
        let mut pos = 0usize;
        while let Some(rel) = input[pos..].find(pfx) {
            let start = pos + rel;
            let ustart = start + pfx.len();
            let mut uend = ustart;
            while uend < bytes.len()
                && (bytes[uend].is_ascii_alphanumeric() || matches!(bytes[uend], b'_' | b'-' | b'.'))
            {
                uend += 1;
            }
            if uend > ustart {
                let user = &input[ustart..uend];
                if user != "Shared" && user != "Public" {
                    out.push(MatchSpan {
                        start,
                        end: uend,
                        category: Category::HomePath,
                        raw: input[start..uend].to_string(),
                    });
                }
            }
            pos = uend.max(ustart);
        }
    }

    // Windows C:\Users\<name>
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find(":\\Users\\") {
        let colon = pos + rel;
        if colon > 0 && bytes[colon - 1].is_ascii_alphabetic() {
            let start = colon - 1;
            let ustart = colon + ":\\Users\\".len();
            let mut uend = ustart;
            while uend < bytes.len()
                && (bytes[uend].is_ascii_alphanumeric() || matches!(bytes[uend], b'_' | b'-' | b'.'))
            {
                uend += 1;
            }
            if uend > ustart {
                let user = &input[ustart..uend];
                if !user.eq_ignore_ascii_case("Public") && !user.eq_ignore_ascii_case("Default") {
                    out.push(MatchSpan {
                        start,
                        end: uend,
                        category: Category::HomePath,
                        raw: input[start..uend].to_string(),
                    });
                }
            }
            pos = uend.max(ustart);
        } else {
            pos = colon + 8;
        }
    }
}

fn scan_ipv4(input: &str, include_loopback: bool, out: &mut Vec<MatchSpan>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            // Check left boundary: must not be digit, dot, or 'v'/'V' version prefix
            let left_ok = i == 0
                || (!bytes[i - 1].is_ascii_digit()
                    && bytes[i - 1] != b'.'
                    && bytes[i - 1] != b'v'
                    && bytes[i - 1] != b'V');
            if left_ok {
                if let Some((end, octets)) = parse_ipv4_at(bytes, i) {
                    let right_ok =
                        end == bytes.len() || (!bytes[end].is_ascii_digit() && bytes[end] != b'.');
                    if right_ok {
                        let is_loopback = (octets == [127, 0, 0, 1]) || (octets == [0, 0, 0, 0]);
                        if include_loopback || !is_loopback {
                            out.push(MatchSpan {
                                start: i,
                                end,
                                category: Category::Ip,
                                raw: input[i..end].to_string(),
                            });
                        }
                        i = end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
}

fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<(usize, [u8; 4])> {
    let mut idx = start;
    let mut octets = [0u8; 4];
    for part in 0..4 {
        let dstart = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() && idx - dstart < 3 {
            idx += 1;
        }
        if idx == dstart {
            return None;
        }
        // Reject leading zeros like 01.02.03.04
        if idx - dstart > 1 && bytes[dstart] == b'0' {
            return None;
        }
        let s = std::str::from_utf8(&bytes[dstart..idx]).ok()?;
        let val: u16 = s.parse().ok()?;
        if val > 255 {
            return None;
        }
        octets[part] = val as u8;
        if part < 3 {
            if idx >= bytes.len() || bytes[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    Some((idx, octets))
}

fn scan_cn_phones(input: &str, out: &mut Vec<MatchSpan>) {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i + 11 <= bytes.len() {
        if bytes[i] == b'1' && (b'3'..=b'9').contains(&bytes[i + 1]) {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            let all_digits = bytes[i..i + 11].iter().all(|b| b.is_ascii_digit());
            let right_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit();
            if left_ok && all_digits && right_ok {
                out.push(MatchSpan {
                    start: i,
                    end: i + 11,
                    category: Category::Phone,
                    raw: input[i..i + 11].to_string(),
                });
                i += 11;
                continue;
            }
        }
        i += 1;
    }
}

// ===== Minimal zero-dependency JSON codec for Vault =====

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn serialize_vault_json(vault: &Vault) -> String {
    let mut out = String::from("{\n  \"version\": 1,\n  \"mappings\": {\n");
    let total = vault.to_original.len();
    for (idx, (k, v)) in vault.to_original.iter().enumerate() {
        out.push_str("    ");
        out.push_str(&json_escape(k));
        out.push_str(": ");
        out.push_str(&json_escape(v));
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  }\n}\n");
    out
}

fn parse_vault_json(src: &str) -> Result<Vault, String> {
    let mut p = JsonParser::new(src);
    p.skip_ws();
    p.expect_byte(b'{')?;
    let mut vault = Vault::new();

    loop {
        p.skip_ws();
        if p.peek() == Some(b'}') {
            break;
        }
        let key = p.parse_string()?;
        p.skip_ws();
        p.expect_byte(b':')?;
        p.skip_ws();
        if key == "mappings" {
            p.expect_byte(b'{')?;
            loop {
                p.skip_ws();
                if p.peek() == Some(b'}') {
                    p.pos += 1;
                    break;
                }
                let mk = p.parse_string()?;
                p.skip_ws();
                p.expect_byte(b':')?;
                p.skip_ws();
                let mv = p.parse_string()?;
                if let Some(inner) = mk.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
                    if let Some((tag, num_s)) = inner.rsplit_once('_') {
                        if let Ok(n) = num_s.parse::<usize>() {
                            let cur = vault.counters.entry(tag.to_string()).or_insert(0);
                            if n > *cur {
                                *cur = n;
                            }
                        }
                    }
                }
                vault.to_placeholder.insert(mv.clone(), mk.clone());
                vault.to_original.insert(mk, mv);
                p.skip_ws();
                if p.peek() == Some(b',') {
                    p.pos += 1;
                }
            }
        } else {
            p.skip_value()?;
        }
        p.skip_ws();
        if p.peek() == Some(b',') {
            p.pos += 1;
        }
    }
    Ok(vault)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!("expected '{}' got {:?}", expected as char, other)),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self.peek().ok_or("unexpected EOF in escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("invalid unicode escape".into());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|e| e.to_string())?;
                        let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8
                let start = self.pos - 1;
                let s = std::str::from_utf8(&self.bytes[start..]).map_err(|e| e.to_string())?;
                let ch = s.chars().next().ok_or("invalid utf-8")?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }

    fn skip_value(&mut self) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        return Ok(());
                    }
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value()?;
                    self.skip_ws();
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(());
                    }
                    self.skip_value()?;
                    self.skip_ws();
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                    }
                }
            }
            Some(_) => {
                while let Some(b) = self.peek() {
                    if b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']') {
                        break;
                    }
                    self.pos += 1;
                }
                Ok(())
            }
            None => Err("unexpected EOF".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_masks_and_restores_all_categories() {
        let sample = "\
Failed connecting to 203.0.113.42:8080 from /Users/alice/projects/app (localhost 127.0.0.1 ok)
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_xyz987
OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456
Contact: alice.dev@example.com / 13800138000 / repeat IP 203.0.113.42
Secret phrase: ProjectPhoenix
";
        let mut vault = Vault::new();
        let opts = MaskOptions {
            include_loopback: false,
            extra_terms: vec!["ProjectPhoenix".into()],
            ..Default::default()
        };
        let (masked, stats) = mask_text(sample, &mut vault, &opts);

        assert!(!masked.contains("203.0.113.42"));
        assert!(masked.contains("127.0.0.1"));
        assert!(!masked.contains("/Users/alice"));
        assert!(masked.contains("/projects/app"));
        assert!(!masked.contains("sk-proj-"));
        assert!(!masked.contains("eyJhbGci"));
        assert!(!masked.contains("alice.dev@example.com"));
        assert!(!masked.contains("13800138000"));
        assert!(!masked.contains("ProjectPhoenix"));

        // Deterministic reuse for repeated IP
        assert_eq!(masked.matches("<IP_1>").count(), 2);
        assert!(stats.total_replacements >= 7);

        // Lossless unmask
        let (restored, count) = unmask_text(&masked, &vault);
        assert_eq!(restored, sample);
        assert_eq!(count, stats.total_replacements);
    }

    #[test]
    fn vault_json_round_trip_handles_unicode_and_quotes() {
        let mut vault = Vault::new();
        let p1 = vault.get_or_insert(Category::Custom, "秘密\"客户\"名称\\测试");
        let p2 = vault.get_or_insert(Category::Ip, "198.51.100.7");
        let json = serialize_vault_json(&vault);
        let parsed = parse_vault_json(&json).expect("valid vault json");
        assert_eq!(parsed.to_original.get(&p1).map(String::as_str), Some("秘密\"客户\"名称\\测试"));
        assert_eq!(parsed.to_original.get(&p2).map(String::as_str), Some("198.51.100.7"));
        // Continuing numbering does not collide
        let mut parsed_mut = parsed;
        let p3 = parsed_mut.get_or_insert(Category::Ip, "198.51.100.8");
        assert_eq!(p3, "<IP_2>");
    }

    #[test]
    fn skips_version_numbers_and_placeholders() {
        let sample = "v1.2.3.4 API_KEY=YOUR_API_KEY token=<SECRET_1> version 01.02.03.04";
        let mut vault = Vault::new();
        let (masked, stats) = mask_text(sample, &mut vault, &MaskOptions::default());
        assert_eq!(masked, sample);
        assert_eq!(stats.total_replacements, 0);
    }

    #[test]
    fn include_loopback_flag_masks_localhost() {
        let sample = "bind 127.0.0.1 and 0.0.0.0";
        let mut vault = Vault::new();
        let opts = MaskOptions {
            include_loopback: true,
            extra_terms: vec![],
            ..Default::default()
        };
        let (masked, stats) = mask_text(sample, &mut vault, &opts);
        assert!(!masked.contains("127.0.0.1"));
        assert!(!masked.contains("0.0.0.0"));
        assert_eq!(stats.total_replacements, 2);
        let (restored, _) = unmask_text(&masked, &vault);
        assert_eq!(restored, sample);
    }

    #[test]
    fn preserves_kv_structure_and_masks_only_secret_value() {
        let sample = "DATABASE_PASSWORD=\"MySuperPass99!\" api_key: secret_val_42";
        let mut vault = Vault::new();
        let (masked, _) = mask_text(sample, &mut vault, &MaskOptions::default());
        assert!(masked.contains("DATABASE_PASSWORD=\"<SECRET_1>\""));
        assert!(masked.contains("api_key: <SECRET_2>"));
        let (restored, _) = unmask_text(&masked, &vault);
        assert_eq!(restored, sample);
    }

    #[test]
    fn detects_aws_stripe_slack_and_windows_paths() {
        let sample = "aws=AKIAIOSFODNN7EXAMPLE stripe=sk_live_1234567890abcdef slack=xoxb-123456-abcdef-xyz path=C:\\Users\\zhi\\code\\app";
        let mut vault = Vault::new();
        let (masked, stats) = mask_text(sample, &mut vault, &MaskOptions::default());
        assert!(!masked.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!masked.contains("sk_live_1234567890abcdef"));
        assert!(!masked.contains("xoxb-123456-abcdef-xyz"));
        assert!(!masked.contains("C:\\Users\\zhi"));
        assert!(masked.contains("\\code\\app"));
        assert_eq!(stats.total_replacements, 4);
        let (restored, _) = unmask_text(&masked, &vault);
        assert_eq!(restored, sample);
    }

    #[test]
    fn unmask_is_single_pass_and_never_cascades() {
        let mut vault = Vault::new();
        let p1 = vault.get_or_insert(Category::Custom, "literal_<CUSTOM_2>_val");
        let p2 = vault.get_or_insert(Category::Custom, "second_secret");
        assert_eq!(p1, "<CUSTOM_1>");
        assert_eq!(p2, "<CUSTOM_2>");
        let (restored, count) = unmask_text("A=<CUSTOM_1> B=<CUSTOM_2>", &vault);
        assert_eq!(restored, "A=literal_<CUSTOM_2>_val B=second_secret");
        assert_eq!(count, 2);
    }

    #[test]
    fn safe_preview_never_exposes_short_or_long_secrets() {
        assert_eq!(safe_preview("short"), "***");
        assert_eq!(safe_preview("sk-live-1234567890"), "sk-***90");
    }

    #[test]
    fn detects_whsec_groq_hf_and_connection_url_credentials() {
        let sample = "DATABASE_URL=postgres://admin:S3cr3tPass@203.0.113.55:5432/prod\nSTRIPE_WH=whsec_1234567890abcdef1234\nGROQ=gsk_1234567890abcdefghij\nHF=hf_1234567890abcdefghij\n";
        let mut vault = Vault::new();
        let (masked, _) = mask_text(sample, &mut vault, &MaskOptions::default());
        assert!(masked.contains("postgres://<SECRET_1>@<IP_1>:5432/prod"));
        assert!(!masked.contains("S3cr3tPass"));
        assert!(!masked.contains("whsec_"));
        assert!(!masked.contains("gsk_"));
        assert!(!masked.contains("hf_"));
        let (restored, _) = unmask_text(&masked, &vault);
        assert_eq!(restored, sample);
    }

    #[test]
    fn env_file_mode_masks_custom_values_and_keeps_safe_scalars() {
        let sample = "\
# Production config
NODE_ENV=production
PORT=3000
CUSTOM_WEBHOOK_SIGNING=abc99887766xyz
SUPABASE_PROJECT_REF=\"proj_live_98765\"
";
        let mut vault = Vault::new();
        let opts = MaskOptions {
            env_file: true,
            ..Default::default()
        };
        let (masked, stats) = mask_text(sample, &mut vault, &opts);
        assert!(masked.contains("NODE_ENV=production"));
        assert!(masked.contains("PORT=3000"));
        assert!(masked.contains("CUSTOM_WEBHOOK_SIGNING=<SECRET_1>"));
        assert!(masked.contains("SUPABASE_PROJECT_REF=\"<SECRET_2>\""));
        assert_eq!(stats.total_replacements, 2);
        let (restored, _) = unmask_text(&masked, &vault);
        assert_eq!(restored, sample);
    }
}
