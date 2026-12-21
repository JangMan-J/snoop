use crate::carver::{Carving, Segment, SegmentKind};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Header names whose values are contract evidence (rate limits, request
/// identity, reported model, timing) and must survive redaction verbatim.
/// Source: contract-db capture manifest R2.5.
const CONTRACT_HEADER_NAMES: &[&str] = &[
    "retry-after",
    "openai-model",
    "openai-processing-ms",
    "x-request-id",
    "request-id",
    "cf-ray",
    "content-type",
];

/// Vendor namespaces that are contract evidence in full.
const CONTRACT_HEADER_PREFIXES: &[&str] = &[
    "x-ratelimit-",
    "anthropic-ratelimit-",
    "x-codex-",
    "x-groq-",
];

const HEADER_PAIR_NAME_KEYS: &[&str] = &[
    "name",
    "key",
    "header",
    "header_name",
    "headername",
    "header-name",
];

const HEADER_PAIR_VALUE_KEYS: &[&str] = &["value", "header_value", "headervalue", "header-value"];

const TEXT_SECRET_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
];

/// True for headers the redactor must leave untouched. Checked before the
/// substring rules in `is_secret_key`, whose `token`/`auth` matches would
/// otherwise hash `x-ratelimit-remaining-tokens` and friends.
pub fn is_contract_header(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    CONTRACT_HEADER_NAMES.contains(&lower.as_str())
        || CONTRACT_HEADER_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

pub fn is_secret_key(k: &str) -> bool {
    if is_contract_header(k) {
        return false;
    }
    let lower = k.to_ascii_lowercase();
    lower.contains("authorization")
        || lower.contains("api-key")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("cookie")
        || lower.contains("bearer")
        || lower.contains("auth")
}

/// True when `s` is already a snoop redaction marker (`<len=N> sha256:HEX`
/// or `<Scheme> <len=N> sha256:HEX`) with no trailing unredacted text.
pub fn is_redacted_marker(s: &str) -> bool {
    let trimmed = s.trim();
    let Some(idx) = trimmed.find("<len=") else {
        return false;
    };
    let prefix = trimmed[..idx].trim();
    if !prefix.is_empty() && prefix.contains(char::is_whitespace) {
        return false;
    }
    match_marker_at(&trimmed[idx..]).is_some_and(|end| idx + end == trimmed.len())
}

fn match_marker_at(s: &str) -> Option<usize> {
    let rest = s.strip_prefix("<len=")?;
    let (len_part, after_len) = rest.split_once("> sha256:")?;
    if len_part.is_empty() || !len_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hex_len = after_len
        .bytes()
        .take_while(|b| b.is_ascii_hexdigit())
        .count();
    if hex_len < 8 {
        return None;
    }
    let consumed = "<len=".len() + len_part.len() + "> sha256:".len() + hex_len;
    Some(consumed)
}

/// Largest byte index `<= idx` that starts a character in `s`.
fn char_boundary_at_or_before(s: &str, mut idx: usize) -> usize {
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Authorization schemes whose name is kept as evidence before a hidden credential.
fn is_auth_scheme(word: &str) -> bool {
    const SCHEMES: [&str; 8] = [
        "bearer",
        "basic",
        "digest",
        "token",
        "negotiate",
        "hoba",
        "mutual",
        "aws4-hmac-sha256",
    ];
    SCHEMES
        .iter()
        .any(|scheme| word.eq_ignore_ascii_case(scheme))
}

fn extract_bearer_token(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if !trimmed
        .get(..6)
        .is_some_and(|head| head.eq_ignore_ascii_case("bearer"))
    {
        return None;
    }
    let after = trimmed.get(6..)?;
    if !after.starts_with([' ', '\t']) {
        return None;
    }
    let tok = after.trim_start_matches([' ', '\t']);
    if tok.is_empty() || tok.contains(char::is_whitespace) || is_redacted_marker(trimmed) {
        return None;
    }
    Some(tok)
}

pub fn is_secret_value(val: &str) -> bool {
    let trimmed = val.trim();
    if is_redacted_marker(trimmed) {
        return false;
    }
    trimmed.starts_with("sk-ant-")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("ghp_")
        || trimmed.starts_with("xoxb-")
        || trimmed.starts_with("AIza")
        || trimmed.starts_with("ya29.")
        || (trimmed.starts_with("eyJ") && trimmed.len() > 30)
        || extract_bearer_token(trimmed).is_some()
}

fn short_sha256(bytes: &[u8], hex_len: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let hash = format!("{:x}", hasher.finalize());
    hash[..hex_len.min(hash.len())].to_string()
}

fn format_secret_marker(scheme: Option<&str>, secret: &str) -> String {
    let hex = short_sha256(secret.as_bytes(), 8);
    match scheme {
        Some(s) => format!("{s} <len={}> sha256:{hex}", secret.len()),
        None => format!("<len={}> sha256:{hex}", secret.len()),
    }
}

/// Redact a sensitive environment variable value.
pub fn redact_env_value(key: &str, value: &str) -> String {
    if !is_secret_key(key) && !is_secret_value(value) {
        return value.to_string();
    }
    if is_redacted_marker(value) {
        return value.to_string();
    }
    let hash = short_sha256(value.as_bytes(), 16);
    format!("<len={}> sha256:{}", value.len(), hash)
}

/// Redact sensitive secret values in header values (Authorization, API keys, tokens)
pub fn redact_header_value(key: &str, value: &str) -> String {
    if is_contract_header(key) {
        // Evidence header: keep the value. A credential-shaped value still gets
        // hashed so the `x-codex-*` / `x-groq-*` wildcards cannot leak a token.
        if !is_secret_value(value) {
            return value.to_string();
        }
    } else if !is_secret_key(key) && !is_secret_value(value) {
        return value.to_string();
    }
    if is_redacted_marker(value) {
        return value.to_string();
    }
    let (scheme, secret) = match value.split_once(char::is_whitespace) {
        Some((scheme, rest)) if is_auth_scheme(scheme) && !rest.trim().is_empty() => {
            (scheme, rest.trim())
        }
        // Anything else may be a cookie pair or a passphrase: hide all of it.
        _ => ("Secret", value),
    };
    format_secret_marker(Some(scheme), secret)
}

/// Redact all secret values in a BTreeMap header set
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| (k.clone(), redact_header_value(k, v)))
        .collect()
}

fn is_header_pair_name_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    HEADER_PAIR_NAME_KEYS.contains(&lower.as_str())
}

fn is_header_pair_value_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    HEADER_PAIR_VALUE_KEYS.contains(&lower.as_str())
}

/// Recursively redact secret headers, header-pair objects, nested JSON strings,
/// and inline bearer/token secrets in arbitrary `serde_json::Value`.
pub fn redact_json_value(val: &mut serde_json::Value) {
    let _ = redact_json_value_depth(val, 0);
}

/// Same as [`redact_json_value`], returning `true` if any value was modified.
pub fn redact_json_value_changed(val: &mut serde_json::Value) -> bool {
    redact_json_value_depth(val, 0)
}

fn redact_json_value_depth(val: &mut serde_json::Value, depth: usize) -> bool {
    match val {
        serde_json::Value::Object(map) => {
            let mut changed = false;

            // Detect `{name/key/header: "<secret-header>", value: "<secret>"}` pairs
            // used by ACP `mcpServers[].headers` and similar header-list representations.
            let pair_header_name = map
                .iter()
                .find(|(k, v)| is_header_pair_name_key(k) && v.as_str().is_some_and(is_secret_key))
                .and_then(|(_, v)| v.as_str().map(str::to_string));

            if let Some(ref header_name) = pair_header_name {
                for (k, v) in map.iter_mut() {
                    if is_header_pair_value_key(k) {
                        if let Some(s) = v.as_str() {
                            if !is_redacted_marker(s) {
                                let red = redact_header_value(header_name, s);
                                if red != s {
                                    *v = serde_json::Value::String(red);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }

            for (k, v) in map.iter_mut() {
                if is_secret_key(k) {
                    match v {
                        serde_json::Value::String(s) => {
                            if !is_redacted_marker(s) {
                                let red = redact_header_value(k, s);
                                if red != *s {
                                    *s = red;
                                    changed = true;
                                }
                            }
                        }
                        other => {
                            if redact_json_value_depth(other, depth + 1) {
                                changed = true;
                            }
                        }
                    }
                } else if redact_json_value_depth(v, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::Array(arr) => {
            let mut changed = false;
            for item in arr {
                if redact_json_value_depth(item, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::String(s) => {
            if let Some(red) = redact_string_secrets_depth(s, depth) {
                *s = red;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Redact secrets inside an arbitrary string (nested JSON strings, `Bearer <tok>`,
/// `Authorization: ...`, JSON key/value fragments in truncated previews, query
/// secrets, URL userinfo, and known token prefixes). Returns `Some(redacted)`
/// only when a change was made.
pub fn redact_string_secrets(s: &str) -> Option<String> {
    redact_string_secrets_depth(s, 0)
}

fn redact_string_secrets_depth(s: &str, depth: usize) -> Option<String> {
    if s.is_empty() || is_redacted_marker(s) {
        return None;
    }

    if depth < 8 {
        let trimmed = s.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Ok(mut inner) = serde_json::from_str::<serde_json::Value>(s) {
                if redact_json_value_depth(&mut inner, depth + 1) {
                    return serde_json::to_string(&inner).ok();
                }
                return None;
            }
        }
    }

    redact_plain_text(s)
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || (!bytes[idx - 1].is_ascii_alphanumeric() && bytes[idx - 1] != b'_')
}

fn is_token_char(b: u8) -> bool {
    !b.is_ascii_whitespace()
        && !matches!(
            b,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'\\' | b'<' | b'>'
        )
}

fn is_common_english_after_bearer(tok: &str) -> bool {
    matches!(
        tok,
        "of" | "is"
            | "to"
            | "in"
            | "on"
            | "at"
            | "by"
            | "for"
            | "the"
            | "and"
            | "or"
            | "as"
            | "an"
            | "be"
            | "it"
            | "no"
            | "so"
            | "we"
            | "he"
            | "me"
            | "my"
            | "up"
            | "us"
            | "was"
            | "are"
            | "can"
            | "has"
            | "had"
            | "not"
            | "but"
            | "from"
            | "with"
            | "that"
            | "this"
    )
}

fn redact_bearer_tokens_in_text(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut i = 0usize;
    let mut changed = false;

    while i + 6 < bytes.len() {
        if is_word_boundary_before(bytes, i)
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && matches!(bytes[i + 6], b' ' | b'\t')
        {
            let mut tok_start = i + 6;
            while tok_start < bytes.len() && matches!(bytes[tok_start], b' ' | b'\t') {
                tok_start += 1;
            }
            if tok_start < bytes.len() {
                if let Some(marker_len) = match_marker_at(&input[tok_start..]) {
                    i = tok_start + marker_len;
                    continue;
                }
                let mut tok_end = tok_start;
                while tok_end < bytes.len() && is_token_char(bytes[tok_end]) {
                    tok_end += 1;
                }
                let tok_end = char_boundary_at_or_before(input, tok_end);
                if tok_end > tok_start {
                    let tok = &input[tok_start..tok_end];
                    // Credentials are ASCII; a word holding other bytes is prose.
                    let skip_prose = !tok.is_ascii()
                        || (tok.len() < 5
                            && tok.bytes().all(|b| b.is_ascii_lowercase())
                            && is_common_english_after_bearer(tok));
                    if !skip_prose {
                        out.push_str(&input[last..tok_start]);
                        out.push_str(&format_secret_marker(None, tok));
                        last = tok_end;
                        i = tok_end;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        i += 1;
        while i < bytes.len() && !input.is_char_boundary(i) {
            i += 1;
        }
    }

    if changed {
        out.push_str(&input[last..]);
        Some(out)
    } else {
        None
    }
}

/// Scan a JSON string literal starting at `quote_idx` (pointing at `"`).
/// Returns `(decoded_unescaped, end_quote_idx_inclusive)` if closed.
fn scan_json_quoted(s: &str, quote_idx: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(quote_idx) != Some(&b'"') {
        return None;
    }
    let mut i = quote_idx + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            let slice = &s[quote_idx..=i];
            let decoded = serde_json::from_str::<String>(slice).ok()?;
            return Some((decoded, i + 1));
        }
        i += 1;
    }
    None
}

/// Scrub `"secret_key": "val"` and `{"name": "Authorization", "value": "val"}`
/// fragments inside truncated or escaped JSON text where full `serde_json::from_str` fails.
fn redact_json_fragments_in_text(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut i = 0usize;
    let mut changed = false;

    // Track `{name, value}` within the innermost flat object scope.
    let mut obj_header_name: Option<String> = None;
    let mut obj_pending_value: Option<(usize, usize, String)> = None;

    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'}' => {
                obj_header_name = None;
                obj_pending_value = None;
                i += 1;
                continue;
            }
            b'"' => {
                let Some((key, after_key)) = scan_json_quoted(input, i) else {
                    break;
                };
                let mut pos = after_key;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if bytes.get(pos) == Some(&b':') {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if bytes.get(pos) == Some(&b'"') {
                        if let Some((val, after_val)) = scan_json_quoted(input, pos) {
                            let val_inner_start = pos + 1;
                            let val_inner_end = after_val - 1;
                            if is_secret_key(&key) {
                                if !val.is_empty() && !is_redacted_marker(&val) {
                                    let red = redact_header_value(&key, &val);
                                    if red != val {
                                        out.push_str(&input[last..val_inner_start]);
                                        out.push_str(&red);
                                        last = val_inner_end;
                                        changed = true;
                                    }
                                }
                            } else if is_header_pair_name_key(&key) && is_secret_key(&val) {
                                if let Some((pv_start, pv_end, ref pv)) = obj_pending_value {
                                    if pv_start >= last && !pv.is_empty() && !is_redacted_marker(pv)
                                    {
                                        let red = redact_header_value(&val, pv);
                                        if red != *pv {
                                            out.push_str(&input[last..pv_start]);
                                            out.push_str(&red);
                                            last = pv_end;
                                            changed = true;
                                        }
                                    }
                                    obj_pending_value = None;
                                }
                                obj_header_name = Some(val);
                            } else if is_header_pair_value_key(&key) {
                                if let Some(ref hname) = obj_header_name {
                                    if !val.is_empty() && !is_redacted_marker(&val) {
                                        let red = redact_header_value(hname, &val);
                                        if red != val {
                                            out.push_str(&input[last..val_inner_start]);
                                            out.push_str(&red);
                                            last = val_inner_end;
                                            changed = true;
                                        }
                                    }
                                } else {
                                    obj_pending_value = Some((val_inner_start, val_inner_end, val));
                                }
                            }
                            i = after_val;
                            continue;
                        } else {
                            // Unterminated string literal at end of truncated preview.
                            let tail = &input[pos + 1..];
                            let secret_header =
                                is_secret_key(&key).then_some(key.as_str()).or_else(|| {
                                    is_header_pair_value_key(&key)
                                        .then_some(obj_header_name.as_deref())
                                        .flatten()
                                });
                            if let Some(hname) = secret_header {
                                if !tail.is_empty() && !is_redacted_marker(tail) {
                                    out.push_str(&input[last..pos + 1]);
                                    out.push_str(&redact_header_value(hname, tail));
                                    return Some(out);
                                }
                            }
                            break;
                        }
                    }
                }
                i = after_key;
                continue;
            }
            _ => {
                i += 1;
                while i < bytes.len() && !input.is_char_boundary(i) {
                    i += 1;
                }
            }
        }
    }

    if changed {
        out.push_str(&input[last..]);
        Some(out)
    } else {
        None
    }
}

fn redact_header_lines_in_text(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut i = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        if is_word_boundary_before(bytes, i) && (i == 0 || bytes[i - 1] != b'"') {
            let matched = TEXT_SECRET_HEADER_NAMES.iter().find(|&&name| {
                let len = name.len();
                i + len < bytes.len()
                    && bytes[i..i + len].eq_ignore_ascii_case(name.as_bytes())
                    && bytes[i + len] == b':'
            });
            if let Some(&header_name) = matched {
                let mut val_start = i + header_name.len() + 1;
                while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                let mut val_end = val_start;
                while val_end < bytes.len()
                    && !matches!(
                        bytes[val_end],
                        b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b'}'
                    )
                {
                    val_end += 1;
                }
                let val = input[val_start..val_end].trim_end();
                if !val.is_empty() && !is_redacted_marker(val) {
                    let red = redact_header_value(header_name, val);
                    if red != val {
                        out.push_str(&input[last..val_start]);
                        out.push_str(&red);
                        last = val_start + val.len();
                        i = last;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        i += 1;
        while i < bytes.len() && !input.is_char_boundary(i) {
            i += 1;
        }
    }

    if changed {
        out.push_str(&input[last..]);
        Some(out)
    } else {
        None
    }
}

fn redact_query_and_prefix_tokens(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut i = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        // 1. URL userinfo: `://user:pass@`
        if bytes[i..].starts_with(b"://") {
            let auth_start = i + 3;
            let mut j = auth_start;
            let mut colon = None;
            let mut at = None;
            while j < bytes.len() && !bytes[j].is_ascii_whitespace() && bytes[j] != b'/' {
                if bytes[j] == b':' && colon.is_none() {
                    colon = Some(j);
                } else if bytes[j] == b'@' {
                    at = Some(j);
                    break;
                }
                j += 1;
            }
            if let (Some(_), Some(at_idx)) = (colon, at) {
                let userinfo = &input[auth_start..at_idx];
                if !userinfo.is_empty() && !userinfo.contains("<len=") {
                    out.push_str(&input[last..auth_start]);
                    out.push_str("redacted:");
                    out.push_str(&format_secret_marker(None, userinfo));
                    last = at_idx;
                    i = at_idx;
                    changed = true;
                    continue;
                }
            }
        }

        // 2. Query parameter `?key=val` or `&key=val`
        if matches!(bytes[i], b'?' | b'&') {
            let key_start = i + 1;
            let mut eq = key_start;
            while eq < bytes.len()
                && (bytes[eq].is_ascii_alphanumeric() || matches!(bytes[eq], b'_' | b'-'))
            {
                eq += 1;
            }
            if eq > key_start && bytes.get(eq) == Some(&b'=') {
                let key = &input[key_start..eq];
                if is_secret_key(key) {
                    let val_start = eq + 1;
                    let mut val_end = val_start;
                    while val_end < bytes.len()
                        && bytes[val_end] != b'&'
                        && is_token_char(bytes[val_end])
                    {
                        val_end += 1;
                    }
                    val_end = char_boundary_at_or_before(input, val_end);
                    if val_end > val_start {
                        let val = &input[val_start..val_end];
                        if !is_redacted_marker(val) {
                            out.push_str(&input[last..val_start]);
                            out.push_str(&format_secret_marker(None, val));
                            last = val_end;
                            i = val_end;
                            changed = true;
                            continue;
                        }
                    }
                }
            }
        }

        // 3. Standalone known secret prefixes (`sk-ant-`, `sk-`, `ghp_`, `xoxb-`, `AIza`, `ya29.`, `eyJ...`)
        if is_word_boundary_before(bytes, i) && bytes[i] != b'-' {
            let rem = &input[i..];
            let has_prefix = rem.starts_with("sk-ant-")
                || rem.starts_with("sk-")
                || rem.starts_with("ghp_")
                || rem.starts_with("xoxb-")
                || rem.starts_with("AIza")
                || rem.starts_with("ya29.")
                || rem.starts_with("eyJ");
            if has_prefix {
                let mut tok_end = i;
                while tok_end < bytes.len() && is_token_char(bytes[tok_end]) {
                    tok_end += 1;
                }
                let tok_end = char_boundary_at_or_before(input, tok_end);
                let tok = &input[i..tok_end];
                let valid = if tok.starts_with("eyJ") {
                    tok.len() > 30
                } else if tok.starts_with("sk-") && !tok.starts_with("sk-ant-") {
                    tok.len() >= 6
                } else {
                    tok.len() >= 8
                };
                if valid && !is_redacted_marker(tok) {
                    out.push_str(&input[last..i]);
                    out.push_str(&format_secret_marker(None, tok));
                    last = tok_end;
                    i = tok_end;
                    changed = true;
                    continue;
                }
            }
        }

        i += 1;
        while i < bytes.len() && !input.is_char_boundary(i) {
            i += 1;
        }
    }

    if changed {
        out.push_str(&input[last..]);
        Some(out)
    } else {
        None
    }
}

fn redact_plain_text(s: &str) -> Option<String> {
    let mut cur = s.to_string();
    let mut changed = false;

    if let Some(next) = redact_json_fragments_in_text(&cur) {
        cur = next;
        changed = true;
    }
    if let Some(next) = redact_bearer_tokens_in_text(&cur) {
        cur = next;
        changed = true;
    }
    if let Some(next) = redact_header_lines_in_text(&cur) {
        cur = next;
        changed = true;
    }
    if let Some(next) = redact_query_and_prefix_tokens(&cur) {
        cur = next;
        changed = true;
    }

    changed.then_some(cur)
}

fn segment_key(seg: &Segment) -> String {
    let raw = seg.path.rsplit('/').next().unwrap_or("");
    raw.replace("~1", "/").replace("~0", "~")
}

fn segment_inline_str(seg: &Segment) -> Option<&str> {
    match &seg.kind {
        SegmentKind::ShortText { value } => Some(value.as_str()),
        SegmentKind::IdLike { value, .. } => Some(value.as_str()),
        _ => None,
    }
}

/// Scrub secret keys, `{name, value}` header pairs, nested JSON strings, and
/// inline bearer/token secrets inside a [`Carving`] tree in place.
pub fn redact_carving(carving: &mut Carving) -> bool {
    redact_segment(&mut carving.root)
}

fn redact_segment(seg: &mut Segment) -> bool {
    match &mut seg.kind {
        SegmentKind::Envelope { .. } => {
            let mut changed = false;
            let pair_header_name = seg
                .children
                .iter()
                .find(|c| is_header_pair_name_key(&segment_key(c)))
                .and_then(segment_inline_str)
                .filter(|name| is_secret_key(name))
                .map(str::to_string);

            for child in &mut seg.children {
                let key = segment_key(child);
                if let Some(ref hname) = pair_header_name {
                    if is_header_pair_value_key(&key) {
                        if let Some(val) = segment_inline_str(child).map(str::to_string) {
                            if !is_redacted_marker(&val) {
                                let red = redact_header_value(hname, &val);
                                if red != val {
                                    child.kind = SegmentKind::ShortText { value: red };
                                    changed = true;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if is_secret_key(&key) {
                    if let Some(val) = segment_inline_str(child).map(str::to_string) {
                        if !is_redacted_marker(&val) {
                            let red = redact_header_value(&key, &val);
                            if red != val {
                                child.kind = SegmentKind::ShortText { value: red };
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
                if redact_segment(child) {
                    changed = true;
                }
            }
            changed
        }
        SegmentKind::Sequence { .. }
        | SegmentKind::MixedArray { .. }
        | SegmentKind::SseStream { .. }
        | SegmentKind::SseEvent { .. } => {
            let mut changed = false;
            for child in &mut seg.children {
                if redact_segment(child) {
                    changed = true;
                }
            }
            changed
        }
        SegmentKind::ShortText { value } => {
            if let Some(red) = redact_string_secrets(value) {
                *value = red;
                true
            } else {
                false
            }
        }
        SegmentKind::IdLike { value, .. } => {
            let red = if is_secret_value(value) {
                Some(format_secret_marker(None, value))
            } else {
                redact_string_secrets(value)
            };
            if let Some(red) = red {
                seg.kind = SegmentKind::ShortText { value: red };
                true
            } else {
                false
            }
        }
        SegmentKind::TextBlob { .. }
        | SegmentKind::NumberVal { .. }
        | SegmentKind::BoolVal { .. }
        | SegmentKind::NullVal
        | SegmentKind::SchemaShaped { .. }
        | SegmentKind::Opaque { .. } => false,
    }
}

/// Scrub secrets inside arbitrary UTF-8 body bytes (JSON, SSE `data:` streams,
/// or plain text). Returns `None` when nothing changed or bytes are non-UTF-8.
pub fn redact_body_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.trim_start().starts_with('{') || text.trim_start().starts_with('[') {
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(text) {
            if redact_json_value_changed(&mut val) {
                return serde_json::to_vec(&val).ok();
            }
            return None;
        }
    }

    if text.lines().any(|l| l.starts_with("data:")) {
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        for segment in text.split_inclusive('\n') {
            let (line, nl) = if let Some(stripped) = segment.strip_suffix("\r\n") {
                (stripped, "\r\n")
            } else if let Some(stripped) = segment.strip_suffix('\n') {
                (stripped, "\n")
            } else {
                (segment, "")
            };
            if let Some(after_colon) = line.strip_prefix("data:") {
                let (sp, payload) = if let Some(rest) = after_colon.strip_prefix(' ') {
                    (" ", rest)
                } else {
                    ("", after_colon)
                };
                if let Some(red) = redact_string_secrets(payload) {
                    out.push_str("data:");
                    out.push_str(sp);
                    out.push_str(&red);
                    out.push_str(nl);
                    changed = true;
                    continue;
                }
            } else if let Some(red) = redact_string_secrets(line) {
                out.push_str(&red);
                out.push_str(nl);
                changed = true;
                continue;
            }
            out.push_str(segment);
        }
        return changed.then(|| out.into_bytes());
    }

    redact_string_secrets(text).map(String::into_bytes)
}

fn scrub_stdio_payload_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    // Handle `Content-Length: N\r\n...\r\n\r\n<body>` frames cleanly,
    // recalculating `Content-Length` if the body size changes.
    if bytes.len() >= 15 && bytes[..15].eq_ignore_ascii_case(b"content-length:") {
        let split = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| (p, 4, "\r\n"))
            .or_else(|| {
                bytes
                    .windows(2)
                    .position(|w| w == b"\n\n")
                    .map(|p| (p, 2, "\n"))
            });
        if let Some((hdr_end, sep_len, line_ending)) = split {
            if let Ok(hdr_str) = std::str::from_utf8(&bytes[..hdr_end]) {
                let body = &bytes[hdr_end + sep_len..];
                let new_body = redact_body_bytes(body)?;
                let mut rebuilt_headers = Vec::new();
                for line in hdr_str.lines() {
                    let clean = line.trim_end_matches('\r');
                    if clean.len() >= 15 && clean[..15].eq_ignore_ascii_case("content-length:") {
                        rebuilt_headers.push(format!("Content-Length: {}", new_body.len()));
                    } else {
                        rebuilt_headers.push(clean.to_string());
                    }
                }
                let mut out = Vec::new();
                out.extend_from_slice(rebuilt_headers.join(line_ending).as_bytes());
                out.extend_from_slice(line_ending.as_bytes());
                out.extend_from_slice(line_ending.as_bytes());
                out.extend_from_slice(&new_body);
                return Some(out);
            }
        }
    }

    // Preserve trailing `\r\n` or `\n` on NDJSON/line wire blobs.
    if let Some(body) = bytes.strip_suffix(b"\r\n") {
        if let Some(mut red) = redact_body_bytes(body) {
            red.extend_from_slice(b"\r\n");
            return Some(red);
        }
        return None;
    }
    if let Some(body) = bytes.strip_suffix(b"\n") {
        if let Some(mut red) = redact_body_bytes(body) {
            red.push(b'\n');
            return Some(red);
        }
        return None;
    }

    redact_body_bytes(bytes)
}

#[derive(Clone)]
struct RehashedSidecar {
    new_path: PathBuf,
    new_sha256: String,
    new_len: usize,
}

fn is_content_addressed_sidecar(path: &Path) -> Option<(String, String)> {
    let name = path.file_name()?.to_str()?;
    let (sha, ext) = name.split_once('.')?;
    if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some((sha.to_string(), ext.to_string()))
    } else {
        None
    }
}

fn write_mode_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".tmp.scrub.{}.{}",
        std::process::id(),
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file")
    ));
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn update_body_refs(
    val: &mut serde_json::Value,
    renames_by_path: &HashMap<String, RehashedSidecar>,
    renames_by_sha: &HashMap<String, RehashedSidecar>,
) -> bool {
    let mut changed = false;
    match val {
        serde_json::Value::Object(map) => {
            let matched = map
                .get("path")
                .and_then(|v| v.as_str())
                .and_then(|p| renames_by_path.get(p))
                .or_else(|| {
                    map.get("digest")
                        .and_then(|d| d.get("sha256"))
                        .and_then(|v| v.as_str())
                        .and_then(|s| renames_by_sha.get(s))
                })
                .cloned();
            if let Some(ref info) = matched {
                if map.contains_key("path") && map.contains_key("digest") {
                    map.insert(
                        "path".to_string(),
                        serde_json::Value::String(info.new_path.to_string_lossy().into_owned()),
                    );
                    map.insert(
                        "digest".to_string(),
                        serde_json::json!({
                            "len": info.new_len,
                            "sha256": info.new_sha256,
                        }),
                    );
                    changed = true;
                }
            }
            for child in map.values_mut() {
                if update_body_refs(child, renames_by_path, renames_by_sha) {
                    changed = true;
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if update_body_refs(item, renames_by_path, renames_by_sha) {
                    changed = true;
                }
            }
        }
        _ => {}
    }
    changed
}

fn scrub_capture_carving_fields(val: &mut serde_json::Value) -> bool {
    let mut changed = false;
    for side in ["request", "response"] {
        if let Some(carving_val) = val.get_mut(side).and_then(|s| s.get_mut("carving")) {
            if !carving_val.is_null() {
                if let Ok(mut carving) = serde_json::from_value::<Carving>(carving_val.clone()) {
                    if redact_carving(&mut carving) {
                        if let Ok(updated) = serde_json::to_value(&carving) {
                            *carving_val = updated;
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    changed
}

/// Scrub sensitive token material in capture files and sidecars recursively under `dir`.
/// Re-hashes modified content-addressed sidecars and updates referencing JSONL/JSON records.
pub fn scrub_existing_corpus<P: AsRef<Path>>(dir: P) -> anyhow::Result<usize> {
    let root = dir.as_ref();
    if !root.exists() {
        return Ok(0);
    }

    let mut files = Vec::new();
    for entry in WalkDir::new(root).into_iter().flatten() {
        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }
    files.sort();

    let mut scrubbed = 0usize;
    let mut renames_by_path: HashMap<String, RehashedSidecar> = HashMap::new();
    let mut renames_by_sha: HashMap<String, RehashedSidecar> = HashMap::new();

    // Pass 1: scrub content-addressed sidecar blobs (`.json`, `.body`, `.stdio-payload`, `.ws-payload`, `.http.body`)
    for p in &files {
        let Some((old_sha, ext)) = is_content_addressed_sidecar(p) else {
            continue;
        };
        if !matches!(
            ext.as_str(),
            "json" | "body" | "stdio-payload" | "ws-payload" | "http.body"
        ) {
            continue;
        }
        let Ok(bytes) = fs::read(p) else {
            continue;
        };
        let new_bytes_opt = if ext == "stdio-payload" {
            scrub_stdio_payload_bytes(&bytes)
        } else {
            redact_body_bytes(&bytes)
        };
        let Some(new_bytes) = new_bytes_opt else {
            continue;
        };
        let new_sha = short_sha256(&new_bytes, 64);
        let new_len = new_bytes.len();
        let new_path = p.with_file_name(format!("{new_sha}.{ext}"));
        write_mode_0600(&new_path, &new_bytes)?;
        if new_path != *p {
            let _ = fs::remove_file(p);
        }
        let info = RehashedSidecar {
            new_path: new_path.clone(),
            new_sha256: new_sha.clone(),
            new_len,
        };
        renames_by_path.insert(p.to_string_lossy().into_owned(), info.clone());
        renames_by_sha.insert(old_sha, info);
        scrubbed += 1;
    }

    // Pass 2: scrub `.jsonl` and non-sidecar `.json` files and update sidecar refs
    for p in &files {
        if is_content_addressed_sidecar(p).is_some() {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "jsonl" | "json") {
            continue;
        }
        let Ok(content) = fs::read_to_string(p) else {
            continue;
        };

        let (new_content, modified) = match ext {
            "jsonl" => {
                let mut out = Vec::new();
                let mut changed = false;
                for line in content.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                        let ref_changed =
                            update_body_refs(&mut val, &renames_by_path, &renames_by_sha);
                        let carve_changed = scrub_capture_carving_fields(&mut val);
                        let val_changed = redact_json_value_changed(&mut val);
                        if ref_changed || carve_changed || val_changed {
                            changed = true;
                        }
                        out.push(serde_json::to_string(&val)?);
                    } else if let Some(red_line) = redact_string_secrets(line) {
                        changed = true;
                        out.push(red_line);
                    } else {
                        out.push(line.to_string());
                    }
                }
                (out.join("\n") + "\n", changed)
            }
            "json" => {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&content) {
                    let ref_changed = update_body_refs(&mut val, &renames_by_path, &renames_by_sha);
                    let carve_changed = scrub_capture_carving_fields(&mut val);
                    let val_changed = redact_json_value_changed(&mut val);
                    let changed = ref_changed || carve_changed || val_changed;
                    let pretty = serde_json::to_string_pretty(&val)? + "\n";
                    (pretty, changed)
                } else {
                    (content, false)
                }
            }
            _ => continue,
        };

        if modified {
            write_mode_0600(p, new_content.as_bytes())?;
            scrubbed += 1;
        }
    }

    Ok(scrubbed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carver::carve_json;

    /// Every redaction pass must accept any UTF-8 at any byte offset.
    #[test]
    fn multibyte_text_never_panics_and_survives_untouched() {
        for text in [
            "aaaaaéx",
            "Bearer café",
            "Bearer 你好世界",
            "你好，世界。这是一段普通的提示文本，不应被改写。",
            "🙂🙂🙂🙂 Bearer tok",
            "emoji 🙂 at byte five: éfff",
            "ünïcödé 🚀 token=日本語&auth=秘密",
        ] {
            let out = redact_string_secrets(text);
            if let Some(out) = &out {
                assert!(
                    out.contains("<len="),
                    "only secrets change: {text:?} -> {out:?}"
                );
            }
            let _ = redact_header_value("openai-model", text);
            let _ = redact_header_value("cookie", text);
            let mut value = serde_json::json!({"text": text, "nested": [text]});
            redact_json_value(&mut value);
        }
        // Prose without a credential is left byte-for-byte alone.
        let cjk = "你好，世界。这是一段普通的提示文本，不应被改写。";
        assert_eq!(redact_string_secrets(cjk), None);
        assert_eq!(redact_string_secrets("Bearer café 你好"), None);
    }

    /// A sentence that happens to start with the word "Bearer" is not a credential.
    #[test]
    fn capitalized_bearer_prose_is_preserved() {
        for prose in [
            "Bearer of good news",
            "Bearer of the ring",
            "the Bearer of this document",
        ] {
            assert_eq!(redact_string_secrets(prose), None, "{prose}");
        }
        for credential in [
            "Bearer sk-ant-oat01-1234567890",
            "Bearer abc123DEF456",
            "Authorization: Bearer abc123DEF456",
        ] {
            let out = redact_string_secrets(credential).expect(credential);
            assert!(
                !out.contains("abc123DEF456") && !out.contains("sk-ant"),
                "{out}"
            );
            assert!(out.contains("sha256:"), "{out}");
        }
    }

    /// A secret-named key hides its whole value unless the value opens with a
    /// known authorization scheme, in which case only the scheme name stays.
    #[test]
    fn secret_keys_redact_the_entire_value() {
        for (key, value) in [
            ("cookie", "session-id; auth=synthetic"),
            ("set-cookie", "sid=abc; Path=/; HttpOnly"),
            ("x-api-key", "first second"),
            ("api_key", "key value"),
            ("passwd", "correct horse"),
            ("secret", "alpha beta"),
            ("token", "two words"),
        ] {
            let out = redact_header_value(key, value);
            for word in value.split_whitespace() {
                assert!(
                    !out.contains(word),
                    "{key} {value:?} leaked {word:?}: {out}"
                );
            }
            assert!(
                out.starts_with("Secret <len=") && out.contains("sha256:"),
                "{out}"
            );
        }
        for (value, scheme) in [
            ("Bearer abc123DEF456", "Bearer"),
            ("Basic dXNlcjpwYXNz", "Basic"),
            ("Digest username=\"alice\"", "Digest"),
            ("Token abc123DEF456", "Token"),
            ("Negotiate YII=", "Negotiate"),
            ("HOBA challenge=\"x\"", "HOBA"),
            ("Mutual abc", "Mutual"),
            ("AWS4-HMAC-SHA256 Credential=x", "AWS4-HMAC-SHA256"),
        ] {
            let out = redact_header_value("authorization", value);
            assert!(
                out.starts_with(&format!("{scheme} <len=")),
                "{value:?} -> {out}"
            );
            let secret = value.split_once(' ').unwrap().1;
            assert!(!out.contains(secret), "{out}");
        }
        // No recognizable scheme under an Authorization key: whole value hidden.
        let out = redact_header_value("authorization", "session-id; auth=synthetic");
        assert!(
            out.starts_with("Secret <len=26> sha256:") && !out.contains("session"),
            "{out}"
        );
    }

    #[test]
    fn test_redact_bearer_token() {
        let redacted = redact_header_value("authorization", "Bearer sk-ant-oat01-1234567890");
        assert!(redacted.starts_with("Bearer <len=23> sha256:"));
        assert!(!redacted.contains("sk-ant-oat01"));
    }

    #[test]
    fn test_redact_api_key() {
        let redacted = redact_header_value("x-api-key", "sk-ant-api03-abcdef");
        assert!(redacted.starts_with("Secret <len=19> sha256:"));
        assert!(!redacted.contains("sk-ant-api03"));
    }

    #[test]
    fn test_passthrough_non_secret_header() {
        let redacted = redact_header_value("content-type", "application/json");
        assert_eq!(redacted, "application/json");
    }

    /// R2.5: every header the manifest names carries its value through the
    /// redactor unchanged, with realistic provider values.
    #[test]
    fn test_contract_headers_survive_redaction() {
        let cases = [
            ("x-ratelimit-remaining-tokens", "1999"),
            ("x-ratelimit-limit-tokens", "40000"),
            ("x-ratelimit-reset-tokens", "6m0s"),
            ("x-ratelimit-limit-requests", "5000"),
            ("anthropic-ratelimit-tokens-limit", "80000"),
            ("anthropic-ratelimit-tokens-remaining", "79000"),
            (
                "anthropic-ratelimit-input-tokens-reset",
                "2026-09-20T00:00:00Z",
            ),
            ("retry-after", "30"),
            ("openai-model", "gpt-5"),
            ("openai-processing-ms", "1234"),
            ("x-request-id", "req_011CQxSnoop9fA2"),
            ("request-id", "req_abc123"),
            ("x-codex-session-id", "sess_7f3a"),
            ("x-groq-region", "us-east-1"),
            ("cf-ray", "8d2f4c1e9b7a1234-IAD"),
            ("content-type", "text/event-stream; charset=utf-8"),
        ];

        for (name, value) in cases {
            assert!(!is_secret_key(name), "{name} classified as secret");
            assert_eq!(
                redact_header_value(name, value),
                value,
                "{name} value was altered"
            );
        }
    }

    /// Header names arrive in whatever casing the provider used.
    #[test]
    fn test_contract_headers_survive_mixed_case() {
        assert_eq!(
            redact_header_value("X-RateLimit-Remaining-Tokens", "1999"),
            "1999"
        );
        assert_eq!(redact_header_value("OpenAI-Model", "gpt-5"), "gpt-5");
        assert_eq!(redact_header_value("Retry-After", "30"), "30");
    }

    /// The contract allow-list must not become a credential bypass.
    #[test]
    fn test_secret_headers_still_redacted() {
        for (name, value) in [
            ("authorization", "Bearer sk-ant-oat01-secret"),
            ("x-api-key", "sk-ant-api03-secret"),
            ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ("x-auth-token", "tok-live-9"),
        ] {
            let redacted = redact_header_value(name, value);
            assert!(redacted.contains("sha256:"), "{name} was not redacted");
            assert!(!redacted.contains(value), "{name} leaked its value");
        }

        // Credential-shaped value inside an allow-listed vendor namespace.
        let redacted = redact_header_value("x-codex-key", "sk-proj-abcdef123456");
        assert!(redacted.contains("sha256:"));
        assert!(!redacted.contains("sk-proj-abcdef123456"));
    }

    /// `redact_headers` is the map-level path used for captured header sets.
    #[test]
    fn test_redact_headers_map_keeps_evidence_drops_secrets() {
        let headers = BTreeMap::from([
            (
                "x-ratelimit-remaining-tokens".to_string(),
                "1999".to_string(),
            ),
            (
                "authorization".to_string(),
                "Bearer sk-ant-oat01-x".to_string(),
            ),
        ]);
        let out = redact_headers(&headers);
        assert_eq!(out["x-ratelimit-remaining-tokens"], "1999");
        assert!(out["authorization"].contains("sha256:"));
    }

    /// Corpus scrubbing walks captured JSON; evidence headers must survive it.
    #[test]
    fn test_redact_json_value_keeps_contract_headers() {
        let mut val: serde_json::Value = serde_json::json!({
            "response": {
                "headers": {
                    "x-ratelimit-remaining-tokens": "1999",
                    "anthropic-ratelimit-tokens-limit": "80000",
                    "x-api-key": "sk-ant-api03-secret"
                }
            }
        });

        redact_json_value(&mut val);
        let headers = &val["response"]["headers"];
        assert_eq!(headers["x-ratelimit-remaining-tokens"], "1999");
        assert_eq!(headers["anthropic-ratelimit-tokens-limit"], "80000");
        assert!(headers["x-api-key"].as_str().unwrap().contains("sha256:"));
    }

    #[test]
    fn test_redact_json_value() {
        let mut val: serde_json::Value = serde_json::json!({
            "request": {
                "headers": {
                    "authorization": "Bearer sk-ant-oat01-test",
                    "user-agent": "test-ua"
                }
            }
        });

        redact_json_value(&mut val);
        let auth = val["request"]["headers"]["authorization"].as_str().unwrap();
        assert!(auth.contains("sha256:"));
        assert!(!auth.contains("sk-ant-oat01-test"));
    }

    #[test]
    fn test_redact_mcp_header_pairs_and_nested_bearer_strings_idempotent() {
        let mut val = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "mcpServers": [{
                    "url": "http://127.0.0.1:41234/mcp",
                    "headers": [
                        {"name": "Authorization", "value": "Bearer snoop_test_secret_token_1234567890abcdef"},
                        {"name": "X-Api-Key", "value": "opaque-secret-value"},
                        {"key": "x-auth-token", "value": "another-secret"}
                    ]
                }],
                "nested": "{\"headers\":[{\"name\":\"authorization\",\"value\":\"Bearer snoop_test_nested_secret_9876\"}]}",
                "cmd": "curl -H 'Authorization: Bearer snoop_test_cmd_secret_1111' http://127.0.0.1/x",
                "prose": "the bearer of good news"
            }
        });

        assert!(redact_json_value_changed(&mut val));
        let s = serde_json::to_string(&val).unwrap();
        assert!(!s.contains("snoop_test_secret_token_1234567890abcdef"));
        assert!(!s.contains("opaque-secret-value"));
        assert!(!s.contains("another-secret"));
        assert!(!s.contains("snoop_test_nested_secret_9876"));
        assert!(!s.contains("snoop_test_cmd_secret_1111"));
        assert!(s.contains("the bearer of good news"));

        // Valid nested JSON preserved
        let nested_str = val["params"]["nested"].as_str().unwrap();
        let nested: serde_json::Value = serde_json::from_str(nested_str).unwrap();
        assert!(
            nested["headers"][0]["value"]
                .as_str()
                .unwrap()
                .starts_with("Bearer <len=")
        );

        // Idempotent on second pass
        assert!(!redact_json_value_changed(&mut val));
    }

    #[test]
    fn test_redact_carving_scrubs_header_pairs_and_idlike() {
        let doc = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "session/new",
            "params": {
                "mcpServers": [{
                    "headers": [
                        {"name": "Authorization", "value": "Bearer snoop_test_secret_token_1234567890abcdef"},
                        {"name": "X-Api-Key", "value": "0123456789abcdef0123456789abcdef0123456789abcdef"}
                    ]
                }],
                "note": "Authorization: Bearer snoop_test_inline_secret_123"
            }
        });
        let mut carving = carve_json(&doc);
        assert!(redact_carving(&mut carving));
        let serialized = serde_json::to_string(&carving).unwrap();
        assert!(!serialized.contains("snoop_test_secret_token_1234567890abcdef"));
        assert!(!serialized.contains("0123456789abcdef0123456789abcdef0123456789abcdef"));
        assert!(!serialized.contains("snoop_test_inline_secret_123"));
        assert!(!redact_carving(&mut carving));
    }

    #[test]
    fn test_redact_truncated_body_preview_text() {
        let truncated = r#"{"jsonrpc":"2.0","id":1,"result":{"mcpServers":[{"headers":[{"name":"Authorization","value":"Bearer snoop_test_secret_token_1234567890abcdef"}]}],"extra":"x"#;
        let red = redact_string_secrets(truncated).expect("truncated JSON preview redacted");
        assert!(!red.contains("snoop_test_secret_token_1234567890abcdef"));
        assert!(red.contains("Bearer <len="));
    }
}
