#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::note::Note;
use crate::sanitize::{sanitize_single_line_capped, sanitize_text};

/// Classification of a sensitive-data finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Secret,
    PersonalDetail,
}

impl Severity {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::PersonalDetail => "personal_detail",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single redacted finding produced by scanning note text or metadata.
///
/// `preview` never contains raw secret values, passwords, emails, or OS usernames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub field: String,
    pub rule: &'static str,
    pub severity: Severity,
    pub preview: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} ({}): {}",
            self.severity, self.field, self.rule, self.preview
        )
    }
}

/// Aggregated findings across all scanned fields of a note.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
}

impl ScanReport {
    /// Return `true` if any finding has [`Severity::Secret`].
    #[must_use]
    pub fn has_secrets(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == Severity::Secret)
    }

    /// Return `true` if any finding has [`Severity::PersonalDetail`].
    #[must_use]
    pub fn has_personal_details(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity == Severity::PersonalDetail)
    }

    /// Return `true` when no secrets or personal details were detected.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

impl fmt::Display for ScanReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.findings.is_empty() {
            return f.write_str("clean");
        }
        for (idx, finding) in self.findings.iter().enumerate() {
            if idx > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{finding}")?;
        }
        Ok(())
    }
}

/// Return `true` when `text` triggers any [`Severity::Secret`] finding
/// (including after stripping hidden/control characters).
#[must_use]
pub fn has_secret_text(field: &str, text: &str) -> bool {
    scan_text(field, text)
        .iter()
        .any(|f| f.severity == Severity::Secret)
}

/// Return `redacted` if `text` triggers a [`Severity::Secret`] finding,
/// otherwise return [`sanitize_single_line_capped`].
#[must_use]
pub fn sanitize_or_redact_secret(
    field: &str,
    text: &str,
    max_chars: usize,
    redacted: &str,
) -> String {
    if has_secret_text(field, text) {
        redacted.to_owned()
    } else {
        sanitize_single_line_capped(text, max_chars)
    }
}

/// Return `"[redacted]"` if `text` triggers a [`Severity::Secret`] finding,
/// otherwise return `text` unchanged.
#[must_use]
pub fn redact_if_secret(field: &str, text: &str) -> String {
    if has_secret_text(field, text) {
        "[redacted]".to_owned()
    } else {
        text.to_owned()
    }
}

/// Format redacted findings into a single semicolon-delimited summary line.
#[must_use]
pub fn format_findings_summary(findings: &[&Finding]) -> String {
    findings
        .iter()
        .map(|f| format!("{} ({}): {}", f.field, f.rule, f.preview))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Scan full `text` (without any pre-truncation) for secrets and personal details.
///
/// Every returned [`Finding`] carries a strictly redacted `preview`.
#[must_use]
pub fn scan_text(field: &str, text: &str) -> Vec<Finding> {
    if text.is_empty() {
        return Vec::new();
    }
    let clean_field = sanitize_single_line_capped(field, 120);
    let mut hits: Vec<(usize, Finding)> = Vec::new();
    scan_all_rules(&clean_field, text, &mut hits);
    sort_and_dedup_hits(&mut hits);

    // Scan sanitized text alongside raw text so ANSI escapes, control chars,
    // bidi overrides, and zero-width markers cannot split or disguise secrets.
    let sanitized = sanitize_text(text);
    if sanitized != text {
        let mut sanitized_hits: Vec<(usize, Finding)> = Vec::new();
        scan_all_rules(&clean_field, &sanitized, &mut sanitized_hits);
        sort_and_dedup_hits(&mut sanitized_hits);

        let mut raw_counts: HashMap<(&'static str, String), usize> = HashMap::new();
        for (_, finding) in &hits {
            *raw_counts
                .entry((finding.rule, finding.preview.clone()))
                .or_insert(0) += 1;
        }
        for (pos, finding) in sanitized_hits {
            let key = (finding.rule, finding.preview.clone());
            if let Some(remaining) = raw_counts.get_mut(&key) {
                if *remaining > 0 {
                    *remaining -= 1;
                    continue;
                }
            }
            hits.push((pos, finding));
        }
    }

    hits.into_iter().map(|(_, finding)| finding).collect()
}

fn scan_all_rules(clean_field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    scan_pem_private_keys(clean_field, text, hits);
    scan_aws_access_keys(clean_field, text, hits);
    scan_github_tokens(clean_field, text, hits);
    scan_api_keys(clean_field, text, hits);
    scan_slack_tokens(clean_field, text, hits);
    scan_google_api_keys(clean_field, text, hits);
    scan_jwts(clean_field, text, hits);
    scan_bearer_tokens(clean_field, text, hits);
    scan_url_credentials(clean_field, text, hits);
    scan_key_value_secrets(clean_field, text, hits);
    scan_emails(clean_field, text, hits);
    scan_unix_home_paths(clean_field, text, hits);
    scan_windows_user_paths(clean_field, text, hits);
}

fn sort_and_dedup_hits(hits: &mut Vec<(usize, Finding)>) {
    hits.sort_by(|(a_pos, a_f), (b_pos, b_f)| {
        a_pos
            .cmp(b_pos)
            .then_with(|| a_f.rule.cmp(b_f.rule))
            .then_with(|| a_f.preview.cmp(&b_f.preview))
    });
    hits.dedup_by(|(a_pos, a_f), (b_pos, b_f)| {
        a_pos == b_pos && a_f.rule == b_f.rule && a_f.preview == b_f.preview
    });
}

/// Scan every text field on a [`Note`] header and its full `body` before truncation.
#[must_use]
pub fn scan_note(note: &Note) -> ScanReport {
    let mut findings = Vec::new();
    let header = &note.header;

    findings.extend(scan_text("id", header.id.as_str()));
    findings.extend(scan_text("owner", &header.owner));
    findings.extend(scan_text("author", &header.author));

    for (idx, pin) in header.pinned_to.iter().enumerate() {
        findings.extend(scan_text(&format!("pinned_to[{idx}].value"), &pin.value));
    }

    for (idx, source) in header.sources.iter().enumerate() {
        findings.extend(scan_text(
            &format!("sources[{idx}].location"),
            &source.location,
        ));
        if let Some(version) = &source.version {
            findings.extend(scan_text(&format!("sources[{idx}].version"), version));
        }
        if let Some(heading) = source.section.as_ref().and_then(|s| s.heading.as_deref()) {
            findings.extend(scan_text(
                &format!("sources[{idx}].section.heading"),
                heading,
            ));
        }
        for (q_idx, quote) in source.quotes.iter().enumerate() {
            findings.extend(scan_text(&format!("sources[{idx}].quotes[{q_idx}]"), quote));
        }
    }

    for (idx, link) in header.links.iter().enumerate() {
        findings.extend(scan_text(&format!("links[{idx}]"), link.as_str()));
    }

    for (idx, phrase) in header.trigger_phrases.iter().enumerate() {
        findings.extend(scan_text(&format!("trigger_phrases[{idx}]"), phrase));
    }

    for (idx, item) in header.not_read.iter().enumerate() {
        findings.extend(scan_text(&format!("not_read[{idx}]"), item));
    }

    if let Some(reason) = &header.status_reason {
        findings.extend(scan_text("status_reason", reason));
    }

    findings.extend(scan_text("body", &note.body));

    ScanReport { findings }
}

fn push_finding(
    hits: &mut Vec<(usize, Finding)>,
    pos: usize,
    field: &str,
    rule: &'static str,
    severity: Severity,
    preview: String,
) {
    hits.push((
        pos,
        Finding {
            field: field.to_owned(),
            rule,
            severity,
            preview,
        },
    ));
}

fn scan_pem_private_keys(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let marker = "-----BEGIN ";
    let mut search_from = 0usize;
    while let Some(rel) = text.get(search_from..).and_then(|s| s.find(marker)) {
        let start = search_from + rel;
        let after = start + marker.len();
        let line_end = text
            .get(after..)
            .and_then(|s| s.find(['\n', '\r']))
            .map_or(text.len(), |n| after + n);
        if let Some(label_line) = text.get(after..line_end) {
            if let Some(end_dashes) = label_line.find("-----") {
                let label = label_line.get(..end_dashes).unwrap_or("");
                if label.len() <= 64
                    && label.contains("PRIVATE KEY")
                    && label.bytes().all(|b| {
                        b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b' ' | b'-')
                    })
                {
                    push_finding(
                        hits,
                        start,
                        field,
                        "pem_private_key",
                        Severity::Secret,
                        "-----BEGIN ... PRIVATE KEY----- [redacted]".to_owned(),
                    );
                }
            }
        }
        search_from = after;
    }
}

fn scan_aws_access_keys(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    for prefix in ["AKIA", "ASIA"] {
        let mut search_from = 0usize;
        while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
            let start = search_from + rel;
            let body_start = start + prefix.len();
            let body_end = body_start + 16;
            if is_ident_boundary_before(bytes, start)
                && body_end <= bytes.len()
                && is_ident_boundary_after(bytes, body_end)
            {
                if let Some(suffix) = text.get(body_start..body_end) {
                    if suffix
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        && !is_masked_token_body(suffix)
                    {
                        push_finding(
                            hits,
                            start,
                            field,
                            "aws_access_key_id",
                            Severity::Secret,
                            format!("{prefix}[redacted]"),
                        );
                    }
                }
            }
            search_from = body_start;
        }
    }
}

fn scan_github_tokens(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let specs: &[(&str, usize, bool)] = &[
        ("github_pat_", 20, true),
        ("ghp_", 20, false),
        ("gho_", 20, false),
        ("ghu_", 20, false),
        ("ghs_", 20, false),
        ("ghr_", 20, false),
    ];

    for &(prefix, min_len, allow_underscore) in specs {
        let mut search_from = 0usize;
        while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
            let start = search_from + rel;
            let body_start = start + prefix.len();
            if is_ident_boundary_before(bytes, start) {
                let mut end = body_start;
                while let Some(&b) = bytes.get(end) {
                    if b.is_ascii_alphanumeric() || (allow_underscore && b == b'_') {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let body_len = end.saturating_sub(body_start);
                if body_len >= min_len && is_ident_boundary_after(bytes, end) {
                    if let Some(body) = text.get(body_start..end) {
                        if !is_prefixed_token_placeholder(body) {
                            push_finding(
                                hits,
                                start,
                                field,
                                "github_token",
                                Severity::Secret,
                                format!("{prefix}[redacted]"),
                            );
                        }
                    }
                }
            }
            search_from = body_start;
        }
    }
}

fn scan_api_keys(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let specs: &[(&str, bool)] = &[
        ("sk-ant-", true),
        ("sk_live_", false),
        ("rk_live_", false),
        ("sk-", true),
    ];
    let mut matched_starts: HashSet<usize> = HashSet::new();

    for &(prefix, hyphen_boundary) in specs {
        let mut search_from = 0usize;
        while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
            let start = search_from + rel;
            let body_start = start + prefix.len();
            let boundary_ok = if hyphen_boundary {
                is_hyphen_token_boundary_before(bytes, start)
            } else {
                is_ident_boundary_before(bytes, start)
            };
            if !matched_starts.contains(&start) && boundary_ok {
                let mut end = body_start;
                while let Some(&b) = bytes.get(end) {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                let body_len = end.saturating_sub(body_start);
                if body_len >= 20 {
                    if let Some(body) = text.get(body_start..end) {
                        if !is_prefixed_token_placeholder(body) {
                            matched_starts.insert(start);
                            push_finding(
                                hits,
                                start,
                                field,
                                "api_key",
                                Severity::Secret,
                                format!("{prefix}[redacted]"),
                            );
                        }
                    }
                }
            }
            search_from = body_start;
        }
    }
}

fn scan_slack_tokens(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let prefixes = ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"];

    for prefix in prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
            let start = search_from + rel;
            let body_start = start + prefix.len();
            if is_hyphen_token_boundary_before(bytes, start) {
                let mut end = body_start;
                while let Some(&b) = bytes.get(end) {
                    if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end.saturating_sub(body_start) >= 10 {
                    if let Some(body) = text.get(body_start..end) {
                        if !is_prefixed_token_placeholder(body) {
                            push_finding(
                                hits,
                                start,
                                field,
                                "slack_token",
                                Severity::Secret,
                                format!("{prefix}[redacted]"),
                            );
                        }
                    }
                }
            }
            search_from = body_start;
        }
    }
}

fn scan_google_api_keys(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let prefix = "AIza";
    let mut search_from = 0usize;

    while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
        let start = search_from + rel;
        let body_start = start + prefix.len();
        if is_hyphen_token_boundary_before(bytes, start) {
            let mut end = body_start;
            while let Some(&b) = bytes.get(end) {
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end.saturating_sub(body_start) >= 35 {
                if let Some(body) = text.get(body_start..end) {
                    if !is_masked_token_body(body) {
                        push_finding(
                            hits,
                            start,
                            field,
                            "google_api_key",
                            Severity::Secret,
                            "AIza[redacted]".to_owned(),
                        );
                    }
                }
            }
        }
        search_from = body_start;
    }
}

fn scan_jwts(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let prefix = "eyJ";
    let mut search_from = 0usize;

    while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
        let start = search_from + rel;
        if !is_base64url_boundary_before(bytes, start) {
            search_from = start + prefix.len();
            continue;
        }

        let seg1_end = advance_base64url(bytes, start);
        let seg1_len = seg1_end.saturating_sub(start);
        if seg1_len < 8 || bytes.get(seg1_end) != Some(&b'.') {
            search_from = start + prefix.len();
            continue;
        }

        let seg2_start = seg1_end + 1;
        let seg2_end = advance_base64url(bytes, seg2_start);
        let seg2_len = seg2_end.saturating_sub(seg2_start);
        if seg2_len < 8 || bytes.get(seg2_end) != Some(&b'.') {
            search_from = seg2_start;
            continue;
        }

        let seg3_start = seg2_end + 1;
        let mut seg3_end = advance_base64url(bytes, seg3_start);
        let seg3_len = seg3_end.saturating_sub(seg3_start);
        while bytes.get(seg3_end) == Some(&b'=') {
            seg3_end += 1;
        }

        if seg3_len >= 8 && is_base64url_boundary_after(bytes, seg3_end) {
            push_finding(
                hits,
                start,
                field,
                "jwt",
                Severity::Secret,
                "eyJ...[redacted]".to_owned(),
            );
            search_from = seg3_end;
        } else {
            search_from = start + prefix.len();
        }
    }
}

fn scan_bearer_tokens(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let needle = "authorization";
    let mut search_from = 0usize;

    while let Some(rel) = lower.get(search_from..).and_then(|s| s.find(needle)) {
        let start = search_from + rel;
        let after_auth = start + needle.len();
        search_from = after_auth;

        if !is_ident_boundary_before(bytes, start) {
            continue;
        }

        let mut i = skip_hspace(bytes, after_auth);
        if bytes.get(i) == Some(&b'"') || bytes.get(i) == Some(&b'\'') {
            i = skip_hspace(bytes, i + 1);
        }
        if !matches!(bytes.get(i), Some(b':' | b'=')) {
            continue;
        }
        i = skip_hspace(bytes, i + 1);
        if bytes.get(i) == Some(&b'"') || bytes.get(i) == Some(&b'\'') {
            i = skip_hspace(bytes, i + 1);
        }

        if !lower.get(i..).is_some_and(|s| s.starts_with("bearer")) {
            continue;
        }
        let bearer_end = i + "bearer".len();
        let tok_start = skip_hspace(bytes, bearer_end);
        if tok_start == bearer_end {
            continue;
        }

        let tok_end = scan_token_value_end(bytes, tok_start);
        if let Some(token) = text.get(tok_start..tok_end) {
            if token.len() >= 8 && !is_placeholder(token) {
                push_finding(
                    hits,
                    start,
                    field,
                    "bearer_token",
                    Severity::Secret,
                    "Authorization: Bearer [redacted]".to_owned(),
                );
            }
        }
    }
}

fn scan_url_credentials(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let lower = text.to_ascii_lowercase();
    let bytes = text.as_bytes();
    let mut search_from = 0usize;

    while let Some(rel) = lower.get(search_from..).and_then(|s| s.find("://")) {
        let sep_pos = search_from + rel;
        search_from = sep_pos + 3;

        let mut scheme_start = sep_pos;
        let min_scheme_start = sep_pos.saturating_sub(32);
        while scheme_start > min_scheme_start {
            let Some(&b) = bytes.get(scheme_start - 1) else {
                break;
            };
            if is_url_scheme_byte(b) {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        if scheme_start > 0
            && bytes
                .get(scheme_start - 1)
                .is_some_and(|&b| is_url_scheme_byte(b))
        {
            continue;
        }
        let Some(scheme) = lower.get(scheme_start..sep_pos) else {
            continue;
        };
        if !is_valid_url_scheme(scheme) {
            continue;
        }

        let auth_start = sep_pos + 3;
        let mut auth_end = auth_start;
        while let Some(&b) = bytes.get(auth_end) {
            if b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b'`' | b'>' | b')' | b']' | b',' | b';'
                )
            {
                break;
            }
            auth_end += 1;
        }

        let Some(authority) = text.get(auth_start..auth_end) else {
            continue;
        };
        let Some(at_pos) = authority.rfind('@') else {
            continue;
        };
        let host = authority.get(at_pos + 1..).unwrap_or("");
        if !host.bytes().any(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        let userinfo = authority.get(..at_pos).unwrap_or("");
        let Some((_, password)) = userinfo.split_once(':') else {
            continue;
        };
        if password.is_empty() || is_placeholder(password) {
            continue;
        }

        let rule = if is_db_scheme(scheme) {
            "database_url_credentials"
        } else {
            "url_credentials"
        };

        push_finding(
            hits,
            scheme_start,
            field,
            rule,
            Severity::Secret,
            format!("{scheme}://[redacted]"),
        );
    }
}

fn scan_key_value_secrets(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let mut memo = KvScanMemo::default();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if !(b.is_ascii_alphabetic() || b == b'_') {
            i += 1;
            continue;
        }
        if i > 0
            && bytes
                .get(i - 1)
                .is_some_and(|prev| prev.is_ascii_alphanumeric() || *prev == b'_' || *prev == b'-')
        {
            i += 1;
            continue;
        }

        let key_start = i;
        let mut key_end = i;
        while let Some(&c) = bytes.get(key_end) {
            if c.is_ascii_alphanumeric()
                || c == b'_'
                || c == b'-'
                || (c == b'.'
                    && bytes
                        .get(key_end + 1)
                        .is_some_and(|next| next.is_ascii_alphanumeric() || *next == b'_'))
            {
                key_end += 1;
            } else {
                break;
            }
        }
        i = key_end;

        let Some(raw_key) = text.get(key_start..key_end) else {
            continue;
        };
        let normalized_key = normalize_key_name(raw_key);
        let Some(key_kind) = classify_secret_key(&normalized_key) else {
            continue;
        };

        let Some((sep, key_quoted, after_sep)) = parse_key_separator(bytes, key_start, key_end)
        else {
            continue;
        };
        let orig_val_start = skip_hspace(bytes, after_sep);
        let ctx = KvMatch {
            field,
            text,
            key_start,
            key_end,
            normalized_key: &normalized_key,
            key_kind,
            key_quoted,
        };
        // For typed declarations (`key: Type = <rhs>`), evaluate the RHS directly
        // so short/non-generic types and `GenericToken` rules never mask the literal.
        if sep == b':' && !key_quoted {
            if let Some(rhs_start) = find_typed_assignment_rhs(bytes, orig_val_start) {
                let eval_start = unwrap_literal_wrapper_rhs(bytes, rhs_start).unwrap_or(rhs_start);
                if let Some(next_i) = evaluate_kv_candidate(&ctx, b'=', eval_start, &mut memo, hits)
                {
                    i = next_i;
                }
                continue;
            }
        }
        let wrapped = if sep == b'=' {
            resolve_wrapped_literal_rhs(bytes, orig_val_start)
        } else {
            orig_val_start
        };
        let eval_start = unwrap_literal_wrapper_rhs(bytes, wrapped).unwrap_or(wrapped);
        if let Some(next_i) = evaluate_kv_candidate(&ctx, sep, eval_start, &mut memo, hits) {
            i = next_i;
        }
    }
}

#[derive(Default)]
struct KvScanMemo {
    unclosed_raw_span: [(usize, usize); 5],
    unclosed_single_span: [(usize, usize); 3],
    unclosed_triple_span: [(usize, usize); 2],
    unquoted_span_start: usize,
    unquoted_span_end: usize,
    unquoted_last_digit: Option<usize>,
    unquoted_last_paren: Option<usize>,
    unquoted_last_dcolon: Option<usize>,
}

fn in_span(span: (usize, usize), pos: usize) -> bool {
    pos >= span.0 && pos < span.1
}

impl KvScanMemo {
    fn record_unquoted(&mut self, start: usize, end: usize, bytes: &[u8]) {
        self.unquoted_span_start = start;
        self.unquoted_span_end = end;
        let span = bytes.get(start..end).unwrap_or(&[]);
        self.unquoted_last_digit = span.iter().rposition(u8::is_ascii_digit).map(|p| start + p);
        self.unquoted_last_paren = span.iter().rposition(|&b| b == b'(').map(|p| start + p);
        self.unquoted_last_dcolon = span.windows(2).rposition(|w| w == b"::").map(|p| start + p);
    }

    fn unquoted_has_code_marker(&self, start: usize) -> bool {
        self.unquoted_last_paren.is_some_and(|p| p >= start)
            || self.unquoted_last_dcolon.is_some_and(|p| p >= start)
    }

    fn unquoted_has_digit(&self, start: usize) -> bool {
        self.unquoted_last_digit.is_some_and(|p| p >= start)
    }
}

struct KvMatch<'a> {
    field: &'a str,
    text: &'a str,
    key_start: usize,
    key_end: usize,
    normalized_key: &'a str,
    key_kind: SecretKeyKind,
    key_quoted: bool,
}

fn evaluate_kv_candidate(
    ctx: &KvMatch<'_>,
    sep: u8,
    val_start: usize,
    memo: &mut KvScanMemo,
    hits: &mut Vec<(usize, Finding)>,
) -> Option<usize> {
    let (lit_start, raw_hashes, raw_prefix) = parse_literal_prefix(ctx.text.as_bytes(), val_start);
    let (value, is_quoted, next_cursor) =
        extract_assignment_value(ctx.text, lit_start, raw_hashes, raw_prefix, memo)?;
    let used_unquoted_memo = !is_quoted
        && lit_start >= memo.unquoted_span_start
        && next_cursor == memo.unquoted_span_end;
    let candidate = KvCandidate {
        key_kind: ctx.key_kind,
        sep,
        key_quoted: ctx.key_quoted,
        is_quoted,
        text: ctx.text,
        val_start,
        lit_start,
        value,
        next_cursor,
        used_unquoted_memo,
    };
    if is_ignored_secret_value(&candidate, memo) {
        return None;
    }

    let safe_key = sanitize_single_line_capped(ctx.normalized_key, 80);
    push_finding(
        hits,
        ctx.key_start,
        ctx.field,
        "key_value_secret",
        Severity::Secret,
        format!("{safe_key}=[redacted]"),
    );
    Some(next_cursor.max(ctx.key_end))
}

fn parse_key_separator(
    bytes: &[u8],
    key_start: usize,
    key_end: usize,
) -> Option<(u8, bool, usize)> {
    let mut cursor = key_end;
    let closing_quote = bytes
        .get(cursor)
        .copied()
        .filter(|b| matches!(b, b'"' | b'\'' | b'`'));
    if closing_quote.is_some() {
        cursor += 1;
    }
    // Backticks around a key are Markdown, not data-format quoting.
    let key_quoted = matches!(closing_quote, Some(b'"' | b'\''));
    cursor = skip_hspace(bytes, cursor);

    let &sep = bytes.get(cursor)?;
    if sep == b'=' {
        // Skip comparisons (`==`) and arrows (`=>`).
        if matches!(bytes.get(cursor + 1), Some(b'=' | b'>')) {
            return None;
        }
        return Some((sep, key_quoted, cursor + 1));
    }
    if sep == b':' {
        // Go short variable declaration (`key := value`).
        if bytes.get(cursor + 1) == Some(&b'=') {
            return Some((b'=', key_quoted, cursor + 2));
        }
        // Skip Rust module paths (`::`), URL schemes (`://`), URL authorities
        // (`https://api.secret:8443/...`), and SCP remotes (`git@my.secret:org/repo`).
        if matches!(bytes.get(cursor + 1), Some(b':' | b'/')) {
            return None;
        }
        if !key_quoted
            && (preceded_by_url_authority(bytes, key_start)
                || (key_start > 0 && bytes.get(key_start - 1) == Some(&b'@')))
        {
            return None;
        }
        return Some((sep, key_quoted, cursor + 1));
    }
    None
}

const TYPED_ANNOTATION_MAX_BYTES: usize = 128;

fn find_typed_assignment_rhs(bytes: &[u8], val_start: usize) -> Option<usize> {
    if matches!(bytes.get(val_start), None | Some(b'"' | b'\'' | b'`')) {
        return None;
    }
    let limit = val_start
        .saturating_add(TYPED_ANNOTATION_MAX_BYTES)
        .min(bytes.len());
    let mut angle_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut saw_alpha = false;
    let mut pos = val_start;
    while pos < limit {
        let &b = bytes.get(pos)?;
        if bracket_depth > 0 && paren_depth > 0 && b == b'=' {
            let end = try_skip_paren_kwarg_eq(bytes, pos)?;
            if end > limit {
                return None;
            }
            pos = end;
            continue;
        }
        if b == b'=' {
            if angle_depth == 0 && bracket_depth == 0 && paren_depth == 0 && saw_alpha {
                return finish_typed_assignment_rhs(bytes, val_start, pos);
            }
            return None;
        }
        if b == b',' && angle_depth == 0 && bracket_depth == 0 {
            return None;
        }
        if b == b'\'' {
            if !bytes
                .get(pos + 1)
                .is_some_and(|next| next.is_ascii_alphabetic() || *next == b'_')
            {
                return None;
            }
            pos += 1;
            continue;
        }
        let bracket_extra = bracket_depth > 0 && matches!(b, b';' | b'(' | b')');
        if !(b.is_ascii_alphanumeric()
            || bracket_extra
            || matches!(
                b,
                b'_' | b'<'
                    | b'>'
                    | b':'
                    | b'&'
                    | b'.'
                    | b','
                    | b' '
                    | b'\t'
                    | b'['
                    | b']'
                    | b'|'
                    | b'?'
                    | b'*'
            ))
        {
            return None;
        }
        if b.is_ascii_alphabetic() {
            saw_alpha = true;
        }
        match b {
            b'<' => angle_depth += 1,
            b'>' => angle_depth = angle_depth.checked_sub(1)?,
            b'[' => bracket_depth += 1,
            b']' => {
                bracket_depth = bracket_depth.checked_sub(1)?;
                if bracket_depth == 0 && paren_depth != 0 {
                    return None;
                }
            }
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.checked_sub(1)?,
            _ => {}
        }
        pos += 1;
    }
    None
}

fn finish_typed_assignment_rhs(bytes: &[u8], val_start: usize, pos: usize) -> Option<usize> {
    if pos <= val_start || matches!(bytes.get(pos + 1), Some(b'=' | b'>')) {
        return None;
    }
    let tokens = split_valid_type_tokens(bytes.get(val_start..pos)?)?;
    let glued_eq = !matches!(bytes.get(pos.saturating_sub(1)), Some(b' ' | b'\t'));
    let rhs_start = skip_hspace(bytes, pos + 1);
    if glued_eq
        && (matches!(
            bytes.get(rhs_start),
            None | Some(b'\n' | b'\r' | b',' | b';' | b')' | b']' | b'}' | b'#')
        ) || !is_glued_type_span(&tokens))
    {
        return None;
    }
    if glued_eq {
        Some(rhs_start)
    } else {
        Some(resolve_wrapped_literal_rhs(bytes, rhs_start))
    }
}

fn split_valid_type_tokens(span: &[u8]) -> Option<Vec<&[u8]>> {
    let mut tokens: Vec<&[u8]> = Vec::new();
    let mut angle_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut tok_start: Option<usize> = None;

    for (idx, &b) in span.iter().enumerate() {
        if b.is_ascii_whitespace() && angle_depth == 0 && bracket_depth == 0 {
            if let Some(start) = tok_start.take() {
                if let Some(tok) = span.get(start..idx) {
                    tokens.push(tok);
                }
            }
            continue;
        }
        if tok_start.is_none() {
            tok_start = Some(idx);
        }
        match b {
            b'<' => angle_depth += 1,
            b'>' => angle_depth = angle_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
    }
    if let Some(start) = tok_start {
        if let Some(tok) = span.get(start..) {
            tokens.push(tok);
        }
    }
    if tokens.is_empty() {
        return None;
    }
    let valid = tokens
        .windows(2)
        .all(|pair| match (pair.first(), pair.get(1)) {
            (Some(&prev), Some(&next)) => {
                prev == b"|" || next == b"|" || is_type_prefix_token(prev)
            }
            _ => false,
        });
    valid.then_some(tokens)
}

fn is_glued_type_span(tokens: &[&[u8]]) -> bool {
    let mut saw_type_atom = false;
    for &tok in tokens {
        if tok == b"|" || is_type_prefix_token(tok) {
            continue;
        }
        let mut angle_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut arm_start = 0usize;
        for (idx, &b) in tok.iter().enumerate() {
            match b {
                b'<' => angle_depth += 1,
                b'>' => angle_depth = angle_depth.saturating_sub(1),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'|' if angle_depth == 0 && bracket_depth == 0 => {
                    let Some(arm) = tok.get(arm_start..idx) else {
                        return false;
                    };
                    if arm.is_empty() || !is_glued_type_atom(arm) {
                        return false;
                    }
                    arm_start = idx + 1;
                }
                _ => {}
            }
        }
        let Some(last_arm) = tok.get(arm_start..) else {
            return false;
        };
        if last_arm.is_empty() || !is_glued_type_atom(last_arm) {
            return false;
        }
        saw_type_atom = true;
    }
    saw_type_atom
}

fn is_glued_type_atom(raw_arm: &[u8]) -> bool {
    let mut arm = raw_arm;
    while let Some(rest) = arm.strip_prefix(b"&").or_else(|| arm.strip_prefix(b"*")) {
        arm = rest;
    }
    if let Some(rest) = arm.strip_suffix(b"?") {
        arm = rest;
    }
    if arm.is_empty() {
        return false;
    }
    is_known_type_name(arm)
        || is_scoped_type_path(arm)
        || is_generic_type_atom(arm)
        || is_bracket_type_atom(arm)
}

fn is_known_type_name(arm: &[u8]) -> bool {
    matches!(
        arm,
        b"str"
            | b"string"
            | b"String"
            | b"bytes"
            | b"Bytes"
            | b"bool"
            | b"boolean"
            | b"int"
            | b"float"
            | b"number"
            | b"any"
            | b"unknown"
            | b"object"
            | b"None"
            | b"null"
            | b"undefined"
            | b"SecretStr"
            | b"SecretString"
    )
}

fn is_scoped_type_path(arm: &[u8]) -> bool {
    if !arm.windows(2).any(|w| w == b"::") || arm.starts_with(b":") || arm.ends_with(b":") {
        return false;
    }
    let Ok(text) = std::str::from_utf8(arm) else {
        return false;
    };
    text.split("::").all(|seg| {
        let bytes = seg.as_bytes();
        bytes
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    })
}

fn is_generic_type_atom(arm: &[u8]) -> bool {
    if !arm.ends_with(b">") {
        return false;
    }
    let Some(lt) = arm.iter().position(|&b| b == b'<') else {
        return false;
    };
    if lt == 0 {
        return false;
    }
    let Some(prefix) = arm.get(..lt) else {
        return false;
    };
    if !prefix
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
    {
        return false;
    }
    let last_seg = prefix
        .rsplit(|&b| b == b':' || b == b'.')
        .next()
        .unwrap_or(&[]);
    if !last_seg.first().is_some_and(u8::is_ascii_uppercase) {
        return false;
    }
    let Some(args) = arm.get(lt..) else {
        return false;
    };
    let mut depth = 0usize;
    let mut saw_alpha = false;
    for (idx, &b) in args.iter().enumerate() {
        match b {
            b'<' => depth += 1,
            b'>' => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next_depth;
                if depth == 0 && idx + 1 != args.len() {
                    return false;
                }
            }
            _ if b.is_ascii_alphabetic() => saw_alpha = true,
            _ => {}
        }
    }
    depth == 0 && saw_alpha
}

fn is_bracket_type_atom(arm: &[u8]) -> bool {
    if !arm.ends_with(b"]") {
        return false;
    }
    let Some(lb) = arm.iter().position(|&b| b == b'[') else {
        return false;
    };
    let Some(args) = arm.get(lb..) else {
        return false;
    };
    let mut depth = 0usize;
    for (idx, &b) in args.iter().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next_depth;
                if depth == 0 && idx + 1 != args.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return false;
    }
    let Some(inner) = arm.get(lb + 1..arm.len() - 1) else {
        return false;
    };
    if lb == 0 {
        return inner.iter().any(u8::is_ascii_alphabetic);
    }
    let Some(prefix) = arm.get(..lb) else {
        return false;
    };
    if !prefix.first().is_some_and(u8::is_ascii_alphabetic)
        || !prefix
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
    {
        return false;
    }
    if inner.is_empty() {
        is_known_type_name(prefix)
    } else {
        inner.iter().any(u8::is_ascii_alphabetic)
    }
}

fn is_type_prefix_token(tok: &[u8]) -> bool {
    tok.starts_with(b"'")
        || tok.starts_with(b"&'")
        || matches!(
            tok,
            b"&" | b"*"
                | b"&mut"
                | b"*mut"
                | b"*const"
                | b"mut"
                | b"const"
                | b"dyn"
                | b"impl"
                | b"readonly"
                | b"keyof"
                | b"typeof"
        )
}

struct KvCandidate<'a> {
    key_kind: SecretKeyKind,
    sep: u8,
    key_quoted: bool,
    is_quoted: bool,
    text: &'a str,
    val_start: usize,
    lit_start: usize,
    value: &'a str,
    next_cursor: usize,
    used_unquoted_memo: bool,
}

fn is_ignored_secret_value(candidate: &KvCandidate<'_>, memo: &KvScanMemo) -> bool {
    if candidate.value.len() < 8 {
        return true;
    }
    let is_colon_unquoted = candidate.sep == b':' && !candidate.key_quoted && !candidate.is_quoted;
    let in_rejected_bracket_type =
        is_colon_unquoted && has_bracket_type_prefix(candidate.text, candidate.val_start);
    if candidate.key_kind == SecretKeyKind::GenericToken
        && !candidate.is_quoted
        && !in_rejected_bracket_type
    {
        let has_digit = if candidate.used_unquoted_memo {
            memo.unquoted_has_digit(candidate.lit_start)
        } else {
            candidate.value.bytes().any(|b| b.is_ascii_digit())
        };
        if !has_digit {
            return true;
        }
    }
    if !candidate.is_quoted {
        let has_code_expr = if candidate.used_unquoted_memo {
            memo.unquoted_has_code_marker(candidate.lit_start)
                || starts_like_code_expression(candidate.value)
        } else {
            looks_like_code_expression(candidate.value)
        };
        if has_code_expr {
            return true;
        }
    }
    if is_placeholder(candidate.value) {
        return true;
    }
    let is_bare_type = is_colon_unquoted
        && looks_like_bare_type_annotation_at(candidate.text, candidate.val_start);
    if is_bare_type {
        return true;
    }
    if is_colon_unquoted {
        return looks_like_colon_prose(
            candidate.text.as_bytes(),
            candidate.value,
            candidate.next_cursor,
        );
    }
    false
}

fn skip_single_newline_hspace(bytes: &[u8], start: usize) -> Option<usize> {
    let after_nl = match bytes.get(start)? {
        b'\r' if bytes.get(start + 1) == Some(&b'\n') => start + 2,
        b'\r' | b'\n' => start + 1,
        _ => return None,
    };
    Some(skip_hspace(bytes, after_nl))
}

fn parse_literal_prefix(bytes: &[u8], pos: usize) -> (usize, Option<usize>, bool) {
    let first = bytes.get(pos).copied();
    let second = bytes.get(pos + 1).copied();
    let is_br_pair = matches!(
        (first, second),
        (Some(b'r' | b'R'), Some(b'b' | b'B')) | (Some(b'b' | b'B'), Some(b'r' | b'R'))
    );
    // Match every case/order of `b`/`r` before Python triple quotes ahead of
    // Rust raw-string parsing so `br"""..."""` / `BR"""..."""` never misroute.
    if is_br_pair && matches!(bytes.get(pos + 2..pos + 5), Some(b"\"\"\"" | b"'''")) {
        let is_raw = matches!(first, Some(b'r' | b'R')) || matches!(second, Some(b'r' | b'R'));
        return (pos + 2, None, is_raw);
    }
    if matches!(first, Some(b'r' | b'R' | b'b' | b'B'))
        && matches!(bytes.get(pos + 1..pos + 4), Some(b"\"\"\"" | b"'''"))
    {
        return (pos + 1, None, matches!(first, Some(b'r' | b'R')));
    }
    if first == Some(b'b') && matches!(second, Some(b'"' | b'\'')) {
        return (pos + 1, None, false);
    }
    if matches!(first, Some(b'r' | b'R'))
        && matches!(second, Some(b'b' | b'B'))
        && matches!(bytes.get(pos + 2), Some(b'"' | b'\''))
    {
        return (pos + 2, None, true);
    }
    let mut cursor = pos;
    if first == Some(b'b') && second == Some(b'r') {
        cursor += 2;
    } else if first == Some(b'r') {
        cursor += 1;
    } else {
        return (pos, None, false);
    }
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') && hashes < 4 {
        cursor += 1;
        hashes += 1;
    }
    if bytes.get(cursor) == Some(&b'"') {
        (cursor, Some(hashes), true)
    } else {
        (pos, None, false)
    }
}

fn is_descriptive_kwarg_before_eq(bytes: &[u8], eq_pos: usize) -> bool {
    let mut end = eq_pos;
    while end > 0 && matches!(bytes.get(end - 1), Some(b' ' | b'\t')) {
        end -= 1;
    }
    let mut start = end;
    while start > 0
        && bytes
            .get(start - 1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        start -= 1;
    }
    matches!(
        bytes.get(start..end),
        Some(b"alias" | b"title" | b"description")
    )
}

fn try_skip_paren_kwarg_eq(bytes: &[u8], eq_pos: usize) -> Option<usize> {
    let after_eq = skip_hspace(bytes, eq_pos + 1);
    let next = bytes.get(after_eq).copied();
    if is_descriptive_kwarg_before_eq(bytes, eq_pos) {
        if matches!(next, Some(b'"' | b'\'')) {
            return skip_quoted_literal(bytes, after_eq);
        }
        return Some(after_eq);
    }
    if matches!(next, Some(b'"' | b'\'' | b'[')) {
        None
    } else {
        Some(after_eq)
    }
}

fn skip_quoted_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let &quote = bytes.get(start)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let mut i = start + 1;
    while let Some(&b) = bytes.get(i) {
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'\\' {
            i = i.checked_add(2)?;
            continue;
        }
        if b == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn resolve_wrapped_literal_rhs(bytes: &[u8], start: usize) -> usize {
    let Some(next_line) = skip_single_newline_hspace(bytes, start) else {
        return start;
    };
    let is_quote = matches!(bytes.get(next_line), Some(b'"' | b'\'' | b'`'))
        || parse_literal_prefix(bytes, next_line).0 > next_line;
    if is_quote || unwrap_literal_wrapper_rhs(bytes, next_line).is_some() {
        next_line
    } else {
        start
    }
}

fn unwrap_literal_wrapper_rhs(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut peeled = 0usize;
    while peeled < 3 {
        if bytes.get(pos..).is_some_and(|s| s.starts_with(b"[]byte(")) {
            pos = skip_hspace(bytes, pos + 7);
            if let Some(after_nl) = skip_single_newline_hspace(bytes, pos) {
                pos = after_nl;
            }
            peeled += 1;
            continue;
        }
        let mut end = pos;
        let limit = pos.saturating_add(64).min(bytes.len());
        while let Some(&b) = bytes.get(end) {
            if end >= limit {
                return None;
            }
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.') {
                end += 1;
            } else {
                break;
            }
        }
        if end == pos || bytes.get(end) != Some(&b'(') {
            break;
        }
        let callee = bytes.get(pos..end)?;
        if !is_literal_wrapper_callee(callee) {
            break;
        }
        pos = skip_hspace(bytes, end + 1);
        if let Some(after_nl) = skip_single_newline_hspace(bytes, pos) {
            pos = after_nl;
        }
        peeled += 1;
    }
    if peeled == 0 {
        return None;
    }
    let is_literal = matches!(bytes.get(pos), Some(b'"' | b'\'' | b'`'))
        || parse_literal_prefix(bytes, pos).0 > pos;
    is_literal.then_some(pos)
}

fn is_literal_wrapper_callee(callee: &[u8]) -> bool {
    const RUST_WRAPPERS: &[&[u8]] = &[
        b"Some",
        b"Ok",
        b"String::from",
        b"Cow::Borrowed",
        b"Cow::Owned",
        b"Box::from",
        b"Box::new",
        b"Arc::from",
        b"Arc::new",
        b"Rc::from",
        b"Rc::new",
        b"Vec::from",
        b"Bytes::from",
        b"Bytes::from_static",
        b"SecretString::from",
        b"SecretString::new",
        b"SecretBox::from",
        b"SecretBox::new",
        b"Secret::new",
        b"Secret::from",
    ];
    if matches!(
        callee,
        b"Some"
            | b"Ok"
            | b"SecretStr"
            | b"SecretString"
            | b"String"
            | b"str"
            | b"bytes"
            | b"Buffer.from"
    ) {
        return true;
    }
    if callee.ends_with(b".SecretStr") {
        return true;
    }
    RUST_WRAPPERS.iter().any(|&suffix| {
        callee == suffix
            || callee
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with(b"::"))
    })
}

fn looks_like_bare_type_annotation_at(text: &str, val_start: usize) -> bool {
    looks_like_exact_secret_type_at(text, val_start)
        || looks_like_generic_type_annotation_at(text, val_start)
        || looks_like_bracket_type_annotation_at(text, val_start)
        || looks_like_lifetime_ref_annotation_at(text, val_start)
}

fn looks_like_exact_secret_type_at(text: &str, val_start: usize) -> bool {
    let Some(slice) = text.get(val_start..) else {
        return false;
    };
    let Some(tail) = slice
        .strip_prefix("SecretString")
        .or_else(|| slice.strip_prefix("SecretStr"))
    else {
        return false;
    };
    let after_tick = tail.strip_prefix('`').unwrap_or(tail);
    after_tick.as_bytes().first().is_none_or(|next| {
        next.is_ascii_whitespace() || matches!(next, b',' | b';' | b')' | b'}' | b']' | b'|')
    })
}

fn bracket_type_prefix_len(text: &str, val_start: usize) -> Option<usize> {
    let bytes = text.get(val_start..).map(str::as_bytes)?;
    let limit = bytes.len().min(64);
    let mut lb = None;
    for idx in 0..limit {
        let &b = bytes.get(idx)?;
        if b == b'[' {
            lb = Some(idx);
            break;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':')) {
            return None;
        }
    }
    let lb = lb?;
    if lb == 0 {
        return None;
    }
    let prefix = bytes.get(..lb)?;
    let last_seg = prefix
        .rsplit(|&b| b == b'.' || b == b':')
        .next()
        .unwrap_or(&[]);
    let is_known_builtin = matches!(
        prefix,
        b"list" | b"dict" | b"set" | b"tuple" | b"frozenset" | b"type"
    );
    if !last_seg.first().is_some_and(u8::is_ascii_uppercase) && !is_known_builtin {
        return None;
    }
    Some(lb)
}

fn has_bracket_type_prefix(text: &str, val_start: usize) -> bool {
    let Some(lb) = bracket_type_prefix_len(text, val_start) else {
        return false;
    };
    let Some(bytes) = text.get(val_start..).map(str::as_bytes) else {
        return false;
    };
    let Some(prefix) = bytes.get(..lb) else {
        return false;
    };
    let last_seg = prefix
        .rsplit(|&b| b == b'.' || b == b':')
        .next()
        .unwrap_or(&[]);
    if last_seg == b"Annotated" {
        return true;
    }
    let max_len = TYPED_ANNOTATION_MAX_BYTES.saturating_sub(lb + 1);
    bytes
        .get(lb + 1..)
        .and_then(|rest| rest.get(..rest.len().min(max_len)))
        .is_some_and(contains_annotated_bracket)
}

fn contains_annotated_bracket(rest: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"Annotated[";
    let mut depth = 1usize;
    let mut idx = 0usize;
    let mut quote: Option<u8> = None;
    while let Some(&b) = rest.get(idx) {
        if b == b'\n' || b == b'\r' {
            break;
        }
        if let Some(q) = quote {
            if b == b'\\' {
                idx = idx.saturating_add(2);
                continue;
            }
            if b == q {
                quote = None;
            }
            idx += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            quote = Some(b);
            idx += 1;
            continue;
        }
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
        } else if rest.get(idx..).is_some_and(|s| s.starts_with(NEEDLE)) {
            let prev_is_ident = idx
                .checked_sub(1)
                .and_then(|p| rest.get(p))
                .is_some_and(|p| p.is_ascii_alphanumeric() || *p == b'_');
            if !prev_is_ident {
                return true;
            }
        }
        idx += 1;
    }
    false
}

fn looks_like_bracket_type_annotation_at(text: &str, val_start: usize) -> bool {
    let Some(lb) = bracket_type_prefix_len(text, val_start) else {
        return false;
    };
    let Some(bytes) = text.get(val_start..).map(str::as_bytes) else {
        return false;
    };
    let Some(after_lb) = bytes.get(lb + 1..) else {
        return false;
    };
    is_balanced_bracket_type(
        after_lb,
        false,
        TYPED_ANNOTATION_MAX_BYTES.saturating_sub(lb + 1),
    )
}

fn is_balanced_bracket_type(rest: &[u8], allow_semi: bool, max_len: usize) -> bool {
    let mut depth = 1usize;
    let mut paren_depth = 0usize;
    let mut saw_alpha = false;
    let mut idx = 0usize;
    let limit = rest.len().min(max_len);
    while idx < limit {
        let Some(&b) = rest.get(idx) else {
            break;
        };
        if !allow_semi && paren_depth > 0 && b == b'=' {
            let Some(end) = try_skip_paren_kwarg_eq(rest, idx) else {
                return false;
            };
            if end > limit {
                return false;
            }
            idx = end;
            continue;
        }
        let extra_allowed = (allow_semi && b == b';') || (!allow_semi && matches!(b, b'(' | b')'));
        if !(b.is_ascii_alphanumeric()
            || extra_allowed
            || matches!(
                b,
                b'_' | b'<'
                    | b'>'
                    | b':'
                    | b'\''
                    | b'&'
                    | b'.'
                    | b','
                    | b' '
                    | b'\t'
                    | b'['
                    | b']'
                    | b'|'
                    | b'?'
                    | b'*'
            ))
        {
            return false;
        }
        if b.is_ascii_alphabetic() {
            saw_alpha = true;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' => {
                let Some(next_paren) = paren_depth.checked_sub(1) else {
                    return false;
                };
                paren_depth = next_paren;
            }
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if !saw_alpha || paren_depth != 0 {
                        return false;
                    }
                    let tail = rest.get(idx + 1..).unwrap_or(&[]);
                    let after_tick = tail.strip_prefix(b"`").unwrap_or(tail);
                    let after_ws = after_tick.get(skip_hspace(after_tick, 0)..).unwrap_or(&[]);
                    if after_ws.first() == Some(&b'=')
                        && !matches!(after_ws.get(1), Some(b'=' | b'>'))
                    {
                        return false;
                    }
                    return after_tick.first().is_none_or(|next| {
                        next.is_ascii_whitespace()
                            || matches!(next, b',' | b';' | b')' | b'}' | b']' | b'.' | b'|')
                    });
                }
            }
            _ => {}
        }
        idx += 1;
    }
    false
}

fn looks_like_lifetime_ref_annotation_at(text: &str, val_start: usize) -> bool {
    let Some(bytes) = text
        .get(val_start..)
        .and_then(|s| s.strip_prefix("&'"))
        .map(str::as_bytes)
    else {
        return false;
    };
    if !bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return false;
    }
    let mut idx = 1usize;
    while bytes
        .get(idx)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        idx += 1;
    }
    let after_ws = skip_hspace(bytes, idx);
    if after_ws == idx {
        return false;
    }
    let mut cursor = after_ws;
    if let Some(after_mut) = bytes.get(cursor..).and_then(|s| s.strip_prefix(b"mut")) {
        let ws_after_mut = skip_hspace(after_mut, 0);
        if ws_after_mut > 0 {
            cursor += 3 + ws_after_mut;
        }
    }
    let Some(tail) = bytes.get(cursor..) else {
        return false;
    };
    if let Some(after_lb) = tail.strip_prefix(b"[") {
        is_balanced_bracket_type(after_lb, true, TYPED_ANNOTATION_MAX_BYTES)
    } else {
        tail.first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    }
}

fn looks_like_generic_type_annotation_at(text: &str, val_start: usize) -> bool {
    let Some(slice) = text.get(val_start..) else {
        return false;
    };
    let Some((outer, rest)) = slice.split_once('<') else {
        return false;
    };
    if !outer.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        || !outer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let mut depth = 1usize;
    let mut saw_alpha = false;
    for (idx, b) in rest.bytes().enumerate() {
        if !(b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'<' | b'>' | b':' | b'\'' | b'&' | b'.' | b',' | b' ' | b'[' | b']'
            ))
        {
            return false;
        }
        if b.is_ascii_alphabetic() {
            saw_alpha = true;
        }
        match b {
            b'<' => depth += 1,
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if !saw_alpha {
                        return false;
                    }
                    let tail = rest.get(idx + 1..).unwrap_or("");
                    let after_tick = tail.strip_prefix('`').unwrap_or(tail);
                    return after_tick.as_bytes().first().is_none_or(|next| {
                        next.is_ascii_whitespace()
                            || matches!(next, b',' | b';' | b')' | b'}' | b']' | b'.')
                    });
                }
            }
            _ => {}
        }
    }
    false
}

fn scan_emails(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let mut search_from = 0usize;

    while let Some(rel) = text.get(search_from..).and_then(|s| s.find('@')) {
        let at = search_from + rel;
        search_from = at + 1;

        let mut local_start = at;
        while local_start > 0 {
            let Some(&b) = bytes.get(local_start - 1) else {
                break;
            };
            if is_email_local_byte(b) {
                local_start -= 1;
            } else {
                break;
            }
        }
        let local_len = at.saturating_sub(local_start);
        if local_len == 0 || local_len > 64 {
            continue;
        }

        // Skip URL authorities (`scheme://user@host/...` or `scheme://user:pass@host/...`).
        if preceded_by_url_authority(bytes, local_start) {
            continue;
        }

        let Some(local) = text.get(local_start..at) else {
            continue;
        };
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            continue;
        }

        let domain_start = at + 1;
        let mut domain_end = domain_start;
        while let Some(&b) = bytes.get(domain_end) {
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' {
                domain_end += 1;
            } else {
                break;
            }
        }
        // Trim trailing sentence punctuation (for example `alice@corp.test.`).
        while domain_end > domain_start && bytes.get(domain_end - 1) == Some(&b'.') {
            domain_end -= 1;
        }

        // Exclude SCP-style SSH remotes such as `git@github.com:org/repo.git`.
        if bytes.get(domain_end) == Some(&b':') {
            continue;
        }
        if bytes
            .get(domain_end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'@' || *b == b'-')
        {
            continue;
        }

        let Some(domain) = text.get(domain_start..domain_end) else {
            continue;
        };
        if !is_valid_email_domain(domain) {
            continue;
        }

        push_finding(
            hits,
            local_start,
            field,
            "email_address",
            Severity::PersonalDetail,
            "[redacted-email]".to_owned(),
        );
    }
}

fn scan_unix_home_paths(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    for prefix in ["/home/", "/Users/"] {
        let mut search_from = 0usize;
        while let Some(rel) = text.get(search_from..).and_then(|s| s.find(prefix)) {
            let start = search_from + rel;
            let user_start = start + prefix.len();
            search_from = user_start;

            if start > 0
                && bytes.get(start - 1).is_some_and(|prev| {
                    prev.is_ascii_alphanumeric() || matches!(*prev, b'.' | b'_' | b'-')
                })
            {
                continue;
            }

            let mut user_end = user_start;
            while let Some(&b) = bytes.get(user_end) {
                if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
                    user_end += 1;
                } else {
                    break;
                }
            }
            if user_end == user_start || bytes.get(user_end) != Some(&b'/') {
                continue;
            }
            if let Some(user) = text.get(user_start..user_end) {
                if user == "." || user == ".." {
                    continue;
                }
                push_finding(
                    hits,
                    start,
                    field,
                    "unix_home_path",
                    Severity::PersonalDetail,
                    format!("{prefix}[redacted]/"),
                );
            }
        }
    }
}

fn scan_windows_user_paths(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    let bytes = text.as_bytes();
    let lower = text.to_ascii_lowercase();

    for needle in [":\\users\\", ":/users/"] {
        let sep = needle.as_bytes().get(1).copied().unwrap_or(b'\\');
        let mut search_from = 0usize;
        while let Some(rel) = lower.get(search_from..).and_then(|s| s.find(needle)) {
            let colon_pos = search_from + rel;
            let user_start = colon_pos + needle.len();
            search_from = user_start;

            if colon_pos == 0 {
                continue;
            }
            let drive_pos = colon_pos - 1;
            let Some(&drive) = bytes.get(drive_pos) else {
                continue;
            };
            if !drive.is_ascii_alphabetic() {
                continue;
            }
            if drive_pos > 0
                && bytes.get(drive_pos - 1).is_some_and(|prev| {
                    prev.is_ascii_alphanumeric() || matches!(*prev, b'.' | b'_' | b'-')
                })
            {
                continue;
            }

            let mut user_end = user_start;
            while let Some(&b) = bytes.get(user_end) {
                if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
                    user_end += 1;
                } else {
                    break;
                }
            }
            if user_end == user_start || !matches!(bytes.get(user_end), Some(b'\\' | b'/')) {
                continue;
            }
            if let Some(user) = text.get(user_start..user_end) {
                if user == "." || user == ".." {
                    continue;
                }
                let drive_ch = char::from(drive.to_ascii_uppercase());
                let preview = if sep == b'\\' {
                    format!("{drive_ch}:\\Users\\[redacted]\\")
                } else {
                    format!("{drive_ch}:/Users/[redacted]/")
                };
                push_finding(
                    hits,
                    drive_pos,
                    field,
                    "windows_user_path",
                    Severity::PersonalDetail,
                    preview,
                );
            }
        }
    }
}

fn is_ident_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || bytes
            .get(idx - 1)
            .is_some_and(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
}

fn is_ident_boundary_after(bytes: &[u8], idx: usize) -> bool {
    bytes
        .get(idx)
        .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
}

fn is_hyphen_token_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || bytes
            .get(idx - 1)
            .is_some_and(|b| !(b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-'))
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_base64url_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0
        || bytes
            .get(idx - 1)
            .is_some_and(|b| !is_base64url_byte(*b) && *b != b'.')
}

fn is_base64url_boundary_after(bytes: &[u8], idx: usize) -> bool {
    bytes
        .get(idx)
        .is_none_or(|b| !is_base64url_byte(*b) && *b != b'.')
}

fn advance_base64url(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if is_base64url_byte(b) {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn skip_hspace(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while matches!(bytes.get(i), Some(b' ' | b'\t')) {
        i += 1;
    }
    i
}

fn scan_token_value_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b',' | b';' | b')' | b']') {
            break;
        }
        i += 1;
    }
    i
}

fn extract_assignment_value<'a>(
    text: &'a str,
    start: usize,
    raw_hashes: Option<usize>,
    raw_prefix: bool,
    memo: &mut KvScanMemo,
) -> Option<(&'a str, bool, usize)> {
    let bytes = text.as_bytes();
    let &first = bytes.get(start)?;
    if let Some(hashes) = raw_hashes {
        if first == b'"' {
            if in_span(memo.unclosed_raw_span[hashes], start) {
                return None;
            }
            let val_start = start + 1;
            let mut i = val_start;
            while let Some(&b) = bytes.get(i) {
                if b == b'\n' || b == b'\r' {
                    memo.unclosed_raw_span[hashes] = (start, i);
                    return None;
                }
                if b == b'"' {
                    let end_hashes = i.saturating_add(1).saturating_add(hashes);
                    if bytes
                        .get(i + 1..end_hashes)
                        .is_some_and(|s| s.len() == hashes && s.iter().all(|&c| c == b'#'))
                    {
                        let value = text.get(val_start..i)?;
                        return Some((value, true, end_hashes));
                    }
                }
                i += 1;
            }
            memo.unclosed_raw_span[hashes] = (start, bytes.len());
            return None;
        }
    }
    if matches!(bytes.get(start..start + 3), Some(b"\"\"\"" | b"'''")) {
        return extract_triple_quoted_value(text, start, first, raw_prefix, memo);
    }
    if matches!(first, b'"' | b'\'' | b'`') {
        let quote = first;
        let slot = match quote {
            b'"' => 0,
            b'\'' => 1,
            _ => 2,
        };
        if in_span(memo.unclosed_single_span[slot], start) {
            return None;
        }
        let val_start = start + 1;
        let mut i = val_start;
        while let Some(&b) = bytes.get(i) {
            if b == b'\\' && quote != b'`' {
                i += 2;
                continue;
            }
            if b == quote {
                let value = text.get(val_start..i)?;
                return Some((value, true, i + 1));
            }
            if b == b'\n' || b == b'\r' {
                memo.unclosed_single_span[slot] = (start, i);
                return None;
            }
            i += 1;
        }
        memo.unclosed_single_span[slot] = (start, bytes.len());
        return None;
    }

    if start >= memo.unquoted_span_start && start < memo.unquoted_span_end {
        let end = memo.unquoted_span_end;
        if end == start {
            return None;
        }
        return Some((text.get(start..end)?, false, end));
    }
    let mut end = start;
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_whitespace() || matches!(b, b',' | b';' | b')' | b']' | b'}' | b'#') {
            break;
        }
        end += 1;
    }
    if end == start {
        return None;
    }
    memo.record_unquoted(start, end, bytes);
    let value = text.get(start..end)?;
    Some((value, false, end))
}

fn extract_triple_quoted_value<'a>(
    text: &'a str,
    start: usize,
    quote: u8,
    raw_prefix: bool,
    memo: &mut KvScanMemo,
) -> Option<(&'a str, bool, usize)> {
    let bytes = text.as_bytes();
    let slot = usize::from(quote == b'\'');
    let has_escapes = quote == b'"' && !raw_prefix;
    let val_start = start + 3;
    if !in_span(memo.unclosed_triple_span[slot], start) {
        let mut i = val_start;
        while let Some(&b) = bytes.get(i) {
            if has_escapes && b == b'\\' {
                i = i.saturating_add(2);
                continue;
            }
            if b == quote && bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote) {
                let raw_val = text.get(val_start..i)?;
                return Some((raw_val.trim(), true, i + 3));
            }
            i += 1;
        }
        memo.unclosed_triple_span[slot] = (start, bytes.len());
    }
    // Unclosed triple quote: still scan its first non-empty line so a truncated
    // secret snippet cannot bypass detection.
    extract_first_non_empty_line(text, val_start)
}

fn extract_first_non_empty_line(text: &str, start: usize) -> Option<(&str, bool, usize)> {
    let bytes = text.as_bytes();
    let mut cursor = start;
    while cursor < bytes.len() {
        let line_end = bytes[cursor..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .map_or(bytes.len(), |rel| cursor + rel);
        let line = text.get(cursor..line_end)?.trim();
        if !line.is_empty() {
            return Some((line, true, line_end));
        }
        cursor = line_end.saturating_add(1);
    }
    None
}

fn is_url_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_valid_url_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.iter().all(|&b| is_url_scheme_byte(b))
}

fn is_db_scheme(scheme: &str) -> bool {
    matches!(
        scheme,
        "postgres"
            | "postgresql"
            | "mysql"
            | "mariadb"
            | "mongodb"
            | "mongodb+srv"
            | "redis"
            | "rediss"
            | "amqp"
            | "amqps"
            | "mssql"
            | "sqlserver"
            | "cockroachdb"
            | "clickhouse"
            | "oracle"
    )
}

fn normalize_key_name(raw_key: &str) -> String {
    let bytes = raw_key.as_bytes();
    let mut out = String::with_capacity(raw_key.len() + 4);

    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b'_' | b'-' | b'.') {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
        } else if b.is_ascii_uppercase() {
            let needs_sep = !out.is_empty()
                && !out.ends_with('_')
                && idx > 0
                && bytes.get(idx - 1).is_some_and(|&prev| {
                    prev.is_ascii_lowercase()
                        || prev.is_ascii_digit()
                        || (prev.is_ascii_uppercase()
                            && bytes.get(idx + 1).is_some_and(u8::is_ascii_lowercase))
                });
            if needs_sep {
                out.push('_');
            }
            out.push(char::from(b.to_ascii_lowercase()));
        } else {
            out.push(char::from(b));
        }
    }

    while out.ends_with('_') {
        out.pop();
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretKeyKind {
    Specific,
    GenericToken,
}

fn classify_secret_key(normalized_key: &str) -> Option<SecretKeyKind> {
    const SPECIFIC_KEY_SUFFIXES: &[&str] = &[
        "secret_access_key",
        "secret_key",
        "client_secret",
        "api_secret",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "signing_secret",
        "bearer_token",
        "api_token",
        "api_key",
        "apikey",
        "pgpassword",
        "password",
        "passwd",
        "secret",
    ];
    for &suffix in SPECIFIC_KEY_SUFFIXES {
        if normalized_key == suffix {
            return Some(SecretKeyKind::Specific);
        }
        if let Some(prefix) = normalized_key.strip_suffix(suffix) {
            if prefix.ends_with('_') {
                return Some(SecretKeyKind::Specific);
            }
        }
    }
    // Match prefixed `*_pwd` (e.g. `MYSQL_PWD`, `DB_PWD`) without flagging bare shell `PWD`.
    if normalized_key.ends_with("_pwd") && normalized_key.len() > 4 {
        return Some(SecretKeyKind::Specific);
    }
    if normalized_key == "token" || normalized_key.ends_with("_token") {
        return Some(SecretKeyKind::GenericToken);
    }
    None
}

fn starts_like_code_expression(value: &str) -> bool {
    value.starts_with("env.")
        || value.starts_with("process.env")
        || value.starts_with("os.environ")
        || value.starts_with("config.")
        || value.starts_with("self.")
        || value.starts_with("this.")
}

fn looks_like_code_expression(value: &str) -> bool {
    value.contains('(') || value.contains("::") || starts_like_code_expression(value)
}

fn looks_like_colon_prose(bytes: &[u8], value: &str, value_end: usize) -> bool {
    // Avoid false positives on Markdown prose like `password: required for staging`,
    // where an unquoted lowercase word after `:` is followed by more prose on the same line.
    if !value.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let after_ws = skip_hspace(bytes, value_end);
    bytes
        .get(after_ws)
        .is_some_and(|b| !matches!(*b, b'\n' | b'\r' | b'#'))
}

fn is_masked_token_body(body: &str) -> bool {
    if body.is_empty() {
        return true;
    }
    let bytes = body.as_bytes();
    if let Some(&first) = bytes.first() {
        if bytes.iter().all(|&b| b == first) {
            return true;
        }
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("xxx") || lower.contains("***")
}

fn is_prefixed_token_placeholder(body: &str) -> bool {
    if is_masked_token_body(body) {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("placeholder")
        || lower.contains("changeme")
        || lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("redacted")
}

fn is_placeholder(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches(|ch| matches!(ch, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return true;
    }

    // Environment variable and template references (`$VAR`, `${VAR}`, `%VAR%`, `{{var}}`, `<placeholder>`).
    if trimmed.starts_with('$')
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with("{{") && trimmed.ends_with("}}"))
        || (trimmed.len() >= 3 && trimmed.starts_with('%') && trimmed.ends_with('%'))
    {
        return true;
    }

    if trimmed
        .chars()
        .all(|ch| matches!(ch, '*' | 'x' | 'X' | '.' | '_' | '-' | '#' | '\u{2022}'))
    {
        return true;
    }

    if let Some(first) = trimmed.chars().next() {
        if trimmed.chars().all(|ch| ch == first) {
            return true;
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("***")
        || lower.contains("xxx")
        || lower.contains("example")
        || lower.contains("changeme")
        || lower.contains("change_me")
        || lower.contains("change-me")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("your-")
        || lower.contains("redacted")
        || lower.contains("replace_me")
        || lower.contains("replace-me")
        || lower.contains("replaceme")
        || lower.contains("dummy")
    {
        return true;
    }

    matches!(
        lower.as_str(),
        "none" | "null" | "undefined" | "empty" | "unset" | "todo" | "tbd" | "secret" | "password"
    )
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn preceded_by_url_authority(bytes: &[u8], local_start: usize) -> bool {
    // Walk backward up to 256 bytes across valid userinfo bytes (including `:` for `user:pass@`)
    // to see if this `@` is immediately inside a `scheme://` authority in O(1) time.
    let mut i = local_start;
    let limit = local_start.saturating_sub(256);
    while i > limit {
        let Some(&b) = bytes.get(i - 1) else {
            break;
        };
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'(' | b'[') {
            return false;
        }
        if b == b'/' && i >= 3 && bytes.get(i - 3..i) == Some(b"://") {
            return true;
        }
        if b == b'/' {
            return false;
        }
        i -= 1;
    }
    false
}

fn is_valid_email_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}
