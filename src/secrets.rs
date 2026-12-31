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

fn hits_sensitive(field: &str, s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if !scan_text(field, s).is_empty() {
        return true;
    }
    let start_trimmed = s.trim_start_matches(['-', '.']);
    if start_trimmed != s
        && !start_trimmed.is_empty()
        && !scan_text(field, start_trimmed).is_empty()
    {
        return true;
    }
    let both_trimmed = start_trimmed.trim_end_matches(['-', '.']);
    both_trimmed != start_trimmed
        && !both_trimmed.is_empty()
        && !scan_text(field, both_trimmed).is_empty()
}

/// Return `true` if `raw` contains any secret, personal detail, or home-path
/// marker (including after stripping leading or both leading/trailing `-`/`.`
/// or splitting on whitespace, quotes, brackets, and path/assignment punctuation).
#[must_use]
pub fn is_sensitive_diagnostic(field: &str, raw: &str) -> bool {
    if raw.contains("/home/") || raw.contains("/Users/") {
        return true;
    }
    if hits_sensitive(field, raw) {
        return true;
    }
    raw.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '=' | ':'
                    | ','
                    | '/'
                    | '\\'
                    | '`'
                    | '\''
                    | '"'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | ';'
            )
    })
    .any(|part| hits_sensitive(field, part))
}

/// Return `"[redacted]"` if `raw` satisfies [`is_sensitive_diagnostic`];
/// otherwise return a sanitized single-line preview capped to `max_chars`.
#[must_use]
pub fn redact_if_sensitive(field: &str, raw: &str, max_chars: usize) -> String {
    if is_sensitive_diagnostic(field, raw) {
        "[redacted]".to_owned()
    } else {
        sanitize_single_line_capped(raw, max_chars)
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
    scan_extra_prefixed_tokens(clean_field, text, hits);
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
        if let Some(sym) = &source.symbol {
            findings.extend(scan_text(&format!("sources[{idx}].symbol.name"), &sym.name));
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

struct TokenPrefixSpec {
    prefix: &'static str,
    rule: &'static str,
    min_len: usize,
    allow_underscore: bool,
    allow_hyphen: bool,
    hyphen_boundary_before: bool,
}

fn scan_prefixed_token_specs(
    field: &str,
    text: &str,
    specs: &[TokenPrefixSpec],
    hits: &mut Vec<(usize, Finding)>,
) {
    let bytes = text.as_bytes();
    for spec in specs {
        let mut search_from = 0usize;
        while let Some(rel) = text.get(search_from..).and_then(|s| s.find(spec.prefix)) {
            let start = search_from + rel;
            let body_start = start + spec.prefix.len();
            let before_ok = if spec.hyphen_boundary_before {
                is_hyphen_token_boundary_before(bytes, start)
            } else {
                is_ident_boundary_before(bytes, start)
            };
            if before_ok {
                let mut end = body_start;
                while let Some(&b) = bytes.get(end) {
                    if b.is_ascii_alphanumeric()
                        || (spec.allow_underscore && b == b'_')
                        || (spec.allow_hyphen && b == b'-')
                    {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end.saturating_sub(body_start) >= spec.min_len
                    && is_ident_boundary_after(bytes, end)
                {
                    if let Some(body) = text.get(body_start..end) {
                        if !is_prefixed_token_placeholder(body) {
                            push_finding(
                                hits,
                                start,
                                field,
                                spec.rule,
                                Severity::Secret,
                                format!("{}[redacted]", spec.prefix),
                            );
                        }
                    }
                }
            }
            search_from = body_start;
        }
    }
}

fn scan_github_tokens(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    const SPECS: &[TokenPrefixSpec] = &[
        TokenPrefixSpec {
            prefix: "github_pat_",
            rule: "github_token",
            min_len: 20,
            allow_underscore: true,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
        TokenPrefixSpec {
            prefix: "ghp_",
            rule: "github_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
        TokenPrefixSpec {
            prefix: "gho_",
            rule: "github_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
        TokenPrefixSpec {
            prefix: "ghu_",
            rule: "github_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
        TokenPrefixSpec {
            prefix: "ghs_",
            rule: "github_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
        TokenPrefixSpec {
            prefix: "ghr_",
            rule: "github_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
    ];
    scan_prefixed_token_specs(field, text, SPECS, hits);
}

fn scan_extra_prefixed_tokens(field: &str, text: &str, hits: &mut Vec<(usize, Finding)>) {
    const SPECS: &[TokenPrefixSpec] = &[
        TokenPrefixSpec {
            prefix: "glpat-",
            rule: "gitlab_token",
            min_len: 20,
            allow_underscore: true,
            allow_hyphen: true,
            hyphen_boundary_before: true,
        },
        TokenPrefixSpec {
            prefix: "npm_",
            rule: "npm_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
        TokenPrefixSpec {
            prefix: "hf_",
            rule: "huggingface_token",
            min_len: 20,
            allow_underscore: false,
            allow_hyphen: false,
            hyphen_boundary_before: false,
        },
    ];
    scan_prefixed_token_specs(field, text, SPECS, hits);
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
    let prefixes = ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"];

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
                        let slack_shape_ok = prefix != "xapp-"
                            || body.split_once('-').is_some_and(|(ver, rest)| {
                                !ver.is_empty()
                                    && ver.bytes().all(|b| b.is_ascii_digit())
                                    && rest.len() >= 8
                            });
                        if slack_shape_ok && !is_prefixed_token_placeholder(body) {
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

        let schemes: &[(&str, &str, &str)] = &[
            ("bearer", "bearer_token", "Authorization: Bearer [redacted]"),
            ("basic", "basic_auth", "Authorization: Basic [redacted]"),
            ("token", "auth_token", "Authorization: token [redacted]"),
        ];
        let matched = schemes
            .iter()
            .find(|&&(scheme, _, _)| lower.get(i..).is_some_and(|s| s.starts_with(scheme)));
        let Some(&(scheme, rule, preview)) = matched else {
            continue;
        };
        let scheme_end = i + scheme.len();
        let tok_start = skip_hspace(bytes, scheme_end);
        if tok_start == scheme_end {
            continue;
        }

        let tok_end = scan_token_value_end(bytes, tok_start);
        let scheme_quoted =
            tok_start > 0 && matches!(bytes.get(i.saturating_sub(1)), Some(b'"' | b'\''));
        if let Some(token) = text.get(tok_start..tok_end) {
            let prose =
                !scheme_quoted && scheme != "bearer" && looks_like_cli_prose(bytes, token, tok_end);
            if token.len() >= 8 && !prose && !is_placeholder(token) {
                push_finding(
                    hits,
                    start,
                    field,
                    rule,
                    Severity::Secret,
                    preview.to_owned(),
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum KvSep {
    Eq,
    Colon,
    CliSpace,
}

fn is_cli_long_flag_at(bytes: &[u8], idx: usize) -> bool {
    idx >= 2
        && bytes.get(idx - 2..idx) == Some(b"--")
        && (idx == 2
            || bytes
                .get(idx - 3)
                .is_none_or(|p| !(p.is_ascii_alphanumeric() || *p == b'_' || *p == b'-')))
}

fn resolve_kv_separator(
    bytes: &[u8],
    key_start: usize,
    key_end: usize,
    is_cli_long_flag: bool,
) -> Option<(KvSep, bool, usize)> {
    if let Some((sep, key_quoted, after_sep)) = parse_key_separator(bytes, key_start, key_end) {
        let kv_sep = if sep == b'=' { KvSep::Eq } else { KvSep::Colon };
        return Some((kv_sep, key_quoted, after_sep));
    }
    if is_cli_long_flag
        && bytes
            .get(key_end)
            .is_some_and(|next| matches!(*next, b' ' | b'\t'))
    {
        let next_tok = skip_hspace(bytes, key_end);
        if !matches!(
            bytes.get(next_tok),
            None | Some(b'\n' | b'\r' | b'-' | b'#')
        ) {
            return Some((KvSep::CliSpace, false, next_tok));
        }
    }
    None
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
        let is_cli_long_flag = is_cli_long_flag_at(bytes, i);
        if i > 0
            && !is_cli_long_flag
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
        let Some((sep, key_quoted, after_sep)) =
            resolve_kv_separator(bytes, key_start, key_end, is_cli_long_flag)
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
        if sep == KvSep::Colon && !key_quoted {
            if let Some(rhs_start) = find_typed_assignment_rhs(bytes, orig_val_start) {
                let eval_start = unwrap_literal_wrapper_rhs(bytes, rhs_start).unwrap_or(rhs_start);
                if let Some(next_i) =
                    evaluate_kv_candidate(&ctx, KvSep::Eq, eval_start, &mut memo, hits)
                {
                    i = next_i;
                }
                continue;
            }
        }
        let wrapped = if sep == KvSep::Eq {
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnquotedScanEnd {
    Normal,
    BudgetParen,
    BudgetQuote,
}

#[derive(Default)]
struct UnquotedSpanMemo {
    span_start: usize,
    span_end: usize,
    trimmed_end: usize,
    last_digit: Option<usize>,
    last_dcolon: Option<usize>,
    last_delim: Option<usize>,
    last_internal_close_brace: Option<usize>,
    truncated_by_budget: bool,
    last_placeholder_start: Option<usize>,
    mask_tail_start: usize,
    same_tail_start: usize,
}

impl UnquotedSpanMemo {
    fn can_reuse(&self, start: usize, bytes: &[u8]) -> bool {
        if start < self.span_start || start >= self.span_end {
            return false;
        }
        // `#` only terminates an unquoted span when it appears at `start`.
        if bytes.get(start) == Some(&b'#') {
            return false;
        }
        // When the outer scan stopped at `(` or `)` past `CALL_SCAN_MAX_BYTES`,
        // only reuse for starts that are also more than `CALL_SCAN_MAX_BYTES` away.
        if self.truncated_by_budget && self.span_end.saturating_sub(start) <= CALL_SCAN_MAX_BYTES {
            return false;
        }
        // Any `}` before the span's own terminator (including inside unclosed parens
        // for mode 0) can end a fresh scan earlier than the outer span.
        if self.last_internal_close_brace.is_some_and(|p| p >= start) {
            return false;
        }
        // Any delimiter or paren at or after `start` can terminate or reshape the
        // rescan from `start` differently from the outer span.
        self.last_delim.is_none_or(|p| p < start)
    }

    fn record(&mut self, start: usize, end: usize, text: &str, mode: u8, truncated: bool) {
        let bytes = text.as_bytes();
        self.span_start = start;
        self.span_end = end;
        self.truncated_by_budget = truncated;
        let mut trimmed_end = end;
        while trimmed_end > start
            && bytes
                .get(trimmed_end - 1)
                .is_some_and(|b| matches!(*b, b'"' | b'\'' | b'`'))
        {
            trimmed_end -= 1;
        }
        self.trimmed_end = trimmed_end;
        let span = bytes.get(start..end).unwrap_or(&[]);
        let internal_end = match mode {
            1 if span.ends_with(b"}") => span.len().saturating_sub(1),
            2 if span.ends_with(b"}}") => span.len().saturating_sub(2),
            _ => span.len(),
        };
        self.last_internal_close_brace = span
            .get(..internal_end)
            .and_then(|s| s.iter().rposition(|&b| b == b'}'))
            .map(|p| start + p);
        self.last_digit = span.iter().rposition(u8::is_ascii_digit).map(|p| start + p);
        self.last_dcolon = span.windows(2).rposition(|w| w == b"::").map(|p| start + p);
        self.last_delim = span
            .iter()
            .rposition(|&b| is_unquoted_reuse_breaker(b))
            .map(|p| start + p);

        let trimmed_slice = text.get(start..trimmed_end).unwrap_or("");
        self.last_placeholder_start =
            last_placeholder_needle_start(trimmed_slice).map(|rel| start + rel);
        let mut mask_tail = trimmed_end;
        let mut same_tail = trimmed_end;
        let last_char = trimmed_slice.chars().next_back();
        let mut still_mask = true;
        let mut still_same = true;
        for (rel, ch) in trimmed_slice.char_indices().rev() {
            if still_mask && is_mask_char(ch) {
                mask_tail = start + rel;
            } else {
                still_mask = false;
            }
            if still_same && Some(ch) == last_char {
                same_tail = start + rel;
            } else {
                still_same = false;
            }
            if !still_mask && !still_same {
                break;
            }
        }
        self.mask_tail_start = mask_tail;
        self.same_tail_start = same_tail;
    }

    fn has_dcolon(&self, start: usize) -> bool {
        self.last_dcolon.is_some_and(|p| p >= start)
    }

    fn has_digit(&self, start: usize) -> bool {
        self.last_digit.is_some_and(|p| p >= start)
    }

    fn is_placeholder(&self, raw: &str, lit_start: usize, bytes: &[u8]) -> bool {
        let mut trimmed_start = lit_start;
        while trimmed_start < self.trimmed_end
            && bytes
                .get(trimmed_start)
                .is_some_and(|b| matches!(*b, b'"' | b'\'' | b'`'))
        {
            trimmed_start += 1;
        }
        if trimmed_start >= self.trimmed_end {
            return true;
        }
        let Some(trimmed) = raw.get(
            trimmed_start.saturating_sub(lit_start)..self.trimmed_end.saturating_sub(lit_start),
        ) else {
            return is_placeholder(raw);
        };
        if is_bracketed_or_env_placeholder(trimmed) {
            return true;
        }
        if self.mask_tail_start <= trimmed_start
            || self.same_tail_start <= trimmed_start
            || self
                .last_placeholder_start
                .is_some_and(|p| p >= trimmed_start)
        {
            return true;
        }
        is_exact_placeholder_word(trimmed)
    }
}

#[derive(Default)]
struct KvScanMemo {
    unclosed_raw_span: [(usize, usize); 5],
    unclosed_single_span: [(usize, usize); 3],
    unclosed_triple_span: [(usize, usize); 2],
    unquoted_memos: [UnquotedSpanMemo; 3],
}

fn in_span(span: (usize, usize), pos: usize) -> bool {
    pos >= span.0 && pos < span.1
}

fn is_unquoted_reuse_breaker(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b',' | b';' | b')' | b']' | b'(')
}

fn brace_mode_at(bytes: &[u8], start: usize) -> u8 {
    match bytes.get(start..start + 2) {
        Some(b"${") => 1,
        Some(b"{{") => 2,
        _ => 0,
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
    sep: KvSep,
    val_start: usize,
    memo: &mut KvScanMemo,
    hits: &mut Vec<(usize, Finding)>,
) -> Option<usize> {
    let (lit_start, raw_hashes, raw_prefix) = parse_literal_prefix(ctx.text.as_bytes(), val_start);
    let (value, is_quoted, next_cursor) =
        extract_assignment_value(ctx.text, lit_start, raw_hashes, raw_prefix, memo)?;
    let mode_idx = usize::from(brace_mode_at(ctx.text.as_bytes(), lit_start));
    let used_unquoted_mode = (!is_quoted
        && memo
            .unquoted_memos
            .get(mode_idx)
            .is_some_and(|slot| lit_start >= slot.span_start && next_cursor == slot.span_end))
    .then_some(mode_idx);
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
        used_unquoted_mode,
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
    sep: KvSep,
    key_quoted: bool,
    is_quoted: bool,
    text: &'a str,
    val_start: usize,
    lit_start: usize,
    value: &'a str,
    next_cursor: usize,
    used_unquoted_mode: Option<usize>,
}

fn is_ignored_secret_value(candidate: &KvCandidate<'_>, memo: &KvScanMemo) -> bool {
    if candidate.value.len() < 8 {
        return true;
    }
    let unquoted_slot = candidate
        .used_unquoted_mode
        .and_then(|idx| memo.unquoted_memos.get(idx));
    let is_colon_unquoted =
        candidate.sep == KvSep::Colon && !candidate.key_quoted && !candidate.is_quoted;
    let in_rejected_bracket_type =
        is_colon_unquoted && has_bracket_type_prefix(candidate.text, candidate.val_start);
    if candidate.key_kind == SecretKeyKind::GenericToken
        && !candidate.is_quoted
        && !in_rejected_bracket_type
    {
        let has_digit = match unquoted_slot {
            Some(slot) => slot.has_digit(candidate.lit_start),
            None => candidate.value.bytes().any(|b| b.is_ascii_digit()),
        };
        if !has_digit {
            return true;
        }
    }
    if !candidate.is_quoted {
        let has_code_expr = match unquoted_slot {
            Some(slot) => {
                slot.has_dcolon(candidate.lit_start)
                    || starts_like_code_expression(candidate.value)
                    || is_call_like_expression(candidate.value)
            }
            None => looks_like_code_expression(candidate.value),
        };
        if has_code_expr {
            return true;
        }
    }
    let placeholder = match unquoted_slot {
        Some(slot) => slot.is_placeholder(
            candidate.value,
            candidate.lit_start,
            candidate.text.as_bytes(),
        ),
        None => is_placeholder(candidate.value),
    };
    if placeholder {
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
    if candidate.sep == KvSep::CliSpace && !candidate.is_quoted {
        return looks_like_cli_prose(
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

    let mode = brace_mode_at(bytes, start);
    let mode_idx = usize::from(mode);
    if let Some(slot) = memo.unquoted_memos.get(mode_idx) {
        if slot.can_reuse(start, bytes) {
            let end = slot.span_end;
            if end == start {
                return None;
            }
            return Some((text.get(start..end)?, false, end));
        }
    }
    let (end, scan_end) = scan_unquoted_assignment_end(bytes, start);
    if end == start {
        return None;
    }
    if scan_end != UnquotedScanEnd::BudgetQuote {
        if let Some(slot) = memo.unquoted_memos.get_mut(mode_idx) {
            slot.record(
                start,
                end,
                text,
                mode,
                scan_end == UnquotedScanEnd::BudgetParen,
            );
        }
    }
    let value = text.get(start..end)?;
    Some((value, false, end))
}

const CALL_SCAN_MAX_BYTES: usize = 160;

fn scan_unquoted_assignment_end(bytes: &[u8], start: usize) -> (usize, UnquotedScanEnd) {
    let mut end = start;
    let mut paren_depth = 0usize;
    let mut in_inner_quote: Option<u8> = None;
    let mut scan_end = UnquotedScanEnd::Normal;
    let brace_mode = brace_mode_at(bytes, start);
    while let Some(&b) = bytes.get(end) {
        if let Some(q) = in_inner_quote {
            if b == b'\n' || b == b'\r' {
                break;
            }
            if end.saturating_sub(start) > CALL_SCAN_MAX_BYTES {
                scan_end = UnquotedScanEnd::BudgetQuote;
                break;
            }
            if b == b'\\' {
                end = (end + 2).min(bytes.len());
                continue;
            }
            if b == q {
                in_inner_quote = None;
            }
            end += 1;
            continue;
        }
        let within_call_budget = end.saturating_sub(start) <= CALL_SCAN_MAX_BYTES;
        if paren_depth > 0 && matches!(b, b'"' | b'\'') && within_call_budget {
            in_inner_quote = Some(b);
            end += 1;
            continue;
        }
        if !within_call_budget && matches!(b, b'(' | b')') {
            scan_end = UnquotedScanEnd::BudgetParen;
            break;
        }
        if within_call_budget && b == b'(' {
            paren_depth += 1;
            end += 1;
            continue;
        }
        if within_call_budget && b == b')' && paren_depth > 0 {
            paren_depth -= 1;
            end += 1;
            if paren_depth == 0 {
                end = consume_call_subscripts(bytes, start, end);
            }
            continue;
        }
        if paren_depth > 0 && within_call_budget && !matches!(b, b'\n' | b'\r') {
            end += 1;
            continue;
        }
        if b == b'}' && brace_mode == 1 {
            end += 1;
            break;
        }
        if b == b'}' && brace_mode == 2 && bytes.get(end + 1) == Some(&b'}') {
            end += 2;
            break;
        }
        if b.is_ascii_whitespace()
            || matches!(b, b',' | b';' | b')' | b']' | b'}')
            || (b == b'#' && end == start)
        {
            break;
        }
        end += 1;
    }
    (end, scan_end)
}

fn consume_call_subscripts(bytes: &[u8], start: usize, mut pos: usize) -> usize {
    while bytes.get(pos) == Some(&b'[') && pos.saturating_sub(start) <= CALL_SCAN_MAX_BYTES {
        let mut depth = 1usize;
        let mut quote: Option<u8> = None;
        let mut cur = pos + 1;
        let mut closed = None;
        while let Some(&b) = bytes.get(cur) {
            if b == b'\n' || b == b'\r' || cur.saturating_sub(start) > CALL_SCAN_MAX_BYTES {
                break;
            }
            if let Some(q) = quote {
                if b == b'\\' {
                    cur = (cur + 2).min(bytes.len());
                    continue;
                }
                if b == q {
                    quote = None;
                }
                cur += 1;
                continue;
            }
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        closed = Some(cur + 1);
                        break;
                    }
                }
                _ => {}
            }
            cur += 1;
        }
        let Some(next) = closed else {
            break;
        };
        pos = next;
    }
    pos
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

fn is_call_like_expression(value: &str) -> bool {
    if value.len() > CALL_SCAN_MAX_BYTES {
        return false;
    }
    let mut stack = vec![value];
    let mut seen = 0usize;
    while let Some(expr) = stack.pop() {
        seen += 1;
        if seen > 8 || expr.len() > CALL_SCAN_MAX_BYTES {
            return false;
        }
        let Some(args) = split_call_args_if_valid(expr) else {
            return false;
        };
        for arg in args {
            let trimmed = arg.trim();
            if trimmed.is_empty()
                || is_quoted_arg(trimmed)
                || is_ident_or_path_arg(trimmed)
                || is_object_literal_arg(trimmed)
            {
                continue;
            }
            if let Some(rhs) = keyword_arg_value(trimmed) {
                if is_quoted_arg(rhs)
                    || is_ident_or_path_arg(rhs)
                    || is_ascii_digits_arg(rhs)
                    || is_object_literal_arg(rhs)
                {
                    continue;
                }
                if rhs.contains('(') {
                    stack.push(rhs);
                    continue;
                }
                return false;
            }
            if is_simple_expr_arg(trimmed) {
                continue;
            }
            if trimmed.contains('(') {
                stack.push(trimmed);
                continue;
            }
            return false;
        }
    }
    true
}

fn split_call_args_if_valid(expr: &str) -> Option<Vec<&str>> {
    let bytes = expr.as_bytes();
    let mut open_idx = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            open_idx = (idx > 0).then_some(idx);
            break;
        }
        if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'!')) {
            return None;
        }
    }
    let open = open_idx?;
    let callee = bytes.get(..open)?;
    if !callee
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
    {
        return None;
    }
    let after_open = expr.get(open + 1..)?;
    if let Some(arg_head) = after_open.as_bytes().strip_prefix(b"process.env") {
        let _ = arg_head;
        return Some(Vec::new());
    }
    if after_open.starts_with("os.environ")
        || after_open.starts_with("env.")
        || after_open.starts_with("config.")
    {
        return Some(Vec::new());
    }
    let (close_rel, args) = parse_balanced_call_args(after_open)?;
    let tail = after_open.get(close_rel + 1..)?;
    is_valid_call_tail(tail).then_some(args)
}

fn is_valid_call_tail(mut tail: &str) -> bool {
    while let Some(after_open) = tail.strip_prefix('[') {
        let Some((inner, rest)) = after_open.split_once(']') else {
            return false;
        };
        let key = inner.trim();
        if !(is_quoted_arg(key) || is_ident_or_path_arg(key) || is_ascii_digits_arg(key)) {
            return false;
        }
        tail = rest;
    }
    tail.is_empty() || tail.starts_with('.') || tail == "?" || tail == "!"
}

fn parse_balanced_call_args(after_open: &str) -> Option<(usize, Vec<&str>)> {
    let bytes = after_open.as_bytes();
    let (mut depth, mut brace_depth, mut bracket_depth, mut arg_start) =
        (1usize, 0usize, 0usize, 0usize);
    let mut quote: Option<u8> = None;
    let mut args = Vec::new();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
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
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.checked_sub(1)?,
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.checked_sub(1)?,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    if brace_depth != 0 || bracket_depth != 0 {
                        return None;
                    }
                    args.push(after_open.get(arg_start..idx)?);
                    return Some((idx, args));
                }
            }
            b',' if depth == 1 && brace_depth == 0 && bracket_depth == 0 => {
                args.push(after_open.get(arg_start..idx)?);
                arg_start = idx + 1;
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn is_ascii_digits_arg(arg: &str) -> bool {
    !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_digit())
}

fn keyword_arg_value(arg: &str) -> Option<&str> {
    let (key, rest) = arg.split_once('=')?;
    if rest.starts_with(['=', '>']) {
        return None;
    }
    let key = key.trim();
    let bytes = key.as_bytes();
    let valid_key = bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    valid_key.then(|| rest.trim())
}

fn is_object_literal_arg(arg: &str) -> bool {
    let Some(inner) = arg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some(entries) = split_top_level_commas(trimmed) else {
        return false;
    };
    entries.into_iter().all(|entry| {
        let e = entry.trim();
        if e.is_empty() || is_ident_or_path_arg(e) {
            return true;
        }
        let Some((k, v)) = split_first_top_level_colon(e) else {
            return false;
        };
        let (k, v) = (k.trim(), v.trim());
        (is_quoted_arg(k) || is_ident_or_path_arg(k))
            && (is_quoted_arg(v) || is_ident_or_path_arg(v) || is_ascii_digits_arg(v))
    })
}

fn split_top_level_commas(text: &str) -> Option<Vec<&str>> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut start = 0usize;
    let mut parts = Vec::new();
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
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
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'{' | b'}' | b'[' | b']' | b'(' | b')' => return None,
            b',' => {
                parts.push(text.get(start..idx)?);
                start = idx + 1;
            }
            _ => {}
        }
        idx += 1;
    }
    if quote.is_some() {
        return None;
    }
    parts.push(text.get(start..)?);
    Some(parts)
}

fn split_first_top_level_colon(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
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
        match b {
            b'"' | b'\'' => quote = Some(b),
            b':' => return Some((text.get(..idx)?, text.get(idx + 1..)?)),
            _ => {}
        }
        idx += 1;
    }
    None
}

fn is_simple_expr_arg(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    let mut quote: Option<u8> = None;
    let mut start = 0usize;
    let mut op_count = 0usize;
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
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
        let is_spaced_op = matches!(b, b'+' | b'-' | b'*' | b'/')
            && idx > 0
            && bytes.get(idx - 1).is_some_and(u8::is_ascii_whitespace)
            && bytes.get(idx + 1).is_some_and(u8::is_ascii_whitespace);
        if is_spaced_op {
            let Some(operand) = arg.get(start..idx).map(str::trim) else {
                return false;
            };
            if !(is_quoted_arg(operand)
                || is_ident_or_path_arg(operand)
                || is_ascii_digits_arg(operand))
            {
                return false;
            }
            op_count += 1;
            start = idx + 1;
        }
        idx += 1;
    }
    if op_count == 0 || quote.is_some() {
        return false;
    }
    let Some(last) = arg.get(start..).map(str::trim) else {
        return false;
    };
    is_quoted_arg(last) || is_ident_or_path_arg(last) || is_ascii_digits_arg(last)
}

fn is_quoted_arg(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    bytes.len() >= 2
        && ((bytes.starts_with(b"\"") && bytes.ends_with(b"\""))
            || (bytes.starts_with(b"'") && bytes.ends_with(b"'")))
}

fn is_ident_or_path_arg(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    bytes
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':'))
}

fn looks_like_code_expression(value: &str) -> bool {
    value.contains("::") || starts_like_code_expression(value) || is_call_like_expression(value)
}

fn looks_like_cli_prose(bytes: &[u8], value: &str, value_end: usize) -> bool {
    let ends_with_dot = value.ends_with('.');
    let word = value.strip_suffix('.').unwrap_or(value);
    if word.is_empty() || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let after_ws = skip_hspace(bytes, value_end);
    let next_is_alpha = bytes.get(after_ws).is_some_and(u8::is_ascii_alphabetic);
    let next_is_clause_punct = matches!(bytes.get(value_end), Some(b';' | b','));
    let trailing_sentence_dot =
        ends_with_dot && bytes.get(value_end).is_none_or(u8::is_ascii_whitespace);
    next_is_alpha || next_is_clause_punct || trailing_sentence_dot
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

const PLACEHOLDER_NEEDLES: &[&[u8]] = &[
    b"***",
    b"xxx",
    b"changeme",
    b"change_me",
    b"change-me",
    b"placeholder",
    b"your_",
    b"your-",
    b"redacted",
    b"replace_me",
    b"replace-me",
    b"replaceme",
    b"dummy",
];

fn is_mask_char(ch: char) -> bool {
    matches!(ch, '*' | 'x' | 'X' | '.' | '_' | '-' | '#' | '\u{2022}')
}

fn is_example_delim(b: u8) -> bool {
    matches!(b, b'_' | b'-' | b'.' | b' ')
}

fn matches_ascii_icase_at(bytes: &[u8], start: usize, needle: &[u8]) -> bool {
    bytes
        .get(start..start.saturating_add(needle.len()))
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle))
}

fn last_placeholder_needle_start(trimmed: &str) -> Option<usize> {
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    for start in (0..len).rev() {
        if PLACEHOLDER_NEEDLES
            .iter()
            .any(|needle| matches_ascii_icase_at(bytes, start, needle))
        {
            return Some(start);
        }
        if matches_ascii_icase_at(bytes, start, b"example") {
            let before_ok =
                start == 0 || bytes.get(start - 1).is_some_and(|&b| is_example_delim(b));
            let after_pos = start + b"example".len();
            let after_ok =
                after_pos == len || bytes.get(after_pos).is_some_and(|&b| is_example_delim(b));
            if before_ok && after_ok {
                return Some(start);
            }
        }
    }
    None
}

fn is_env_var_ref(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    if bytes.starts_with(b"${") && bytes.ends_with(b"}") && (4..=131).contains(&bytes.len()) {
        return bytes.get(2..bytes.len() - 1).is_some_and(|inner| {
            !inner.is_empty()
                && inner.iter().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'/' | b'-')
                })
        });
    }
    if bytes.starts_with(b"$(")
        && bytes.ends_with(b")")
        && (4..=CALL_SCAN_MAX_BYTES).contains(&bytes.len())
    {
        if let Some(inner) = trimmed.get(2..trimmed.len() - 1).map(str::trim) {
            return inner
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                && inner.bytes().any(|b| b.is_ascii_whitespace());
        }
    }
    if let Some(rest) = trimmed.strip_prefix("$env:") {
        let rb = rest.as_bytes();
        return rb
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && rb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    }
    if let Some(rest) = bytes.strip_prefix(b"$") {
        let is_upper = rest
            .first()
            .is_some_and(|b| b.is_ascii_uppercase() || *b == b'_')
            && rest
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
        let is_lower = rest.first().is_some_and(u8::is_ascii_lowercase)
            && rest.iter().all(|b| b.is_ascii_lowercase() || *b == b'_');
        return is_upper || is_lower;
    }
    false
}

fn is_bracketed_or_env_placeholder(trimmed: &str) -> bool {
    is_env_var_ref(trimmed)
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with("{{") && trimmed.ends_with("}}"))
        || (trimmed.len() >= 3 && trimmed.starts_with('%') && trimmed.ends_with('%'))
}

fn is_exact_placeholder_word(trimmed: &str) -> bool {
    if trimmed.len() > 9 {
        return false;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "none" | "null" | "undefined" | "empty" | "unset" | "todo" | "tbd" | "secret" | "password"
    )
}

fn is_placeholder(raw: &str) -> bool {
    let trimmed = raw.trim().trim_matches(|ch| matches!(ch, '"' | '\'' | '`'));
    if trimmed.is_empty() {
        return true;
    }

    if is_bracketed_or_env_placeholder(trimmed) {
        return true;
    }

    if trimmed.chars().all(is_mask_char) {
        return true;
    }

    if let Some(first) = trimmed.chars().next() {
        if trimmed.chars().all(|ch| ch == first) {
            return true;
        }
    }

    if last_placeholder_needle_start(trimmed).is_some() {
        return true;
    }

    is_exact_placeholder_word(trimmed)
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

#[cfg(test)]
mod tests {
    use super::{is_sensitive_diagnostic, redact_if_sensitive};

    #[test]
    fn is_sensitive_diagnostic_catches_quoted_and_dotted_email() {
        let msg =
            "unknown variant `.synth@example.org`, expected `active`, `wrong`, or `withdrawn`";
        assert!(is_sensitive_diagnostic("frontmatter", msg));
        assert_eq!(redact_if_sensitive("frontmatter", msg, 240), "[redacted]");
        assert!(is_sensitive_diagnostic("arg", "(.synth@example.org.)"));
        assert!(is_sensitive_diagnostic(
            "path",
            "-./.synth@example.org/path"
        ));
        let trailing_hyphen_glpat = format!(
            "--{}{}-",
            ["gl", "pat", "-"].concat(),
            ["a1b2c3d4e5", "f6g7h8i9j"].concat()
        );
        assert!(is_sensitive_diagnostic("arg", &trailing_hyphen_glpat));
        assert!(!is_sensitive_diagnostic("arg", "--status"));
    }
}
