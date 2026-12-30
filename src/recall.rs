#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use crate::note::{Label, Note, Status};

/// Minimum BM25+ (+ optional char 4-gram boost) score required to emit a blind-prompt hit.
pub const MIN_SCORE: f64 = 4.0;

/// Minimum number of distinct query terms that must match a note for blind-prompt recall.
pub const MIN_DISTINCT_TERMS: usize = 2;

/// Maximum number of notes surfaced by Tier-2B blind-prompt fallback on a single prompt.
pub const MAX_FALLBACK_MATCHES: usize = 2;

/// Maximum number of unique normalized query tokens evaluated per prompt.
pub const MAX_QUERY_TOKENS: usize = 64;

/// Maximum number of normalized document tokens retained per candidate note.
pub const MAX_DOC_TOKENS: usize = 512;

/// Maximum number of eligible candidate notes scored per fallback lookup.
pub const MAX_CANDIDATE_NOTES: usize = 256;

/// Maximum UTF-8 byte prefix scanned from a user prompt.
pub const MAX_QUERY_BYTES: usize = 8_192;

const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;
const BM25_DELTA: f64 = 0.5;
const MIN_TOKEN_CHARS: usize = 3;
const MIN_STEM_CHARS: usize = 4;
const MAX_RAW_TOKEN_CHARS: usize = 64;
const MIN_CHAR4_CHARS: usize = 4;
const MAX_CHAR4_CHARS: usize = 40;
const MIN_CHAR4_INTERSECTION: usize = 2;
const MIN_CHAR4_JACCARD: f64 = 0.5;
const CHAR4_BOOST_WEIGHT: f64 = 0.6;

const STOPWORDS: &[&str] = &[
    "a",
    "all",
    "an",
    "and",
    "any",
    "are",
    "as",
    "at",
    "be",
    "by",
    "can",
    "else",
    "fix",
    "for",
    "from",
    "if",
    "implement",
    "in",
    "into",
    "is",
    "it",
    "make",
    "no",
    "not",
    "of",
    "on",
    "or",
    "should",
    "that",
    "the",
    "then",
    "this",
    "to",
    "update",
    "use",
    "when",
    "will",
    "with",
    "add",
];

const TRIVIAL_GREETINGS: &[&str] = &[
    "hi",
    "hello",
    "hey",
    "thanks",
    "thank you",
    "ok",
    "okay",
    "yes",
    "no",
    "yep",
    "nope",
    "sure",
    "cool",
    "great",
    "done",
    "continue",
    "go ahead",
    "looks good",
    "lgtm",
];

/// Scored candidate returned by [`recall_blind_notes`] and [`recall_blind_note_refs`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecallHit<'a> {
    pub note: &'a Note,
    pub score: f64,
    pub matched_distinct_terms: usize,
}

/// Offline Tier-2B lexical fallback for blind user prompts that omit file paths.
///
/// Ranks non-withdrawn, non-handoff candidate notes with BM25+ across the
/// active/wrong corpus plus a bounded character 4-gram overlap boost for
/// morphological variants. Applies a strict abstain gate
/// (`matched_distinct_terms >= MIN_DISTINCT_TERMS` and `score >= MIN_SCORE`)
/// and returns at most `limit.min(MAX_FALLBACK_MATCHES)` hits ordered by
/// descending score, breaking ties by ascending note ID.
///
/// Includes [`Status::Wrong`] notes so callers passing hits through
/// `truth_check::check_note` emit fail-closed `marked_wrong` warning pointers
/// instead of letting agents repeat known wrong approaches. Always excludes
/// [`Status::Withdrawn`] tombstones and [`Label::Handoff`] notes (branch-scoped
/// handoffs are handled solely by Tier-1 exact matching).
#[must_use]
pub fn recall_blind_notes<'a>(notes: &'a [Note], query: &str, limit: usize) -> Vec<RecallHit<'a>> {
    let refs: Vec<&'a Note> = notes.iter().collect();
    recall_blind_note_refs(&refs, query, limit)
}

/// Borrowed-slice variant of [`recall_blind_notes`] so callers can filter
/// candidates without cloning [`Note`] values.
#[must_use]
pub fn recall_blind_note_refs<'a>(
    notes: &[&'a Note],
    query: &str,
    limit: usize,
) -> Vec<RecallHit<'a>> {
    let cap = limit.min(MAX_FALLBACK_MATCHES);
    if cap == 0 {
        return Vec::new();
    }

    let bounded_query = truncate_utf8(query, MAX_QUERY_BYTES);
    if is_trivial_greeting(bounded_query) {
        return Vec::new();
    }

    let query_terms = unique_query_terms(bounded_query);
    if query_terms.len() < MIN_DISTINCT_TERMS {
        return Vec::new();
    }

    let q_index = QueryIndex::build(&query_terms);
    let mut exact_df = vec![0usize; query_terms.len()];
    let mut fallback_terms: HashSet<String> = HashSet::new();
    let mut doc_stats: Vec<CompactDocStats<'a>> = Vec::new();
    let mut tf_scratch: HashMap<String, usize> = HashMap::new();
    let mut total_doc_len = 0usize;
    let mut active_docs: Vec<&'a Note> = Vec::new();

    for &note in notes
        .iter()
        .filter(|note| is_recall_eligible(note))
        .take(MAX_CANDIDATE_NOTES)
    {
        let stats = collect_doc_stats(
            note,
            &q_index,
            &mut tf_scratch,
            &mut exact_df,
            &mut fallback_terms,
        );
        if stats.doc_len == 0 {
            continue;
        }
        total_doc_len += stats.doc_len;
        active_docs.push(note);
        doc_stats.push(stats);
    }

    let corpus_size = doc_stats.len();
    if corpus_size == 0 || total_doc_len == 0 {
        return Vec::new();
    }

    let fallback_df = if fallback_terms.is_empty() {
        HashMap::new()
    } else {
        count_fallback_df(&active_docs, &fallback_terms)
    };

    let avgdl = usize_to_f64(total_doc_len) / usize_to_f64(corpus_size);
    let mut hits: Vec<RecallHit<'a>> = Vec::new();
    for stats in &doc_stats {
        let (score, matched_distinct_terms) =
            score_doc_stats(stats, &exact_df, &fallback_df, corpus_size, avgdl);
        if matched_distinct_terms >= MIN_DISTINCT_TERMS && score >= MIN_SCORE {
            hits.push(RecallHit {
                note: stats.note,
                score,
                matched_distinct_terms,
            });
        }
    }

    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.note.header.id.as_str().cmp(b.note.header.id.as_str()))
    });
    hits.truncate(cap);
    hits
}

/// Tokenize text for Tier-2B blind-prompt recall.
///
/// Splits on non-alphanumeric boundaries as well as `camelCase` / `PascalCase`
/// transitions, lowercases, filters stopwords and tokens shorter than 3 chars,
/// and applies deterministic light suffix stemming when the resulting stem has
/// at least 4 chars.
#[must_use]
pub fn tokenize_recall_text(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut count = 0usize;
    for_each_recall_token(input, usize::MAX, &mut count, |tok| out.push(tok));
    out
}

fn is_recall_eligible(note: &Note) -> bool {
    note.header.status != Status::Withdrawn && note.header.label != Label::Handoff
}

struct QueryIndex<'a> {
    term_to_idx: HashMap<&'a str, usize>,
    ngram_counts: Vec<usize>,
    gram_to_q_indices: HashMap<[char; 4], Vec<usize>>,
}

impl<'a> QueryIndex<'a> {
    fn build(query_terms: &'a [String]) -> Self {
        let mut term_to_idx = HashMap::with_capacity(query_terms.len());
        let mut ngram_counts = Vec::with_capacity(query_terms.len());
        let mut gram_to_q_indices: HashMap<[char; 4], Vec<usize>> = HashMap::new();

        for (idx, term) in query_terms.iter().enumerate() {
            term_to_idx.insert(term.as_str(), idx);
            let Some(grams) = extract_char4_ngrams(term) else {
                ngram_counts.push(0);
                continue;
            };
            ngram_counts.push(grams.len());
            for gram in grams {
                gram_to_q_indices.entry(gram).or_default().push(idx);
            }
        }

        Self {
            term_to_idx,
            ngram_counts,
            gram_to_q_indices,
        }
    }
}

struct CompactDocStats<'a> {
    note: &'a Note,
    doc_len: usize,
    exact_tf: Vec<(usize, usize)>,
    best_char4: Vec<(usize, String, f64)>,
}

fn collect_doc_stats<'a>(
    note: &'a Note,
    q_index: &QueryIndex<'_>,
    tf_scratch: &mut HashMap<String, usize>,
    exact_df: &mut [usize],
    fallback_terms: &mut HashSet<String>,
) -> CompactDocStats<'a> {
    tf_scratch.clear();
    let doc_len = count_note_recall_tokens(note, tf_scratch);
    if doc_len == 0 {
        return CompactDocStats {
            note,
            doc_len: 0,
            exact_tf: Vec::new(),
            best_char4: Vec::new(),
        };
    }

    let q_len = q_index.ngram_counts.len();
    let mut exact_matched = vec![false; q_len];
    let mut exact_counts = Vec::new();

    for (term, &tf) in tf_scratch.iter() {
        if let Some(&q_idx) = q_index.term_to_idx.get(term.as_str()) {
            exact_matched[q_idx] = true;
            exact_counts.push((q_idx, tf));
            exact_df[q_idx] += 1;
        }
    }

    let mut best_by_q: HashMap<usize, (&str, f64)> = HashMap::new();
    let mut overlaps: HashMap<usize, usize> = HashMap::new();
    if !q_index.gram_to_q_indices.is_empty() {
        for term in tf_scratch.keys() {
            if q_index.term_to_idx.contains_key(term.as_str()) {
                continue;
            }
            let Some(d_grams) = extract_char4_ngrams(term) else {
                continue;
            };
            overlaps.clear();
            for gram in &d_grams {
                if let Some(q_indices) = q_index.gram_to_q_indices.get(gram) {
                    for &q_idx in q_indices {
                        if !exact_matched[q_idx] {
                            *overlaps.entry(q_idx).or_insert(0) += 1;
                        }
                    }
                }
            }
            for (&q_idx, &intersection) in &overlaps {
                if intersection < MIN_CHAR4_INTERSECTION {
                    continue;
                }
                let union = q_index.ngram_counts[q_idx]
                    .saturating_add(d_grams.len())
                    .saturating_sub(intersection);
                if union == 0 {
                    continue;
                }
                let jaccard = usize_to_f64(intersection) / usize_to_f64(union);
                if jaccard < MIN_CHAR4_JACCARD {
                    continue;
                }
                let replace = match best_by_q.get(&q_idx) {
                    None => true,
                    Some(&(prev_term, prev_jaccard)) => match jaccard.total_cmp(&prev_jaccard) {
                        std::cmp::Ordering::Greater => true,
                        std::cmp::Ordering::Equal => term.as_str() < prev_term,
                        std::cmp::Ordering::Less => false,
                    },
                };
                if replace {
                    best_by_q.insert(q_idx, (term.as_str(), jaccard));
                }
            }
        }
    }

    let mut best_char4 = Vec::with_capacity(best_by_q.len());
    for (q_idx, (term, jaccard)) in best_by_q {
        fallback_terms.insert(term.to_owned());
        best_char4.push((q_idx, term.to_owned(), jaccard));
    }
    // Sort both lists by query index so floating-point score summation never
    // depends on randomized HashMap iteration order.
    exact_counts.sort_unstable_by_key(|&(q_idx, _)| q_idx);
    best_char4.sort_unstable_by_key(|&(q_idx, _, _)| q_idx);

    CompactDocStats {
        note,
        doc_len,
        exact_tf: exact_counts,
        best_char4,
    }
}

fn count_fallback_df(docs: &[&Note], target_terms: &HashSet<String>) -> HashMap<String, usize> {
    let mut df: HashMap<String, usize> = HashMap::with_capacity(target_terms.len());
    let mut seen: HashSet<String> = HashSet::new();

    for &note in docs {
        seen.clear();
        for_each_note_recall_token(note, |tok| {
            if target_terms.contains(&tok) {
                seen.insert(tok);
            }
        });
        for term in seen.drain() {
            *df.entry(term).or_insert(0) += 1;
        }
    }

    df
}

fn score_doc_stats(
    stats: &CompactDocStats<'_>,
    exact_df: &[usize],
    fallback_df: &HashMap<String, usize>,
    corpus_size: usize,
    avgdl: f64,
) -> (f64, usize) {
    let norm_dl = 1.0 - BM25_B + BM25_B * (usize_to_f64(stats.doc_len) / avgdl);
    let mut score = 0.0_f64;
    let mut matched_distinct_terms = 0usize;

    for &(q_idx, tf) in &stats.exact_tf {
        let doc_freq = exact_df.get(q_idx).copied().unwrap_or(1);
        let idf = bm25_plus_idf(corpus_size, doc_freq);
        let tf_f64 = usize_to_f64(tf);
        score += idf * (((tf_f64 * (BM25_K1 + 1.0)) / (tf_f64 + BM25_K1 * norm_dl)) + BM25_DELTA);
        matched_distinct_terms += 1;
    }

    let base_tf = ((BM25_K1 + 1.0) / (1.0 + BM25_K1 * norm_dl)) + BM25_DELTA;
    for &(_q_idx, ref matched_term, jaccard) in &stats.best_char4 {
        let doc_freq = fallback_df.get(matched_term).copied().unwrap_or(1);
        let idf = bm25_plus_idf(corpus_size, doc_freq);
        score += CHAR4_BOOST_WEIGHT * idf * base_tf * jaccard;
        matched_distinct_terms += 1;
    }

    (score, matched_distinct_terms)
}

fn count_note_recall_tokens(note: &Note, tf_out: &mut HashMap<String, usize>) -> usize {
    let mut total = 0usize;
    for_each_note_recall_token(note, |tok| {
        *tf_out.entry(tok).or_insert(0) += 1;
        total += 1;
    });
    total
}

fn for_each_note_recall_token(note: &Note, mut on_token: impl FnMut(String)) {
    let mut count = 0usize;
    for_each_recall_token(
        note.header.id.as_str(),
        MAX_DOC_TOKENS,
        &mut count,
        &mut on_token,
    );
    for_each_recall_token(&note.body, MAX_DOC_TOKENS, &mut count, &mut on_token);
    for pin in &note.header.pinned_to {
        for_each_recall_token(&pin.value, MAX_DOC_TOKENS, &mut count, &mut on_token);
    }
    for phrase in &note.header.trigger_phrases {
        for_each_recall_token(phrase, MAX_DOC_TOKENS, &mut count, &mut on_token);
    }
    for source in &note.header.sources {
        for_each_recall_token(&source.location, MAX_DOC_TOKENS, &mut count, &mut on_token);
    }
    for source in &note.header.sources {
        for quote in &source.quotes {
            for_each_recall_token(quote, MAX_DOC_TOKENS, &mut count, &mut on_token);
        }
    }
}

fn bm25_plus_idf(corpus_size: usize, doc_freq: usize) -> f64 {
    let n = usize_to_f64(corpus_size);
    let df = usize_to_f64(doc_freq.min(corpus_size));
    (((n - df + 0.5) / (df + 0.5)) + 1.0).ln()
}

fn usize_to_f64(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input.get(..end).unwrap_or("")
}

fn is_trivial_greeting(input: &str) -> bool {
    let trimmed = input
        .trim()
        .trim_matches(|ch: char| ch.is_ascii_punctuation() || ch.is_whitespace());
    if trimmed.is_empty() {
        return true;
    }
    let mut normalized = String::new();
    let mut prev_space = false;
    for ch in trimmed.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                normalized.push(' ');
                prev_space = true;
            }
        } else {
            for lower in ch.to_lowercase() {
                normalized.push(lower);
            }
            prev_space = false;
        }
    }
    TRIVIAL_GREETINGS.contains(&normalized.as_str())
}

fn unique_query_terms(input: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    let mut raw_count = 0usize;
    for_each_recall_token(input, usize::MAX, &mut raw_count, |tok| {
        if unique.len() < MAX_QUERY_TOKENS && seen.insert(tok.clone()) {
            unique.push(tok);
        }
    });
    unique
}

fn for_each_recall_token(
    input: &str,
    max_len: usize,
    emitted: &mut usize,
    mut on_token: impl FnMut(String),
) {
    if *emitted >= max_len || input.is_empty() {
        return;
    }

    let mut chars = input.chars().peekable();
    let mut buf = String::with_capacity(32);
    let mut buf_chars = 0usize;
    let mut overflowed = false;
    let mut prev: Option<char> = None;

    while let Some(ch) = chars.next() {
        if !ch.is_alphanumeric() {
            flush_streaming_token(
                &mut buf,
                &mut buf_chars,
                &mut overflowed,
                max_len,
                emitted,
                &mut on_token,
            );
            prev = None;
            if *emitted >= max_len {
                return;
            }
            continue;
        }

        let next = chars.peek().copied();
        let camel_boundary = (buf_chars > 0 || overflowed)
            && ch.is_uppercase()
            && prev.is_some_and(|p| {
                p.is_lowercase()
                    || p.is_numeric()
                    || (p.is_uppercase() && next.is_some_and(char::is_lowercase))
            });
        if camel_boundary {
            flush_streaming_token(
                &mut buf,
                &mut buf_chars,
                &mut overflowed,
                max_len,
                emitted,
                &mut on_token,
            );
            if *emitted >= max_len {
                return;
            }
        }

        if !overflowed {
            if buf_chars < MAX_RAW_TOKEN_CHARS {
                buf.push(ch);
                buf_chars += 1;
            } else {
                buf.clear();
                buf_chars = 0;
                overflowed = true;
            }
        }
        prev = Some(ch);
    }

    flush_streaming_token(
        &mut buf,
        &mut buf_chars,
        &mut overflowed,
        max_len,
        emitted,
        &mut on_token,
    );
}

fn flush_streaming_token(
    buf: &mut String,
    buf_chars: &mut usize,
    overflowed: &mut bool,
    max_len: usize,
    emitted: &mut usize,
    on_token: &mut impl FnMut(String),
) {
    if *overflowed {
        buf.clear();
        *buf_chars = 0;
        *overflowed = false;
        return;
    }
    if buf.is_empty() || *emitted >= max_len {
        buf.clear();
        *buf_chars = 0;
        return;
    }

    let mut lower = String::with_capacity(buf.len());
    for ch in buf.chars() {
        for lc in ch.to_lowercase() {
            lower.push(lc);
        }
    }
    buf.clear();
    *buf_chars = 0;

    if lower.chars().count() < MIN_TOKEN_CHARS || STOPWORDS.contains(&lower.as_str()) {
        return;
    }
    let stemmed = stem_token(&lower);
    if stemmed.chars().count() < MIN_TOKEN_CHARS || STOPWORDS.contains(&stemmed.as_str()) {
        return;
    }
    *emitted += 1;
    on_token(stemmed);
}

fn stem_token(word: &str) -> String {
    if let Some(stem) = word.strip_suffix("tion") {
        if stem.chars().count() >= MIN_STEM_CHARS {
            return stem.to_owned();
        }
    }
    if let Some(stem) = word.strip_suffix("ing") {
        if stem.chars().count() >= MIN_STEM_CHARS {
            return stem.to_owned();
        }
    }
    if let Some(stem) = word.strip_suffix("ies") {
        if stem.chars().count() + 1 >= MIN_STEM_CHARS {
            let mut replaced = stem.to_owned();
            replaced.push('y');
            return replaced;
        }
    }
    if let Some(stem) = word.strip_suffix("ed") {
        if stem.chars().count() >= MIN_STEM_CHARS {
            return stem.to_owned();
        }
    }
    if let Some(stem) = word.strip_suffix("es") {
        if stem.chars().count() >= MIN_STEM_CHARS {
            return stem.to_owned();
        }
    }
    if !word.ends_with("ss") {
        if let Some(stem) = word.strip_suffix('s') {
            if stem.chars().count() >= MIN_STEM_CHARS {
                return stem.to_owned();
            }
        }
    }
    word.to_owned()
}

fn extract_char4_ngrams(token: &str) -> Option<Vec<[char; 4]>> {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() < MIN_CHAR4_CHARS || chars.len() > MAX_CHAR4_CHARS {
        return None;
    }
    let mut grams: Vec<[char; 4]> = chars
        .windows(4)
        .filter_map(|win| {
            let [a, b, c, d] = *win else {
                return None;
            };
            Some([a, b, c, d])
        })
        .collect();
    grams.sort_unstable();
    grams.dedup();
    Some(grams)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::{CalendarDate, Evidence, NoteHeader, PinKind, PinTarget, Source, SourceKind};
    use std::fmt::Write as _;

    fn make_note(
        id: &str,
        label: Label,
        status: Status,
        pin: &str,
        src: &str,
        quote: &str,
        body: &str,
    ) -> Result<Note, Box<dyn std::error::Error>> {
        Ok(Note {
            header: NoteHeader {
                id: id.parse()?,
                label,
                evidence: Evidence::Measured,
                owner: "tester".to_owned(),
                author: "tester".to_owned(),
                status,
                status_reason: None,
                sharing: crate::note::Sharing::Private,
                created: CalendarDate::new(2026, 1, 10)?,
                last_worked_on: None,
                expires: None,
                links: Vec::new(),
                trigger_phrases: Vec::new(),
                not_read: Vec::new(),
                pinned_to: vec![PinTarget {
                    kind: if label == Label::Handoff {
                        PinKind::Branch
                    } else {
                        PinKind::File
                    },
                    value: pin.to_owned(),
                }],
                sources: vec![Source {
                    kind: SourceKind::Code,
                    location: src.to_owned(),
                    section: None,
                    version: None,
                    file_sha256: Some("0".repeat(64)),
                    quotes: vec![quote.to_owned()],
                    command_claim: None,
                    symbol: None,
                }],
            },
            body: body.to_owned(),
        })
    }

    fn sample_corpus() -> Result<Vec<Note>, Box<dyn std::error::Error>> {
        Ok(vec![
            make_note(
                "csv-formula",
                Label::Dont,
                Status::Active,
                "src/export/csv.rs",
                "src/export/csv.rs",
                "pub fn renderMerchantCsv(rows: &[Row])",
                "Prefix cells starting with =, +, -, or @ to prevent formula injection in exported merchant spreadsheets.",
            )?,
            make_note(
                "replay-window",
                Label::Why,
                Status::Active,
                "src/billing/idempotency.rs",
                "src/billing/idempotency.rs",
                "const REPLAY_WINDOW_SECS: u64 = 86_400;",
                "Keep idempotent webhook keys for 24 hours to block duplicate request replay attacks.",
            )?,
            make_note(
                "prorate-tier",
                Label::Why,
                Status::Active,
                "src/billing/seats.rs",
                "src/billing/seats.rs",
                "pub fn prorated_seat_delta()",
                "Seat upgrades are prorated using UTC midnight invoice boundaries rather than local timezone.",
            )?,
            make_note(
                "wrong-tls",
                Label::Dont,
                Status::Wrong,
                "src/net/tls.rs",
                "src/net/tls.rs",
                "pub fn disable_verify()",
                "Deprecated workaround for handshake certificate pinning failures.",
            )?,
            make_note(
                "withdrawn-audit",
                Label::Why,
                Status::Withdrawn,
                "src/audit/log.rs",
                "src/audit/log.rs",
                "",
                "Formula injection exported merchant spreadsheets duplicate replay.",
            )?,
            make_note(
                "handoff-other",
                Label::Handoff,
                Status::Active,
                "feat/different",
                "src/migrate/ledger.rs",
                "pub fn run_ledger_backfill()",
                "Finish settlement migration backfill ledger reconciliation tomorrow.",
            )?,
            make_note(
                "sqlite-wal",
                Label::How,
                Status::Active,
                "src/db/conn.rs",
                "src/db/conn.rs",
                "PRAGMA journal_mode=WAL;",
                "Enable write-ahead logging before opening concurrent reader handles.",
            )?,
            make_note(
                "retry-jitter",
                Label::How,
                Status::Active,
                "src/queue/backoff.rs",
                "src/queue/backoff.rs",
                "pub fn retry_delay_ms()",
                "Apply full jitter on queue retries to avoid thundering herd spikes.",
            )?,
        ])
    }

    #[test]
    fn tokenize_splits_camel_snake_kebab_stems_ies_and_keeps_short_acronyms() {
        let tokens = tokenize_recall_text(
            "renderMerchantCsv_v2-api TLS css sql HTTPServer keys copies bodies queries retries ties",
        );
        assert_eq!(
            tokens,
            vec![
                "render", "merchant", "csv", "api", "tls", "css", "sql", "http", "server", "keys",
                "copy", "body", "query", "retry", "ties"
            ]
        );
    }

    #[test]
    fn recall_matches_blind_prompts_and_morphological_variants(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let corpus = sample_corpus()?;

        let csv_hits = recall_blind_notes(
            &corpus,
            "formula injection protection in exported merchant spreadsheets",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(csv_hits.len(), 1);
        assert_eq!(csv_hits[0].note.header.id.as_str(), "csv-formula");
        assert!(csv_hits[0].score >= MIN_SCORE);
        assert!(csv_hits[0].matched_distinct_terms >= MIN_DISTINCT_TERMS);

        let replay_hits = recall_blind_notes(
            &corpus,
            "duplicate request replay window idempotency",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(replay_hits.len(), 1);
        assert_eq!(replay_hits[0].note.header.id.as_str(), "replay-window");

        let prorate_hits = recall_blind_notes(
            &corpus,
            "invoice proration for seat upgrades at UTC midnight",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(prorate_hits.len(), 1);
        assert_eq!(prorate_hits[0].note.header.id.as_str(), "prorate-tier");

        let ies_corpus = vec![
            make_note(
                "copy-body",
                Label::Why,
                Status::Active,
                "src/a.rs",
                "src/a.rs",
                "fn clone_payload()",
                "Avoid unnecessary copy of request body during serialization.",
            )?,
            make_note(
                "d1",
                Label::Why,
                Status::Active,
                "src/d1.rs",
                "src/d1.rs",
                "",
                "alpha beta gamma",
            )?,
            make_note(
                "d2",
                Label::Why,
                Status::Active,
                "src/d2.rs",
                "src/d2.rs",
                "",
                "delta epsilon zeta",
            )?,
            make_note(
                "d3",
                Label::Why,
                Status::Active,
                "src/d3.rs",
                "src/d3.rs",
                "",
                "eta theta iota",
            )?,
            make_note(
                "d4",
                Label::Why,
                Status::Active,
                "src/d4.rs",
                "src/d4.rs",
                "",
                "kappa lambda mu",
            )?,
        ];
        let ies_hits = recall_blind_notes(
            &ies_corpus,
            "request bodies and copies",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(ies_hits.len(), 1);
        assert_eq!(ies_hits[0].note.header.id.as_str(), "copy-body");
        Ok(())
    }

    #[test]
    fn recall_abstains_on_irrelevant_prompts_greetings_and_empty_inputs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let corpus = sample_corpus()?;
        for prompt in [
            "Update README license badge",
            "Add dark mode CSS token",
            "Configure GitHub Actions caching",
            "hello",
            "thanks!",
            "looks good",
            "   ",
            "csv",
        ] {
            let hits = recall_blind_notes(&corpus, prompt, MAX_FALLBACK_MATCHES);
            assert!(
                hits.is_empty(),
                "expected 0 hits for {prompt:?}, got {hits:?}"
            );
        }

        assert_eq!(
            recall_blind_notes(&[], "formula injection spreadsheets", MAX_FALLBACK_MATCHES),
            [] as [RecallHit<'_>; 0]
        );
        let empty_docs = vec![
            make_note(
                "empty-1",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "a an the",
            )?,
            make_note("empty-2", Label::Why, Status::Active, "", "", "", "   ")?,
        ];
        assert_eq!(
            recall_blind_notes(&empty_docs, "alpha beta", MAX_FALLBACK_MATCHES),
            [] as [RecallHit<'_>; 0]
        );
        Ok(())
    }

    #[test]
    fn recall_includes_wrong_and_excludes_withdrawn_and_handoff(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let corpus = sample_corpus()?;
        let wrong_hits = recall_blind_notes(
            &corpus,
            "handshake certificate pinning failures",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(wrong_hits.len(), 1);
        assert_eq!(wrong_hits[0].note.header.id.as_str(), "wrong-tls");
        assert_eq!(wrong_hits[0].note.header.status, Status::Wrong);

        let withdrawn_hits =
            recall_blind_notes(&corpus, "withdrawn audit log", MAX_FALLBACK_MATCHES);
        assert_eq!(withdrawn_hits, [] as [RecallHit<'_>; 0]);

        // Even with non-empty body text matching all query terms, withdrawn-audit is excluded.
        let body_hits = recall_blind_notes(
            &corpus,
            "formula injection exported merchant spreadsheets",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(body_hits.len(), 1);
        assert_eq!(body_hits[0].note.header.id.as_str(), "csv-formula");

        let handoff_hits = recall_blind_notes(
            &corpus,
            "settlement migration backfill ledger reconciliation",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(handoff_hits, [] as [RecallHit<'_>; 0]);
        Ok(())
    }

    #[test]
    fn recall_single_doc_and_single_term_abstain() -> Result<(), Box<dyn std::error::Error>> {
        let single = vec![make_note(
            "solo",
            Label::Why,
            Status::Active,
            "src/solo.rs",
            "src/solo.rs",
            "",
            "alpha beta gamma delta",
        )?];
        // N=1 => idf = ln((1-1+0.5)/1.5 + 1) = 0.2877, so 4 terms stay well below MIN_SCORE = 4.0.
        assert_eq!(
            recall_blind_notes(&single, "alpha beta gamma delta", MAX_FALLBACK_MATCHES),
            [] as [RecallHit<'_>; 0]
        );

        let one_term_corpus = vec![
            make_note(
                "hot",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "uniqueterm uniqueterm uniqueterm uniqueterm uniqueterm",
            )?,
            make_note(
                "c1",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "fillerone fillertwo fillerthree fillerfour fillerfive",
            )?,
            make_note(
                "c2",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "fillersix fillerseven fillereight fillernine fillerten",
            )?,
            make_note(
                "c3",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "wordalpha wordbeta wordgamma worddelta wordepsilon",
            )?,
            make_note(
                "c4",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "termone termtwo termthree termfour termfive",
            )?,
            make_note(
                "c5",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "itemone itemtwo itemthree itemfour itemfive",
            )?,
        ];
        // High single-term score must still abstain when matched_distinct_terms < MIN_DISTINCT_TERMS (2).
        assert_eq!(
            recall_blind_notes(&one_term_corpus, "uniqueterm", MAX_FALLBACK_MATCHES),
            [] as [RecallHit<'_>; 0]
        );
        Ok(())
    }

    #[test]
    fn recall_tie_break_and_cap_of_two() -> Result<(), Box<dyn std::error::Error>> {
        // Equal-score docs break ties deterministically by ascending ID and cap at MAX_FALLBACK_MATCHES = 2.
        let mut tied = vec![
            make_note(
                "zeta-tie",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "sharedalpha sharedbeta sharedgamma",
            )?,
            make_note(
                "alpha-tie",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "sharedalpha sharedbeta sharedgamma",
            )?,
            make_note(
                "mid-tie",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "sharedalpha sharedbeta sharedgamma",
            )?,
        ];
        for idx in 0..12 {
            tied.push(make_note(
                &format!("d{idx}"),
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                &format!("othera{idx} otherb{idx} otherc{idx}"),
            )?);
        }
        let tied_hits = recall_blind_notes(&tied, "sharedalpha sharedbeta sharedgamma", 10);
        assert_eq!(tied_hits.len(), MAX_FALLBACK_MATCHES);
        assert_eq!(tied_hits[0].note.header.id.as_str(), "alpha-tie");
        assert_eq!(tied_hits[1].note.header.id.as_str(), "mid-tie");
        assert_eq!(tied_hits[0].score.to_bits(), tied_hits[1].score.to_bits());
        Ok(())
    }

    #[test]
    fn recall_mixed_exact_fuzzy_tie_break_is_deterministic(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Mixed exact + fuzzy identical bodies must produce bit-identical scores
        // and deterministic note-ID tie-breaks across repeated randomized HashMap runs.
        let mut mixed_tied = vec![
            make_note(
                "zeta-tie",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "sharedalphax sharedbe sharedgamma",
            )?,
            make_note(
                "mid-tie",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "sharedalphax sharedbe sharedgamma",
            )?,
            make_note(
                "alpha-tie",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "sharedalphax sharedbe sharedgamma",
            )?,
        ];
        for idx in 0..12 {
            mixed_tied.push(make_note(
                &format!("d{idx}"),
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                &format!("othera{idx} otherb{idx} otherc{idx}"),
            )?);
        }
        for _ in 0..25 {
            let mixed_hits =
                recall_blind_notes(&mixed_tied, "sharedalpha sharedbeta sharedgamma", 10);
            assert_eq!(mixed_hits.len(), MAX_FALLBACK_MATCHES);
            assert_eq!(mixed_hits[0].note.header.id.as_str(), "alpha-tie");
            assert_eq!(mixed_hits[1].note.header.id.as_str(), "mid-tie");
            assert_eq!(mixed_hits[0].score.to_bits(), mixed_hits[1].score.to_bits());
        }
        Ok(())
    }

    #[test]
    fn recall_exact_score_threshold_boundary() -> Result<(), Box<dyn std::error::Error>> {
        // For N=5, df=1, dl=avgdl, tf=1: 2 * ln(4.0) * 1.5 = 4.15888 >= 4.0 (passes).
        // Use 2-char IDs so ID tokens are filtered out and every doc has dl == avgdl == 2.
        let pass_corpus = vec![
            make_note(
                "t0",
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                "rareshark rarewhale",
            )?,
            make_note("d1", Label::Why, Status::Active, "", "", "", "tonea toneb")?,
            make_note("d2", Label::Why, Status::Active, "", "", "", "tonec toned")?,
            make_note("d3", Label::Why, Status::Active, "", "", "", "tonee tonef")?,
            make_note("d4", Label::Why, Status::Active, "", "", "", "toneg toneh")?,
        ];
        let pass_hits =
            recall_blind_notes(&pass_corpus, "rareshark rarewhale", MAX_FALLBACK_MATCHES);
        assert_eq!(pass_hits.len(), 1);
        assert_eq!(pass_hits[0].matched_distinct_terms, MIN_DISTINCT_TERMS);
        assert!(pass_hits[0].score >= MIN_SCORE);

        // For N=4, df=1, dl=avgdl, tf=1: 2 * ln((3.5/1.5)+1) * 1.5 = 3.6119 < 4.0 (abstains).
        let fail_corpus = pass_corpus.into_iter().take(4).collect::<Vec<_>>();
        let fail_hits =
            recall_blind_notes(&fail_corpus, "rareshark rarewhale", MAX_FALLBACK_MATCHES);
        assert_eq!(fail_hits, [] as [RecallHit<'_>; 0]);
        Ok(())
    }

    #[test]
    fn recall_handles_huge_prompt_overflow_token_and_max_corpus(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let corpus = sample_corpus()?;
        let mut huge = "noiseword ".repeat(2_000);
        huge.push_str("formula injection merchant spreadsheets");
        let truncated_hits = recall_blind_notes(&corpus, &huge, MAX_FALLBACK_MATCHES);
        assert_eq!(truncated_hits, [] as [RecallHit<'_>; 0]);

        // Huge single contiguous alphanumeric word followed by valid tokens skips cleanly.
        let giant_word = format!("{} alpha beta gamma", "x".repeat(120_000));
        assert_eq!(
            tokenize_recall_text(&giant_word),
            vec!["alpha", "beta", "gamma"]
        );

        // Max corpus: 256 notes x 512 long tokens stays bounded and fast.
        let mut max_corpus = Vec::with_capacity(MAX_CANDIDATE_NOTES);
        for doc_idx in 0..MAX_CANDIDATE_NOTES {
            let mut body = String::new();
            for tok_idx in 0..MAX_DOC_TOKENS {
                if tok_idx > 0 {
                    body.push(' ');
                }
                if doc_idx == 7 && tok_idx < 3 {
                    let word = match tok_idx {
                        0 => "idempotent",
                        1 => "settlement",
                        _ => "reconciled",
                    };
                    body.push_str(word);
                } else {
                    let _ = write!(body, "longtoken{doc_idx:03}segment{tok_idx:03}payloaddata");
                }
            }
            max_corpus.push(make_note(
                &format!("doc-{doc_idx:03}"),
                Label::Why,
                Status::Active,
                "",
                "",
                "",
                &body,
            )?);
        }
        let max_hits = recall_blind_notes(
            &max_corpus,
            "idempotency settlement reconciliation",
            MAX_FALLBACK_MATCHES,
        );
        assert_eq!(max_hits.len(), 1);
        assert_eq!(max_hits[0].note.header.id.as_str(), "doc-007");
        Ok(())
    }
}
