#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use crate::note::{Note, Status};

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

/// Maximum number of non-withdrawn candidate notes scored per fallback lookup.
pub const MAX_CANDIDATE_NOTES: usize = 256;

/// Maximum UTF-8 byte prefix scanned from a user prompt.
pub const MAX_QUERY_BYTES: usize = 8_192;

const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;
const BM25_DELTA: f64 = 0.5;
const MIN_TOKEN_CHARS: usize = 3;
const MIN_STEM_CHARS: usize = 4;
const MIN_CHAR4_CHARS: usize = 4;
const MAX_CHAR4_CHARS: usize = 40;
const MIN_CHAR4_INTERSECTION: usize = 2;
const MIN_CHAR4_JACCARD: f64 = 0.5;
const CHAR4_BOOST_WEIGHT: f64 = 0.6;
const MAX_POSTINGS_PER_GRAM: usize = 16;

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

/// Scored candidate returned by [`recall_blind_notes`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecallHit<'a> {
    pub note: &'a Note,
    pub score: f64,
    pub matched_distinct_terms: usize,
}

/// Offline Tier-2B lexical fallback for blind user prompts that omit file paths.
///
/// Ranks non-withdrawn candidate notes with BM25+ across the active/wrong corpus
/// plus a bounded character 4-gram overlap boost for morphological variants.
/// Applies a strict abstain gate (`matched_distinct_terms >= MIN_DISTINCT_TERMS`
/// and `score >= MIN_SCORE`) and returns at most `limit.min(MAX_FALLBACK_MATCHES)`
/// hits ordered by descending score, breaking ties by ascending note ID.
///
/// Includes [`Status::Wrong`] notes so callers passing hits through
/// `truth_check::check_note` emit fail-closed `marked_wrong` warning pointers
/// instead of letting agents repeat known wrong approaches.
#[must_use]
pub fn recall_blind_notes<'a>(notes: &'a [Note], query: &str, limit: usize) -> Vec<RecallHit<'a>> {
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

    let mut docs: Vec<IndexedDoc<'a>> = Vec::new();
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut total_doc_len = 0usize;

    for note in notes
        .iter()
        .filter(|note| note.header.status != Status::Withdrawn)
        .take(MAX_CANDIDATE_NOTES)
    {
        let doc = build_doc_index(note);
        if doc.doc_len == 0 {
            continue;
        }
        total_doc_len += doc.doc_len;
        for term in doc.tf.keys() {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
        docs.push(doc);
    }

    let corpus_size = docs.len();
    if corpus_size == 0 || total_doc_len == 0 {
        return Vec::new();
    }
    let avgdl = usize_to_f64(total_doc_len) / usize_to_f64(corpus_size);
    let query_ngrams: Vec<Option<Vec<[char; 4]>>> = query_terms
        .iter()
        .map(|term| extract_char4_ngrams(term))
        .collect();

    let mut hits: Vec<RecallHit<'a>> = Vec::new();
    for doc in &docs {
        let (score, matched_distinct_terms) =
            score_document(&query_terms, &query_ngrams, doc, &df, corpus_size, avgdl);
        if matched_distinct_terms >= MIN_DISTINCT_TERMS && score >= MIN_SCORE {
            hits.push(RecallHit {
                note: doc.note,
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
    push_recall_tokens(input, usize::MAX, &mut out);
    out
}

struct IndexedDoc<'a> {
    note: &'a Note,
    tf: HashMap<String, usize>,
    doc_len: usize,
    unique_terms: Vec<String>,
    ngram_counts: Vec<usize>,
    ngram_postings: HashMap<[char; 4], Vec<usize>>,
}

fn build_doc_index(note: &Note) -> IndexedDoc<'_> {
    let mut tokens: Vec<String> = Vec::new();
    push_recall_tokens(note.header.id.as_str(), MAX_DOC_TOKENS, &mut tokens);
    push_recall_tokens(&note.body, MAX_DOC_TOKENS, &mut tokens);
    for pin in &note.header.pinned_to {
        push_recall_tokens(&pin.value, MAX_DOC_TOKENS, &mut tokens);
    }
    for phrase in &note.header.trigger_phrases {
        push_recall_tokens(phrase, MAX_DOC_TOKENS, &mut tokens);
    }
    for source in &note.header.sources {
        push_recall_tokens(&source.location, MAX_DOC_TOKENS, &mut tokens);
    }
    for source in &note.header.sources {
        for quote in &source.quotes {
            push_recall_tokens(quote, MAX_DOC_TOKENS, &mut tokens);
        }
    }

    let doc_len = tokens.len();
    let mut tf: HashMap<String, usize> = HashMap::new();
    for tok in tokens {
        *tf.entry(tok).or_insert(0) += 1;
    }

    let mut unique_terms: Vec<String> = tf.keys().cloned().collect();
    unique_terms.sort();
    let mut ngram_counts: Vec<usize> = Vec::with_capacity(unique_terms.len());
    let mut ngram_postings: HashMap<[char; 4], Vec<usize>> = HashMap::new();

    for (idx, term) in unique_terms.iter().enumerate() {
        let Some(grams) = extract_char4_ngrams(term) else {
            ngram_counts.push(0);
            continue;
        };
        ngram_counts.push(grams.len());
        for gram in grams {
            let posting = ngram_postings.entry(gram).or_default();
            if posting.len() < MAX_POSTINGS_PER_GRAM {
                posting.push(idx);
            }
        }
    }

    IndexedDoc {
        note,
        tf,
        doc_len,
        unique_terms,
        ngram_counts,
        ngram_postings,
    }
}

fn score_document(
    query_terms: &[String],
    query_ngrams: &[Option<Vec<[char; 4]>>],
    doc: &IndexedDoc<'_>,
    df: &HashMap<String, usize>,
    corpus_size: usize,
    avgdl: f64,
) -> (f64, usize) {
    let norm_dl = 1.0 - BM25_B + BM25_B * (usize_to_f64(doc.doc_len) / avgdl);
    let mut score = 0.0_f64;
    let mut matched_distinct_terms = 0usize;

    for (term, q_grams) in query_terms.iter().zip(query_ngrams.iter()) {
        if let Some(&tf) = doc.tf.get(term) {
            let doc_freq = df.get(term).copied().unwrap_or(1);
            let idf = bm25_plus_idf(corpus_size, doc_freq);
            let tf_f64 = usize_to_f64(tf);
            score +=
                idf * (((tf_f64 * (BM25_K1 + 1.0)) / (tf_f64 + BM25_K1 * norm_dl)) + BM25_DELTA);
            matched_distinct_terms += 1;
        } else if let Some(grams) = q_grams.as_deref() {
            if let Some((matched_term, jaccard)) = best_char4_match(grams, doc) {
                let doc_freq = df.get(matched_term).copied().unwrap_or(1);
                let idf = bm25_plus_idf(corpus_size, doc_freq);
                let base_tf = ((BM25_K1 + 1.0) / (1.0 + BM25_K1 * norm_dl)) + BM25_DELTA;
                score += CHAR4_BOOST_WEIGHT * idf * base_tf * jaccard;
                matched_distinct_terms += 1;
            }
        }
    }

    (score, matched_distinct_terms)
}

fn best_char4_match<'a>(q_grams: &[[char; 4]], doc: &'a IndexedDoc<'_>) -> Option<(&'a str, f64)> {
    let mut overlaps: HashMap<usize, usize> = HashMap::new();
    for gram in q_grams {
        if let Some(postings) = doc.ngram_postings.get(gram) {
            for &doc_idx in postings {
                *overlaps.entry(doc_idx).or_insert(0) += 1;
            }
        }
    }

    let mut best: Option<(usize, f64)> = None;
    for (doc_idx, intersection) in overlaps {
        if intersection < MIN_CHAR4_INTERSECTION {
            continue;
        }
        let d_len = doc.ngram_counts.get(doc_idx).copied().unwrap_or(0);
        let union = q_grams
            .len()
            .saturating_add(d_len)
            .saturating_sub(intersection);
        if union == 0 {
            continue;
        }
        let jaccard = usize_to_f64(intersection) / usize_to_f64(union);
        if jaccard < MIN_CHAR4_JACCARD {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_idx, best_jaccard)) => match jaccard.total_cmp(&best_jaccard) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => {
                    let cur = doc.unique_terms.get(doc_idx).map(String::as_str);
                    let prev = doc.unique_terms.get(best_idx).map(String::as_str);
                    cur < prev
                }
                std::cmp::Ordering::Less => false,
            },
        };
        if replace {
            best = Some((doc_idx, jaccard));
        }
    }

    best.and_then(|(idx, jaccard)| {
        doc.unique_terms
            .get(idx)
            .map(|term| (term.as_str(), jaccard))
    })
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
    let mut raw_tokens = Vec::new();
    push_recall_tokens(input, usize::MAX, &mut raw_tokens);
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for tok in raw_tokens {
        if seen.insert(tok.clone()) {
            unique.push(tok);
            if unique.len() >= MAX_QUERY_TOKENS {
                break;
            }
        }
    }
    unique
}

fn push_recall_tokens(input: &str, max_len: usize, out: &mut Vec<String>) {
    if out.len() >= max_len || input.is_empty() {
        return;
    }
    let chars: Vec<char> = input.chars().collect();
    let mut start = 0usize;
    let mut in_token = false;

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if in_token {
                emit_token_slice(&chars, start, idx, max_len, out);
                in_token = false;
                if out.len() >= max_len {
                    return;
                }
            }
            continue;
        }

        if !in_token {
            start = idx;
            in_token = true;
            continue;
        }

        let prev = chars[idx - 1];
        let next = chars.get(idx + 1).copied();
        let camel_boundary = ch.is_uppercase()
            && (prev.is_lowercase()
                || prev.is_numeric()
                || (prev.is_uppercase() && next.is_some_and(char::is_lowercase)));
        if camel_boundary {
            emit_token_slice(&chars, start, idx, max_len, out);
            start = idx;
            if out.len() >= max_len {
                return;
            }
        }
    }

    if in_token && out.len() < max_len {
        emit_token_slice(&chars, start, chars.len(), max_len, out);
    }
}

fn emit_token_slice(
    chars: &[char],
    start: usize,
    end: usize,
    max_len: usize,
    out: &mut Vec<String>,
) {
    if out.len() >= max_len {
        return;
    }
    let mut lower = String::with_capacity(end.saturating_sub(start));
    for &ch in chars.get(start..end).unwrap_or(&[]) {
        for lc in ch.to_lowercase() {
            lower.push(lc);
        }
    }
    if lower.chars().count() < MIN_TOKEN_CHARS || STOPWORDS.contains(&lower.as_str()) {
        return;
    }
    let stemmed = stem_token(&lower);
    if stemmed.chars().count() < MIN_TOKEN_CHARS || STOPWORDS.contains(&stemmed.as_str()) {
        return;
    }
    out.push(stemmed);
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
        if stem.chars().count() >= MIN_STEM_CHARS {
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
    use crate::note::{
        CalendarDate, Evidence, Label, NoteHeader, PinKind, PinTarget, Source, SourceKind,
    };

    fn make_note(
        id: &str,
        status: Status,
        pin: &str,
        src: &str,
        quote: &str,
        body: &str,
    ) -> Result<Note, Box<dyn std::error::Error>> {
        Ok(Note {
            header: NoteHeader {
                id: id.parse()?,
                label: Label::Dont,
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
                    kind: PinKind::File,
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
                }],
            },
            body: body.to_owned(),
        })
    }

    fn sample_corpus() -> Result<Vec<Note>, Box<dyn std::error::Error>> {
        Ok(vec![
            make_note(
                "csv-formula",
                Status::Active,
                "src/export/csv.rs",
                "src/export/csv.rs",
                "pub fn renderMerchantCsv(rows: &[Row])",
                "Prefix cells starting with =, +, -, or @ to prevent formula injection in exported merchant spreadsheets.",
            )?,
            make_note(
                "replay-window",
                Status::Active,
                "src/billing/idempotency.rs",
                "src/billing/idempotency.rs",
                "const REPLAY_WINDOW_SECS: u64 = 86_400;",
                "Keep idempotent webhook keys for 24 hours to block duplicate request replay attacks.",
            )?,
            make_note(
                "prorate-tier",
                Status::Active,
                "src/billing/seats.rs",
                "src/billing/seats.rs",
                "pub fn prorated_seat_delta()",
                "Seat upgrades are prorated using UTC midnight invoice boundaries rather than local timezone.",
            )?,
            make_note(
                "wrong-tls",
                Status::Wrong,
                "src/net/tls.rs",
                "src/net/tls.rs",
                "pub fn disable_verify()",
                "Deprecated workaround for handshake certificate pinning failures.",
            )?,
            make_note(
                "withdrawn-audit",
                Status::Withdrawn,
                "src/audit/log.rs",
                "src/audit/log.rs",
                "",
                "Formula injection exported merchant spreadsheets duplicate replay.",
            )?,
            make_note(
                "sqlite-wal",
                Status::Active,
                "src/db/conn.rs",
                "src/db/conn.rs",
                "PRAGMA journal_mode=WAL;",
                "Enable write-ahead logging before opening concurrent reader handles.",
            )?,
            make_note(
                "retry-jitter",
                Status::Active,
                "src/queue/backoff.rs",
                "src/queue/backoff.rs",
                "pub fn retry_delay_ms()",
                "Apply full jitter on queue retries to avoid thundering herd spikes.",
            )?,
        ])
    }

    #[test]
    fn tokenize_splits_camel_snake_kebab_and_keeps_short_acronyms() {
        let tokens = tokenize_recall_text("renderMerchantCsv_v2-api TLS css sql HTTPServer keys");
        assert_eq!(
            tokens,
            vec!["render", "merchant", "csv", "api", "tls", "css", "sql", "http", "server", "keys"]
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
        Ok(())
    }

    #[test]
    fn recall_abstains_on_irrelevant_prompts_and_greetings(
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
        Ok(())
    }

    #[test]
    fn recall_includes_wrong_notes_and_excludes_withdrawn_tombstones(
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
        Ok(())
    }

    #[test]
    fn recall_caps_results_and_handles_huge_prompt_cleanly(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let corpus = sample_corpus()?;
        let broad = recall_blind_notes(
            &corpus,
            "formula injection merchant spreadsheets duplicate request replay window prorated seat upgrades",
            10,
        );
        assert!(broad.len() <= MAX_FALLBACK_MATCHES);

        let mut huge = "noiseword ".repeat(2_000);
        huge.push_str("formula injection merchant spreadsheets");
        let truncated_hits = recall_blind_notes(&corpus, &huge, MAX_FALLBACK_MATCHES);
        assert_eq!(truncated_hits, [] as [RecallHit<'_>; 0]);
        Ok(())
    }
}
