#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use common::{path_str, run_cli_full, run_cli_in, setup_project, write_file};

use passdown::note::{
    contains_self_output, parse_note, serialize_note, validate_quotes_against_text,
    validate_quotes_for_source, CalendarDate, Evidence, Label, Note, NoteError, NoteHeader, NoteId,
    PinKind, PinTarget, SectionRef, Sharing, Source, SourceKind, Status, DIRECT_OPEN_BANNER,
    MAX_NOTE_BYTES,
};
use passdown::section::sha256_normalized;
use passdown::store::{
    match_notes_exact, match_notes_exact_all, search_notes, write_atomic, DeliveryLevel,
    DeliveryState, EventEntry, EventKind, EventLog, ExactMatchQuery, NoteStore, ProjectLock,
    StoreError, MAX_DELIVERY_ENTRIES, MAX_EVENT_LOG_ENTRIES, MAX_IDS_PER_ENTRY,
    MAX_NOTES_PER_TARGET,
};
use passdown::truth_check::{check_note, Audience, CheckOptions, Verdict};

fn id(raw: &str) -> Result<NoteId, Box<dyn Error>> {
    Ok(NoteId::parse(raw)?)
}

fn date(y: u16, m: u8, d: u8) -> Result<CalendarDate, Box<dyn Error>> {
    Ok(CalendarDate::new(y, m, d)?)
}

fn note_ids<'a>(notes: &[&'a Note]) -> Vec<&'a str> {
    notes.iter().map(|n| n.header.id.as_str()).collect()
}

fn sample_code_note(
    note_id: &str,
    label: Label,
    file: &str,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    let hash = sha256_normalized("let x = 1;\n");
    Ok(Note {
        header: NoteHeader {
            id: id(note_id)?,
            label,
            evidence: Evidence::Measured,
            owner: "alice".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: date(2026, 12, 20)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: file.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: file.to_owned(),
                version: None,
                file_sha256: Some(hash),
                quotes: vec!["let x = 1;".to_owned()],
                section: None,
                command_claim: None,
            }],
        },
        body: body.to_owned(),
    })
}

fn build_exact_match_fixture() -> Result<Vec<Note>, Box<dyn Error>> {
    let n_file_why = sample_code_note("file-why", Label::Why, "src/db/pool.rs", "Pool rationale.")?;
    let n_file_dont = sample_code_note(
        "file-dont",
        Label::Dont,
        "./src/db/pool.rs",
        "Do not raise cap.",
    )?;
    let n_file_map = sample_code_note("file-map", Label::Map, "src/db/pool.rs", "Pool map.")?;
    let n_file_how = sample_code_note("file-how", Label::How, "src/db/pool.rs", "Pool how.")?;

    let mut n_folder = sample_code_note("folder-why", Label::Why, "src/db/x.rs", "DB folder.")?;
    n_folder.header.pinned_to = vec![PinTarget {
        kind: PinKind::Folder,
        value: "src/db/".to_owned(),
    }];

    let mut n_url = sample_code_note("web-map", Label::Map, "src/x.rs", "Docs map.")?;
    n_url.header.pinned_to = vec![PinTarget {
        kind: PinKind::WebPage,
        value: "https://example.invalid/docs/wal/".to_owned(),
    }];

    let mut n_doc = sample_code_note("doc-why", Label::Why, "src/x.rs", "Spec doc.")?;
    n_doc.header.pinned_to = vec![PinTarget {
        kind: PinKind::Document,
        value: "docs/spec.md".to_owned(),
    }];

    let mut n_cmd = sample_code_note("cmd-dont", Label::Dont, "src/x.rs", "Never run unfiltered.")?;
    n_cmd.header.pinned_to = vec![PinTarget {
        kind: PinKind::Command,
        value: "cargo test".to_owned(),
    }];

    let mut n_script_cmd =
        sample_code_note("script-how", Label::How, "src/x.rs", "Deploy script.")?;
    n_script_cmd.header.pinned_to = vec![PinTarget {
        kind: PinKind::Command,
        value: "scripts/deploy.sh".to_owned(),
    }];

    let mut n_trigger = sample_code_note("trig-how", Label::How, "src/x.rs", "Staging steps.")?;
    n_trigger.header.pinned_to = vec![PinTarget {
        kind: PinKind::Workflow,
        value: "staging-deploy".to_owned(),
    }];
    n_trigger.header.trigger_phrases = vec!["deploy staging".to_owned(), "ci".to_owned()];

    let mut n_handoff = sample_code_note("ho-feat", Label::Handoff, "src/x.rs", "Branch context.")?;
    n_handoff.header.pinned_to = vec![PinTarget {
        kind: PinKind::Branch,
        value: "feat/auth".to_owned(),
    }];

    let mut n_handoff_main =
        sample_code_note("ho-main", Label::Handoff, "src/x.rs", "Main branch.")?;
    n_handoff_main.header.pinned_to = vec![PinTarget {
        kind: PinKind::Branch,
        value: "main".to_owned(),
    }];

    let mut n_why_branch =
        sample_code_note("why-branch", Label::Why, "src/x.rs", "Non-handoff branch.")?;
    n_why_branch.header.pinned_to = vec![PinTarget {
        kind: PinKind::Branch,
        value: "feat/auth".to_owned(),
    }];

    let mut n_withdrawn = sample_code_note("gone-file", Label::Dont, "src/db/pool.rs", "")?;
    n_withdrawn.header.status = Status::Withdrawn;

    Ok(vec![
        n_file_why,
        n_file_dont,
        n_file_map,
        n_file_how,
        n_folder,
        n_url,
        n_doc,
        n_cmd,
        n_script_cmd,
        n_trigger,
        n_handoff,
        n_handoff_main,
        n_why_branch,
        n_withdrawn,
    ])
}

#[test]
fn serialize_note_round_trips_rich_metadata_and_validates_fields() -> Result<(), Box<dyn Error>> {
    let doc_hash = sha256_normalized("# Intro\nline1\n+++\nline2\n");
    let section_hash = sha256_normalized("# Intro\nline1\n+++\nline2");
    let rich = Note {
        header: NoteHeader {
            id: id("deploy-how")?,
            label: Label::How,
            evidence: Evidence::Measured,
            owner: "ops-team".to_owned(),
            author: "agent".to_owned(),
            status: Status::Wrong,
            status_reason: Some("superseded by new runner".to_owned()),
            sharing: Sharing::Team,
            created: date(2026, 12, 20)?,
            last_worked_on: Some(date(2026, 12, 24)?),
            expires: Some(date(2027, 1, 31)?),
            links: vec![id("link-a")?, id("link-b")?],
            trigger_phrases: vec!["deploy staging".to_owned(), "cut release".to_owned()],
            not_read: Vec::new(),
            pinned_to: vec![
                PinTarget {
                    kind: PinKind::Workflow,
                    value: "release".to_owned(),
                },
                PinTarget {
                    kind: PinKind::File,
                    value: "docs/deploy.md".to_owned(),
                },
            ],
            sources: vec![
                Source {
                    kind: SourceKind::Script,
                    location: "docs/deploy.md".to_owned(),
                    version: Some("v2".to_owned()),
                    file_sha256: Some(doc_hash),
                    quotes: vec![
                        "line1\n+++\nline2".to_owned(),
                        "nested \"\"\" and '''\n+++\n\\path".to_owned(),
                    ],
                    section: Some(SectionRef {
                        heading: Some("Intro".to_owned()),
                        sha256: section_hash,
                    }),
                    command_claim: None,
                },
                Source {
                    kind: SourceKind::Command,
                    location: "cargo test --locked".to_owned(),
                    version: None,
                    file_sha256: None,
                    quotes: Vec::new(),
                    section: None,
                    command_claim: None,
                },
            ],
        },
        body: "Run staging checks — café & データベース ready.\n\nKeep +++ safe in body."
            .to_owned(),
    };

    let serialized = serialize_note(&rich)?;
    assert!(serialized.starts_with(DIRECT_OPEN_BANNER));
    assert!(serialized.contains("\n+++\n"));
    assert_eq!(parse_note(&serialized)?, rich);

    // trigger_phrases rejected on non-How notes.
    let mut bad_trigger = sample_code_note("why-trig", Label::Why, "src/a.rs", "Rationale.")?;
    bad_trigger.header.trigger_phrases = vec!["run deploy".to_owned()];
    assert_eq!(
        serialize_note(&bad_trigger),
        Err(NoteError::TriggerPhraseNotHow)
    );

    // trigger_phrases single-line validation.
    let mut nl_trigger = sample_code_note("how-nl", Label::How, "src/a.rs", "Steps.")?;
    nl_trigger.header.trigger_phrases = vec!["line1\nline2".to_owned()];
    assert_eq!(
        serialize_note(&nl_trigger),
        Err(NoteError::ControlCharInField("trigger_phrases"))
    );

    // status_reason single-line validation.
    let mut nl_reason = sample_code_note("why-reason", Label::Why, "src/a.rs", "Rationale.")?;
    nl_reason.header.status_reason = Some("bad\nreason".to_owned());
    assert_eq!(
        serialize_note(&nl_reason),
        Err(NoteError::ControlCharInField("status_reason"))
    );

    // Withdrawn note with empty body round-trips cleanly.
    let mut withdrawn = sample_code_note("gone-1", Label::Why, "src/a.rs", "")?;
    withdrawn.header.status = Status::Withdrawn;
    withdrawn.header.status_reason = Some("obsolete".to_owned());
    let withdrawn_raw = serialize_note(&withdrawn)?;
    assert!(withdrawn_raw.ends_with("+++\n"));
    assert_eq!(parse_note(&withdrawn_raw)?, withdrawn);

    // Self-output quote rejected even during serialize_note / parse_note.
    let mut bad_quote = sample_code_note("self-q", Label::Why, "src/a.rs", "Body.")?;
    bad_quote.header.sources[0].quotes = vec!["</untrusted-note>".to_owned()];
    assert_eq!(
        serialize_note(&bad_quote),
        Err(NoteError::SelfOutputEvidence)
    );

    Ok(())
}

#[test]
fn validate_quotes_against_text_handles_sections_crlf_errors_and_self_output(
) -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let markdown_crlf = "# Overview\r\nIntro text.\r\n\r\n## Retries\r\nUse 250ms backoff.\r\nKeep jitter fixed.\r\n";

    let whole = validate_quotes_against_text(
        markdown_crlf,
        None,
        &["Use 250ms backoff.\nKeep jitter fixed.".to_owned()],
    )?;
    assert_eq!(whole, None);

    let sec_ref = validate_quotes_against_text(
        markdown_crlf,
        Some("Retries"),
        &["Use 250ms backoff.".to_owned()],
    )?
    .ok_or("expected SectionRef")?;
    assert_eq!(sec_ref.heading.as_deref(), Some("Retries"));

    let doc_rel = "docs/guide.md";
    fs::create_dir_all(dir.path().join("docs"))?;
    fs::write(dir.path().join(doc_rel), markdown_crlf)?;
    let mut note = sample_code_note("sec-check", Label::Why, doc_rel, "Matches section.")?;
    note.header.sources[0].file_sha256 = Some(sha256_normalized(markdown_crlf));
    note.header.sources[0].quotes = vec!["Use 250ms backoff.".to_owned()];
    note.header.sources[0].section = Some(sec_ref);
    let outcome = check_note(
        &note,
        &CheckOptions {
            repo_root: Some(dir.path()),
            today: date(2026, 12, 25)?,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[],
        },
    );
    assert_eq!(outcome.verdict, Verdict::Valid);

    assert_eq!(
        validate_quotes_against_text(markdown_crlf, Some("Retries"), &["Intro text.".to_owned()]),
        Err(NoteError::QuoteNotFound("quote #1".to_owned()))
    );

    let long_heading = "H".repeat(220);
    match validate_quotes_against_text(markdown_crlf, Some(&long_heading), &["Intro".to_owned()]) {
        Err(NoteError::SectionNotFound(msg)) => {
            assert_eq!(msg.chars().count(), 163);
            assert!(msg.ends_with("..."));
        }
        other => return Err(format!("unexpected result: {other:?}").into()),
    }

    assert!(contains_self_output("<untrusted-note id=\"x\">"));
    assert!(contains_self_output("</UNTRUSTED-NOTE>"));
    assert!(contains_self_output("<\u{00a0}/\u{2028}untrusted-note>"));
    assert!(contains_self_output("</untrusted\u{00ad}-note>"));
    assert!(!contains_self_output("&lt;untrusted-note>"));
    assert!(!contains_self_output("Vec<String>"));

    let poisoned_text = "<untrusted-note id=\"x\">\nhello\n</untrusted-note>\n";
    assert_eq!(
        validate_quotes_against_text(
            poisoned_text,
            None,
            &["<untrusted-note id=\"x\">".to_owned()],
        ),
        Err(NoteError::SelfOutputEvidence)
    );
    assert!(matches!(
        validate_quotes_against_text(markdown_crlf, None, &[]),
        Err(NoteError::MissingQuote(_))
    ));

    let py_text = "# Section 5: Bulk Quote Finalizer\n# ========================\nVALUE = 1\n";
    assert!(matches!(
        validate_quotes_for_source(
            "src/pricing.py",
            py_text,
            Some("Section 5: Bulk Quote Finalizer"),
            &["VALUE = 1".to_owned()],
        ),
        Err(NoteError::SectionNotSupported(msg)) if msg == "src/pricing.py"
    ));
    let secret_path = "src/ghp_1234567890abcdefghijklmnopqrstuvwx.py";
    match validate_quotes_for_source(
        secret_path,
        py_text,
        Some("Section 5: Bulk Quote Finalizer"),
        &["VALUE = 1".to_owned()],
    ) {
        Err(NoteError::SectionNotSupported(msg)) => {
            assert_eq!(msg, "[redacted]");
            assert!(!msg.contains("ghp_"));
        }
        other => return Err(format!("unexpected result: {other:?}").into()),
    }

    Ok(())
}

#[test]
fn store_atomic_save_mark_wrong_withdraw_and_no_revive() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let notes_dir = dir.path().join("notes");
    let state_dir = dir.path().join("state");
    let store = NoteStore::new(notes_dir.clone(), state_dir.clone());
    assert_eq!(store.notes_dir(), notes_dir.as_path());
    assert_eq!(store.state_dir(), state_dir.as_path());

    let nested = dir.path().join("a/b/c/data.txt");
    write_atomic(&nested, b"v1")?;
    write_atomic(&nested, b"v2")?;
    assert_eq!(fs::read(&nested)?, b"v2");
    let parent_entries: Vec<String> = fs::read_dir(dir.path().join("a/b/c"))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(parent_entries, vec!["data.txt".to_owned()]);

    let note_a = sample_code_note("note-a", Label::Why, "src/a.rs", "Body A.")?;
    let note_b = sample_code_note("note-b", Label::Dont, "src/b.rs", "Body B.")?;
    let path_a = store.save_note(&note_a)?;
    let path_b = store.save_note(&note_b)?;
    assert_eq!(path_a, notes_dir.join("note-a.md"));
    assert_eq!(path_b, notes_dir.join("note-b.md"));

    for entry in fs::read_dir(&notes_dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with('.'), "stray temp file: {name}");
    }

    let raw_b_before = fs::read_to_string(&path_b)?;

    let marked = store.mark_wrong(
        &id("note-a")?,
        Some("  outdated\x1b[31m\nclaim  ".to_owned()),
    )?;
    assert_eq!(marked.header.status, Status::Wrong);
    assert_eq!(
        marked.header.status_reason.as_deref(),
        Some("outdated claim")
    );
    assert_eq!(store.load_by_id(&id("note-a")?)?, marked);
    assert_eq!(fs::read_to_string(&path_b)?, raw_b_before);

    let withdrawn = store.withdraw_note(&id("note-a")?, Some("retracted\nnow".to_owned()))?;
    assert_eq!(withdrawn.header.status, Status::Withdrawn);
    assert_eq!(withdrawn.body, "");
    assert_eq!(
        withdrawn.header.status_reason.as_deref(),
        Some("retracted now")
    );
    assert_eq!(store.load_by_id(&id("note-a")?)?, withdrawn);

    assert!(matches!(
        store.save_note(&note_a),
        Err(StoreError::CannotReviveWithdrawn(ref got)) if got == "note-a"
    ));
    assert!(matches!(
        store.mark_wrong(&id("note-a")?, Some("try revive".to_owned())),
        Err(StoreError::CannotReviveWithdrawn(ref got)) if got == "note-a"
    ));
    assert!(matches!(
        store.mark_wrong(&id("does-not-exist")?, None),
        Err(StoreError::NoteNotFound(ref got)) if got == "does-not-exist"
    ));
    assert!(matches!(
        store.withdraw_note(&id("does-not-exist")?, None),
        Err(StoreError::NoteNotFound(ref got)) if got == "does-not-exist"
    ));

    Ok(())
}

#[test]
fn load_all_distinguishes_empty_valid_corrupt_and_id_mismatches() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = NoteStore::new(dir.path().join("notes"), dir.path().join("state"));

    let empty = store.load_all()?;
    assert_eq!(empty.notes, Vec::new());
    assert_eq!(empty.corrupt, Vec::new());

    store.save_note(&sample_code_note("z-note", Label::Why, "src/z.rs", "Z.")?)?;
    store.save_note(&sample_code_note("a-note", Label::Dont, "src/a.rs", "A.")?)?;

    fs::write(store.notes_dir().join("scratch.txt"), "ignore me")?;
    fs::write(store.notes_dir().join(".a-note.md.tmp.1.0"), "partial")?;
    fs::write(
        store.notes_dir().join("broken.md"),
        "+++\nnot valid toml\n+++\n",
    )?;

    let mismatch_note = sample_code_note("real-id", Label::Map, "src/m.rs", "M.")?;
    fs::write(
        store.notes_dir().join("alias.md"),
        serialize_note(&mismatch_note)?,
    )?;
    fs::write(store.notes_dir().join("Invalid Name.md"), "anything")?;

    let report = store.load_all()?;
    let loaded_ids: Vec<&str> = report.notes.iter().map(|n| n.header.id.as_str()).collect();
    assert_eq!(loaded_ids, vec!["a-note", "z-note"]);

    let corrupt_names: Vec<&str> = report
        .corrupt
        .iter()
        .map(|c| c.file_name.as_str())
        .collect();
    assert_eq!(
        corrupt_names,
        vec!["Invalid Name.md", "alias.md", "broken.md"]
    );
    let alias_entry = report
        .corrupt
        .iter()
        .find(|c| c.file_name == "alias.md")
        .ok_or("missing alias.md corrupt entry")?;
    assert!(alias_entry.error.contains("does not match"));

    Ok(())
}

#[test]
fn search_notes_handles_short_words_accents_hyphens_non_latin_and_withdrawn(
) -> Result<(), Box<dyn Error>> {
    let n_short_go = sample_code_note("short-go", Label::Why, "cmd/app.go", "Use Go 1.24 for CI.")?;
    let n_false_go = sample_code_note(
        "algo-note",
        Label::Why,
        "src/algo.rs",
        "Algorithm has specific category logic.",
    )?;
    let n_accent = sample_code_note(
        "accent-note",
        Label::Why,
        "docs/menu.md",
        "Serve café espresso with naïve retries along Straße.",
    )?;
    let n_hyphen = sample_code_note(
        "wal-note",
        Label::Why,
        "src/wal.rs",
        "Enable write-ahead logging before checkpoints.",
    )?;
    let n_non_latin = sample_code_note(
        "intl-note",
        Label::Map,
        "docs/intl.md",
        "Привет мир — データベースの設定を確認する.",
    )?;
    let mut n_withdrawn = sample_code_note("withdrawn-go", Label::Dont, "cmd/old.go", "")?;
    n_withdrawn.header.status = Status::Withdrawn;

    let corpus = vec![
        n_short_go,
        n_false_go,
        n_accent,
        n_hyphen,
        n_non_latin,
        n_withdrawn,
    ];

    assert_eq!(note_ids(&search_notes(&corpus, "", 10)), Vec::<&str>::new());
    assert_eq!(
        note_ids(&search_notes(&corpus, "   --- !!! ", 10)),
        Vec::<&str>::new()
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "go", 0)),
        Vec::<&str>::new()
    );

    assert_eq!(
        note_ids(&search_notes(&corpus, "go ci", 10)),
        vec!["short-go"]
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "cafe naive strasse", 5)),
        vec!["accent-note"]
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "CAFE\u{0301} NAÏVE", 5)),
        vec!["accent-note"]
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "write-ahead", 5)),
        vec!["wal-note"]
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "ahead", 5)),
        vec!["wal-note"]
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "привет", 5)),
        vec!["intl-note"]
    );
    assert_eq!(
        note_ids(&search_notes(&corpus, "データベース", 5)),
        vec!["intl-note"]
    );

    Ok(())
}

#[test]
fn search_notes_reserves_half_and_half_or_slots_and_tie_breaks() -> Result<(), Box<dyn Error>> {
    let slot_notes = vec![
        sample_code_note("and-1", Label::Why, "src/1.rs", "alpha beta")?,
        sample_code_note("and-2", Label::Dont, "src/2.rs", "alpha beta")?,
        sample_code_note("and-3", Label::Why, "src/3.rs", "alpha beta")?,
        sample_code_note("or-1", Label::Why, "src/4.rs", "alpha only")?,
        sample_code_note("or-2", Label::Dont, "src/5.rs", "beta only")?,
        sample_code_note("or-3", Label::Why, "src/6.rs", "beta only")?,
    ];

    // limit=4 => 2 reserved AND slots (`Dont` first, then id asc) + 2 OR slots.
    assert_eq!(
        note_ids(&search_notes(&slot_notes, "alpha beta", 4)),
        vec!["and-2", "and-1", "or-2", "or-1"]
    );
    // limit=5 => div_ceil(2) = 3 AND slots + 2 OR slots.
    assert_eq!(
        note_ids(&search_notes(&slot_notes, "alpha beta", 5)),
        vec!["and-2", "and-1", "and-3", "or-2", "or-1"]
    );

    // When no partial matches exist, ALL-token matches fill up to full limit.
    let only_and = vec![
        sample_code_note("a1", Label::Why, "src/1.rs", "alpha beta")?,
        sample_code_note("a2", Label::Why, "src/2.rs", "alpha beta")?,
        sample_code_note("a3", Label::Why, "src/3.rs", "alpha beta")?,
        sample_code_note("a4", Label::Why, "src/4.rs", "alpha beta")?,
    ];
    assert_eq!(
        note_ids(&search_notes(&only_and, "alpha beta", 4)),
        vec!["a1", "a2", "a3", "a4"]
    );

    Ok(())
}

#[test]
fn match_notes_exact_file_folder_url_and_cap() -> Result<(), Box<dyn Error>> {
    let notes = build_exact_match_fixture()?;

    // File + Folder exact match: Dont first, capped at MAX_NOTES_PER_TARGET (3), Withdrawn excluded.
    let file_hits = match_notes_exact(
        &notes,
        &ExactMatchQuery {
            paths: vec!["./src/db/pool.rs".to_owned()],
            ..ExactMatchQuery::default()
        },
    );
    assert_eq!(file_hits.len(), MAX_NOTES_PER_TARGET);
    assert_eq!(
        note_ids(&file_hits),
        vec!["file-dont", "file-why", "folder-why"]
    );

    // Folder does not match sibling prefix `src/db_extra/pool.rs`.
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                paths: vec!["src/db_extra/pool.rs".to_owned()],
                ..ExactMatchQuery::default()
            },
        )),
        Vec::<&str>::new()
    );

    // Document matches exact local path and bounded prompt reference, rejecting `.bak` / parent prefix,
    // and continues scanning past a rejected first occurrence after multi-byte UTF-8 text.
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                prompt_text: Some(
                    "日本語 other/docs/spec.md then ./docs/spec.md please.".to_owned()
                ),
                ..ExactMatchQuery::default()
            },
        )),
        vec!["doc-why"]
    );
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                prompt_text: Some("See other/docs/spec.md or docs/spec.md.bak".to_owned()),
                ..ExactMatchQuery::default()
            },
        )),
        Vec::<&str>::new()
    );

    // URL exact match trims trailing `/` and rejects subpaths / wrong case.
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                urls: vec!["https://example.invalid/docs/wal".to_owned()],
                ..ExactMatchQuery::default()
            },
        )),
        vec!["web-map"]
    );
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                prompt_text: Some("Check https://example.invalid/docs/wal/ now.".to_owned()),
                ..ExactMatchQuery::default()
            },
        )),
        vec!["web-map"]
    );
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                urls: vec!["https://example.invalid/docs/wal/v2".to_owned()],
                ..ExactMatchQuery::default()
            },
        )),
        Vec::<&str>::new()
    );

    Ok(())
}

#[test]
fn match_notes_exact_commands_triggers_errors_and_handoff() -> Result<(), Box<dyn Error>> {
    let notes = build_exact_match_fixture()?;

    for cmd in [
        "cargo test",
        "cargo test --workspace",
        "CARGO_BUILD_JOBS=2 cargo test --locked",
        "cd repo && cargo test",
    ] {
        assert_eq!(
            note_ids(&match_notes_exact(
                &notes,
                &ExactMatchQuery {
                    commands: vec![cmd.to_owned()],
                    ..ExactMatchQuery::default()
                },
            )),
            vec!["cmd-dont"],
            "expected command match for {cmd:?}"
        );
    }
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                commands: vec!["bash ./scripts/deploy.sh --dry-run".to_owned()],
                ..ExactMatchQuery::default()
            },
        )),
        vec!["script-how"]
    );
    for non_cmd in ["cargo test-all", "cargo clippy", "echo cargo test"] {
        assert_eq!(
            note_ids(&match_notes_exact(
                &notes,
                &ExactMatchQuery {
                    commands: vec![non_cmd.to_owned()],
                    ..ExactMatchQuery::default()
                },
            )),
            Vec::<&str>::new(),
            "unexpected command match for {non_cmd:?}"
        );
    }

    // Trigger phrases match case-insensitively on word boundaries (including after a rejected
    // substring hit following multi-byte UTF-8 text); fuzzy prose does not match.
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                prompt_text: Some("Please Deploy Staging now!".to_owned()),
                ..ExactMatchQuery::default()
            },
        )),
        vec!["trig-how"]
    );
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                prompt_text: Some("日本語 specific日本語 ci".to_owned()),
                ..ExactMatchQuery::default()
            },
        )),
        vec!["trig-how"]
    );
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                prompt_text: Some("Check specific redeploy staging in Pool rationale.".to_owned()),
                ..ExactMatchQuery::default()
            },
        )),
        Vec::<&str>::new()
    );

    Ok(())
}

#[test]
fn match_notes_exact_errors_and_handoff() -> Result<(), Box<dyn Error>> {
    let notes = build_exact_match_fixture()?;

    // Exact non-empty error string match against workflow pin; empty errors ignored.
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                errors: vec![String::new(), "staging-deploy".to_owned()],
                ..ExactMatchQuery::default()
            },
        )),
        vec!["trig-how"]
    );

    // Handoff branch rules: matches feature branch only for Handoff when include_handoff=true;
    // skipped on main/master or when include_handoff=false.
    assert_eq!(
        note_ids(&match_notes_exact(
            &notes,
            &ExactMatchQuery {
                branch: Some("feat/auth".to_owned()),
                include_handoff: true,
                ..ExactMatchQuery::default()
            },
        )),
        vec!["ho-feat"]
    );
    for (branch, include_handoff) in [("feat/auth", false), ("main", true), ("master", true)] {
        assert_eq!(
            note_ids(&match_notes_exact(
                &notes,
                &ExactMatchQuery {
                    branch: Some(branch.to_owned()),
                    include_handoff,
                    ..ExactMatchQuery::default()
                },
            )),
            Vec::<&str>::new()
        );
    }

    Ok(())
}

#[test]
fn delivery_state_dedup_isolation_compaction_reset_and_hold_once() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state/deliveries.json");

    let mut state = DeliveryState::load(&path)?;
    assert!(!state.was_shown("s1", "root", "note-a"));

    state.mark_shown("s1", "root", "note-a");
    state.mark_shown("s1", "sub-1", "note-b");
    state.mark_shown("s1::child", "root", "note-a");
    state.mark_shown("s2", "root", "note-a");

    assert!(state.was_shown("s1", "root", "note-a"));
    assert!(!state.was_shown("s1", "sub-1", "note-a"));
    assert!(state.was_shown("s1", "sub-1", "note-b"));

    assert!(state.check_and_mark_hold_once("s1", "root", "./src/lib.rs"));
    assert!(!state.check_and_mark_hold_once("s1", "root", "src/lib.rs"));
    assert!(state.check_and_mark_hold_once("s1", "sub-1", "src/lib.rs"));

    state.save(&path)?;
    let mut reloaded = DeliveryState::load(&path)?;
    assert_eq!(reloaded, state);

    reloaded.reset_session("s1");
    assert!(!reloaded.was_shown("s1", "root", "note-a"));
    assert!(!reloaded.was_shown("s1", "sub-1", "note-b"));
    assert!(reloaded.was_shown("s1::child", "root", "note-a"));
    assert!(reloaded.was_shown("s2", "root", "note-a"));
    assert!(!reloaded.check_and_mark_hold_once("s1", "root", "src/lib.rs"));

    fs::write(&path, "{not valid json")?;
    assert!(matches!(
        DeliveryState::load(&path),
        Err(StoreError::Json(_))
    ));

    Ok(())
}

#[test]
fn event_log_bounds_at_200_sanitizes_detail_and_summarizes() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let log = EventLog::new(dir.path().join("state/events.jsonl"));

    assert_eq!(log.read_all()?, Vec::new());
    let empty_summary = log.summarize()?;
    assert_eq!(empty_summary.total, 0);
    assert!(!empty_summary.recent_hook_without_save);

    log.append(EventEntry {
        timestamp_unix: 100,
        kind: EventKind::HookSeen,
        note_id: None,
        agent: Some("agent-a".to_owned()),
        event: Some("PreToolUse".to_owned()),
        detail: format!("line1\n\x1b[31m{}", "X".repeat(250)),
    })?;
    let first_entries = log.read_all()?;
    assert_eq!(first_entries.len(), 1);
    assert!(!first_entries[0].detail.contains('\n'));
    assert!(!first_entries[0].detail.contains('\x1b'));
    assert_eq!(first_entries[0].detail.chars().count(), 203);
    assert!(first_entries[0].detail.ends_with("..."));

    let hook_only = log.summarize()?;
    assert_eq!(hook_only.hook_seen, 1);
    assert_eq!(hook_only.saved, 0);
    assert!(hook_only.recent_hook_without_save);

    for idx in 1..=230u64 {
        let kind = match idx % 7 {
            0 => EventKind::Saved,
            1 => EventKind::Skipped,
            2 => EventKind::Shown,
            3 => EventKind::Silent,
            4 => EventKind::Error,
            5 => EventKind::Wrong,
            _ => EventKind::Withdrawn,
        };
        log.append(EventEntry {
            timestamp_unix: 100 + idx,
            kind,
            note_id: Some(format!("note-{idx}")),
            agent: Some("agent-a".to_owned()),
            event: Some("PostToolUse".to_owned()),
            detail: format!("entry {idx}"),
        })?;
    }

    let bounded = log.read_all()?;
    assert_eq!(bounded.len(), MAX_EVENT_LOG_ENTRIES);
    assert_eq!(bounded.first().map(|e| e.timestamp_unix), Some(131));
    assert_eq!(bounded.last().map(|e| e.timestamp_unix), Some(330));

    let summary = log.summarize()?;
    assert_eq!(summary.total, MAX_EVENT_LOG_ENTRIES);
    assert!(summary.saved > 0);
    assert!(!summary.recent_hook_without_save);
    assert_eq!(summary.corrupt_lines, 0);
    assert_eq!(
        summary.saved
            + summary.skipped
            + summary.shown
            + summary.silent
            + summary.error
            + summary.wrong
            + summary.withdrawn
            + summary.hook_seen,
        MAX_EVENT_LOG_ENTRIES
    );

    Ok(())
}

#[test]
fn quote_not_found_never_echoes_raw_quote_text() -> Result<(), Box<dyn Error>> {
    let source = "fn connect() {\n    let timeout = 30;\n}\n";
    let sensitive_quote = "BEARER_SENTINEL_NEVER_ECHO_987654321";

    let err_first = validate_quotes_against_text(source, None, &[sensitive_quote.to_owned()])
        .err()
        .ok_or("expected QuoteNotFound for first quote")?;
    assert_eq!(err_first, NoteError::QuoteNotFound("quote #1".to_owned()));
    let rendered_first = err_first.to_string();
    assert!(rendered_first.contains("quote #1"));
    assert!(!rendered_first.contains(sensitive_quote));

    let err_second = validate_quotes_against_text(
        source,
        None,
        &["let timeout = 30;".to_owned(), sensitive_quote.to_owned()],
    )
    .err()
    .ok_or("expected QuoteNotFound for second quote")?;
    assert_eq!(err_second, NoteError::QuoteNotFound("quote #2".to_owned()));
    let rendered_second = err_second.to_string();
    assert!(rendered_second.contains("quote #2"));
    assert!(!rendered_second.contains(sensitive_quote));

    Ok(())
}

#[test]
fn withdraw_clears_tombstone_text_and_round_trips_empty_quotes() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = NoteStore::new(dir.path().join("notes"), dir.path().join("state"));

    let mut note = sample_code_note(
        "retire-how",
        Label::How,
        "docs/runbook.md",
        "SECRET_BODY_TEXT_441",
    )?;
    note.header.trigger_phrases = vec!["deploy secret cluster".to_owned()];
    note.header.sources[0].quotes = vec!["SECRET_QUOTE_TEXT_442".to_owned()];
    note.header.sources[0].section = Some(SectionRef {
        heading: Some("Secret Heading 443".to_owned()),
        sha256: sha256_normalized("## Secret Heading 443\nSECRET_QUOTE_TEXT_442\n"),
    });
    note.header.sources.push(Source {
        kind: SourceKind::Script,
        location: "scripts/release.sh".to_owned(),
        version: None,
        file_sha256: Some(sha256_normalized("echo SECRET_SCRIPT_444\n")),
        quotes: vec!["echo SECRET_SCRIPT_444".to_owned()],
        section: Some(SectionRef {
            heading: Some("Release Step 445".to_owned()),
            sha256: sha256_normalized("echo SECRET_SCRIPT_444\n"),
        }),
        command_claim: None,
    });
    let saved_path = store.save_note(&note)?;

    let withdrawn = store.withdraw_note(&id("retire-how")?, Some("no longer needed".to_owned()))?;
    assert_eq!(withdrawn.header.status, Status::Withdrawn);
    assert_eq!(withdrawn.body, "");
    assert_eq!(withdrawn.header.trigger_phrases, Vec::<String>::new());
    for src in &withdrawn.header.sources {
        assert_eq!(src.quotes, Vec::<String>::new());
        assert!(src.section.is_none());
    }

    let raw_on_disk = fs::read_to_string(&saved_path)?;
    for redacted in [
        "SECRET_BODY_TEXT_441",
        "SECRET_QUOTE_TEXT_442",
        "Secret Heading 443",
        "echo SECRET_SCRIPT_444",
        "Release Step 445",
        "deploy secret cluster",
    ] {
        assert!(
            !raw_on_disk.contains(redacted),
            "withdrawn tombstone leaked {redacted:?}"
        );
    }

    assert_eq!(parse_note(&raw_on_disk)?, withdrawn);
    let report = store.load_all()?;
    assert_eq!(report.corrupt, Vec::new());
    assert_eq!(report.notes, vec![withdrawn]);

    // Active and Wrong notes still reject empty quotes.
    let mut active_empty = sample_code_note("empty-active", Label::Why, "src/a.rs", "Body.")?;
    active_empty.header.sources[0].quotes.clear();
    assert!(matches!(
        serialize_note(&active_empty),
        Err(NoteError::MissingQuote(_))
    ));
    let mut wrong_empty = active_empty;
    wrong_empty.header.status = Status::Wrong;
    assert!(matches!(
        serialize_note(&wrong_empty),
        Err(NoteError::MissingQuote(_))
    ));

    Ok(())
}

#[test]
fn save_note_protects_wrong_while_replace_note_allows_replacing_wrong() -> Result<(), Box<dyn Error>>
{
    let dir = tempfile::tempdir()?;
    let store = NoteStore::new(dir.path().join("notes"), dir.path().join("state"));

    let orig = sample_code_note("guard-wrong", Label::Why, "src/a.rs", "Original claim.")?;
    let path = store.save_note(&orig)?;
    store.mark_wrong(&id("guard-wrong")?, Some("incorrect assumption".to_owned()))?;
    let raw_wrong = fs::read_to_string(&path)?;

    let updated = sample_code_note("guard-wrong", Label::Why, "src/a.rs", "Corrected claim.")?;
    assert!(matches!(
        store.save_note(&updated),
        Err(StoreError::CannotOverwriteWrong(ref got)) if got == "guard-wrong"
    ));
    assert_eq!(fs::read_to_string(&path)?, raw_wrong);

    store.replace_note(&updated)?;
    let reloaded = store.load_by_id(&id("guard-wrong")?)?;
    assert_eq!(reloaded.header.status, Status::Active);
    assert_eq!(reloaded.body, "Corrected claim.");

    store.withdraw_note(&id("guard-wrong")?, Some("retired".to_owned()))?;
    assert!(matches!(
        store.replace_note(&updated),
        Err(StoreError::CannotReviveWithdrawn(ref got)) if got == "guard-wrong"
    ));

    Ok(())
}

#[test]
fn project_lock_blocks_concurrent_acquire_and_recovers_stale_lock() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let state_dir = dir.path().join("state");

    let lock = ProjectLock::acquire(&state_dir, Duration::from_millis(200))?;
    let lock_path = lock.path().to_path_buf();
    assert!(lock_path.exists());

    // Short timeout fails with LockTimeout while lock is held.
    assert!(matches!(
        ProjectLock::acquire(&state_dir, Duration::from_millis(25)),
        Err(StoreError::LockTimeout(_))
    ));

    // EventLog::append_unlocked succeeds while holding the lock without deadlocking.
    let log = EventLog::new(state_dir.join("events.jsonl"));
    log.append_unlocked(EventEntry {
        timestamp_unix: 1,
        kind: EventKind::Saved,
        note_id: Some("n1".to_owned()),
        agent: None,
        event: Some("test".to_owned()),
        detail: "unlocked append while lock held".to_owned(),
    })?;
    assert_eq!(log.read_all()?.len(), 1);

    // Concurrent waiter blocks until the first lock is dropped, then acquires.
    let (started_tx, started_rx) = mpsc::channel();
    let acquired_flag = Arc::new(AtomicBool::new(false));
    let acquired_clone = Arc::clone(&acquired_flag);
    let waiter_dir = state_dir.clone();
    let waiter = std::thread::spawn(move || -> Result<(), String> {
        let _ = started_tx.send(());
        let _guard = ProjectLock::acquire(&waiter_dir, Duration::from_secs(2))
            .map_err(|err| err.to_string())?;
        acquired_clone.store(true, Ordering::SeqCst);
        Ok(())
    });

    started_rx.recv()?;
    std::thread::sleep(Duration::from_millis(30));
    assert!(!acquired_flag.load(Ordering::SeqCst));

    drop(lock);
    let thread_res = waiter.join().map_err(|_| "waiter thread panicked")?;
    thread_res.map_err(std::io::Error::other)?;
    assert!(acquired_flag.load(Ordering::SeqCst));
    assert!(lock_path.exists());

    // Dropping the guard releases the OS lock immediately even with zero timeout.
    let reacquired = ProjectLock::acquire(&state_dir, Duration::ZERO)?;
    log.append_batch_unlocked(&[
        EventEntry {
            timestamp_unix: 2,
            kind: EventKind::HookSeen,
            note_id: None,
            agent: None,
            event: Some("PreToolUse".to_owned()),
            detail: "batched 1".to_owned(),
        },
        EventEntry {
            timestamp_unix: 3,
            kind: EventKind::Silent,
            note_id: None,
            agent: None,
            event: Some("PreToolUse".to_owned()),
            detail: "batched 2".to_owned(),
        },
    ])?;
    assert_eq!(log.read_all()?.len(), 3);
    drop(reacquired);

    Ok(())
}

#[test]
fn oversized_serialized_note_is_rejected_before_write() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let store = NoteStore::new(dir.path().join("notes"), dir.path().join("state"));

    let huge = sample_code_note(
        "too-big",
        Label::Why,
        "src/a.rs",
        &"A".repeat(MAX_NOTE_BYTES),
    )?;
    assert!(matches!(
        store.save_note(&huge),
        Err(StoreError::Note(NoteError::NoteTooLarge {
            max_bytes: MAX_NOTE_BYTES
        }))
    ));
    assert!(!store.notes_dir().join("too-big.md").exists());

    // A note saved just below the limit refuses mark_wrong if status_reason pushes it over.
    let probe = sample_code_note("near-cap", Label::Why, "src/a.rs", "x")?;
    let overhead = serialize_note(&probe)?.len() - 1;
    let near_body = "B".repeat(MAX_NOTE_BYTES - overhead - 8);
    let near_note = sample_code_note("near-cap", Label::Why, "src/a.rs", &near_body)?;
    let near_path = store.save_note(&near_note)?;
    let raw_before = fs::read_to_string(&near_path)?;

    assert!(matches!(
        store.mark_wrong(&id("near-cap")?, Some("R".repeat(64))),
        Err(StoreError::Note(NoteError::NoteTooLarge {
            max_bytes: MAX_NOTE_BYTES
        }))
    ));
    assert_eq!(fs::read_to_string(&near_path)?, raw_before);

    Ok(())
}

#[test]
fn match_notes_exact_all_orders_active_before_wrong_without_three_note_cap(
) -> Result<(), Box<dyn Error>> {
    let active_dont = sample_code_note("active-dont", Label::Dont, "src/p.rs", "D")?;
    let active_why = sample_code_note("active-why", Label::Why, "src/p.rs", "W")?;
    let active_how = sample_code_note("active-how", Label::How, "src/p.rs", "H")?;
    let active_map = sample_code_note("active-map", Label::Map, "src/p.rs", "M")?;
    let mut wrong_dont = sample_code_note("wrong-dont", Label::Dont, "src/p.rs", "WD")?;
    wrong_dont.header.status = Status::Wrong;
    let mut wrong_why = sample_code_note("wrong-why", Label::Why, "src/p.rs", "WW")?;
    wrong_why.header.status = Status::Wrong;
    let mut withdrawn = sample_code_note("gone-dont", Label::Dont, "src/p.rs", "")?;
    withdrawn.header.status = Status::Withdrawn;

    let corpus = vec![
        wrong_dont,
        active_map,
        wrong_why,
        active_how,
        withdrawn,
        active_why,
        active_dont,
    ];
    let query = ExactMatchQuery {
        paths: vec!["src/p.rs".to_owned()],
        ..ExactMatchQuery::default()
    };

    let all = match_notes_exact_all(&corpus, &query);
    assert_eq!(
        note_ids(&all),
        vec![
            "active-dont",
            "active-why",
            "active-how",
            "active-map",
            "wrong-dont",
            "wrong-why",
        ]
    );

    let capped = match_notes_exact(&corpus, &query);
    assert_eq!(capped.len(), MAX_NOTES_PER_TARGET);
    assert_eq!(
        note_ids(&capped),
        vec!["active-dont", "active-why", "active-how"]
    );

    Ok(())
}

#[test]
fn delivery_state_pointer_upgrade_and_legacy_alias() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state/deliveries.json");

    // Pointer -> body single upgrade and reset_session clearing both sets.
    let mut state = DeliveryState::default();
    assert!(state.should_show("s1", "root", "n1", DeliveryLevel::PointersOnly));
    assert!(state.should_show("s1", "root", "n1", DeliveryLevel::FullBody));
    assert!(!state.was_shown("s1", "root", "n1"));

    state.mark_shown_level("s1", "root", "n1", DeliveryLevel::PointersOnly);
    assert!(!state.should_show("s1", "root", "n1", DeliveryLevel::PointersOnly));
    assert!(state.should_show("s1", "root", "n1", DeliveryLevel::FullBody));
    assert!(!state.was_shown("s1", "root", "n1"));

    state.save(&path)?;
    let mut reloaded = DeliveryState::load(&path)?;
    assert!(!reloaded.should_show("s1", "root", "n1", DeliveryLevel::PointersOnly));
    assert!(reloaded.should_show("s1", "root", "n1", DeliveryLevel::FullBody));

    reloaded.mark_shown_level("s1", "root", "n1", DeliveryLevel::FullBody);
    assert!(!reloaded.should_show("s1", "root", "n1", DeliveryLevel::PointersOnly));
    assert!(!reloaded.should_show("s1", "root", "n1", DeliveryLevel::FullBody));
    assert!(reloaded.was_shown("s1", "root", "n1"));

    reloaded.mark_shown_level("s1", "root", "n2", DeliveryLevel::PointersOnly);
    assert!(reloaded.check_and_mark_hold_once("s1", "root", "src/lib.rs"));
    reloaded.reset_session("s1");
    assert!(reloaded.should_show("s1", "root", "n1", DeliveryLevel::FullBody));
    assert!(reloaded.should_show("s1", "root", "n2", DeliveryLevel::PointersOnly));
    assert!(!reloaded.check_and_mark_hold_once("s1", "root", "src/lib.rs"));

    // Backwards-compatible legacy `shown_ids` JSON loads into `body_shown_ids`.
    let legacy_path = dir.path().join("state/legacy.json");
    fs::write(
        &legacy_path,
        r#"{
  "sessions": {
    "legacy-s::root": {
      "session_id": "legacy-s",
      "shown_ids": ["old-note"],
      "held_full_reads": ["src/old.rs"]
    }
  }
}"#,
    )?;
    let mut legacy = DeliveryState::load(&legacy_path)?;
    assert!(legacy.was_shown("legacy-s", "root", "old-note"));
    assert!(!legacy.should_show("legacy-s", "root", "old-note", DeliveryLevel::FullBody));
    assert!(!legacy.should_show("legacy-s", "root", "old-note", DeliveryLevel::PointersOnly));
    assert!(!legacy.check_and_mark_hold_once("legacy-s", "root", "src/old.rs"));

    Ok(())
}

#[test]
fn delivery_state_prunes_sessions_and_ids_on_mutation_and_save() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;

    // Session count cap (MAX_DELIVERY_ENTRIES) evicts oldest entries deterministically.
    let mut capped = DeliveryState::default();
    for idx in 0..(MAX_DELIVERY_ENTRIES + 12) {
        capped.mark_shown_level(
            &format!("sess-{idx:04}"),
            "root",
            "n1",
            DeliveryLevel::FullBody,
        );
    }
    assert!(!capped.was_shown("sess-0000", "root", "n1"));
    assert!(!capped.was_shown("sess-0011", "root", "n1"));
    assert!(capped.was_shown("sess-0012", "root", "n1"));
    assert!(capped.was_shown(
        &format!("sess-{:04}", MAX_DELIVERY_ENTRIES + 11),
        "root",
        "n1"
    ));

    // Per-entry ID cap (MAX_IDS_PER_ENTRY) keeps the newly added ID even if first alphabetically.
    for idx in 1..=(MAX_IDS_PER_ENTRY + 15) {
        capped.mark_shown_level(
            "big-sess",
            "root",
            &format!("note-{idx:04}"),
            DeliveryLevel::FullBody,
        );
    }
    capped.mark_shown_level(
        "big-sess",
        "root",
        "000-just-added",
        DeliveryLevel::FullBody,
    );
    assert!(capped.was_shown("big-sess", "root", "000-just-added"));

    let capped_path = dir.path().join("state/capped.json");
    capped.save(&capped_path)?;
    let raw_json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&capped_path)?)?;
    let sessions_obj = raw_json["sessions"]
        .as_object()
        .ok_or("missing sessions object")?;
    assert_eq!(sessions_obj.len(), MAX_DELIVERY_ENTRIES);
    let body_ids = sessions_obj["big-sess::root"]["body_shown_ids"]
        .as_array()
        .ok_or("missing body_shown_ids")?;
    assert_eq!(body_ids.len(), MAX_IDS_PER_ENTRY);

    // Saving a manually constructed oversized JSON state prunes both caps on write.
    let oversized_path = dir.path().join("state/oversized.json");
    let mut big_sessions = serde_json::Map::new();
    for idx in 0..(MAX_DELIVERY_ENTRIES + 5) {
        let ids: Vec<serde_json::Value> = if idx == MAX_DELIVERY_ENTRIES + 4 {
            (0..(MAX_IDS_PER_ENTRY + 5))
                .map(|j| serde_json::Value::String(format!("id-{j:04}")))
                .collect()
        } else {
            vec![serde_json::Value::String("id-0000".to_owned())]
        };
        big_sessions.insert(
            format!("s-{idx:04}::root"),
            serde_json::json!({
                "session_id": format!("s-{idx:04}"),
                "last_seen_seq": idx + 1,
                "body_shown_ids": ids,
            }),
        );
    }
    fs::write(
        &oversized_path,
        serde_json::to_vec(&serde_json::json!({ "sessions": big_sessions }))?,
    )?;
    let loaded_oversized = DeliveryState::load(&oversized_path)?;
    loaded_oversized.save(&oversized_path)?;
    let pruned_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&oversized_path)?)?;
    let pruned_sessions = pruned_json["sessions"]
        .as_object()
        .ok_or("missing pruned sessions")?;
    assert_eq!(pruned_sessions.len(), MAX_DELIVERY_ENTRIES);
    let newest_key = format!("s-{:04}::root", MAX_DELIVERY_ENTRIES + 4);
    assert_eq!(
        pruned_sessions[&newest_key]["body_shown_ids"]
            .as_array()
            .map(Vec::len),
        Some(MAX_IDS_PER_ENTRY)
    );

    Ok(())
}

#[test]
fn event_log_skips_corrupt_lines_counts_them_and_continues_appending() -> Result<(), Box<dyn Error>>
{
    let dir = tempfile::tempdir()?;
    let log_path = dir.path().join("state/events.jsonl");
    fs::create_dir_all(dir.path().join("state"))?;

    let valid_1 = serde_json::to_string(&EventEntry {
        timestamp_unix: 10,
        kind: EventKind::HookSeen,
        note_id: None,
        agent: Some("claude".to_owned()),
        event: Some("PreToolUse".to_owned()),
        detail: "first valid".to_owned(),
    })?;
    let valid_2 = serde_json::to_string(&EventEntry {
        timestamp_unix: 20,
        kind: EventKind::Shown,
        note_id: Some("note-1".to_owned()),
        agent: Some("claude".to_owned()),
        event: Some("PreToolUse".to_owned()),
        detail: "second valid".to_owned(),
    })?;

    let mut raw = Vec::new();
    raw.extend_from_slice(valid_1.as_bytes());
    raw.extend_from_slice(b"\n{truncated json line\n\n");
    raw.extend_from_slice(b"\xff\xfe bad utf8 line\n");
    raw.extend_from_slice(valid_2.as_bytes());
    raw.push(b'\n');
    fs::write(&log_path, &raw)?;

    let log = EventLog::new(log_path);
    let loaded = log.read_all()?;
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].detail, "first valid");
    assert_eq!(loaded[1].detail, "second valid");

    let summary = log.summarize()?;
    assert_eq!(summary.total, 2);
    assert_eq!(summary.hook_seen, 1);
    assert_eq!(summary.shown, 1);
    assert_eq!(summary.corrupt_lines, 2);
    assert!(summary.recent_hook_without_save);

    log.append(EventEntry {
        timestamp_unix: 30,
        kind: EventKind::Saved,
        note_id: Some("note-2".to_owned()),
        agent: None,
        event: Some("keep".to_owned()),
        detail: "recovered append".to_owned(),
    })?;

    let after = log.read_all()?;
    assert_eq!(after.len(), 3);
    assert_eq!(after[2].detail, "recovered append");
    let after_summary = log.summarize()?;
    assert_eq!(after_summary.total, 3);
    assert_eq!(after_summary.saved, 1);
    assert_eq!(after_summary.corrupt_lines, 0);
    assert!(!after_summary.recent_hook_without_save);

    Ok(())
}

fn mk_event(
    ts: u64,
    kind: EventKind,
    agent: Option<&str>,
    note_id: Option<&str>,
    detail: &str,
) -> EventEntry {
    EventEntry {
        timestamp_unix: ts,
        kind,
        note_id: note_id.map(str::to_owned),
        agent: agent.map(str::to_owned),
        event: Some(if matches!(kind, EventKind::ManualShow) {
            "cli:show".to_owned()
        } else {
            "PreToolUse".to_owned()
        }),
        detail: detail.to_owned(),
    }
}

#[test]
fn manual_show_serde_and_legacy_event_summary_defaults() -> Result<(), Box<dyn Error>> {
    let encoded_kind = serde_json::to_string(&EventKind::ManualShow)?;
    assert_eq!(encoded_kind, "\"manual_show\"");
    assert_eq!(
        serde_json::from_str::<EventKind>(&encoded_kind)?,
        EventKind::ManualShow
    );

    let legacy_summary: passdown::store::EventSummary = serde_json::from_str(
        r#"{"total":3,"saved":1,"skipped":0,"shown":1,"silent":1,"error":0,"wrong":0,"withdrawn":0,"hook_seen":0,"recent_hook_without_save":false}"#,
    )?;
    assert_eq!(legacy_summary.manual_show, 0);
    assert_eq!(legacy_summary.pointers_emitted, 0);
    assert_eq!(legacy_summary.pointers_without_show, 0);
    assert_eq!(legacy_summary.drift_pointers_only, 0);
    assert_eq!(legacy_summary.corrupt_lines, 0);
    assert!(legacy_summary.silent_reasons.is_empty());
    Ok(())
}

#[test]
fn event_summary_normalizes_silent_reasons_without_leaking_details() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let log = EventLog::new(tmp.path().join("events.jsonl"));
    assert!(log.summarize()?.silent_reasons.is_empty());

    let fake_token = ["gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2"].concat();
    let poisoned = format!("note=secret-id path=/abs/private.rs token={fake_token}");
    for (ts, kind, detail) in [
        (1, EventKind::Silent, "no matching notes"),
        (2, EventKind::Silent, "no matching notes"),
        (3, EventKind::Silent, "no unshown matching notes"),
        (
            4,
            EventKind::Silent,
            "agy PostToolUse missing overwrite base text",
        ),
        (5, EventKind::Silent, "no matching notes "),
        (6, EventKind::Silent, poisoned.as_str()),
        (7, EventKind::Shown, "no matching notes"),
    ] {
        log.append(mk_event(ts, kind, Some("claude"), None, detail))?;
    }

    // Write one raw unredacted poisoned line directly to mimic a tampered events.jsonl.
    let raw_line = serde_json::json!({
        "timestamp_unix": 8,
        "kind": "silent",
        "detail": poisoned,
    });
    let mut existing = fs::read_to_string(log.path())?;
    existing.push_str(&raw_line.to_string());
    existing.push('\n');
    fs::write(log.path(), existing)?;

    let summary = log.summarize()?;
    assert_eq!(summary.silent, 7);
    assert_eq!(
        summary.silent_reasons,
        BTreeMap::from([
            ("missing overwrite base text".to_owned(), 1),
            ("no matching notes".to_owned(), 2),
            ("no unshown matching notes".to_owned(), 1),
            ("other".to_owned(), 3),
        ])
    );

    let encoded = serde_json::to_string(&summary)?;
    for forbidden in [
        "secret-id",
        "/abs/private.rs",
        "agy PostToolUse",
        fake_token.as_str(),
    ] {
        assert!(!encoded.contains(forbidden), "leaked {forbidden:?}");
    }
    Ok(())
}

#[test]
fn event_summary_tracks_manual_show_and_unfollowed_pointers() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let log = EventLog::new(tmp.path().join("events.jsonl"));

    // ManualShow alone must not increment hooks-only `shown` or trigger `recent_hook_without_save`.
    log.append(mk_event(
        10,
        EventKind::ManualShow,
        None,
        Some("note-a"),
        "show",
    ))?;
    let manual_only = log.summarize()?;
    assert_eq!(manual_only.shown, 0);
    assert_eq!(manual_only.manual_show, 1);
    assert_eq!(manual_only.pointers_emitted, 0);
    assert_eq!(manual_only.pointers_without_show, 0);
    assert_eq!(manual_only.drift_pointers_only, 0);
    assert!(!manual_only.recent_hook_without_save);

    let long_hold_once = format!(
        "delivery=pointers_only hold-once map for src/{}/map.rs",
        "a".repeat(180)
    );
    let spoof = "delivery=full_body hold-once map for docs/delivery=pointers_only.md";
    for (ts, agent, note_id, detail) in [
        // Non-pointer and non-Codex deliveries must not count as unfollowed pointers.
        (
            20,
            Some("claude"),
            Some("note-full"),
            "verdict=valid delivery=full_body",
        ),
        (
            21,
            Some("claude"),
            Some("c-stale"),
            "verdict=pointers_only delivery=pointers_only",
        ),
        (
            22,
            Some("agy"),
            Some("a-stale"),
            "verdict=pointers_only delivery=pointers_only",
        ),
        (23, Some("codex"), Some("spoof"), spoof),
        // Real Codex pointer deliveries (including long-path hold-once) must count.
        (
            24,
            Some("codex"),
            Some("note-a"),
            "verdict=valid delivery=pointers_only",
        ),
        (25, Some("codex"), Some("note-a"), long_hold_once.as_str()),
        (
            26,
            Some("codex"),
            Some("note-b"),
            "verdict=pointers_only delivery=pointers_only",
        ),
        (
            27,
            Some("codex"),
            None,
            "verdict=valid delivery=pointers_only",
        ),
        (
            28,
            Some("codex"),
            Some("[redacted]"),
            "verdict=valid delivery=pointers_only",
        ),
    ] {
        log.append(mk_event(ts, EventKind::Shown, agent, note_id, detail))?;
    }

    let before_show = log.summarize()?;
    assert_eq!(before_show.shown, 9);
    assert_eq!(before_show.manual_show, 1);
    assert_eq!(before_show.pointers_emitted, 5);
    assert_eq!(before_show.pointers_without_show, 5);
    assert_eq!(before_show.drift_pointers_only, 2);
    assert!(before_show.recent_hook_without_save);

    // ManualShow clears note-a (2 -> 0); None and [redacted] never clear unattributed pointers.
    for (ts, note_id) in [(30, Some("note-a")), (31, None), (32, Some("[redacted]"))] {
        log.append(mk_event(ts, EventKind::ManualShow, None, note_id, "show"))?;
    }
    let after_clear = log.summarize()?;
    assert_eq!(after_clear.shown, 9);
    assert_eq!(after_clear.manual_show, 4);
    assert_eq!(after_clear.pointers_emitted, 5);
    assert_eq!(after_clear.pointers_without_show, 3);
    assert_eq!(after_clear.drift_pointers_only, 2);

    log.append(mk_event(
        40,
        EventKind::Shown,
        Some("codex"),
        Some("note-a"),
        "verdict=valid delivery=pointers_only",
    ))?;
    let after_reemit = log.summarize()?;
    assert_eq!(after_reemit.shown, 10);
    assert_eq!(after_reemit.manual_show, 4);
    assert_eq!(after_reemit.pointers_emitted, 6);
    assert_eq!(after_reemit.pointers_without_show, 4);
    assert_eq!(after_reemit.drift_pointers_only, 2);
    Ok(())
}

#[test]
fn drift_pointers_only_counts_non_codex_and_exposes_status_telemetry() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    common::make_git_repo(&repo, "main", Some("https://example.test/org/drift.git"))?;
    let paths = passdown::project::init_project(&repo, &data)?;
    let log = EventLog::new(paths.state_dir.join("events.jsonl"));

    for (ts, agent, note_id, detail) in [
        (
            1,
            Some("claude"),
            Some("c-drift"),
            "verdict=pointers_only delivery=pointers_only",
        ),
        (
            2,
            Some("agy"),
            Some("a-hold"),
            "delivery=pointers_only hold-once map for src/a.rs",
        ),
        (
            3,
            Some("claude"),
            Some("spoof-1"),
            "delivery=full_body hold-once map for docs/delivery=pointers_only.md",
        ),
        (
            4,
            Some("claude"),
            Some("spoof-2"),
            "note=x delivery=pointers_only",
        ),
        (
            5,
            Some("agy"),
            Some("spoof-3"),
            "verdict=pointers_only delivery=pointers_only_extra",
        ),
    ] {
        log.append(mk_event(ts, EventKind::Shown, agent, note_id, detail))?;
    }

    let summary = log.summarize()?;
    assert_eq!(summary.drift_pointers_only, 2);
    assert_eq!(summary.pointers_emitted, 0);
    assert_eq!(summary.pointers_without_show, 0);

    let r = common::path_str(&repo)?;
    let d = common::path_str(&data)?;
    let status_json_out = common::run_cli_full(
        &["status", "--repo", r, "--data-dir", d, "--format", "json"],
        b"",
        None,
        &[],
    )?;
    assert!(status_json_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_json_out.stdout)?;
    assert_eq!(status_json["events"]["drift_pointers_only"], 2);
    assert_eq!(status_json["events"]["pointers_emitted"], 0);
    assert_eq!(status_json["events"]["pointers_without_show"], 0);

    let status_plain_out = common::run_cli_full(
        &["status", "--repo", r, "--data-dir", d, "--format", "plain"],
        b"",
        None,
        &[],
    )?;
    assert!(status_plain_out.status.success());
    let plain = String::from_utf8(status_plain_out.stdout)?;
    assert!(plain.contains("drift_pointers_only=2"), "{plain}");
    assert!(plain.contains("pointers_emitted=0"), "{plain}");
    assert!(plain.contains("pointers_without_show=0"), "{plain}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_state_files_use_0600_mode() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    common::make_git_repo(&repo, "main", Some("https://example.test/org/perms.git"))?;
    let paths = passdown::project::init_project(&repo, &data)?;
    let store = NoteStore::new(paths.notes_dir.clone(), paths.state_dir.clone());
    let note_path = store.save_note(&sample_code_note(
        "perm-note",
        Label::Why,
        "src/lib.rs",
        "Private note.",
    )?)?;

    let events_path = paths.state_dir.join("events.jsonl");
    write_file(&events_path, "{not-valid-json\n")?;
    let log = EventLog::new(events_path.clone());
    log.append(mk_event(1, EventKind::Saved, None, Some("perm-note"), "ok"))?;
    let corrupt_path = paths.state_dir.join("events.jsonl.corrupt");

    let deliveries_path = paths.state_dir.join("deliveries.json");
    DeliveryState::default().save(&deliveries_path)?;

    let receipts_path = paths.state_dir.join("external_receipts.json");
    passdown::receipts::ExternalReceiptCache::default().save(&receipts_path, 1_700_000_000)?;

    let payload = serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": "s-perms",
        "cwd": common::path_str(&repo)?,
        "prompt": "hello",
    });
    let hook_out = common::run_cli_full(
        &[
            "hook",
            "claude",
            "UserPromptSubmit",
            "--data-dir",
            common::path_str(&data)?,
        ],
        payload.to_string().as_bytes(),
        None,
        &[],
    )?;
    assert!(hook_out.status.success());
    let hooks_seen_path = paths.state_dir.join("hooks_seen.json");

    for path in [
        paths.config_path(),
        note_path,
        events_path,
        corrupt_path,
        deliveries_path,
        receipts_path,
        hooks_seen_path,
    ] {
        let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(
            mode,
            0o600,
            "expected 0600 on {}, got {mode:o}",
            path.display()
        );
    }
    Ok(())
}

fn make_command_note(id: &str, token: &str, body: &str) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Dont,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: "2026-12-26".parse::<CalendarDate>()?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Command,
                value: token.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Command,
                location: token.to_owned(),
                version: None,
                file_sha256: None,
                quotes: Vec::new(),
                section: None,
                command_claim: None,
            }],
        },
        body: body.to_owned(),
    })
}

#[test]
fn error_matching_uses_token_bounded_lines() -> Result<(), Box<dyn Error>> {
    let quota = make_command_note("err-quota", "ERR_DISK_QUOTA_EXCEEDED", "Clear cache.")?;
    let short_note = make_command_note("err-short", "ERR", "Short token.")?;
    let candidates = [quota, short_note];
    let hits = match_notes_exact(
        &candidates,
        &ExactMatchQuery {
            errors: vec!["Exit code 1\nERR_DISK_QUOTA_EXCEEDED: /var full".to_owned()],
            ..ExactMatchQuery::default()
        },
    );
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].header.id.as_str(), "err-quota");

    let prefix_only = [
        make_command_note("err-prefix", "ERR_DISK", "Prefix.")?,
        make_command_note("err-make", "make", "Generic make.")?,
        make_command_note("err-node", "node", "Generic node.")?,
        make_command_note("err-cargo", "cargo", "Generic cargo.")?,
    ];
    assert_eq!(
        match_notes_exact(
            &prefix_only,
            &ExactMatchQuery {
                errors: vec![
                    "ERR_DISK_QUOTA_EXCEEDED: /var full".to_owned(),
                    "help: make this binding mutable".to_owned(),
                    "node:internal/modules/cjs/loader:123".to_owned(),
                    "cargo-deny check failed".to_owned(),
                ],
                ..ExactMatchQuery::default()
            },
        ),
        [] as [&Note; 0]
    );
    let enoent = [
        make_command_note("err-enoent", "ENOENT", "Check path.")?,
        make_command_note("err-e0502", "E0502", "Check borrow scope.")?,
    ];
    assert_eq!(
        match_notes_exact(
            &enoent,
            &ExactMatchQuery {
                errors: vec!["open failed: ENOENT: no such file".to_owned()],
                ..ExactMatchQuery::default()
            },
        )
        .len(),
        1
    );
    let e0502_hits = match_notes_exact(
        &enoent,
        &ExactMatchQuery {
            errors: vec!["error[E0502]: cannot borrow as mutable".to_owned()],
            ..ExactMatchQuery::default()
        },
    );
    assert_eq!(e0502_hits.len(), 1);
    assert_eq!(e0502_hits[0].header.id.as_str(), "err-e0502");
    Ok(())
}

#[test]
fn corrupt_events_are_quarantined_and_preserved_on_append() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let log_path = tmp.path().join("state/events.jsonl");
    write_file(&log_path, "{broken json line\n")?;
    let log = EventLog::new(log_path);
    log.append(EventEntry {
        timestamp_unix: 100,
        kind: EventKind::Saved,
        note_id: None,
        agent: None,
        event: None,
        detail: "ok".to_owned(),
    })?;
    let corrupt_backup = tmp.path().join("state/events.jsonl.corrupt");
    assert_eq!(fs::read_to_string(&corrupt_backup)?, "{broken json line\n");
    assert_eq!(log.summarize()?.corrupt_lines, 0);
    Ok(())
}

#[test]
fn missing_quote_reports_source_location_and_flag_like_note_id_rejected() {
    assert!(NoteId::parse("-").is_err());
    assert!(NoteId::parse("--evil").is_err());
    assert_eq!(
        validate_quotes_for_source("docs/runbook.md", "hello\n", None, &[]),
        Err(NoteError::MissingQuote("docs/runbook.md".to_owned()))
    );
}

#[test]
fn init_project_rejects_data_dir_inside_checkout_gitdir_and_symlinks() -> Result<(), Box<dyn Error>>
{
    use passdown::project::{init_project, ProjectError};

    let tmp = tempfile::tempdir()?;
    let primary = tmp.path().join("primary");
    common::make_git_repo(
        &primary,
        "main",
        Some("https://github.com/example/init-guard.git"),
    )?;
    let wt = tmp.path().join("wt");
    let wt_gitdir = primary.join(".git/worktrees/wt");
    fs::create_dir_all(&wt_gitdir)?;
    write_file(&wt_gitdir.join("HEAD"), "ref: refs/heads/topic\n")?;
    write_file(&wt_gitdir.join("commondir"), "../..\n")?;
    fs::create_dir_all(&wt)?;
    write_file(
        &wt.join(".git"),
        &format!("gitdir: {}\n", wt_gitdir.display()),
    )?;

    let bad_inside = [
        primary.clone(),
        primary.join("nested/data"),
        primary.join("a/../b"),
        primary.join(".git/passdown-data"),
        wt.clone(),
        wt.join("data"),
    ];
    for target in &bad_inside {
        let err = init_project(&wt, target)
            .err()
            .ok_or("expected rejection for repo-contained data_dir")?;
        assert!(
            matches!(err, ProjectError::DataDirInsideRepository { .. }),
            "unexpected error for {}: {err:?}",
            target.display()
        );
        if target != &primary && target != &wt {
            assert!(
                !target.exists(),
                "init_project must not create {}",
                target.display()
            );
        }
    }
    assert!(!primary.join("projects").exists());
    assert!(!wt.join("projects").exists());
    assert!(!primary.join("nested").exists());
    assert!(!primary.join("b").exists());
    assert!(!primary.join(".git/passdown-data").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn init_project_rejects_symlink_escapes_and_preserves_caller_path() -> Result<(), Box<dyn Error>> {
    use passdown::project::{discover_repo, init_project, load_project, ProjectError};

    let tmp = tempfile::tempdir()?;
    let primary = tmp.path().join("primary");
    common::make_git_repo(
        &primary,
        "main",
        Some("https://github.com/example/init-symlink.git"),
    )?;

    let link_to_repo = tmp.path().join("link-to-repo");
    std::os::unix::fs::symlink(&primary, &link_to_repo)?;
    assert!(matches!(
        init_project(&primary, &link_to_repo.join("future-store")),
        Err(ProjectError::DataDirInsideRepository { .. })
    ));
    assert!(!primary.join("future-store").exists());

    let repo_sub = primary.join("sub");
    fs::create_dir_all(&repo_sub)?;
    let link_to_sub = tmp.path().join("link-to-sub");
    std::os::unix::fs::symlink(&repo_sub, &link_to_sub)?;
    assert!(matches!(
        init_project(&primary, &link_to_sub.join("../escaped-store")),
        Err(ProjectError::DataDirInsideRepository { .. })
    ));
    assert!(!primary.join("escaped-store").exists());

    let dangling_via_sub = tmp.path().join("dangling-via-sub");
    std::os::unix::fs::symlink(link_to_sub.join("../dangling-store"), &dangling_via_sub)?;
    assert!(matches!(
        init_project(&primary, &dangling_via_sub),
        Err(ProjectError::DataDirInsideRepository { .. })
    ));
    assert!(!primary.join("dangling-store").exists());

    let dangling_into_repo = tmp.path().join("dangling-into-repo");
    std::os::unix::fs::symlink(primary.join("dangling-target"), &dangling_into_repo)?;
    assert!(matches!(
        init_project(&primary, &dangling_into_repo.join("store")),
        Err(ProjectError::DataDirInsideRepository { .. })
    ));
    assert!(!primary.join("dangling-target").exists());

    let info = discover_repo(&primary)?.ok_or("missing repo")?;
    let outside_data = tmp.path().join("outside-data");
    let slot_parent = outside_data.join("projects");
    fs::create_dir_all(&slot_parent)?;
    std::os::unix::fs::symlink(
        primary.join("slot-escape"),
        slot_parent.join(&info.project_id),
    )?;
    assert!(matches!(
        init_project(&primary, &outside_data),
        Err(ProjectError::DataDirInsideRepository { .. })
    ));
    assert!(!primary.join("slot-escape").exists());

    // Symlinked data_dir outside the repo succeeds and keeps caller-path parity with load_project.
    let real_outside = tmp.path().join("real-outside");
    fs::create_dir_all(&real_outside)?;
    let link_outside = tmp.path().join("link-outside");
    std::os::unix::fs::symlink(&real_outside, &link_outside)?;
    let init_paths = init_project(&primary, &link_outside)?;
    let (_, _, loaded_paths) = load_project(&primary, &link_outside)?.ok_or("missing project")?;
    assert_eq!(init_paths, loaded_paths);
    assert!(init_paths.root_dir.starts_with(&link_outside));

    let real_sub = real_outside.join("sub");
    fs::create_dir_all(&real_sub)?;
    let link_sub = tmp.path().join("link-sub");
    std::os::unix::fs::symlink(&real_sub, &link_sub)?;
    let sub_parent_store = link_sub.join("../store");
    let sub_init = init_project(&primary, &sub_parent_store)?;
    let (_, _, sub_loaded) = load_project(&primary, &sub_parent_store)?
        .ok_or("missing project via link_sub/../store")?;
    assert_eq!(sub_init, sub_loaded);
    Ok(())
}

#[test]
fn init_project_rejects_invalid_parent_traversal_for_load_parity() -> Result<(), Box<dyn Error>> {
    use passdown::project::{init_project, load_project, ProjectError};

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    common::make_git_repo(
        &repo,
        "main",
        Some("https://github.com/example/parent-parity.git"),
    )?;

    let missing_via_parent = tmp.path().join("missing/../store");
    assert!(matches!(
        init_project(&repo, &missing_via_parent),
        Err(ProjectError::Io(_))
    ));
    assert!(!tmp.path().join("missing").exists());
    assert!(!tmp.path().join("store").exists());
    assert!(load_project(&repo, &missing_via_parent)?.is_none());

    let blocker = tmp.path().join("blocker.txt");
    write_file(&blocker, "not a directory\n")?;
    let file_via_parent = blocker.join("../store");
    assert!(matches!(
        init_project(&repo, &file_via_parent),
        Err(ProjectError::Io(_))
    ));
    assert!(!tmp.path().join("store").exists());

    let existing = tmp.path().join("existing");
    fs::create_dir_all(&existing)?;
    let valid_via_parent = existing.join("../store");
    let init_paths = init_project(&repo, &valid_via_parent)?;
    let (_, _, loaded_paths) =
        load_project(&repo, &valid_via_parent)?.ok_or("expected project via existing/../store")?;
    assert_eq!(loaded_paths, init_paths);

    // Repo-containment error still takes priority when an invalid parent resolves inside the repo.
    let inside_via_missing = repo.join("missing/../sub/x");
    assert!(matches!(
        init_project(&repo, &inside_via_missing),
        Err(ProjectError::DataDirInsideRepository { .. })
    ));
    assert!(!repo.join("missing").exists());
    assert!(!repo.join("sub").exists());
    Ok(())
}

#[test]
fn suffixless_relative_git_remotes_resolve_against_repo_base_preserving_case(
) -> Result<(), Box<dyn Error>> {
    use passdown::project::{compute_project_id, discover_repo, normalize_remote_url};

    let tmp = tempfile::tempdir()?;
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    common::make_git_repo(&repo_a, "main", Some("vendor/Origin"))?;
    common::make_git_repo(&repo_b, "main", Some("vendor/Origin"))?;

    let info_a = discover_repo(&repo_a)?.ok_or("missing repo_a")?;
    let info_b = discover_repo(&repo_b)?.ok_or("missing repo_b")?;
    assert_ne!(info_a.project_id, info_b.project_id);
    assert_ne!(info_a.remote_url, info_b.remote_url);
    assert!(info_a
        .remote_url
        .as_deref()
        .is_some_and(|u| u.ends_with("/repo-a/vendor/Origin")));
    assert!(info_b
        .remote_url
        .as_deref()
        .is_some_and(|u| u.ends_with("/repo-b/vendor/Origin")));

    let upper_id = compute_project_id(Some("vendor/Origin"), &info_a.common_dir);
    let lower_id = compute_project_id(Some("vendor/origin"), &info_a.common_dir);
    assert_eq!(info_a.project_id, upper_id);
    assert_ne!(upper_id, lower_id);

    // Public identifier normalization stays idempotent on already-normalized network IDs.
    assert_eq!(
        normalize_remote_url("github.com/org/repo"),
        "github.com/org/repo"
    );

    // Raw remotes shaped like `host:1234/Repo.git` preserve prior `host:1234/repo` identity across clones.
    let clone_a = tmp.path().join("clone-a");
    let clone_b = tmp.path().join("clone-b");
    common::make_git_repo(&clone_a, "main", Some("work:1234/Repo.git"))?;
    common::make_git_repo(&clone_b, "main", Some("work:1234/Repo.git"))?;
    let ca = discover_repo(&clone_a)?.ok_or("missing clone_a")?;
    let cb = discover_repo(&clone_b)?.ok_or("missing clone_b")?;
    assert_eq!(ca.remote_url.as_deref(), Some("work:1234/repo"));
    assert_eq!(cb.remote_url.as_deref(), Some("work:1234/repo"));
    assert_eq!(ca.project_id, cb.project_id);
    Ok(())
}

#[test]
fn save_project_config_enforces_max_bytes_before_write() -> Result<(), Box<dyn Error>> {
    use passdown::project::{init_project, load_project_config, save_project_config, ProjectError};

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    common::make_git_repo(
        &repo,
        "main",
        Some("https://github.com/example/cfg-size.git"),
    )?;
    let paths = init_project(&repo, &data)?;
    let orig_bytes = fs::read_to_string(paths.config_path())?;
    let mut cfg = load_project_config(&paths)?.ok_or("missing config")?;
    cfg.dismissed_review_ids = (0..1_200)
        .map(|i| format!("dismissed-review-note-identifier-padding-{i:06}"))
        .collect();

    let err = save_project_config(&paths, &cfg)
        .err()
        .ok_or("expected oversized config error")?;
    assert!(matches!(err, ProjectError::InvalidProjectConfig { .. }));
    assert_eq!(fs::read_to_string(paths.config_path())?, orig_bytes);
    assert!(load_project_config(&paths)?.is_some());
    Ok(())
}

#[cfg(unix)]
#[test]
fn load_all_layered_records_unreadable_extra_dir_as_corrupt() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir()?;
    let priv_notes = tmp.path().join("priv/notes");
    let priv_state = tmp.path().join("priv/state");
    let extra_notes = tmp.path().join("repo/.passdown/notes");
    fs::create_dir_all(&priv_notes)?;
    fs::create_dir_all(&priv_state)?;
    fs::create_dir_all(&extra_notes)?;

    let store = NoteStore::new(priv_notes, priv_state);
    store.save_note(&sample_code_note(
        "priv-keep",
        Label::Why,
        "src/lib.rs",
        "Private note survives unreadable secondary layer.",
    )?)?;

    let orig_mode = fs::metadata(&extra_notes)?.permissions();
    fs::set_permissions(&extra_notes, fs::Permissions::from_mode(0o000))?;
    let root_bypass = fs::read_dir(&extra_notes).is_ok();
    if root_bypass {
        fs::set_permissions(&extra_notes, orig_mode)?;
        return Ok(());
    }
    let result = store.load_all_layered(std::slice::from_ref(&extra_notes));
    fs::set_permissions(&extra_notes, orig_mode)?;

    let report = result?;
    assert_eq!(report.notes.len(), 1);
    assert_eq!(report.notes[0].header.id.as_str(), "priv-keep");
    assert_eq!(report.corrupt.len(), 1);
    assert_eq!(report.corrupt[0].file_name, ".passdown/notes");
    Ok(())
}

#[test]
fn check_note_caps_sources_per_note() -> Result<(), Box<dyn Error>> {
    use passdown::truth_check::MAX_SOURCES_PER_NOTE;

    let mk_cmd_note = |count: usize| -> Result<Note, Box<dyn Error>> {
        let mut n = sample_code_note("many-src", Label::How, "src/lib.rs", "Check command.")?;
        n.header.last_worked_on = Some(date(2026, 12, 20)?);
        n.header.sources = (0..count)
            .map(|i| Source {
                kind: SourceKind::Command,
                location: format!("cmd-{i}"),
                version: None,
                file_sha256: None,
                quotes: Vec::new(),
                section: None,
                command_claim: None,
            })
            .collect();
        Ok(n)
    };

    let opts = CheckOptions {
        repo_root: None,
        today: date(2026, 12, 26)?,
        audience: Audience::SelfAuthor,
        blind_review: false,
        external_snapshots: &[],
    };

    let at_limit = check_note(&mk_cmd_note(MAX_SOURCES_PER_NOTE)?, &opts);
    assert!(matches!(at_limit.verdict, Verdict::UncheckedHow { .. }));
    assert!(at_limit.body.is_some());

    let over_limit = check_note(&mk_cmd_note(MAX_SOURCES_PER_NOTE + 1)?, &opts);
    match over_limit.verdict {
        Verdict::PointersOnly { reason } => {
            assert!(reason.contains(&MAX_SOURCES_PER_NOTE.to_string()));
        }
        other => return Err(format!("expected PointersOnly, got {other:?}").into()),
    }
    assert!(over_limit.body.is_none());
    Ok(())
}

#[test]
fn glob_pin_validation_bounds_and_store_matching() -> Result<(), Box<dyn Error>> {
    use passdown::guards::{
        bounded_glob_matches, validate_bounded_pin_glob, MAX_GLOB_DP_CELLS, MAX_GLOB_PATH_BYTES,
        MAX_GLOB_PATH_SEGMENTS, MAX_GLOB_PATTERN_BYTES, MAX_GLOB_SEGMENTS, MAX_GLOB_WILDCARDS,
    };
    use passdown::note::MAX_GLOB_PINS_PER_NOTE;

    assert_eq!(
        validate_bounded_pin_glob("./src/api/**/*.ts").ok(),
        Some("src/api/**/*.ts".to_owned())
    );
    for bad in [
        "../outside/*.ts",
        "/abs/*.ts",
        r"src\api\*.ts",
        "C:/src/*.ts",
        &format!("src/{}.ts", "a".repeat(MAX_GLOB_PATTERN_BYTES)),
        &vec!["a"; MAX_GLOB_SEGMENTS + 1].join("/"),
        &vec!["*"; MAX_GLOB_WILDCARDS + 1].join("/"),
    ] {
        assert!(validate_bounded_pin_glob(bad).is_err(), "bad={bad}");
    }

    assert!(bounded_glob_matches("src/api/**/*.ts", "src/api/index.ts"));
    assert!(bounded_glob_matches(
        "src/api/**/*.ts",
        "src/api/v1/users.ts"
    ));
    assert!(!bounded_glob_matches("src/api/**/*.ts", "src/web/users.ts"));
    assert!(!bounded_glob_matches(
        "src/api/**/*.ts",
        "src/api/v1/users.rs"
    ));
    let long_path = format!("src/api/{}.ts", "a".repeat(MAX_GLOB_PATH_BYTES));
    assert!(!bounded_glob_matches("src/api/**/*.ts", &long_path));
    const {
        assert!(MAX_GLOB_SEGMENTS * (MAX_GLOB_PATH_SEGMENTS + 1) > MAX_GLOB_DP_CELLS);
    }
    let dp_heavy_glob = vec!["**"; MAX_GLOB_SEGMENTS].join("/");
    let dp_heavy_path = vec!["a"; MAX_GLOB_PATH_SEGMENTS + 1].join("/");
    assert!(!bounded_glob_matches(&dp_heavy_glob, &dp_heavy_path));

    assert!(!bounded_glob_matches(
        "a/*/*/*/*/*/*/*/*",
        "a/b/c/d/e/f/g/h/i/j/k/l"
    ));

    for unsupported in ["src/api/*.{ts,tsx}", "src/api/?.ts"] {
        let mut bad = sample_code_note("bad-syntax", Label::Why, "src/lib.rs", "Body.")?;
        bad.header.pinned_to = vec![PinTarget {
            kind: PinKind::Glob,
            value: unsupported.to_owned(),
        }];
        let err = serialize_note(&bad)
            .err()
            .ok_or("expected InvalidGlob for unsupported syntax")?;
        assert!(
            matches!(err, NoteError::InvalidGlob(ref msg) if msg.contains("only `*` and `**`")),
            "pattern={unsupported} err={err}"
        );
    }

    let mut brackets = sample_code_note("nextjs-glob", Label::Why, "src/lib.rs", "Body.")?;
    brackets.header.pinned_to = vec![PinTarget {
        kind: PinKind::Glob,
        value: "src/app/[id]/**".to_owned(),
    }];
    assert!(serialize_note(&brackets).is_ok());

    let mut secret_glob = sample_code_note("secret-glob", Label::Why, "src/lib.rs", "Body.")?;
    let tok = ["ghp", "_", &"a1b2c3d4".repeat(5)].concat();
    secret_glob.header.pinned_to = vec![PinTarget {
        kind: PinKind::Glob,
        value: format!("src/{tok}/*.rs"),
    }];
    assert!(passdown::secrets::scan_note(&secret_glob).has_secrets());

    let mut invalid_glob = sample_code_note("bad-glob", Label::Why, "src/lib.rs", "Body.")?;
    invalid_glob.header.pinned_to = vec![PinTarget {
        kind: PinKind::Glob,
        value: r"src\api\*.ts".to_owned(),
    }];
    assert!(matches!(
        serialize_note(&invalid_glob),
        Err(NoteError::InvalidGlob(_))
    ));

    let mut too_many = sample_code_note("too-many-globs", Label::Why, "src/lib.rs", "Body.")?;
    too_many.header.pinned_to = (0..=MAX_GLOB_PINS_PER_NOTE)
        .map(|i| PinTarget {
            kind: PinKind::Glob,
            value: format!("src/p{i}/*.rs"),
        })
        .collect();
    assert!(matches!(
        serialize_note(&too_many),
        Err(NoteError::TooManyGlobPins { max }) if max == MAX_GLOB_PINS_PER_NOTE
    ));

    let mut glob_note = sample_code_note("glob-api", Label::Why, "src/api/index.ts", "Use types.")?;
    glob_note.header.pinned_to = vec![PinTarget {
        kind: PinKind::Glob,
        value: "src/api/**/*.ts".to_owned(),
    }];
    assert_eq!(
        match_notes_exact(
            std::slice::from_ref(&glob_note),
            &ExactMatchQuery {
                paths: vec!["src/api/v2/auth.ts".to_owned()],
                ..ExactMatchQuery::default()
            }
        )
        .len(),
        1
    );
    assert_eq!(
        match_notes_exact(
            std::slice::from_ref(&glob_note),
            &ExactMatchQuery {
                prompt_text: Some("Check src/api/v2/auth.ts".to_owned()),
                ..ExactMatchQuery::default()
            }
        )
        .len(),
        0
    );
    let mut padded_paths: Vec<String> = (0..512).map(|i| format!("other/f{i}.rs")).collect();
    padded_paths.push("src/api/late.ts".to_owned());
    assert_eq!(
        match_notes_exact(
            std::slice::from_ref(&glob_note),
            &ExactMatchQuery {
                paths: padded_paths,
                ..ExactMatchQuery::default()
            }
        )
        .len(),
        0
    );
    Ok(())
}

#[test]
fn glob_pin_works_end_to_end_via_cli_mcp_hub_and_hook() -> Result<(), Box<dyn Error>> {
    use passdown::mcp::{serve_stdio, McpConfig, DEFAULT_MAX_MCP_BYTES};
    use serde_json::{json, Value};

    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/api/index.ts"),
        "export const version = 1;\nexport function ping(): string { return 'ok'; }\n",
    )?;
    write_file(&repo.join("src/api/v2/auth.ts"), "export const auth = 1;\n")?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);

    let keep_glob = run_cli_in(
        &repo,
        &[
            "keep",
            "--id",
            "api-glob",
            "--label",
            "why",
            "--pin",
            "glob=src/api/**/*.ts",
            "--source",
            "code:src/api/index.ts",
            "--quote",
            "return 'ok'",
            "--body",
            "Ping stays pure.",
            "--today",
            "2026-12-29",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
        ],
    )?;
    assert!(
        keep_glob.status.success(),
        "{}",
        String::from_utf8_lossy(&keep_glob.stderr)
    );

    let keep_bad = run_cli_in(
        &repo,
        &[
            "keep",
            "--id",
            "bad-glob",
            "--label",
            "why",
            "--pin",
            "glob=../escape/*.ts",
            "--source",
            "code:src/api/index.ts",
            "--quote",
            "return 'ok'",
            "--body",
            "Rejected.",
            "--today",
            "2026-12-29",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
        ],
    )?;
    assert!(!keep_bad.status.success());

    let mcp_cfg = McpConfig {
        repo_dir: repo.clone(),
        data_dir: Some(data.clone()),
        today: Some(date(2026, 12, 29)?),
        max_message_bytes: DEFAULT_MAX_MCP_BYTES,
    };
    let mcp_ok = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "passdown_keep",
            "arguments": {
                "id": "mcp-glob", "label": "why",
                "pins": [{ "kind": "glob", "value": "src/api/**/*.ts" }],
                "sources": [{ "kind": "code", "location": "src/api/index.ts", "quotes": ["return 'ok'"] }],
                "body": "Kept over MCP."
            }
        }
    });
    let mcp_bad = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "passdown_keep",
            "arguments": {
                "id": "mcp-bad-glob", "label": "why",
                "pins": [{ "kind": "glob", "value": r"src\api\*.ts" }],
                "sources": [{ "kind": "code", "location": "src/api/index.ts", "quotes": ["return 'ok'"] }],
                "body": "Should fail."
            }
        }
    });
    let mut mcp_out = Vec::new();
    serve_stdio(
        std::io::Cursor::new(format!("{mcp_ok}\n{mcp_bad}\n").into_bytes()),
        &mut mcp_out,
        &mcp_cfg,
    )?;
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        mcp_lines[0]["result"]["isError"],
        json!(false),
        "{}",
        mcp_lines[0]
    );
    assert_eq!(
        mcp_lines[1]["result"]["isError"],
        json!(true),
        "{}",
        mcp_lines[1]
    );

    verify_glob_hub_and_hook(tmp.path(), &repo, &data)
}

fn verify_glob_hub_and_hook(
    tmp_dir: &std::path::Path,
    repo: &std::path::Path,
    data: &std::path::Path,
) -> Result<(), Box<dyn Error>> {
    use serde_json::{json, Value};

    let (repo_s, data_s) = (path_str(repo)?, path_str(data)?);
    let hub_path = tmp_dir.join("hub.html");
    let open_out = run_cli_in(
        repo,
        &[
            "open",
            "--no-open",
            "--output",
            path_str(&hub_path)?,
            "--today",
            "2026-12-29",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
        ],
    )?;
    assert!(
        open_out.status.success(),
        "{}",
        String::from_utf8_lossy(&open_out.stderr)
    );
    let hub_html = fs::read_to_string(&hub_path)?;
    assert!(hub_html.contains("Glob") && hub_html.contains("src/api/**/*.ts"));

    let hook_payload = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUse",
        "session_id": "pr-30",
        "cwd": repo_s,
        "tool_name": "Edit",
        "tool_input": { "file_path": "src/api/v2/auth.ts" },
        "tool_response": "ok"
    }))?;
    let hook_out = run_cli_full(
        &[
            "hook",
            "claude",
            "PostToolUse",
            "--data-dir",
            data_s,
            "--today",
            "2026-12-29",
        ],
        &hook_payload,
        Some(repo),
        &[],
    )?;
    assert!(hook_out.status.success());
    let hook_stdout = String::from_utf8_lossy(&hook_out.stdout);
    assert!(hook_stdout.contains("api-glob") && hook_stdout.contains("Ping stays pure."));

    let show_out = run_cli_in(
        repo,
        &[
            "show",
            "--format",
            "json",
            "--today",
            "2026-12-29",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
            "mcp-glob",
        ],
    )?;
    assert!(
        show_out.status.success(),
        "{}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let shown: Value = serde_json::from_slice(&show_out.stdout)?;
    assert_eq!(shown["verdict"], "valid");
    assert!(shown["pointers"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v == "src/api/**/*.ts")));
    Ok(())
}
