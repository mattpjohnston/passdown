#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use common::write_file;
use passdown::note::{
    CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind, PinTarget, SectionRef,
    Sharing, Source, SourceKind, Status,
};
use passdown::project::{
    check_not_network_fs, compute_project_id, discover_repo, init_project, legacy_path_project_id,
    load_project, normalize_remote_url, normalize_remote_url_with_base, parse_mounts_is_network,
    project_paths, resolve_data_dir_with_env, ProjectError,
};
use passdown::secrets::{sanitize_or_redact_secret, scan_note, scan_text, Severity};
use passdown::section::sha256_normalized;

fn collect_tree(root: &Path) -> Result<BTreeSet<PathBuf>, Box<dyn Error>> {
    let mut entries = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(root)?.to_path_buf();
            entries.insert(rel);
            if entry.file_type()?.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(entries)
}

fn make_fake_repo(
    repo_root: &Path,
    head_content: &str,
    config_content: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let git_dir = repo_root.join(".git");
    fs::create_dir_all(&git_dir)?;
    write_file(&git_dir.join("HEAD"), head_content)?;
    if let Some(config) = config_content {
        write_file(&git_dir.join("config"), config)?;
    }
    Ok(())
}

fn make_clean_note() -> Result<Note, Box<dyn Error>> {
    let code_hash = sha256_normalized("fn ok() {}\n");
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse("clean-note")?,
            label: Label::Why,
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/lib.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/lib.rs".to_owned(),
                version: Some("v1.0.0".to_owned()),
                file_sha256: Some(code_hash.clone()),
                section: Some(SectionRef {
                    heading: Some("Overview".to_owned()),
                    sha256: code_hash,
                }),
                quotes: vec!["fn ok() {}".to_owned()],
                command_claim: None,
                symbol: None,
            }],
            evidence: Evidence::Measured,
            owner: "team-core".to_owned(),
            author: "reviewer".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 25)?,
            last_worked_on: None,
            expires: None,
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            links: vec![NoteId::parse("related-note")?],
        },
        body: "Keep retries bounded with jitter to avoid synchronized load.".to_owned(),
    })
}

fn assert_no_raw_secret_leaked(findings: &[passdown::secrets::Finding], forbidden: &[&str]) {
    for finding in findings {
        let rendered = finding.to_string();
        for secret in forbidden {
            assert!(
                !finding.preview.contains(secret),
                "preview leaked raw secret fragment: {}",
                finding.preview
            );
            assert!(
                !rendered.contains(secret),
                "Display leaked raw secret fragment: {rendered}"
            );
        }
    }
}

#[test]
fn worktree_and_renamed_checkout_share_project_identity() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let main_repo = base.path().join("checkout-alpha");
    let linked_wt = base.path().join("linked-wt");
    let renamed_repo = base.path().join("renamed-beta");

    make_fake_repo(
        &main_repo,
        "ref: refs/heads/main\n",
        Some(
            "# top comment\r\n\
             [core]\r\n\
             \trepositoryformatversion = 0\r\n\
             [remote \"upstream\"]\r\n\
             \turl = https://github.com/Other/Repo.git\r\n\
             [remote \"origin\"] ; primary remote\r\n\
             \turl = \"https://GitHub.com:443/Org/Project.git/\" # inline comment\r\n",
        ),
    )?;

    // Linked worktree with relative `.git` pointer and relative `commondir`.
    let wt_gitdir = main_repo.join(".git/worktrees/linked-wt");
    fs::create_dir_all(&wt_gitdir)?;
    write_file(&wt_gitdir.join("HEAD"), "ref: refs/heads/feat/foo\r\n")?;
    write_file(&wt_gitdir.join("commondir"), "../..\r\n")?;
    let nested_in_wt = linked_wt.join("src/nested/deep");
    fs::create_dir_all(&nested_in_wt)?;
    write_file(
        &linked_wt.join(".git"),
        "gitdir: ../checkout-alpha/.git/worktrees/linked-wt\r\n",
    )?;

    // Separate renamed checkout using SCP-style SSH remote.
    make_fake_repo(
        &renamed_repo,
        "ref: refs/heads/release/v1\n",
        Some("[remote \"origin\"]\n\turl = git@github.com:org/project.git\n"),
    )?;

    let main_info = discover_repo(&main_repo)?.ok_or("expected main repo")?;
    let wt_info = discover_repo(&nested_in_wt)?.ok_or("expected worktree repo")?;
    let renamed_info = discover_repo(&renamed_repo)?.ok_or("expected renamed repo")?;

    assert_eq!(main_info.worktree_root, fs::canonicalize(&main_repo)?);
    assert_eq!(wt_info.worktree_root, fs::canonicalize(&linked_wt)?);
    assert_eq!(wt_info.git_dir, fs::canonicalize(&wt_gitdir)?);
    assert_eq!(wt_info.common_dir, main_info.common_dir);

    assert_eq!(main_info.branch.as_deref(), Some("main"));
    assert_eq!(wt_info.branch.as_deref(), Some("feat/foo"));
    assert_eq!(renamed_info.branch.as_deref(), Some("release/v1"));

    assert_eq!(
        main_info.remote_url.as_deref(),
        Some("github.com/org/project")
    );
    assert_eq!(wt_info.remote_url, main_info.remote_url);
    assert_eq!(renamed_info.remote_url, main_info.remote_url);

    assert_eq!(main_info.project_id.len(), 16);
    assert!(main_info
        .project_id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(wt_info.project_id, main_info.project_id);
    assert_eq!(renamed_info.project_id, main_info.project_id);
    assert_eq!(
        main_info.project_id,
        compute_project_id(
            Some("ssh://git@github.com:22/ORG/PROJECT"),
            &main_info.common_dir
        )
    );

    Ok(())
}

#[test]
fn worktree_without_remote_shares_common_dir_project_id() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let main_repo = base.path().join("local-only");
    let wt_repo = base.path().join("local-wt");

    make_fake_repo(
        &main_repo,
        "ref: refs/heads/main\n",
        Some("[core]\n\tbare = false\n"),
    )?;
    let wt_gitdir = main_repo.join(".git/worktrees/local-wt");
    fs::create_dir_all(&wt_gitdir)?;
    write_file(&wt_gitdir.join("HEAD"), "ref: refs/heads/topic\n")?;
    write_file(&wt_gitdir.join("commondir"), "../..\n")?;
    fs::create_dir_all(&wt_repo)?;
    write_file(
        &wt_repo.join(".git"),
        &format!("gitdir: {}\n", wt_gitdir.display()),
    )?;

    let main_info = discover_repo(&main_repo)?.ok_or("expected local main")?;
    let wt_info = discover_repo(&wt_repo)?.ok_or("expected local wt")?;

    assert_eq!(main_info.remote_url, None);
    assert_eq!(wt_info.remote_url, None);
    assert_eq!(main_info.common_dir, wt_info.common_dir);
    assert_eq!(main_info.project_id, wt_info.project_id);
    Ok(())
}

#[test]
fn detached_head_fallback_remote_and_stripped_userinfo() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let repo = base.path().join("detached");
    let fake_token = format!("{}{}", "tok", "9876543210abcdef");
    let config = format!(
        "[remote \"backup\"]\n\turl = https://deploy:{fake_token}@git.example.invalid:8443/Team/App.git\n"
    );
    make_fake_repo(
        &repo,
        "179cc34cca9aa5ca8de297823444c104da48b432\n",
        Some(&config),
    )?;

    let info = discover_repo(&repo)?.ok_or("expected repo")?;
    assert_eq!(info.branch, None);
    assert_eq!(
        info.remote_url.as_deref(),
        Some("git.example.invalid:8443/team/app")
    );
    assert!(
        !info
            .remote_url
            .as_deref()
            .unwrap_or("")
            .contains(&fake_token),
        "remote_url must never retain embedded credentials"
    );

    // Non-repo directory returns Ok(None); corrupt `.git` file returns Err.
    let plain_dir = tempfile::tempdir()?;
    assert_eq!(discover_repo(plain_dir.path())?, None);

    let broken = tempfile::tempdir()?;
    write_file(&broken.path().join(".git"), "not-a-gitdir-line\n")?;
    assert!(matches!(
        discover_repo(broken.path()),
        Err(ProjectError::InvalidGitMetadata { .. })
    ));

    Ok(())
}

#[test]
fn normalize_remote_url_matrix() {
    let equivalent = [
        "git@github.com:Org/Repo.git",
        "git@github.com:Org/Repo",
        "git@github.com:Org/Repo/",
        "GIT@GITHUB.COM:ORG/REPO.GIT",
        "ssh://git@github.com/Org/Repo.git",
        "ssh://git@github.com:22/Org/Repo.git",
        "https://github.com/Org/Repo.git",
        "https://github.com:443/Org/Repo/",
        "https://alice:hunter99@github.com:443/Org/Repo.git/",
        "http://github.com/Org/Repo.git",
        "http://github.com:80/Org/Repo",
        "git://github.com/Org/Repo.git",
        "  HTTPS://GitHub.com/Org/Repo.git///  ",
    ];
    for raw in equivalent {
        let normalized = normalize_remote_url(raw);
        assert_eq!(normalized, "github.com/org/repo", "failed for {raw:?}");
        assert_eq!(
            normalize_remote_url(&normalized),
            normalized,
            "not idempotent for {raw:?}"
        );
    }

    // Non-default ports are preserved across protocols and stay idempotent.
    let port_cases = [
        (
            "ssh://git@gitlab.example.invalid:2222/Group/Sub/Repo.git",
            "gitlab.example.invalid:2222/group/sub/repo",
        ),
        (
            "https://user:pw@git.corp.invalid:8443/Org/Repo.git/",
            "git.corp.invalid:8443/org/repo",
        ),
        (
            "http://git.corp.invalid:8080/Org/Repo",
            "git.corp.invalid:8080/org/repo",
        ),
        (
            "ssh://git@[2001:db8::1]:22/Org/Repo.git",
            "[2001:db8::1]/org/repo",
        ),
        (
            "https://[2001:db8::1]:8443/Org/Repo.git",
            "[2001:db8::1]:8443/org/repo",
        ),
        ("git@[2001:db8::1]:Org/Repo.git", "[2001:db8::1]/org/repo"),
        (
            "git@code.example.invalid:1234/Repo.git",
            "code.example.invalid/1234/repo",
        ),
    ];
    for (raw, expected) in port_cases {
        let normalized = normalize_remote_url(raw);
        assert_eq!(normalized, expected, "failed for {raw:?}");
        assert_eq!(
            normalize_remote_url(&normalized),
            expected,
            "not idempotent for {raw:?}"
        );
    }
}

#[test]
fn resolve_data_dir_precedence() -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    let (explicit_dir, env_dir, xdg_dir, expected_xdg) = (
        "C:\\explicit\\dir",
        "C:\\var\\passdown-env",
        "C:\\xdg\\data",
        PathBuf::from("C:\\xdg\\data").join("passdown"),
    );
    #[cfg(not(windows))]
    let (explicit_dir, env_dir, xdg_dir, expected_xdg) = (
        "/explicit/dir",
        "/var/passdown-env",
        "/xdg/data",
        PathBuf::from("/xdg/data/passdown"),
    );

    let env_all = |key: &str| -> Option<OsString> {
        match key {
            "PASSDOWN_DATA_DIR" => Some(OsString::from(env_dir)),
            "XDG_DATA_HOME" => Some(OsString::from(xdg_dir)),
            "HOME" => Some(OsString::from("/home/tester")),
            _ => None,
        }
    };

    assert_eq!(
        resolve_data_dir_with_env(Some(Path::new(explicit_dir)), env_all)?,
        PathBuf::from(explicit_dir)
    );
    assert_eq!(
        resolve_data_dir_with_env(None, env_all)?,
        PathBuf::from(env_dir)
    );

    let env_xdg = |key: &str| -> Option<OsString> {
        match key {
            "PASSDOWN_DATA_DIR" => Some(OsString::from("   ")),
            "XDG_DATA_HOME" => Some(OsString::from(xdg_dir)),
            "HOME" => Some(OsString::from("/home/tester")),
            _ => None,
        }
    };
    assert_eq!(resolve_data_dir_with_env(None, env_xdg)?, expected_xdg);

    // Relative XDG_DATA_HOME must be ignored per XDG spec.
    let env_rel_xdg = |key: &str| -> Option<OsString> {
        match key {
            "XDG_DATA_HOME" => Some(OsString::from("relative/xdg")),
            "HOME" => Some(OsString::from("/home/tester")),
            "LOCALAPPDATA" => Some(OsString::from("C:\\LocalAppData")),
            _ => None,
        }
    };
    let fallback = resolve_data_dir_with_env(None, env_rel_xdg)?;
    assert!(
        fallback.ends_with("passdown"),
        "unexpected fallback: {}",
        fallback.display()
    );
    assert_ne!(fallback, PathBuf::from("relative/xdg/passdown"));

    let env_none = |_key: &str| -> Option<OsString> { None };
    assert_eq!(
        resolve_data_dir_with_env(None, env_none),
        Err(ProjectError::DataDirUnavailable)
    );

    Ok(())
}

#[test]
fn opt_in_isolation_idempotency_and_corrupt_config() -> Result<(), Box<dyn Error>> {
    let repo_dir = tempfile::tempdir()?;
    let data_dir = tempfile::tempdir()?;
    let non_repo_dir = tempfile::tempdir()?;

    make_fake_repo(
        repo_dir.path(),
        "ref: refs/heads/main\n",
        Some("[remote \"origin\"]\n\turl = https://github.com/Org/PassdownTest.git\n"),
    )?;
    write_file(&repo_dir.path().join("src/main.rs"), "fn main() {}\n")?;

    // Before init: not opted in.
    assert_eq!(load_project(repo_dir.path(), data_dir.path())?, None);
    assert_eq!(load_project(non_repo_dir.path(), data_dir.path())?, None);
    assert!(matches!(
        init_project(non_repo_dir.path(), data_dir.path()),
        Err(ProjectError::NotARepository(_))
    ));

    let before_tree = collect_tree(repo_dir.path())?;
    let nested_data_dir = data_dir.path().join("nested-uncreated-data");
    check_not_network_fs(&nested_data_dir)?;
    let paths = init_project(&repo_dir.path().join("src/main.rs"), &nested_data_dir)?;
    let after_tree = collect_tree(repo_dir.path())?;
    assert_eq!(
        before_tree, after_tree,
        "init_project must write zero files inside repo_root"
    );

    assert!(paths.notes_dir.is_dir());
    assert!(paths.state_dir.is_dir());
    assert!(paths.config_path().is_file());
    assert_eq!(paths, project_paths(&nested_data_dir, &paths.project_id));

    let (repo_info, cfg, loaded_paths) =
        load_project(repo_dir.path(), &nested_data_dir)?.ok_or("expected loaded project")?;
    assert_eq!(loaded_paths, paths);
    assert!(cfg.enabled);
    assert_eq!(cfg.project_id, repo_info.project_id);
    assert_eq!(
        cfg.remote_url.as_deref(),
        Some("github.com/org/passdowntest")
    );

    // Customize label, then re-run init_project to verify idempotency.
    let customized = format!(
        "project_id = \"{}\"\nenabled = true\nremote_url = \"github.com/org/passdowntest\"\nlabel = \"custom-name\"\n",
        cfg.project_id
    );
    fs::write(paths.config_path(), &customized)?;
    let second_paths = init_project(repo_dir.path(), &nested_data_dir)?;
    assert_eq!(second_paths, paths);
    assert_eq!(fs::read_to_string(paths.config_path())?, customized);

    // Disabled project returns Ok(None), and re-running init_project re-enables it while keeping label.
    let disabled = customized.replace("enabled = true", "enabled = false");
    fs::write(paths.config_path(), &disabled)?;
    assert_eq!(load_project(repo_dir.path(), &nested_data_dir)?, None);
    init_project(repo_dir.path(), &nested_data_dir)?;
    let (_, re_enabled, _) =
        load_project(repo_dir.path(), &nested_data_dir)?.ok_or("expected re-enabled project")?;
    assert!(re_enabled.enabled);
    assert_eq!(re_enabled.label.as_deref(), Some("custom-name"));

    // Corrupt project.toml returns Err(InvalidProjectConfig).
    fs::write(paths.config_path(), "project_id = [unclosed\n")?;
    assert!(matches!(
        load_project(repo_dir.path(), &nested_data_dir),
        Err(ProjectError::InvalidProjectConfig { .. })
    ));

    // Mismatched project_id returns Err(InvalidProjectConfig).
    fs::write(
        paths.config_path(),
        "project_id = \"0000000000000000\"\nenabled = true\n",
    )?;
    assert!(matches!(
        load_project(repo_dir.path(), &nested_data_dir),
        Err(ProjectError::InvalidProjectConfig { .. })
    ));

    Ok(())
}

#[test]
fn parse_mounts_is_network_handles_local_network_nested_and_escaped_spaces() {
    let mounts = "\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
/dev/nvme0n1p3 /home btrfs rw,relatime 0 0
tmpfs /tmp tmpfs rw,nosuid,nodev 0 0
nas:/exports/home /mnt/nfs nfs4 rw,relatime 0 0
tmpfs /mnt/nfs/local-cache tmpfs rw 0 0
//fileserver/share /mnt/team\\040share cifs rw 0 0
user@host:/srv /mnt/remote\\040ssh fuse.sshfs rw 0 0
9pfs /mnt/guest9p 9p trans=virtio 0 0
smb:/pub /mnt/smb smb3 rw 0 0
dav://host/dav /mnt/dav davfs rw 0 0
/dev/sdb1 /mnt/overmount ext4 rw 0 0
nas:/over /mnt/overmount nfs rw 0 0
nas:/under /mnt/overlocal nfs4 rw 0 0
tmpfs /mnt/overlocal tmpfs rw 0 0
";

    assert!(!parse_mounts_is_network(mounts, Path::new("/")));
    assert!(!parse_mounts_is_network(
        mounts,
        Path::new("/home/alice/.local/share/passdown")
    ));
    assert!(!parse_mounts_is_network(mounts, Path::new("/tmp/passdown")));

    // Direct network mounts.
    assert!(parse_mounts_is_network(mounts, Path::new("/mnt/nfs/data")));
    assert!(parse_mounts_is_network(mounts, Path::new("/mnt/guest9p/a")));
    assert!(parse_mounts_is_network(mounts, Path::new("/mnt/smb/a")));
    assert!(parse_mounts_is_network(mounts, Path::new("/mnt/dav/a")));

    // Longest-prefix nested local mount overrides parent network mount.
    assert!(!parse_mounts_is_network(
        mounts,
        Path::new("/mnt/nfs/local-cache/passdown")
    ));
    // Path boundary: `/mnt/nfs2` must NOT match `/mnt/nfs`.
    assert!(!parse_mounts_is_network(
        mounts,
        Path::new("/mnt/nfs2/passdown")
    ));

    // Octal-escaped spaces (`\040`).
    assert!(parse_mounts_is_network(
        mounts,
        Path::new("/mnt/team share/passdown")
    ));
    assert!(parse_mounts_is_network(
        mounts,
        Path::new("/mnt/remote ssh/passdown")
    ));
    assert!(!parse_mounts_is_network(
        mounts,
        Path::new("/mnt/team share2/passdown")
    ));

    // Over-mounted path: later entry wins.
    assert!(parse_mounts_is_network(
        mounts,
        Path::new("/mnt/overmount/data")
    ));
    assert!(!parse_mounts_is_network(
        mounts,
        Path::new("/mnt/overlocal/data")
    ));
}

#[test]
fn scan_text_catches_all_secret_and_personal_detail_rules_with_redaction() {
    let pem = format!(
        "{}{}",
        "-----BEGIN ", "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA"
    );
    let aws_permanent = format!("{}{}", "AKIA", "0123456789ABCDEF");
    let aws_session = format!("{}{}", "ASIA", "FEDCBA9876543210");
    let gh_pat = format!("{}{}", "github_pat_", "11ABCDEF0123456789_abcdEF");
    let gh_classic = format!("{}{}", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2");
    let sk_ant = format!("{}{}", "sk-ant-", "api03-9876543210abcdefghij");
    let sk_std = format!("{}{}", "sk-", "proj9876543210abcdefghij");
    let sk_live = format!("{}{}", "sk_live_", "9876543210abcdefghij1234");
    let rk_live = format!("{}{}", "rk_live_", "9876543210abcdefghij1234");
    let slack = format!("{}{}", "xoxb-", "1234567890-abcdefghij");
    let google = format!("{}{}", "AIza", "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q");
    let jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    );
    let bearer_val = format!("{}{}", "live_bearer_", "998877665544");
    let bearer = format!("Authorization: Bearer {bearer_val}");
    let db_pass = format!("{}{}", "Pr0dDbPass", "9988");
    let db_url = format!("postgres://appuser:{db_pass}@db.internal:5432/prod");
    let redis_pass = format!("{}{}", "RedisAuth", "7766");
    let redis_url = format!("redis://:{redis_pass}@cache.internal:6379/0");
    let kv_val = format!("{}{}", "Tr0ub4dor", "And3Extra");
    let kv_line = format!("DB_PASSWORD = \"{kv_val}\"");
    let email = "alice.smith+ops@corp-internal.test";
    let unix_linux = "/home/alice/work/repo";
    let unix_macos = "/Users/bob/code/repo";
    let win_back = "C:\\Users\\carol\\projects\\repo";
    let win_fwd = "D:/Users/dave/projects/repo";

    let secret_cases: &[(&str, &str, &str)] = &[
        (&pem, "pem_private_key", "MIIEpAIBAAKCAQEA"),
        (&aws_permanent, "aws_access_key_id", "0123456789ABCDEF"),
        (&aws_session, "aws_access_key_id", "FEDCBA9876543210"),
        (&gh_pat, "github_token", "11ABCDEF0123456789_abcdEF"),
        (&gh_classic, "github_token", "a1b2c3d4e5f6g7h8i9j0k1l2"),
        (&sk_ant, "api_key", "api03-9876543210abcdefghij"),
        (&sk_std, "api_key", "proj9876543210abcdefghij"),
        (&sk_live, "api_key", "9876543210abcdefghij1234"),
        (&rk_live, "api_key", "9876543210abcdefghij1234"),
        (&slack, "slack_token", "1234567890-abcdefghij"),
        (
            &google,
            "google_api_key",
            "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q",
        ),
        (
            &jwt,
            "jwt",
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0",
        ),
        (&bearer, "bearer_token", &bearer_val),
        (&db_url, "database_url_credentials", &db_pass),
        (&redis_url, "database_url_credentials", &redis_pass),
        (&kv_line, "key_value_secret", &kv_val),
    ];

    for &(input, expected_rule, secret_fragment) in secret_cases {
        let findings = scan_text("body", input);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == expected_rule && f.severity == Severity::Secret),
            "expected rule {expected_rule} for input; got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret_fragment]);
    }

    let pii_cases: &[(&str, &str, &str)] = &[
        (email, "email_address", "alice.smith"),
        (unix_linux, "unix_home_path", "alice"),
        (unix_macos, "unix_home_path", "bob"),
        (win_back, "windows_user_path", "carol"),
        (win_fwd, "windows_user_path", "dave"),
    ];

    for &(input, expected_rule, personal_fragment) in pii_cases {
        let findings = scan_text("body", input);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == expected_rule && f.severity == Severity::PersonalDetail),
            "expected rule {expected_rule} for input; got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[personal_fragment]);
    }
}

#[test]
fn scan_text_tolerates_placeholders_and_ssh_remotes() {
    let benign_samples = [
        "Clone via git@github.com:org/repo.git or ssh://git@github.com/org/repo.git",
        "Fetch from https://user@github.com/org/repo.git",
        "Connect with postgres://readonly@localhost:5432/dev or postgres://user:@localhost/dev",
        "Set password = changeme1234 and api_key = your_api_key_here",
        "Use password = \"example_password\" or secret = placeholder_value",
        "Pass Authorization: Bearer <token> or Authorization: Bearer $API_TOKEN",
        "Export DB_PASSWORD=${DB_PASSWORD} and AUTH_TOKEN=************",
        "Placeholder key: api_key = xxxxxxxxxxxx and postgres://user:changeme@localhost/db",
        "Masked token: ghp_xxxxxxxxxxxxxxxxxxxx and sk-xxxxxxxxxxxxxxxxxxxxxxxx",
        "Code ref: api_key = std::env::var(\"API_KEY\") and password = config.password",
        "Markdown prose: password: required when connecting to staging",
        "Docs link: https://example.invalid/Users/profile/settings",
    ];

    for sample in benign_samples {
        let findings = scan_text("body", sample);
        assert!(
            findings.is_empty(),
            "false positive on benign text {sample:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_scans_past_byte_5000_without_truncation() {
    let padding = "Safe architecture note with unicode — café — repeated.\n".repeat(120);
    assert!(padding.len() > 5000);
    let late_secret = format!("{}{}", "ghp_", "z9y8x7w6v5u4t3s2r1q0p9");
    let full_text = format!("{padding}\nLate token: {late_secret}\n");

    let findings = scan_text("body", &full_text);
    assert!(findings
        .iter()
        .any(|f| f.rule == "github_token" && f.severity == Severity::Secret));
    assert_no_raw_secret_leaked(&findings, &[&late_secret, "z9y8x7w6v5u4t3s2r1q0p9"]);
}

#[test]
fn scan_note_checks_every_header_field_and_body() -> Result<(), Box<dyn Error>> {
    let clean = make_clean_note()?;
    let clean_report = scan_note(&clean);
    assert!(clean_report.is_clean());
    assert!(!clean_report.has_secrets());
    assert!(!clean_report.has_personal_details());
    assert_eq!(clean_report.to_string(), "clean");

    let fake_key = format!("{}{}", "sk_live_", "a1b2c3d4e5f6g7h8i9j0k1");
    let fake_token = format!("{}{}", "ghp_", "m1n2o3p4q5r6s7t8u9v0w1");
    let fake_id_token = format!("{}{}", "gho_", "z1y2x3w4v5u6t7s8r9q0p1");
    let fake_link_token = format!("{}{}", "ghu_", "q1w2e3r4t5y6u7i8o9p0a1");
    let fake_db_pass = format!("{}{}", "RealPass", "9988");
    let fake_kv_secret = format!("{}{}", "ActualKey", "Val99");

    let mut dirty = make_clean_note()?;
    dirty.header.id = NoteId::parse(&fake_id_token)?;
    dirty.header.owner = "owner@corp-internal.test".to_owned();
    dirty.header.author = "/home/alice/agent".to_owned();
    dirty.header.pinned_to[0].value = "C:\\Users\\bob\\repo\\src\\lib.rs".to_owned();
    dirty.header.sources[0].location = format!("postgres://svc:{fake_db_pass}@db.local/app");
    dirty.header.sources[0].version = Some(format!("v1-{fake_token}"));
    dirty.header.sources[0].section = Some(SectionRef {
        heading: Some(format!("Key {fake_key}")),
        sha256: sha256_normalized("fn ok() {}\n"),
    });
    dirty.header.sources[0].quotes = vec![format!("api_key = \"{fake_kv_secret}\"")];
    dirty.header.links = vec![NoteId::parse(&fake_link_token)?];
    dirty.header.trigger_phrases = vec![format!("rotate {fake_token}")];
    dirty.header.status_reason = Some(format!(
        "replaced by {fake_db_pass} owner@corp-internal.test"
    ));
    dirty.body = format!("{}Late secret: {fake_key}", "x ".repeat(3000));

    let report = scan_note(&dirty);
    assert!(!report.is_clean());
    assert!(report.has_secrets());
    assert!(report.has_personal_details());

    let fields: BTreeSet<&str> = report.findings.iter().map(|f| f.field.as_str()).collect();
    for expected_field in [
        "id",
        "owner",
        "author",
        "pinned_to[0].value",
        "sources[0].location",
        "sources[0].version",
        "sources[0].section.heading",
        "sources[0].quotes[0]",
        "links[0]",
        "trigger_phrases[0]",
        "status_reason",
        "body",
    ] {
        assert!(
            fields.contains(expected_field),
            "expected finding in field {expected_field}, got {fields:?}"
        );
    }

    let full_display = report.to_string();
    for forbidden in [
        "owner@corp-internal.test",
        "alice",
        "bob",
        "RealPass9988",
        "ActualKeyVal99",
        "a1b2c3d4e5f6g7h8i9j0k1",
        "m1n2o3p4q5r6s7t8u9v0w1",
        "z1y2x3w4v5u6t7s8r9q0p1",
        "q1w2e3r4t5y6u7i8o9p0a1",
    ] {
        assert!(
            !full_display.contains(forbidden),
            "ScanReport Display leaked {forbidden:?}: {full_display}"
        );
    }

    Ok(())
}

#[test]
fn scan_text_covers_all_key_value_db_github_and_slack_variants() {
    let val = format!("{}{}", "RealVal", "88776655");
    for key in [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "private_key",
    ] {
        let sample = format!("{key} = \"{val}\"");
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "missed key_value_secret for key {key}"
        );
        assert_no_raw_secret_leaked(&findings, &[&val]);
    }

    for scheme in ["postgres", "mysql", "mongodb", "redis"] {
        let sample = format!("{scheme}://svc:{val}@db.internal/app");
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "database_url_credentials" && f.severity == Severity::Secret),
            "missed database_url_credentials for scheme {scheme}"
        );
        assert_no_raw_secret_leaked(&findings, &[&val]);
    }

    let gh_suffix = format!("{}{}", "a1b2c3d4e5", "f6g7h8i9j0k1");
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"] {
        let sample = format!("{prefix}{gh_suffix}");
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "github_token" && f.severity == Severity::Secret),
            "missed github_token for prefix {prefix}"
        );
        assert_no_raw_secret_leaked(&findings, &[&gh_suffix]);
    }

    let slack_suffix = format!("{}{}", "12345", "67890-abcde");
    for prefix in ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"] {
        let sample = format!("{prefix}{slack_suffix}");
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "slack_token" && f.severity == Severity::Secret),
            "missed slack_token for prefix {prefix}"
        );
        assert_no_raw_secret_leaked(&findings, &[&slack_suffix]);
    }
}

#[test]
fn scan_text_normalizes_camel_case_separators_and_expanded_key_names() {
    let val = format!("{}{}", "SynthSec", "99887766");
    let aws_secret = format!("{}{}", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYRealKey99");

    let cases: &[(&str, &str, &str)] = &[
        ("AWS_SECRET_ACCESS_KEY", "=", &aws_secret),
        ("SECRET_KEY", "=", &val),
        ("clientSecret", " = ", &val),
        ("accessToken", " = ", &val),
        ("apiSecret", " = ", &val),
        ("ClientSecret", " = ", &val),
        ("APISecret", " = ", &val),
        ("AWSSecretAccessKey", " = ", &aws_secret),
        ("refreshToken", " = ", &val),
        ("authToken", " = ", &val),
        ("privateKey", " = ", &val),
        ("signingSecret", " = ", &val),
        ("bearerToken", " = ", &val),
        ("apiKey", " = ", &val),
        ("oauth-client-secret", ": ", &val),
        ("aws.secret.access.key", " = ", &aws_secret),
        ("stripe.signingSecret", " = ", &val),
        ("jwt_signing_secret", " = ", &val),
    ];

    for &(key, sep, secret) in cases {
        let quoted = format!("{key}{sep}\"{secret}\"");
        let findings = scan_text("body", &quoted);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "missed key_value_secret for quoted {key}: {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);

        let unquoted = format!("{key}={secret}");
        let unquoted_findings = scan_text("body", &unquoted);
        assert!(
            unquoted_findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "missed key_value_secret for unquoted {key}: {unquoted_findings:?}"
        );
        assert_no_raw_secret_leaked(&unquoted_findings, &[secret]);
    }

    // Placeholders and code expressions must not trigger false positives.
    let benign = [
        "AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}",
        "SECRET_KEY=$SECRET_KEY",
        "clientSecret = \"changeme1234\"",
        "accessToken = \"example_token_value\"",
        "apiSecret = \"placeholder_secret\"",
        "signingSecret = \"your_signing_secret\"",
        "refreshToken = \"<refresh-token>\"",
        "bearerToken = \"************\"",
        "privateKey = \"xxxxxxxxxxxx\"",
        "clientSecret = std::env::var(\"CLIENT_SECRET\")",
        "accessToken = config.password",
        "apiSecret = config.apiSecret",
        "refreshToken = process.env.REFRESH_TOKEN",
        "Visit https://api.secret:8443/v1/health or git@my.secret:org/repo.git",
    ];
    for sample in benign {
        let findings = scan_text("body", sample);
        assert!(
            findings.is_empty(),
            "false positive on benign sample {sample:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_flags_embedded_passwords_in_any_url_scheme_with_redaction() {
    let pass = format!("{}{}", "RealPass", "99");
    let https_git = format!("https://user:{pass}@host/org/repo.git");
    let http_url = format!("http://alice:{pass}@intranet.invalid:8080/api");
    let ftp_url = format!("ftp://deploy:{pass}@files.invalid/releases");
    let smtp_url = format!("smtp://mailer:{pass}@mail.invalid:587");
    let ssh_url = format!("ssh://deploy:{pass}@git.invalid/org/repo.git");

    for (input, expected_prefix) in [
        (&https_git, "https://[redacted]"),
        (&http_url, "http://[redacted]"),
        (&ftp_url, "ftp://[redacted]"),
        (&smtp_url, "smtp://[redacted]"),
        (&ssh_url, "ssh://[redacted]"),
    ] {
        let findings = scan_text("body", input);
        assert!(
            findings.iter().any(|f| {
                f.rule == "url_credentials"
                    && f.severity == Severity::Secret
                    && f.preview == expected_prefix
            }),
            "expected redacted url_credentials finding for {input:?}; got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[&pass, "user:", "alice:", "deploy:", "mailer:"]);
        assert!(
            !findings.iter().any(|f| f.rule == "email_address"),
            "URL credentials must not trigger email_address: {findings:?}"
        );
    }

    // Empty passwords, SSH user-only remotes, and obvious placeholders must stay clean.
    let benign_urls = [
        "https://user:@host/org/repo.git",
        "https://user@host/org/repo.git",
        "git@host:org/repo.git",
        "ssh://git@host/org/repo.git",
        "https://user:changeme@host/org/repo.git",
        "https://user:placeholder@host/org/repo.git",
        "https://user:<password>@host/org/repo.git",
        "https://user:$GIT_TOKEN@host/org/repo.git",
        "https://user:${GIT_TOKEN}@host/org/repo.git",
        "https://user:***@host/org/repo.git",
        "ftp://user:xxx@files.invalid/pub",
    ];
    for sample in benign_urls {
        let findings = scan_text("body", sample);
        assert!(
            findings.is_empty(),
            "false positive on benign URL {sample:?}: {findings:?}"
        );
    }
}

#[test]
fn load_project_falls_back_to_legacy_path_id_after_remote_added() -> Result<(), Box<dyn Error>> {
    let repo_dir = tempfile::tempdir()?;
    let data_dir = tempfile::tempdir()?;

    // Start as a local-only repository with no remote.
    make_fake_repo(
        repo_dir.path(),
        "ref: refs/heads/main\n",
        Some("[core]\n\tbare = false\n"),
    )?;

    let local_info = discover_repo(repo_dir.path())?.ok_or("expected local repo")?;
    assert_eq!(local_info.remote_url, None);
    let legacy_id = legacy_path_project_id(&local_info.common_dir);
    assert_eq!(local_info.project_id, legacy_id);

    let initial_paths = init_project(repo_dir.path(), data_dir.path())?;
    assert_eq!(initial_paths.project_id, legacy_id);
    let saved_note = initial_paths.notes_dir.join("existing-note.md");
    write_file(&saved_note, "private note kept across remote addition\n")?;

    // Add a remote later; discovery now computes a different remote-based ID.
    write_file(
        &repo_dir.path().join(".git/config"),
        "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/Org/AddedLater.git\n",
    )?;
    let with_remote = discover_repo(repo_dir.path())?.ok_or("expected repo with remote")?;
    assert_eq!(
        with_remote.remote_url.as_deref(),
        Some("github.com/org/addedlater")
    );
    assert_ne!(with_remote.project_id, legacy_id);

    // load_project must fall back to the initialized legacy path ID and preserve notes.
    let (loaded_repo, loaded_cfg, loaded_paths) =
        load_project(repo_dir.path(), data_dir.path())?.ok_or("expected legacy fallback load")?;
    assert_eq!(loaded_repo.project_id, legacy_id);
    assert_eq!(loaded_cfg.project_id, legacy_id);
    assert_eq!(loaded_paths, initial_paths);
    assert!(loaded_paths.notes_dir.join("existing-note.md").is_file());

    // Disabling the legacy project stops loading it.
    let disabled_cfg = fs::read_to_string(initial_paths.config_path())?
        .replace("enabled = true", "enabled = false");
    fs::write(initial_paths.config_path(), disabled_cfg)?;
    assert_eq!(load_project(repo_dir.path(), data_dir.path())?, None);

    // Re-running init_project after adding a remote reuses and re-enables the legacy
    // project so existing notes, wrong markers, and tombstones are never orphaned.
    let reused_paths = init_project(repo_dir.path(), data_dir.path())?;
    assert_eq!(reused_paths.project_id, legacy_id);
    assert_eq!(reused_paths, initial_paths);
    assert!(reused_paths.notes_dir.join("existing-note.md").is_file());
    let (reloaded_repo, reloaded_cfg, reloaded_paths) =
        load_project(repo_dir.path(), data_dir.path())?.ok_or("expected reused legacy project")?;
    assert_eq!(reloaded_repo.project_id, legacy_id);
    assert_eq!(reloaded_cfg.project_id, legacy_id);
    assert!(reloaded_cfg.enabled);
    assert_eq!(
        reloaded_cfg.remote_url.as_deref(),
        Some("github.com/org/addedlater")
    );
    assert_eq!(reloaded_paths, initial_paths);
    assert!(reloaded_paths.notes_dir.join("existing-note.md").is_file());

    // No empty orphan directory was created under the remote-based project ID.
    assert!(!data_dir
        .path()
        .join("projects")
        .join(&with_remote.project_id)
        .exists());

    // Even if a second clone initializes the remote-based ID, Clone A still keeps its
    // legacy project and notes intact on both load_project and init_project.
    let second_clone = tempfile::tempdir()?;
    make_fake_repo(
        second_clone.path(),
        "main",
        Some("[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/Org/AddedLater.git\n"),
    )?;
    let second_paths = init_project(second_clone.path(), data_dir.path())?;
    assert_eq!(second_paths.project_id, with_remote.project_id);

    let (original_repo, _, original_paths) =
        load_project(repo_dir.path(), data_dir.path())?.ok_or("expected original legacy load")?;
    assert_eq!(original_repo.project_id, legacy_id);
    assert_eq!(original_paths, initial_paths);
    assert!(original_paths.notes_dir.join("existing-note.md").is_file());
    assert_eq!(
        init_project(repo_dir.path(), data_dir.path())?,
        initial_paths
    );

    Ok(())
}

#[test]
fn relative_remotes_resolve_against_repo_base_dir() -> Result<(), Box<dyn Error>> {
    let base = tempfile::tempdir()?;
    let parent_a = base.path().join("team-a");
    let parent_b = base.path().join("team-b");
    let repo_a = parent_a.join("app");
    let repo_b = parent_b.join("app");

    make_fake_repo(
        &repo_a,
        "ref: refs/heads/main\n",
        Some("[remote \"origin\"]\n\turl = ../origin.git\n"),
    )?;
    make_fake_repo(
        &repo_b,
        "ref: refs/heads/main\n",
        Some("[remote \"origin\"]\n\turl = ../origin.git\n"),
    )?;

    let info_a = discover_repo(&repo_a)?.ok_or("expected repo_a")?;
    let info_b = discover_repo(&repo_b)?.ok_or("expected repo_b")?;
    assert_ne!(
        info_a.remote_url, info_b.remote_url,
        "sibling repos with ../origin.git in different parents must resolve to different remotes"
    );
    assert_ne!(
        info_a.project_id, info_b.project_id,
        "sibling repos with ../origin.git in different parents must get distinct project IDs"
    );

    // Creating the actual `../origin.git` directory yields the same canonicalized remote and ID.
    fs::create_dir_all(parent_a.join("origin.git"))?;
    let info_a_existing = discover_repo(&repo_a)?.ok_or("expected repo_a with existing origin")?;
    assert_eq!(info_a_existing.remote_url, info_a.remote_url);
    assert_eq!(info_a_existing.project_id, info_a.project_id);

    // Linked worktree in an unrelated directory still resolves `../origin.git` relative to
    // `common_dir`'s parent (the main repo root), sharing identity with `repo_a`.
    let wt_a = base.path().join("elsewhere/wt-a");
    let wt_a_gitdir = repo_a.join(".git/worktrees/wt-a");
    fs::create_dir_all(&wt_a_gitdir)?;
    write_file(&wt_a_gitdir.join("HEAD"), "ref: refs/heads/feat\n")?;
    write_file(&wt_a_gitdir.join("commondir"), "../..\n")?;
    fs::create_dir_all(&wt_a)?;
    write_file(
        &wt_a.join(".git"),
        &format!("gitdir: {}\n", wt_a_gitdir.display()),
    )?;
    let wt_info = discover_repo(&wt_a)?.ok_or("expected linked worktree")?;
    assert_eq!(wt_info.remote_url, info_a.remote_url);
    assert_eq!(wt_info.project_id, info_a.project_id);

    // Linked worktree backed by a bare repo resolves `../Origin.git` relative to `common_dir` itself.
    let bare_repo = base.path().join("bare-host/nested/app.git");
    let bare_wt_gitdir = bare_repo.join("worktrees/wt-bare");
    fs::create_dir_all(&bare_wt_gitdir)?;
    write_file(
        &bare_repo.join("config"),
        "[core]\n\tbare = true\n[remote \"origin\"]\n\turl = ../Origin.git\n",
    )?;
    write_file(&bare_wt_gitdir.join("HEAD"), "ref: refs/heads/main\n")?;
    write_file(&bare_wt_gitdir.join("commondir"), "../..\n")?;
    let bare_wt = base.path().join("bare-wt");
    fs::create_dir_all(&bare_wt)?;
    write_file(
        &bare_wt.join(".git"),
        &format!("gitdir: {}\n", bare_wt_gitdir.display()),
    )?;
    let bare_wt_info = discover_repo(&bare_wt)?.ok_or("expected bare-backed worktree")?;
    let raw_bare_remote = fs::canonicalize(base.path().join("bare-host/nested"))?
        .join("Origin")
        .to_string_lossy()
        .into_owned();
    let expected_bare_remote = if cfg!(windows) {
        let slashed = raw_bare_remote.replace('\\', "/");
        slashed.strip_prefix("//?/UNC/").map_or_else(
            || slashed.strip_prefix("//?/").unwrap_or(&slashed).to_owned(),
            |unc| format!("//{unc}"),
        )
    } else {
        raw_bare_remote
    };
    assert_eq!(
        bare_wt_info.remote_url.as_deref(),
        Some(expected_bare_remote.as_str())
    );

    Ok(())
}

#[test]
fn local_and_file_remotes_preserve_case_and_are_idempotent() {
    // Local paths and `file://` URLs preserve case and remain distinct from lowercase variants.
    assert_eq!(normalize_remote_url("/Srv/Repo"), "/Srv/Repo");
    assert_eq!(normalize_remote_url("/srv/repo"), "/srv/repo");
    assert_ne!(
        normalize_remote_url("/Srv/Repo"),
        normalize_remote_url("/srv/repo")
    );
    assert_eq!(
        normalize_remote_url("file:///Srv/Git/Repo.git/"),
        "/Srv/Git/Repo"
    );
    assert_eq!(
        normalize_remote_url("file://localhost/Srv/Git/Repo.git"),
        "/Srv/Git/Repo"
    );
    assert_ne!(
        compute_project_id(Some("/Srv/Repo.git"), Path::new("/virtual/common/.git")),
        compute_project_id(Some("/srv/repo.git"), Path::new("/virtual/common/.git"))
    );

    // Windows drive paths preserve case, normalize separators, and are not misread as SCP remotes.
    assert_eq!(
        normalize_remote_url("C:\\Srv\\Git\\Repo.git"),
        "C:/Srv/Git/Repo"
    );
    assert_eq!(
        normalize_remote_url("file:///C:/Srv/Git/Repo.git"),
        "C:/Srv/Git/Repo"
    );
    assert_eq!(
        normalize_remote_url("\\\\?\\C:\\Srv\\Git\\Repo.git"),
        "C:/Srv/Git/Repo"
    );
    assert_eq!(
        normalize_remote_url("\\\\?\\UNC\\server\\share\\Repo.git"),
        "//server/share/Repo"
    );
    assert_ne!(
        normalize_remote_url("C:\\Srv\\Repo.git"),
        normalize_remote_url("C:\\srv\\repo.git")
    );

    // Relative paths with explicit base resolve cleanly and preserve case even when absent on disk.
    let resolved_upper =
        normalize_remote_url_with_base("./Sub/MyRepo.git/", Path::new("/virtual/WorkDir"));
    let resolved_lower =
        normalize_remote_url_with_base("./sub/myrepo.git", Path::new("/virtual/workdir"));
    assert_eq!(resolved_upper, "/virtual/WorkDir/Sub/MyRepo");
    assert_eq!(resolved_lower, "/virtual/workdir/sub/myrepo");
    assert_ne!(resolved_upper, resolved_lower);

    // Idempotency across local, file://, Windows, and network URLs with base_dir.
    for sample in [
        "/Srv/Git/Repo.git",
        "file:///Srv/Git/Repo.git",
        "C:\\Srv\\Git\\Repo.git",
        "../Origin.git",
        "./Repo.git",
        "https://GitHub.com/Org/Repo.git",
        "git@github.com:Org/Repo.git",
    ] {
        let first = normalize_remote_url_with_base(sample, Path::new("/virtual/dir/repo"));
        let second = normalize_remote_url_with_base(&first, Path::new("/virtual/dir/repo"));
        assert_eq!(first, second, "not idempotent for {sample:?}");
        assert_eq!(
            normalize_remote_url(&first),
            first,
            "normalize_remote_url changed already-normalized {first:?}"
        );
    }
}

#[test]
fn scan_text_catches_api_token_pgpassword_and_prefixed_pwd() {
    let cf_val = format!("{}{}", "cfLiveToken_", "0123456789abcdefghij");
    let pg_val = format!("{}{}", "PgSecret_", "99887766");
    let mysql_val = format!("{}{}", "MysqlPwd_", "55443322");
    let npm_val = format!("{}{}", "NpmTok_", "aabbccddeeff1122");

    for (line, secret) in [
        (format!("CLOUDFLARE_API_TOKEN={cf_val}"), cf_val.as_str()),
        (format!("NPM_TOKEN={npm_val}"), npm_val.as_str()),
        (format!("PGPASSWORD={pg_val}"), pg_val.as_str()),
        (format!("MYSQL_PWD={mysql_val}"), mysql_val.as_str()),
        (format!("DB_PWD=\"{mysql_val}\""), mysql_val.as_str()),
        (
            "password: CorrectHorseBattery".to_owned(),
            "CorrectHorseBattery",
        ),
        (
            "`password: CorrectHorseBattery`".to_owned(),
            "CorrectHorseBattery",
        ),
        ("password: mypass<1234>".to_owned(), "mypass<1234>"),
        ("password: Mypass<1234>".to_owned(), "Mypass<1234>"),
        (
            "password: Option<String>ExtraSecret".to_owned(),
            "ExtraSecret",
        ),
        (
            "\"db password\": \"CorrectHorse99\"".to_owned(),
            "CorrectHorse99",
        ),
        (
            "'DB Password': 'CorrectHorse99'".to_owned(),
            "CorrectHorse99",
        ),
        ("\"@acme/api-key\": \"TokVal9988\"".to_owned(), "TokVal9988"),
        (
            "\"//registry.example.test/:_authToken\": \"TokVal9988\"".to_owned(),
            "TokVal9988",
        ),
    ] {
        let findings = scan_text("body", &line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "max_tokens = 4096",
        "token_count = 1234",
        "tokenizer = \"cl100k_base\"",
        "PWD=/srv/workspace/app",
        "CLOUDFLARE_API_TOKEN=$CF_TOKEN",
        "PGPASSWORD=changeme123",
        "next_page_token: Option<String>,",
        "cancel_token: CancellationToken,",
        "let token = self.current_token;",
        "pad_token = tokenizer.eos_token",
        "let access_token = self.access_token_v2;",
        "pub api_key: Option<String>,",
        "password: Option<String>,",
        "access_token: Option<String>,",
        "refresh_token: Option<String>,",
        "`pub api_key: Option<String>`",
        "`api_key: Option<String>`",
        "`api_key`: Option<String>",
        "`password`: required for staging",
        "api_key: Option<&'static str>,",
        "password: Result<String, Error>",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_handles_typed_declarations_and_go_short_assign() {
    for (line, secret) in [
        (
            "password: Option<String> = \"CorrectHorse99\"",
            "CorrectHorse99",
        ),
        ("const API_KEY: &str = \"TokVal9988\";", "TokVal9988"),
        ("password: String = \"CorrectHorse99\"", "CorrectHorse99"),
        (
            "const password: string = \"CorrectHorse99\"",
            "CorrectHorse99",
        ),
        ("password: str = \"CorrectHorse99\"", "CorrectHorse99"),
        (
            "session_token: Option<String> = \"TokVal9988\"",
            "TokVal9988",
        ),
        ("password := \"CorrectHorse99\"", "CorrectHorse99"),
        ("password: Q29ycmVjdEhvcnNlOTk=", "Q29ycmVjdEhvcnNlOTk="),
        ("password: Passw0rd=abc", "Passw0rd=abc"),
        ("password: CorrectHorse99 user=admin", "CorrectHorse99"),
        ("api_key: TokVal9988, env=dev", "TokVal9988"),
        ("password: str=\"CorrectHorse99\"", "CorrectHorse99"),
        (
            "password: Cow<'_, str> = \"CorrectHorse99\"",
            "CorrectHorse99",
        ),
    ] {
        let findings = scan_text("body", line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "password: Option<String> = None;",
        "password: Option<String> = std::env::var(\"PASS\").ok();",
        "const API_KEY: &str = \"changeme\";",
        "const API_KEY: &'static str = \"changeme\";",
        "password: String = String::new();",
        "password := os.Getenv(\"PASS\")",
        "password: required when mode=production",
        "password: Option<String>=\"changeme\"",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_handles_padded_headers_and_glued_typed_defaults() {
    for (line, secret) in [
        (
            "curl -H \"X-Api-Key: Q29ycmVjdEhvcnNlOTk=\" https://api.test",
            "Q29ycmVjdEhvcnNlOTk=",
        ),
        (
            "curl -H \"X-Api-Key: Q29ycmVjdEhvcnNlOTk=\" -H \"Accept: application/json\"",
            "Q29ycmVjdEhvcnNlOTk=",
        ),
        (
            "curl -H \"X-Api-Key: AbCdEfGhIjKlMnOp=\" -H \"Accept: application/json\"",
            "AbCdEfGhIjKlMnOp=",
        ),
        ("`password: Q29ycmVjdEhvcnNlOTk=`", "Q29ycmVjdEhvcnNlOTk="),
        ("password: Mypass<1234>=abc", "Mypass<1234>=abc"),
        ("password: MySecret[0]=abc", "MySecret[0]=abc"),
        ("password: MySecret[]=abc", "MySecret[]=abc"),
        ("password: &CorrectHorse99=abc", "CorrectHorse99"),
        ("password: str|None=\"CorrectHorse99\"", "CorrectHorse99"),
        ("password: &str=\"TokVal9988\"", "TokVal9988"),
        ("password: SecretStr=\"CorrectHorse99\"", "CorrectHorse99"),
        (
            "const API_KEY: &'static str =\n    \"TokVal9988\";",
            "TokVal9988",
        ),
        (
            "const API_KEY: &'static str =\r\n    \"TokVal9988\";",
            "TokVal9988",
        ),
        (
            "const password: string =\n  \"CorrectHorse99\";",
            "CorrectHorse99",
        ),
    ] {
        let findings = scan_text("body", line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "def connect(password: str=None):",
        "api_key: Optional[str]=None",
        "password: Option<String>=None",
        "password: str=os.environ[\"DB_PASS\"]",
        "password: str|None=None",
        "password: &'static str=\"changeme\"",
        "password: typing.Optional[str]=None",
        "password: string[]=None",
        "let private_key: RsaPrivateKey =\n    RsaPrivateKey::from_pkcs8_pem(&pem)?;",
        "const API_KEY: &'static str =\n    env!(\"API_KEY\");",
        "const API_KEY: &'static str =\n    \"changeme\";",
        "let private_key: RsaPrivateKey =\n    RsaPrivateKey {\n        modulus,\n    };",
        "password: SecretStr=None",
        "password: SecretStr|None=None",
        "password: SecretString=None",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_handles_value_wrappers_bare_types_and_wrapped_assignments() {
    for (line, secret) in [
        (
            "password: Option<String> = Some(\"CorrectHorse99\".into());",
            "CorrectHorse99",
        ),
        (
            "let password = Some(\"CorrectHorse99\".to_owned());",
            "CorrectHorse99",
        ),
        (
            "let password = Some(SecretString::new(\"CorrectHorse99\".into()));",
            "CorrectHorse99",
        ),
        (
            "let password = String::from(\"CorrectHorse99\");",
            "CorrectHorse99",
        ),
        ("let api_key = Ok(\"TokVal9988\");", "TokVal9988"),
        (
            "let api_key = Bytes::from_static(b\"TokVal9988\");",
            "TokVal9988",
        ),
        (
            "const api_key = Buffer.from(\"TokVal9988\", \"utf8\");",
            "TokVal9988",
        ),
        ("password = SecretStr(\"CorrectHorse99\")", "CorrectHorse99"),
        (
            "let password = Some(\n    \"CorrectHorse99\".into(),\n);",
            "CorrectHorse99",
        ),
        (
            "let password: Option<String> =\n    Some(\"CorrectHorse99\".into());",
            "CorrectHorse99",
        ),
        ("const apiKey =\n  \"TokVal9988\";", "TokVal9988"),
        ("const API_KEY =\r\n    \"TokVal9988\";", "TokVal9988"),
        ("api_key :=\n    \"TokVal9988\"", "TokVal9988"),
        ("password: &CorrectHorse99", "CorrectHorse99"),
        ("password: &'staticCorrectHorse99", "CorrectHorse99"),
        ("password: &'static", "&'static"),
        ("password: &'static \"CorrectHorse99\"", "CorrectHorse99"),
        ("password: &'static 12345678", "12345678"),
        ("password: MySecret[0]", "MySecret[0]"),
        ("password: MySecret[]", "MySecret[]"),
        ("password: mypass[abc]", "mypass[abc]"),
        ("password: Optional[str]ExtraSecret", "ExtraSecret"),
    ] {
        let findings = scan_text("body", line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "password: Option<String> = Some(\"changeme\".into());",
        "password: Option<String> = Some(std::env::var(\"DB_PASSWORD\")?);",
        "password: Option<String> = Some(load_password());",
        "let api_key = std::env::var(\"STRIPE_KEY\").expect(\"missing key\");",
        "const API_KEY: &'static str = env!(\"MY_API_KEY\");",
        "password := os.Getenv(\"PROD_DB_PASS\")",
        "password = os.environ.get(\"PROD_DB_PASS\")",
        "password = config.get(\"database_password\")",
        "const api_key = Buffer.from(process.env.KEY, \"base64\");",
        "const apiKey =\n  \"changeme\";",
        "const apiKey =\n  load_key();",
        "const apiKey =\n  RsaPrivateKey {\n    modulus,\n  };",
        "pub api_key: &'static str,",
        "`pub api_key: &'static str`",
        "pub api_key: &'static mut str,",
        "pub api_key: &'static [u8],",
        "api_key: Optional[str]",
        "`api_key: Optional[str]`",
        "api_key: typing.Optional[str],",
        "api_key: Union[str, None]",
        "api_key: list[str]",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_handles_struct_wrappers_raw_strings_and_array_refs() {
    for (line, secret) in [
        (
            "Config { api_key: Some(\"TokVal9988\".to_string()) }",
            "TokVal9988",
        ),
        (
            "password: String::from(\"CorrectHorse99\"),",
            "CorrectHorse99",
        ),
        ("{ apiKey: Buffer.from(\"TokVal9988\") }", "TokVal9988"),
        (
            "\"password\": SecretStr(\"CorrectHorse99\")",
            "CorrectHorse99",
        ),
        ("jwtSecret := []byte(\"TokVal9988\")", "TokVal9988"),
        (
            "let password = SecretBox::new(Box::new(\"CorrectHorse99\".into()));",
            "CorrectHorse99",
        ),
        (
            "let password = String::from(r\"CorrectHorse99\");",
            "CorrectHorse99",
        ),
        (
            "let password = String::from(r#\"CorrectHorse99\"#);",
            "CorrectHorse99",
        ),
        (
            "let api_key = Bytes::from_static(br#\"TokVal9988\"#);",
            "TokVal9988",
        ),
        ("password: SecretStringExtra99", "SecretStringExtra99"),
        ("password: &'static [0; 32]", "&'static"),
        (
            "pub const SECRET_KEY: &'static [u8; 32] = b\"Rk7pQ2vX9mL4tB8nW3cZ6hJ1dF5gS0aY\";",
            "Rk7pQ2vX9mL4tB8nW3cZ6hJ1dF5gS0aY",
        ),
        (
            "api_key: Annotated[str, Header()] = \"TokVal9988\"",
            "TokVal9988",
        ),
        ("let password = r#\"CorrectHorse99\"#;", "CorrectHorse99"),
        ("const API_KEY: &str = r#\"TokVal9988\"#;", "TokVal9988"),
        (
            "let password = String::from(r\"CorrectHorse99\\\");",
            "CorrectHorse99",
        ),
        ("let password = r#\"CorrectHorse\"99\\\"#;", "CorrectHorse"),
    ] {
        let findings = scan_text("body", line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "api_key: Some(load_key()),",
        "password: String::from(\"changeme\"),",
        "jwtSecret := []byte(os.Getenv(\"JWT_SECRET\"))",
        "let password = SecretBox::new(Box::new(load_key()));",
        "let password = String::from(r#\"changeme\"#);",
        "pub secret_key: &'static [u8; 32],",
        "pub api_key: SecretString,",
        "password: SecretStr",
        "`password: SecretStr`",
        "api_key: Annotated[str, Header()]",
        "pub const SECRET_KEY: &'static [u8; 32] = load_key();",
        "api_key: Annotated[str, Header()] = None",
        "api_key: Annotated[str, Header()] = load_key()",
        "let password = r#\"changeme\"#;",
        "let password = b\"changeme\";",
        "let password = r#type;",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_handles_fastapi_annotated_and_python_raw_bytes() {
    for (line, secret) in [
        (
            "api_key: Annotated[str, Header(alias=\"X-API-Key\")] = \"TokVal9988\"",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Header(alias='X-API-Key')] = \"TokVal9988\"",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Header(alias=\"X-API-Key\", convert_underscores=False)] = \"TokVal9988\"",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Field(default=\"TokVal9988\")]",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Field(default=\"TokVal9988\")] = None",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Field(examples=[\"TokVal9988\"])]",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Field(examples=[\"TokVal9988\"])] = None",
            "TokVal9988",
        ),
        (
            "api_key: Annotated[str, Header(alias=\"X-API-Key\", description=\"Authentication header passed by clients across every internal gateway endpoint for audit correlation\")] = \"TokVal9988\"",
            "TokVal9988",
        ),
        ("let password = r#\"ab\"CorrectHorse99\"#;", "CorrectHorse99"),
        ("api_key = rb\"TokVal9988\"", "TokVal9988"),
        ("api_key = RB\"TokVal9988\"", "TokVal9988"),
        ("api_key = rb'TokVal9988'", "TokVal9988"),
        ("api_key = rb\"ab\\\"TokVal9988\"", "TokVal9988"),
    ] {
        let findings = scan_text("body", line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "api_key: Annotated[str, Header(alias=\"X-API-Key\")]",
        "api_key: Annotated[str, Header(alias=\"X-API-Key\")] = None",
        "api_key: Annotated[str, Header(alias=\"X-API-Key\")] = \"changeme\"",
        "api_key: Annotated[str, Header(alias=\"X-API-Key\")] = load_key()",
        "api_key = rb\"changeme\"",
        "api_key = rb'changeme'",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_catches_obfuscated_tokens_and_generic_annotated_defaults() {
    let gh_prefix = ["gh", "p_"].concat();
    let gh_body = "AbCdEfGhIjKlMnOpQrStUvWx";
    let gh_token = format!("{gh_prefix}{gh_body}");
    let ansi_prefixed = format!("\x1b[31m{gh_token}\x1b[0m");
    let zw_split = format!("{gh_prefix}AbCd\u{200b}EfGhIjKlMnOpQrStUvWx");
    let ctrl_split = "pa\x00ssword = \"Correct\u{200b}Horse99\"";

    for (input, rule, raw_secret) in [
        (ansi_prefixed.as_str(), "github_token", gh_token.as_str()),
        (zw_split.as_str(), "github_token", gh_token.as_str()),
        (ctrl_split, "key_value_secret", "CorrectHorse99"),
    ] {
        let findings = scan_text("body", input);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == rule && f.severity == Severity::Secret),
            "expected {rule} for obfuscated input, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[raw_secret]);
    }

    // Raw hit plus unrelated ANSI escape must not duplicate the finding.
    let single_with_ansi = format!("\x1b[32mnote\x1b[0m {gh_token}");
    let deduped = scan_text("body", &single_with_ansi);
    assert_eq!(
        deduped.iter().filter(|f| f.rule == "github_token").count(),
        1,
        "unexpected duplicate finding: {deduped:?}"
    );

    // Generic `*_token` keys with rejected `Annotated[...]` defaults must still be flagged,
    // even when neither the annotation fragment nor the default contains digits.
    for (line, secret) in [
        (
            "session_token: Annotated[str, Field(default=\"alphaBetaGammaDelta\")]",
            "alphaBetaGammaDelta",
        ),
        (
            "session_token: Annotated[str, Field(default=\"TokVal9988\")] = None",
            "TokVal9988",
        ),
        (
            "session_token: Annotated[str, Field(examples=[\"alphaBetaGammaDelta\"])]",
            "alphaBetaGammaDelta",
        ),
        (
            "session_token: typing.Annotated[str, Field(default=\"alphaBetaGammaDelta\")]",
            "alphaBetaGammaDelta",
        ),
        (
            "session_token: Optional[Annotated[str, Field(default=\"alphaBetaGammaDelta\")]]",
            "alphaBetaGammaDelta",
        ),
        (
            "session_token: Optional[typing.Annotated[str, Field(default=\"alphaBetaGammaDelta\")]]",
            "alphaBetaGammaDelta",
        ),
    ] {
        let findings = scan_text("body", line);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "expected key_value_secret for {line:?}, got {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    for benign in [
        "session_token: Annotated[str, Header(alias=\"X-Session-Token\")]",
        "session_token: Optional[Annotated[str, Header(alias=\"X-Session-Token\")]]",
        "session_token: Annotated[str, Field(default_factory=make_token)]",
        "session_token: Annotated[str, Header()] = None",
        "cancel_token: CancellationToken",
        "token: Literal[\"access\", \"refresh\"]",
        "cancel_token: Optional[\"CancellationToken\"]",
        "next_token: Dict[str, \"Token\"]",
        "token: Tokens[index + 1]",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
}

#[test]
fn scan_text_catches_cli_flags_non_bearer_auth_and_new_token_gaps() {
    let pw = ["hunter2", "Hunter2"].concat();
    let api_val = ["TokVal", "998877"].concat();
    let cli_sec = ["CliSec", "998877"].concat();
    let tok_val = ["tok", "1234567890"].concat();

    // P1 #3: CLI flags (both `=` and space-separated).
    for (sample, secret) in [
        (format!("mysql --password={pw}"), pw.as_str()),
        (format!("cli --api-key={api_val}"), api_val.as_str()),
        (format!("cli --client-secret={cli_sec}"), cli_sec.as_str()),
        (format!("cli --token={tok_val}"), tok_val.as_str()),
        (format!("mysql --password {pw} -h db.test"), pw.as_str()),
        (format!("cli --api-key {api_val}"), api_val.as_str()),
        (format!("cli --client-secret {cli_sec}"), cli_sec.as_str()),
        (format!("cli --token {tok_val}"), tok_val.as_str()),
        ("cli --password \"-Secret1234\"".to_owned(), "-Secret1234"),
    ] {
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "missed CLI flag secret in {sample:?}: {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    // P2 #8: Authorization Basic and token headers.
    check_auth_headers_and_scanner_gaps();
}

fn check_auth_headers_and_scanner_gaps() {
    let basic_val = ["dXNlcjpodW50ZXIy", "OTk="].concat();
    let auth_tok = ["my_live_token_", "1234"].concat();
    for (sample, rule, secret) in [
        (
            format!("Authorization: Basic {basic_val}"),
            "basic_auth",
            basic_val.as_str(),
        ),
        (
            format!("Authorization: token {auth_tok}"),
            "auth_token",
            auth_tok.as_str(),
        ),
        (
            format!("\"Authorization\": \"Basic {basic_val}\""),
            "basic_auth",
            basic_val.as_str(),
        ),
    ] {
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == rule && f.severity == Severity::Secret),
            "missed {rule} in {sample:?}: {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }

    // P3 #18: new prefixes and tightened $, (, example, and # heuristics.
    check_scanner_gaps();
    check_new_scanner_benign_controls();
}

fn check_scanner_gaps() {
    let glpat = ["glpat-", "A1b2C3d4E5f6G7h8I9j0"].concat();
    let npm_tok = ["npm_", "A1b2C3d4E5f6G7h8I9j0K1"].concat();
    let hf_tok = ["hf_", "A1b2C3d4E5f6G7h8I9j0K1"].concat();
    let xapp_tok = ["xapp-", "1-A1b2C3-9876543210"].concat();
    for (sample, rule, secret) in [
        (glpat.clone(), "gitlab_token", glpat.as_str()),
        (npm_tok.clone(), "npm_token", npm_tok.as_str()),
        (hf_tok.clone(), "huggingface_token", hf_tok.as_str()),
        (xapp_tok.clone(), "slack_token", xapp_tok.as_str()),
        (
            "password=$uperSecret1".to_owned(),
            "key_value_secret",
            "$uperSecret1",
        ),
        (
            "password=$Str0ng!Pass".to_owned(),
            "key_value_secret",
            "$Str0ng!Pass",
        ),
        (
            "password=$2b$12$abcdefghijklmnopqrstuv".to_owned(),
            "key_value_secret",
            "$2b$12$abcdefghijklmnopqrstuv",
        ),
        (
            "password=my(secret)123".to_owned(),
            "key_value_secret",
            "my(secret)123",
        ),
        (
            "password=abc(def123".to_owned(),
            "key_value_secret",
            "abc(def123",
        ),
        (
            "password=p@ss(word)".to_owned(),
            "key_value_secret",
            "p@ss(word)",
        ),
        (
            "password=mypass(1234)".to_owned(),
            "key_value_secret",
            "mypass(1234)",
        ),
        (
            "password=exampleP@ss99!".to_owned(),
            "key_value_secret",
            "exampleP@ss99!",
        ),
        (
            "password=MyRealExample99".to_owned(),
            "key_value_secret",
            "MyRealExample99",
        ),
        (
            "password=hunter#2SecretPass".to_owned(),
            "key_value_secret",
            "hunter#2SecretPass",
        ),
        (
            "password=ab#cd123456".to_owned(),
            "key_value_secret",
            "ab#cd123456",
        ),
    ] {
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == rule && f.severity == Severity::Secret),
            "missed {rule} in {sample:?}: {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[secret]);
    }
}

fn check_new_scanner_benign_controls() {
    for benign in [
        "mysql --password $DB_PASS",
        "cli --api-key ${API_KEY}",
        "cli --client-secret <client-secret>",
        "cli --token changeme123",
        "cli --token --verbose",
        "mysql --password -h db.test",
        "pass --password environment variable when connecting",
        "Authorization: Basic $BASIC_AUTH",
        "Authorization: Basic <base64>",
        "Authorization: token $API_TOKEN",
        "Authorization: token <token>",
        "Authorization: tokenize abcdefghij",
        "glpat-xxxxxxxxxxxxxxxxxxxx",
        "npm_xxxxxxxxxxxxxxxxxxxx",
        "hf_xxxxxxxxxxxxxxxxxxxx",
        "xapp-xxxxxxxxxxxxxxxxxxxx",
        "password=# comment only",
        "password=example_password",
        "password=example_token_value",
        "password=$API_TOKEN",
        "password=${DB_PASSWORD}",
        "password=load_key()",
        "password=os.getenv(\"DB_PASSWORD\", None)",
        "password=os.getenv(\"DB_PASSWORD\", default=None)",
        "password = get_secret(\"db/password\", timeout=30)",
        "password = get_secret(name=\"db/password\")",
        "password = get_secret(\"db\")[\"password\"]",
        "password = getpass.getpass(prompt=\"Password: \")",
        "const password = getSecret({ name: \"db\" });",
        "password = hash(password + salt)",
        "password = input(\"Enter password: \")",
        "api_key = os.getenv(\"API_KEY\", \"\")",
        "password = get_secret(\"db\", \"prod\")",
        "ACCESS_TOKEN=$(gcloud auth print-access-token)",
        "cli --password \"$(pass show database)\"",
        "cli --password=\"$(pass show database)\"",
        "password=$db_password",
        "password=$dbpassword",
        "Authorization: Bearer $access_token",
        "Authorization: Basic authentication is disabled.",
        "Authorization: token expiration is handled elsewhere.",
        "Authorization: token required for every call",
        "Use --password interactively.",
        "Never pass --password directly; use the keychain",
        "Install xapp-status-applet.",
        "apt install xapp-symbolic-icons",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.is_empty(),
            "unexpected false positive on {benign:?}: {findings:?}"
        );
    }
    let nested_secret = format!(
        "secret=Foo::bar(password={})::baz",
        ["hunter2", "Real99"].concat()
    );
    assert!(scan_text("body", &nested_secret)
        .iter()
        .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret));
    check_memo_reuse_nested_secret_controls();
}

fn check_memo_reuse_nested_secret_controls() {
    // Nested unclosed/closed calls with trailing placeholder must not suppress inner secret.
    let inner = ["MockValue", "9876"].concat();
    for sample in [
        format!("password=load(password={inner}, other=xxx,\n)"),
        format!("password=load(password={inner}, other=xxx)"),
        format!("password=load(password={inner} other=xxx"),
    ] {
        let findings = scan_text("body", &sample);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "missed nested secret in {sample:?}: {findings:?}"
        );
        assert_no_raw_secret_leaked(&findings, &[&inner]);
        assert_eq!(
            sanitize_or_redact_secret("body", &sample, 200, "[redacted]"),
            "[redacted]"
        );
    }

    // Budget-truncated outer scan must not hide a later `mypass(1234)` via memo reuse.
    let budget_repro = format!("x?password=xxx{}&password=mypass(1234)", "a".repeat(155));
    let budget_hits = scan_text("body", &budget_repro);
    assert!(
        budget_hits
            .iter()
            .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
        "missed budget-adjacent secret in {budget_repro:?}: {budget_hits:?}"
    );

    // Internal `}` inside unclosed call/object must not allow outer memo reuse to hide secret.
    let leaked = ["hunter2", "Real99"].concat();
    for sample in [
        format!("password=f(password={leaked}}}::x"),
        format!("password=f(password={leaked}}}-example"),
        format!("password=f({{password={leaked}}}::x"),
        format!("password=f({{password:{leaked}}}.example"),
    ] {
        let hits = scan_text("body", &sample);
        assert!(
            hits.iter()
                .any(|f| f.rule == "key_value_secret" && f.severity == Severity::Secret),
            "missed inner secret before `}}` in {sample:?}: {hits:?}"
        );
        assert_no_raw_secret_leaked(&hits, &[&leaked]);
    }
}
