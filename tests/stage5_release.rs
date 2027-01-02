#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const EXPECTED_CHECK_IDS: [&str; 8] = [
    "init_project",
    "secret_scanner",
    "save_and_verify_valid",
    "untrusted_note_escaping",
    "source_edit_pointers_only",
    "search_notes",
    "withdraw_tombstone",
    "guard_admission_and_diff",
];

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_passdown")
}

fn run_cli_isolated(
    args: &[&str],
    cwd: &Path,
    data_dir: &Path,
    tmp_dir: &Path,
) -> Result<Output, Box<dyn Error>> {
    let output = Command::new(bin())
        .args(args)
        .current_dir(cwd)
        .env("PASSDOWN_DATA_DIR", data_dir)
        .env("XDG_DATA_HOME", data_dir)
        .env("TMPDIR", tmp_dir)
        .env("TMP", tmp_dir)
        .env("TEMP", tmp_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    Ok(output)
}

fn assert_dir_empty(dir: &Path, label: &str) -> Result<(), Box<dyn Error>> {
    let entries: Vec<String> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.is_empty(),
        "expected {label} to remain untouched, found: {entries:?}"
    );
    Ok(())
}

#[test]
fn self_test_plain_passes_and_cleans_up() -> Result<(), Box<dyn Error>> {
    let sandbox = tempfile::tempdir()?;
    let cwd = sandbox.path().join("cwd");
    let data_dir = sandbox.path().join("data");
    let tmp_dir = sandbox.path().join("tmp");
    fs::create_dir_all(&cwd)?;
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&tmp_dir)?;

    let out = run_cli_isolated(
        &["self-test", "--format", "plain"],
        &cwd,
        &data_dir,
        &tmp_dir,
    )?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    assert!(stdout.contains("8/8 passed"), "stdout:\n{stdout}");
    for id in EXPECTED_CHECK_IDS {
        assert!(
            stdout.contains(&format!("[PASS] {id}")),
            "missing [PASS] {id} in stdout:\n{stdout}"
        );
    }

    let synthetic_token = ["ghp_", "0123456789abcdef01234567"].concat();
    assert!(!stdout.contains(&synthetic_token), "token leaked on stdout");
    assert!(!stderr.contains(&synthetic_token), "token leaked on stderr");

    assert_dir_empty(&cwd, "cwd")?;
    assert_dir_empty(&data_dir, "PASSDOWN_DATA_DIR")?;
    assert_dir_empty(&tmp_dir, "TMPDIR")?;
    Ok(())
}

#[test]
fn self_test_json_and_default_format() -> Result<(), Box<dyn Error>> {
    let sandbox = tempfile::tempdir()?;
    let cwd = sandbox.path().join("cwd");
    let data_dir = sandbox.path().join("data");
    let tmp_dir = sandbox.path().join("tmp");
    fs::create_dir_all(&cwd)?;
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&tmp_dir)?;

    let json_out = run_cli_isolated(&["self-test", "--format=json"], &cwd, &data_dir, &tmp_dir)?;
    let stdout = String::from_utf8(json_out.stdout)?;
    let stderr = String::from_utf8(json_out.stderr)?;
    assert!(
        json_out.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        json_out.status.code()
    );
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed.get("passed").and_then(Value::as_bool), Some(true));
    assert_eq!(parsed.get("passed_count").and_then(Value::as_u64), Some(8));
    assert_eq!(parsed.get("failed_count").and_then(Value::as_u64), Some(0));
    assert_eq!(parsed.get("isolated").and_then(Value::as_bool), Some(true));
    assert_eq!(
        parsed.get("temp_dir_cleaned").and_then(Value::as_bool),
        Some(true)
    );
    let checks = parsed
        .get("checks")
        .and_then(Value::as_array)
        .ok_or("missing checks array")?;
    assert_eq!(checks.len(), EXPECTED_CHECK_IDS.len());
    for (idx, expected_id) in EXPECTED_CHECK_IDS.iter().enumerate() {
        let entry = checks.get(idx).ok_or("missing check entry")?;
        assert_eq!(entry.get("id").and_then(Value::as_str), Some(*expected_id));
        assert_eq!(entry.get("passed").and_then(Value::as_bool), Some(true));
    }

    let synthetic_token = ["ghp_", "0123456789abcdef01234567"].concat();
    assert!(!stdout.contains(&synthetic_token), "token leaked in json");
    assert!(!stderr.contains(&synthetic_token), "token leaked on stderr");

    let default_out = run_cli_isolated(&["self-test"], &cwd, &data_dir, &tmp_dir)?;
    assert!(default_out.status.success());
    let default_stdout = String::from_utf8(default_out.stdout)?;
    assert!(default_stdout.contains("Passdown self-test: 8/8 passed"));

    let bad_fmt = run_cli_isolated(
        &["self-test", "--format", "yaml"],
        &cwd,
        &data_dir,
        &tmp_dir,
    )?;
    assert_eq!(bad_fmt.status.code(), Some(2));

    assert_dir_empty(&cwd, "cwd")?;
    assert_dir_empty(&data_dir, "PASSDOWN_DATA_DIR")?;
    assert_dir_empty(&tmp_dir, "TMPDIR")?;
    Ok(())
}

#[test]
fn self_test_help_and_unknown_args() -> Result<(), Box<dyn Error>> {
    let sandbox = tempfile::tempdir()?;
    let root = sandbox.path();

    let top_help = run_cli_isolated(&["--help"], root, root, root)?;
    assert!(top_help.status.success());
    assert!(String::from_utf8(top_help.stdout)?.contains("self-test [--format plain|json]"));

    let sub_help = run_cli_isolated(&["help", "self-test"], root, root, root)?;
    assert!(sub_help.status.success());
    assert!(String::from_utf8(sub_help.stdout)?
        .contains("Usage: passdown self-test [--format plain|json]"));

    let flag_help = run_cli_isolated(&["self-test", "--help"], root, root, root)?;
    assert!(flag_help.status.success());
    assert!(String::from_utf8(flag_help.stdout)?
        .contains("Usage: passdown self-test [--format plain|json]"));

    let bad_arg = run_cli_isolated(&["self-test", "--bogus"], root, root, root)?;
    assert_eq!(bad_arg.status.code(), Some(2));
    Ok(())
}

#[test]
fn stage5_docs_packaging_and_scripts_exist() -> Result<(), Box<dyn Error>> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let required = [
        "docs/INSTALL-AGENTS.md",
        "docs/DATA-SECURITY.md",
        "docs/AGENT-SUPPORT.md",
        "packaging/install.sh",
        "packaging/install.ps1",
        "packaging/homebrew/passdown.rb",
        "packaging/PKGBUILD",
        "scripts/check_no_network.sh",
    ];
    let forbidden_fragments = [
        concat!("/ho", "me/"),
        concat!("/Us", "ers/"),
        concat!("DE", "SIGN.md"),
        concat!("ROAD", "MAP.md"),
        concat!("LESS", "ONS.md"),
        concat!("DECI", "SIONS.md"),
    ];

    for rel in required {
        let content = fs::read_to_string(repo_root.join(rel))?;
        assert!(!content.trim().is_empty(), "{rel} must not be empty");
        for frag in forbidden_fragments {
            assert!(
                !content.contains(frag),
                "{rel} contains unexpected forbidden path fragment"
            );
        }
    }

    let install_agents = fs::read_to_string(repo_root.join("docs/INSTALL-AGENTS.md"))?;
    assert!(install_agents.contains("passdown self-test --format json"));
    assert!(install_agents.contains("passdown setup-hooks"));
    assert!(install_agents.contains("passdown mcp"));
    assert!(install_agents.contains("passdown handover"));
    assert!(install_agents.contains("passdown agents-index"));
    assert!(install_agents.contains("packaging/homebrew/passdown.rb"));
    assert!(install_agents.contains("--allow-expired"));
    assert!(install_agents.contains("--data-dir <dir>"));

    let security = fs::read_to_string(repo_root.join("docs/DATA-SECURITY.md"))?;
    assert!(security.contains("0600"));
    assert!(security.contains("<untrusted-note>"));
    assert!(security.contains("Threat model"));
    assert!(security.contains("deliveries.json"));
    assert!(security.contains("external_receipts.json"));
    assert!(security.contains("passdown guard promote <id> --guards-dir <dir>"));
    assert!(security.contains("passdown handover"));
    assert!(security.contains("passdown agents-index"));
    assert!(security.contains("RAII `Drop`"));
    assert!(!security.contains("delivery_state.json"));
    assert!(!security.contains("`receipts.json`"));

    let support = fs::read_to_string(repo_root.join("docs/AGENT-SUPPORT.md"))?;
    assert!(support.contains("2.1.358"));
    assert!(support.contains("codex-cli 0.180.0"));
    assert!(support.contains("1.6.4"));
    assert!(support.contains("prompt_change_result"));
    assert!(support.contains("compaction"));
    assert!(support.contains("moment4_hold_explicit_read"));

    assert_packaging_and_no_network_files(repo_root)
}

fn assert_packaging_and_no_network_files(repo_root: &Path) -> Result<(), Box<dyn Error>> {
    let install_sh = fs::read_to_string(repo_root.join("packaging/install.sh"))?;
    assert!(install_sh.contains("sha256sum"));
    assert!(install_sh.contains("https://github.com/mattpjohnston/passdown/releases/download"));
    assert!(!install_sh.contains("Placeholder"));
    let dest_init_pos = install_sh
        .find("dest_tmp=\"\"")
        .ok_or("missing dest_tmp init in install.sh")?;
    let cleanup_pos = install_sh
        .find("cleanup()")
        .ok_or("missing cleanup() in install.sh")?;
    assert!(
        dest_init_pos < cleanup_pos,
        "dest_tmp must be initialized before cleanup()"
    );
    assert!(install_sh.contains("rm -f -- \"$dest_tmp\""));
    assert!(install_sh.contains("trap cleanup EXIT"));
    assert!(install_sh.contains("trap 'exit 129' HUP"));
    assert!(install_sh.contains("trap 'exit 130' INT"));
    assert!(install_sh.contains("trap 'exit 143' TERM"));
    assert!(install_sh.contains("https://*)"));
    assert!(install_sh.contains("--proto '=https' --tlsv1.2"));

    let install_ps1 = fs::read_to_string(repo_root.join("packaging/install.ps1"))?;
    assert!(install_ps1.contains("Get-FileHash"));
    assert!(install_ps1.contains("https://github.com/mattpjohnston/passdown/releases/download"));
    assert!(!install_ps1.contains("Placeholder"));
    let ps_tmp_init_pos = install_ps1
        .find("$tmpDest = $null")
        .ok_or("missing $tmpDest init in install.ps1")?;
    let ps_try_pos = install_ps1
        .find("try {")
        .ok_or("missing try block in install.ps1")?;
    assert!(
        ps_tmp_init_pos < ps_try_pos,
        "$tmpDest must be initialized before try block"
    );
    let ps_finally = install_ps1
        .split_once("finally {")
        .map(|(_, rest)| rest)
        .ok_or("missing finally block in install.ps1")?;
    assert!(ps_finally.contains("$null -ne $tmpDest"));
    assert!(ps_finally.contains("Remove-Item -Path $tmpDest -Force"));
    assert!(install_ps1.contains("$BaseUrl.StartsWith(\"https://\""));

    assert_pkgbuild_and_homebrew_checksums(repo_root)?;

    let notices = fs::read_to_string(repo_root.join("THIRD-PARTY-NOTICES.txt"))?;
    assert!(notices.contains("Copyright 2026 The Geist Project Authors"));
    assert!(notices.contains("Copyright 2025 The Paper-Mono.Git Project Authors"));
    assert!(notices.contains("SIL OPEN FONT LICENSE Version 1.1"));
    for ofl_rel in [
        "assets/fonts/geist/OFL.txt",
        "assets/fonts/paper-mono/OFL.txt",
    ] {
        let ofl = fs::read_to_string(repo_root.join(ofl_rel))?;
        assert!(
            ofl.contains("SIL OPEN FONT LICENSE Version 1.1"),
            "{ofl_rel}"
        );
    }

    let release_yml = fs::read_to_string(repo_root.join(".github/workflows/release.yml"))?;
    assert!(release_yml.contains("archive=\"passdown-v${VERSION}-${TARGET}.tar.gz\""));
    assert!(release_yml
        .contains("tar -czf \"dist/${archive}\" -C \"$stage\" \"$BIN_NAME\" LICENSE README.md THIRD-PARTY-NOTICES.txt"));
    assert!(release_yml.contains("Copy-Item -Path \"THIRD-PARTY-NOTICES.txt\""));

    let clippy_no_net =
        fs::read_to_string(repo_root.join("scripts/no-network-clippy/clippy.toml"))?;
    assert!(clippy_no_net.contains("std::net::TcpStream"));
    assert!(clippy_no_net.contains("std::os::unix::net::UnixStream"));
    assert!(clippy_no_net.contains("std::os::unix::net::UnixListener"));
    assert!(clippy_no_net.contains("std::os::unix::net::UnixDatagram"));
    assert!(clippy_no_net.contains("std::process::Command"));

    let no_net = fs::read_to_string(repo_root.join("scripts/check_no_network.sh"))?;
    assert!(no_net.contains("unshare -Urn"));
    assert!(no_net.contains("PASSDOWN_REQUIRE_NETNS"));
    assert!(no_net.contains("CARGO_TARGET_DIR"));
    assert!(no_net.contains("CLIPPY_CONF_DIR"));
    assert!(no_net.contains("clippy::disallowed_types"));
    assert!(no_net.contains("clippy::disallowed_methods"));

    let ci_yml = fs::read_to_string(repo_root.join(".github/workflows/ci.yml"))?;
    assert!(ci_yml.contains("PASSDOWN_REQUIRE_NETNS: \"1\""));
    Ok(())
}

fn is_valid_numeric_ident(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part.len() == 1 || !part.starts_with('0'))
}

fn is_valid_semver(ver: &str) -> bool {
    let (core, pre) = match ver.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (ver, None),
    };
    let mut core_parts = core.split('.');
    let core_ok = core_parts.next().is_some_and(is_valid_numeric_ident)
        && core_parts.next().is_some_and(is_valid_numeric_ident)
        && core_parts.next().is_some_and(is_valid_numeric_ident)
        && core_parts.next().is_none();
    if !core_ok {
        return false;
    }
    let Some(pre) = pre else {
        return true;
    };
    pre.split('.').all(|seg| {
        !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && (!seg.bytes().all(|b| b.is_ascii_digit()) || is_valid_numeric_ident(seg))
    })
}

fn assert_pkgbuild_and_homebrew_checksums(repo_root: &Path) -> Result<(), Box<dyn Error>> {
    let zero_hex = "0".repeat(64);
    let is_lower_hex_sha256 = |digest: &str| {
        digest.len() == 64
            && digest != zero_hex
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };

    let pkgbuild = fs::read_to_string(repo_root.join("packaging/PKGBUILD"))?;
    assert!(pkgbuild.contains("license=('Apache-2.0')"));
    assert!(pkgbuild.contains("cargo build --release --locked"));
    assert!(!pkgbuild.contains("Placeholder"));
    assert!(!pkgbuild.contains(&zero_hex));
    assert!(!pkgbuild.contains("'SKIP'"));
    let pkg_sha = pkgbuild
        .lines()
        .find_map(|line| {
            line.strip_prefix("sha256sums=('")
                .and_then(|rest| rest.strip_suffix("')"))
        })
        .ok_or("missing sha256sums entry in packaging/PKGBUILD")?;
    assert!(
        is_lower_hex_sha256(pkg_sha),
        "invalid PKGBUILD sha256sums digest: {pkg_sha}"
    );
    let pkgbuild_ver = pkgbuild
        .lines()
        .find_map(|line| line.strip_prefix("pkgver="))
        .ok_or("missing pkgver= line in packaging/PKGBUILD")?;

    let formula = fs::read_to_string(repo_root.join("packaging/homebrew/passdown.rb"))?;
    assert!(formula.contains("class Passdown < Formula"));
    assert!(!formula.contains("Placeholder"));
    assert!(!formula.contains(&zero_hex));
    assert!(formula.contains("homepage \"https://github.com/mattpjohnston/passdown\""));
    assert!(formula.contains("license \"Apache-2.0\""));
    let formula_ver = formula
        .lines()
        .find_map(|line| {
            let (_, after) = line.split_once("releases/download/v")?;
            let (tag_ver, rest) = after.split_once('/')?;
            let expected_prefix = format!("passdown-v{tag_ver}-");
            rest.starts_with(&expected_prefix).then_some(tag_ver)
        })
        .ok_or("missing release download URL version in packaging/homebrew/passdown.rb")?;
    assert!(
        !formula_ver.is_empty() && is_valid_semver(formula_ver),
        "invalid semver version in passdown.rb URL: {formula_ver}"
    );
    assert_eq!(
        pkgbuild_ver, formula_ver,
        "PKGBUILD pkgver ({pkgbuild_ver}) must match passdown.rb version ({formula_ver})"
    );
    for block in ["on_macos do", "on_linux do", "on_arm do", "on_intel do"] {
        assert!(formula.contains(block), "missing {block} in passdown.rb");
    }
    for target in [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-gnu",
    ] {
        assert!(
            formula.contains(&format!(
                "https://github.com/mattpjohnston/passdown/releases/download/v{formula_ver}/passdown-v{formula_ver}-{target}.tar.gz"
            )),
            "missing archive URL for {target} in passdown.rb"
        );
    }
    let formula_shas: Vec<&str> = formula
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("sha256 \"")
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .collect();
    assert_eq!(
        formula_shas.len(),
        4,
        "expected 4 sha256 entries in passdown.rb, got {}",
        formula_shas.len()
    );
    for sha in formula_shas {
        assert!(
            is_lower_hex_sha256(sha),
            "invalid sha256 entry in passdown.rb: {sha}"
        );
    }
    assert!(formula.contains("bin.install \"passdown\""));
    assert!(formula.contains("passdown --version"));
    assert!(formula.contains("passdown self-test --format plain"));
    assert!(formula.contains(r"/\d+ passed/"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn install_sh_enforces_https_and_cleans_dest_tmp_on_term() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = repo_root.join("packaging/install.sh");
    let http_out = Command::new("sh")
        .arg(&script)
        .args(["--base-url", "http://example.invalid/releases", "--dry-run"])
        .output()?;
    assert_eq!(http_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&http_out.stderr).contains("https://"));

    let sandbox = tempfile::tempdir()?;
    let payload_dir = sandbox.path().join("payload");
    let bin_dir = sandbox.path().join("stubs");
    let install_dir = sandbox.path().join("dest");
    let tmp_dir = sandbox.path().join("tmp");
    fs::create_dir_all(&payload_dir)?;
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&install_dir)?;
    fs::create_dir_all(&tmp_dir)?;

    let fake_bin = payload_dir.join("passdown");
    fs::write(&fake_bin, "#!/bin/sh\necho fake\n")?;
    let archive_path = sandbox.path().join("release.tar.gz");
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(&payload_dir)
        .arg("passdown")
        .status()?;
    assert!(tar_status.success());

    let sha_out = Command::new("sh")
        .args([
            "-c",
            "if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\"; else shasum -a 256 \"$1\"; fi",
            "_",
        ])
        .arg(&archive_path)
        .output()?;
    assert!(sha_out.status.success());
    let digest = String::from_utf8(sha_out.stdout)?
        .split_whitespace()
        .next()
        .ok_or("missing digest")?
        .to_owned();
    let checksum_path = sandbox.path().join("release.tar.gz.sha256");
    fs::write(&checksum_path, format!("{digest}  release.tar.gz\n"))?;

    let write_stub = |name: &str, body: &str| -> Result<(), Box<dyn Error>> {
        let p = bin_dir.join(name);
        fs::write(&p, body)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755))?;
        Ok(())
    };
    write_stub(
        "curl",
        "#!/bin/sh\nout=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = \"-o\" ]; then out=\"$2\"; shift 2; else shift; fi\ndone\ncase \"$out\" in\n  *.sha256) cp -- \"$FAKE_CHECKSUM\" \"$out\" ;;\n  *) cp -- \"$FAKE_ARCHIVE\" \"$out\" ;;\nesac\n",
    )?;
    write_stub(
        "chmod",
        "#!/bin/sh\ncase \"${2:-}\" in\n  *.passdown.tmp.*) [ -f \"$2\" ] || exit 9; kill -TERM \"$PPID\"; sleep 0.2; exit 0 ;;\nesac\nexec /bin/chmod \"$@\"\n",
    )?;

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new("sh")
        .arg(&script)
        .args(["--install-dir"])
        .arg(&install_dir)
        .args(["--base-url", "https://example.invalid/releases"])
        .env("PATH", path_env)
        .env("TMPDIR", &tmp_dir)
        .env("FAKE_ARCHIVE", &archive_path)
        .env("FAKE_CHECKSUM", &checksum_path)
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(143),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!install_dir.join("passdown").exists());
    assert_dir_empty(&install_dir, "install_dir")?;
    assert_dir_empty(&tmp_dir, "TMPDIR")?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn static_no_network_scan_catches_braced_and_aliased_imports() -> Result<(), Box<dyn Error>> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = repo_root.join("scripts/check_no_network.sh");
    let bad_samples = [
        "use std::process::{Command, Stdio};\n",
        "use std::process;\nfn f() { let _ = process::Command::new(\"ls\"); }\n",
        "use std::{net::ToSocketAddrs};\n",
        "fn f() { let _ = Command::new(\"ls\"); }\n",
    ];
    for (idx, sample) in bad_samples.iter().enumerate() {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("sample.rs"), sample)?;
        let out = Command::new("bash")
            .arg(&script)
            .arg("--static-only")
            .arg(dir.path())
            .output()?;
        assert!(
            !out.status.success(),
            "sample #{idx} should have been rejected by check_no_network.sh"
        );
    }

    let ok_dir = tempfile::tempdir()?;
    fs::write(
        ok_dir.path().join("sample.rs"),
        "fn f() { let _ = (SourceKind::Command, PinKind::Command, std::process::id()); }\n",
    )?;
    let ok_out = Command::new("bash")
        .arg(&script)
        .arg("--static-only")
        .arg(ok_dir.path())
        .output()?;
    assert!(
        ok_out.status.success(),
        "allowed SourceKind::Command / PinKind::Command sample failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    Ok(())
}
