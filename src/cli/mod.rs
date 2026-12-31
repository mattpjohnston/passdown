use passdown::draft::redact_if_sensitive;
use passdown::hooks::AgentKind;
use passdown::note::{CalendarDate, NoteError, SourceKind};
use passdown::project::{
    discover_repo, load_project, resolve_data_dir, ProjectConfig, ProjectError, ProjectPaths,
    RepoInfo,
};
use passdown::render::OutputFormat;
use passdown::sanitize::sanitize_single_line_capped;
use passdown::secrets::sanitize_or_redact_secret;
use passdown::store::{write_atomic_private, EventEntry, EventLog, StoreError};
use passdown::truth_check::Audience;
use passdown::{read_bounded, HookInputError};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) mod audit_md;
pub(crate) mod draft;
pub(crate) mod guard;
pub(crate) mod hooks_cmd;
pub(crate) mod inbox;
pub(crate) mod init_keep;
pub(crate) mod query;
pub(crate) mod scan;
pub(crate) mod status_open;
pub(crate) mod team;

pub(crate) type CliError = (ExitCode, String);
pub(crate) type CliResult<T> = Result<T, CliError>;

pub(crate) enum Parsed<T> {
    Value(T),
    Help,
}

#[derive(Clone, Copy)]
pub(crate) enum StatusFormat {
    Plain,
    Json,
}

pub(crate) fn collect_args(raw_args: Vec<OsString>) -> CliResult<Vec<String>> {
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let arg = raw
            .into_string()
            .map_err(|_| (ExitCode::from(2), "argument is not valid UTF-8".to_owned()))?;
        args.push(arg);
    }
    Ok(args)
}

pub(crate) fn write_stdout(text: &str) -> CliResult<()> {
    write_stdout_with_exit(text, ExitCode::from(1))
}

pub(crate) fn write_stdout_with_exit(text: &str, err_code: ExitCode) -> CliResult<()> {
    let mut out = io::stdout().lock();
    write_stdout_to(&mut out, text, err_code)
}

pub(crate) fn write_stdout_to(
    out: &mut impl io::Write,
    text: &str,
    err_code: ExitCode,
) -> CliResult<()> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err((err_code, format!("failed to write stdout: {err}"))),
    }
}

pub(crate) fn write_stderr_warning(message: &str) {
    let safe_msg = sanitize_single_line_capped(message, 400);
    let _ = writeln!(io::stderr().lock(), "warning: {safe_msg}");
}

// ---------------------------------------------------------------------------
// Shared CLI utilities
// ---------------------------------------------------------------------------

pub(crate) fn usage_err(msg: impl Into<String>) -> CliError {
    (ExitCode::from(2), msg.into())
}

pub(crate) fn unknown_arg_err(subcmd: &str, arg: &str) -> CliError {
    usage_err(format!(
        "unknown argument {:?} for `passdown {subcmd}`",
        redact_if_sensitive("arg", arg, 80)
    ))
}

pub(super) fn invalid_value_err(flag: &str, raw: &str) -> CliError {
    usage_err(format!(
        "invalid {flag} value {:?}",
        redact_if_sensitive("arg", raw, 80)
    ))
}

pub(crate) fn io_err(msg: impl Into<String>) -> CliError {
    (ExitCode::from(1), msg.into())
}

pub(crate) fn project_err(err: &ProjectError) -> CliError {
    match err {
        ProjectError::Io(_) => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

pub(crate) fn store_err(err: &StoreError) -> CliError {
    match err {
        StoreError::Io(_) | StoreError::LockTimeout { .. } => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

pub(crate) fn note_err(err: &NoteError) -> CliError {
    match err {
        NoteError::Io(_) => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

pub(crate) fn split_flag_inline(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((flag, val)) = arg.split_once('=') {
            return (flag, Some(val));
        }
    }
    (arg, None)
}

pub(crate) fn reject_inline_value(flag: &str, inline: Option<&str>) -> CliResult<()> {
    if inline.is_some() {
        return Err(usage_err(format!("{flag} does not accept a value")));
    }
    Ok(())
}

pub(crate) fn next_arg_inline<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> CliResult<&'a str> {
    if let Some(val) = inline {
        return Ok(val);
    }
    next_arg(args, index, flag)
}

pub(crate) fn take_redacted_arg<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
    allow_single_dash: bool,
) -> CliResult<&'a str> {
    if let Some(val) = inline {
        return Ok(val);
    }
    *index += 1;
    let val = args
        .get(*index)
        .map(String::as_str)
        .ok_or_else(|| usage_err(format!("missing value for {flag}")))?;
    if val.starts_with('-') && !(allow_single_dash && val == "-") {
        return Err(usage_err(format!(
            "missing value for {flag} (got flag-like value; use `{flag}=<value>` if intentional)"
        )));
    }
    Ok(val)
}

pub(crate) fn take_redacted_path_arg(
    args: &[String],
    index: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> CliResult<PathBuf> {
    let val = take_redacted_arg(args, index, inline, flag, false)?;
    if val.trim().is_empty() {
        return Err(usage_err(format!("{flag} must not be empty")));
    }
    Ok(PathBuf::from(val))
}

pub(crate) fn next_checked_arg_inline<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
    allow_single_dash: bool,
) -> CliResult<&'a str> {
    if let Some(val) = inline {
        return Ok(val);
    }
    next_checked_arg(args, index, flag, allow_single_dash)
}

pub(crate) fn resolve_repo_dir(repo_arg: Option<&Path>) -> CliResult<PathBuf> {
    match repo_arg {
        Some(dir) => Ok(dir.to_path_buf()),
        None => std::env::current_dir()
            .map_err(|err| (ExitCode::from(1), format!("cannot determine cwd: {err}"))),
    }
}

pub(crate) fn resolve_data_root(data_dir_arg: Option<&Path>) -> CliResult<PathBuf> {
    resolve_data_dir(data_dir_arg).map_err(|err| usage_err(err.to_string()))
}

pub(crate) fn safe_project_err(err: &ProjectError) -> CliError {
    // Emit path-free diagnostics so user-supplied `--repo`, `--data-dir`, or `cwd` bytes
    // (including partial emails, dot-prefixed values, or long paths) never reach stderr.
    match err {
        ProjectError::DataDirUnavailable => usage_err(err.to_string()),
        ProjectError::NotARepository(_) => {
            usage_err("not inside a git repository; run `passdown init` inside a git repository")
        }
        ProjectError::NetworkFilesystem { fs_type, .. } => usage_err(format!(
            "refusing to store Passdown data on network filesystem ({})",
            redact_if_sensitive("fs_type", fs_type, 40)
        )),
        ProjectError::DataDirInsideRepository { .. } => {
            usage_err("refusing to store Passdown data inside the repository")
        }
        ProjectError::InvalidGitMetadata { .. } => usage_err("invalid git metadata in repository"),
        ProjectError::InvalidProjectConfig { .. } => usage_err("invalid project configuration"),
        ProjectError::Io(_) => io_err("failed to access repository or data directory"),
    }
}

pub(crate) fn require_project_redacted(
    repo: Option<&Path>,
    data_dir: Option<&Path>,
) -> CliResult<(RepoInfo, ProjectConfig, ProjectPaths)> {
    let repo_dir =
        resolve_repo_dir(repo).map_err(|(code, _)| (code, "cannot determine cwd".to_owned()))?;
    let data_root = resolve_data_dir(data_dir).map_err(|err| safe_project_err(&err))?;
    match load_project(&repo_dir, &data_root).map_err(|err| safe_project_err(&err))? {
        Some(found) => Ok(found),
        None => match discover_repo(&repo_dir).map_err(|err| safe_project_err(&err))? {
            None => Err(usage_err(
                "not inside a git repository; run `passdown init` inside a git repository",
            )),
            Some(_) => Err(usage_err(
                "Passdown is not turned on for this repository. Run `passdown init` first.",
            )),
        },
    }
}

pub(crate) fn require_project(
    repo_dir: &Path,
    data_dir: &Path,
) -> CliResult<(RepoInfo, ProjectConfig, ProjectPaths)> {
    match load_project(repo_dir, data_dir).map_err(|err| project_err(&err))? {
        Some(found) => Ok(found),
        None => {
            if discover_repo(repo_dir)
                .map_err(|err| project_err(&err))?
                .is_none()
            {
                Err(usage_err(
                    "not inside a git repository; run `passdown init` inside a git repository",
                ))
            } else {
                Err(usage_err(
                    "Passdown is not turned on for this repository. Run `passdown init` first.",
                ))
            }
        }
    }
}

pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn current_utc_date() -> CliResult<CalendarDate> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| (ExitCode::from(1), format!("system clock error: {err}")))?
        .as_secs();
    let days = i64::try_from(secs / 86_400)
        .map_err(|_| (ExitCode::from(1), "system clock out of range".to_owned()))?;
    CalendarDate::from_unix_days(days)
        .ok_or_else(|| (ExitCode::from(1), "system date out of range".to_owned()))
}

pub(crate) fn next_arg<'a>(
    args: &'a [String],
    index: &mut usize,
    flag: &str,
) -> CliResult<&'a str> {
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| usage_err(format!("missing value for {flag}")))
}

fn next_checked_arg<'a>(
    args: &'a [String],
    index: &mut usize,
    flag: &str,
    allow_single_dash: bool,
) -> CliResult<&'a str> {
    let val = next_arg(args, index, flag)?;
    if val.starts_with('-') && !(allow_single_dash && val == "-") {
        let safe = redact_if_sensitive("arg", val, 120);
        return Err(usage_err(if safe == "[redacted]" {
            format!(
                "missing value for {flag} (got flag-like value \"[redacted]\"; use `{flag}=<value>` if intentional)"
            )
        } else {
            format!(
                "missing value for {flag} (got flag-like value {safe:?}; use `{flag}={safe}` if intentional)"
            )
        }));
    }
    Ok(val)
}

pub(crate) fn parse_date_arg(raw: &str) -> CliResult<CalendarDate> {
    raw.parse()
        .map_err(|err: NoteError| usage_err(err.to_string()))
}

pub(crate) fn parse_format(raw: &str) -> CliResult<OutputFormat> {
    match raw {
        "framed" => Ok(OutputFormat::Framed),
        "plain" => Ok(OutputFormat::Plain),
        "json" => Ok(OutputFormat::Json),
        other => {
            let safe = sanitize_or_redact_secret("format", other, 120, "[redacted]");
            Err(usage_err(format!(
                "invalid --format {safe:?}; expected framed, plain, or json"
            )))
        }
    }
}

pub(crate) fn parse_audience(raw: &str) -> CliResult<Audience> {
    match raw {
        "self" => Ok(Audience::SelfAuthor),
        "team" => Ok(Audience::Team),
        other => {
            let safe = sanitize_or_redact_secret("audience", other, 120, "[redacted]");
            Err(usage_err(format!(
                "invalid --audience {safe:?}; expected self or team"
            )))
        }
    }
}

pub(crate) fn split_eq_pair<'a>(raw: &'a str, flag: &str) -> CliResult<(&'a str, &'a str)> {
    raw.rsplit_once('=')
        .ok_or_else(|| usage_err(format!("invalid {flag} value; expected <location>=<value>")))
}

pub(crate) fn log_event_best_effort(log: &EventLog, entry: EventEntry) {
    let _ = log.append(entry);
}

pub(crate) fn resolve_repo_file_checked(repo_root: &Path, rel_path: &str) -> CliResult<PathBuf> {
    passdown::truth_check::resolve_repo_file_checked(repo_root, rel_path).map_err(usage_err)
}

pub(crate) fn read_text_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> CliResult<String> {
    let display = sanitize_or_redact_secret("path", &path.display().to_string(), 160, "[redacted]");
    let file = fs::File::open(path)
        .map_err(|err| io_err(format!("failed to read {label} {display}: {err}")))?;
    let bytes = read_bounded(file, max_bytes).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes: limit } => usage_err(format!(
            "{label} {display} exceeds maximum size of {limit} bytes"
        )),
        HookInputError::Io(io_e) => io_err(format!("failed to read {label} {display}: {io_e}")),
        other => io_err(format!("failed to read {label} {display}: {other}")),
    })?;
    String::from_utf8(bytes).map_err(|_| usage_err(format!("{label} {display} is not valid UTF-8")))
}

pub(crate) fn parse_plain_json_format(raw: &str, cmd_name: &str) -> CliResult<StatusFormat> {
    match raw {
        "plain" => Ok(StatusFormat::Plain),
        "json" => Ok(StatusFormat::Json),
        other => {
            let safe = redact_if_sensitive("format", other, 120);
            Err(usage_err(format!(
                "invalid --format {safe:?} for `passdown {cmd_name}`; expected plain or json"
            )))
        }
    }
}

pub(crate) fn resolve_version_assignments(
    sources: &[(SourceKind, String)],
    raw_versions: &[String],
    flag: &str,
    target_desc: &str,
) -> CliResult<Vec<Option<String>>> {
    let mut resolved = vec![None; sources.len()];
    for raw in raw_versions {
        let Some((indices, ver_raw)) = match_raw_source_version_prefix(sources, raw) else {
            let Some((loc, _)) = raw.split_once('=') else {
                return Err(usage_err(format!(
                    "invalid {flag} value; expected <location>=<value>"
                )));
            };
            return Err(usage_err(format!(
                "{flag} location {:?} does not match any {target_desc}",
                sanitize_or_redact_secret("location", loc, 160, "[redacted]")
            )));
        };
        let ver = ver_raw.trim();
        if ver.is_empty() {
            return Err(usage_err(format!(
                "invalid {flag} value; expected non-empty <location>=<version>"
            )));
        }
        for idx in indices {
            if let Some(slot) = resolved.get_mut(idx) {
                *slot = Some(ver.to_owned());
            }
        }
    }
    Ok(resolved)
}

fn match_raw_source_version_prefix<'a>(
    sources: &[(SourceKind, String)],
    raw: &'a str,
) -> Option<(Vec<usize>, &'a str)> {
    let mut best: Option<(Vec<usize>, usize, &'a str)> = None;
    for (idx, (kind, loc)) in sources.iter().enumerate() {
        if *kind == SourceKind::Command {
            continue;
        }
        let matched = if *kind == SourceKind::External {
            let norm = loc.trim().trim_end_matches('/');
            raw.strip_prefix(norm).and_then(|rest| {
                rest.strip_prefix("/=")
                    .or_else(|| rest.strip_prefix('='))
                    .map(|ver| (norm.len(), ver))
            })
        } else {
            raw.strip_prefix(loc.as_str())
                .and_then(|rest| rest.strip_prefix('=').map(|ver| (loc.len(), ver)))
        };
        if let Some((prefix_len, ver)) = matched {
            match &mut best {
                None => best = Some((vec![idx], prefix_len, ver)),
                Some((indices, best_len, best_ver)) if prefix_len > *best_len => {
                    *indices = vec![idx];
                    *best_len = prefix_len;
                    *best_ver = ver;
                }
                Some((indices, best_len, _)) if prefix_len == *best_len => {
                    indices.push(idx);
                }
                Some(_) => {}
            }
        }
    }
    best.map(|(indices, _, ver)| (indices, ver))
}

const HOOKS_SEEN_FILE: &str = "hooks_seen.json";
const MAX_HOOKS_SEEN_BYTES: usize = 16 * 1024;

pub(crate) fn load_hooks_seen_markers(state_dir: &Path) -> BTreeMap<String, u64> {
    let path = state_dir.join(HOOKS_SEEN_FILE);
    let Ok(file) = fs::File::open(&path) else {
        return BTreeMap::new();
    };
    let Ok(bytes) = read_bounded(file, MAX_HOOKS_SEEN_BYTES) else {
        return BTreeMap::new();
    };
    serde_json::from_slice::<BTreeMap<String, u64>>(&bytes).unwrap_or_default()
}

pub(crate) fn record_hook_seen_marker_unlocked(
    state_dir: &Path,
    agent: AgentKind,
    timestamp_unix: u64,
) {
    let mut markers = load_hooks_seen_markers(state_dir);
    let key = agent.as_str();
    let should_update = markers.get(key).is_none_or(|&prev| timestamp_unix > prev);
    if !should_update {
        return;
    }
    markers.insert(key.to_owned(), timestamp_unix);
    let Ok(mut bytes) = serde_json::to_vec(&markers) else {
        return;
    };
    bytes.push(b'\n');
    if let Err(err) = write_atomic_private(&state_dir.join(HOOKS_SEEN_FILE), &bytes) {
        write_stderr_warning(&format!("failed to update {HOOKS_SEEN_FILE}: {err}"));
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_repo_file_checked;
    use std::error::Error;

    #[test]
    fn resolve_repo_file_checked_redacts_secret_paths() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let secret = ["gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2"].concat();

        let Err((_, missing_msg)) =
            resolve_repo_file_checked(tmp.path(), &format!("src/{secret}.rs"))
        else {
            return Err("missing secret path must fail".into());
        };
        assert!(!missing_msg.contains(&secret), "{missing_msg}");
        assert!(missing_msg.contains("[redacted]"), "{missing_msg}");

        let Err((_, unsafe_msg)) =
            resolve_repo_file_checked(tmp.path(), &format!("../{secret}.rs"))
        else {
            return Err("unsafe secret path must fail".into());
        };
        assert!(!unsafe_msg.contains(&secret), "{unsafe_msg}");
        assert!(unsafe_msg.contains("[redacted]"), "{unsafe_msg}");

        #[cfg(unix)]
        {
            let link_name = format!("link-{secret}");
            std::os::unix::fs::symlink(tmp.path().join("absent"), tmp.path().join(&link_name))?;
            let Err((_, dangling_msg)) = resolve_repo_file_checked(tmp.path(), &link_name) else {
                return Err("dangling symlink must fail".into());
            };
            assert!(!dangling_msg.contains(&secret), "{dangling_msg}");
            assert!(dangling_msg.contains("[redacted]"), "{dangling_msg}");
        }
        Ok(())
    }
}
