use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::HashSet;
use std::path::Path;

use crate::{carbon_memory, cwg_common, cwg_mark, cwg_stop, rio, win32_sqlite};

const GLAB_API_TIMEOUT_MS: u64 = 30_000;
const MAX_LEDGER_SCAN_LINES: usize = 2_000;
const MAX_TRANSCRIPT_SCAN_LINES: usize = 1_000;
const MAX_UNMATCHED_CI_RECORDS: usize = 20;

const USAGE: &str = "usage: carbon-stack verify-ci --session <sid> [--cwd <dir>] --gitlab-job <job_id> [--check <chk-id>] [--remote <name>] [--dry-run] [--pretty]";

#[derive(Debug, Clone)]
pub(crate) struct CliArgs {
    pub(crate) session: String,
    pub(crate) cwd: String,
    pub(crate) gitlab_job: u64,
    pub(crate) check_id: Option<String>,
    pub(crate) remote: String,
    pub(crate) dry_run: bool,
    pub(crate) pretty: bool,
}

#[derive(Debug, Clone)]
struct TraceCheckEntry {
    canon_cmd: String,
    cmd_sha: String,
    cwd: String,
    outcome: cwg_stop::CheckOutcome,
}

#[derive(Debug, Clone)]
struct TraceAnalysis {
    commands_seen: usize,
    checks: Vec<TraceCheckEntry>,
}

#[derive(Debug, Clone)]
struct PlannedRecord {
    check_id: Option<String>,
    cmd: String,
    cmd_sha: String,
    cwd: String,
}

struct VerifiedRepo {
    api_git_root: String,
    check_root: String,
    check_root_folded: String,
    head_low: String,
    host: String,
    project_path: String,
    first_ts: f64,
    durable_ts: f64,
    candidate_rel_paths: Vec<String>,
}

struct VerifiedGitLabJob {
    project_id: u64,
    pipeline_id: u64,
    match_mode: &'static str,
    job_commit_id: String,
    started_at: String,
    finished_at: String,
    job_start_ts: f64,
    job_done_ts: f64,
    tree_verified: bool,
    diff_paths: HashSet<String>,
    trace_analysis: TraceAnalysis,
}

fn clean_rel_repo_path(raw: &str) -> String {
    let s = raw.trim().replace('\\', "/");
    let mut stripped = s.as_str();
    while let Some(rest) = stripped.strip_prefix("./") {
        stripped = rest;
    }
    stripped.trim_start_matches('/').to_string()
}

fn fold_rel_repo_path(raw: &str) -> String {
    let clean = clean_rel_repo_path(raw);
    #[cfg(windows)]
    {
        clean.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        clean
    }
}

fn mr_tree_mismatch_err(head_oid: &str, ci_commit_id: &str, diff_count: usize) -> Value {
    err_json(
        "mr_tree_mismatch",
        "GitLab merged-result commit tree differs from local HEAD; rebase/merge target branch into HEAD (or pull the merged commit) and verify a job whose tree matches HEAD",
        json!({
            "head_oid": head_oid,
            "ci_commit_id": ci_commit_id,
            "diff_count": diff_count,
        }),
    )
}

fn commit_mismatch_err(head_oid: &str, ci_commit_id: &str) -> Value {
    err_json(
        "commit_mismatch",
        "GitLab job commit does not match clean HEAD",
        json!({ "head_oid": head_oid, "ci_commit_id": ci_commit_id }),
    )
}

fn err_json(code: &str, message: &str, extra: Value) -> Value {
    let mut obj = match extra {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    obj.insert("ok".to_string(), json!(false));
    obj.insert("error".to_string(), json!(code));
    obj.insert("message".to_string(), json!(message));
    Value::Object(obj)
}

fn failing_check_summary(fc: &cwg_stop::FailingCheckInfo) -> Value {
    json!({ "id": fc.id, "label": fc.label })
}

fn is_valid_remote_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.contains("..")
        && !s.ends_with('/')
        && !s.starts_with('/')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

fn is_valid_check_id(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("chk-") else {
        return false;
    };
    hex.len() == 12 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn take_opt_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    if *idx + 1 >= args.len() {
        return Err(format!("missing value for {}", flag));
    }
    *idx += 1;
    Ok(args[*idx].clone())
}

fn parse_cli_args(args: &[String]) -> Result<Option<CliArgs>, String> {
    let mut session = String::new();
    let mut cwd = String::new();
    let mut gitlab_job_raw = String::new();
    let mut check_id: Option<String> = None;
    let mut remote = "origin".to_string();
    let mut dry_run = false;
    let mut pretty = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" | "help" => return Ok(None),
            "--dry-run" => dry_run = true,
            "--pretty" => pretty = true,
            "--session" => session = take_opt_value(args, &mut i, "--session")?,
            _ if arg.starts_with("--session=") => {
                session = arg["--session=".len()..].to_string();
            }
            "--cwd" => cwd = take_opt_value(args, &mut i, "--cwd")?,
            _ if arg.starts_with("--cwd=") => cwd = arg["--cwd=".len()..].to_string(),
            "--gitlab-job" => gitlab_job_raw = take_opt_value(args, &mut i, "--gitlab-job")?,
            _ if arg.starts_with("--gitlab-job=") => {
                gitlab_job_raw = arg["--gitlab-job=".len()..].to_string();
            }
            "--check" => check_id = Some(take_opt_value(args, &mut i, "--check")?),
            _ if arg.starts_with("--check=") => {
                check_id = Some(arg["--check=".len()..].to_string());
            }
            "--remote" => remote = take_opt_value(args, &mut i, "--remote")?,
            _ if arg.starts_with("--remote=") => {
                remote = arg["--remote=".len()..].to_string();
            }
            other => return Err(format!("unrecognized argument: {}", other)),
        }
        i += 1;
    }

    let clean_session = session.trim().to_string();
    if clean_session.is_empty() {
        return Err("--session is required".to_string());
    }
    let clean_job = gitlab_job_raw.trim();
    if clean_job.is_empty() {
        return Err("--gitlab-job is required".to_string());
    }
    let gitlab_job = clean_job
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid --gitlab-job '{}': expected positive integer", clean_job))?;

    let clean_remote = remote.trim().to_string();
    if !is_valid_remote_name(&clean_remote) {
        return Err(format!("invalid --remote '{}'", clean_remote));
    }

    let clean_check = match check_id {
        Some(raw) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            if !is_valid_check_id(&trimmed) {
                return Err(format!(
                    "invalid --check '{}': expected lowercase chk-<12 hex>",
                    raw.trim()
                ));
            }
            Some(trimmed)
        }
        None => None,
    };

    let clean_cwd = if cwd.trim().is_empty() {
        std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| ".".to_string())
    } else {
        cwd.trim().to_string()
    };

    Ok(Some(CliArgs {
        session: clean_session,
        cwd: clean_cwd,
        gitlab_job,
        check_id: clean_check,
        remote: clean_remote,
        dry_run,
        pretty,
    }))
}

fn valid_remote_host(host: &str, allow_port: bool) -> bool {
    if host.is_empty() || host.contains("..") || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let (hostname, port_opt) = if allow_port {
        match host.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, Some(p))
            }
            _ => (host, None),
        }
    } else {
        if host.contains(':') {
            return false;
        }
        (host, None)
    };
    if let Some(p) = port_opt {
        if p.is_empty() || p.parse::<u16>().ok().is_none_or(|n| n == 0) {
            return false;
        }
    }
    !hostname.is_empty()
        && hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn clean_remote_project_path(raw: &str) -> Option<String> {
    if raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let trimmed = raw.trim_matches('/');
    let stripped = trimmed
        .strip_suffix(".git")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let mut count = 0usize;
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        {
            return None;
        }
        count += 1;
    }
    (count >= 2).then(|| stripped.to_string())
}

pub(crate) fn parse_gitlab_remote_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return None;
    }
    if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        let is_https = trimmed.starts_with("https://");
        let (auth_host, path_raw) = rest.split_once('/')?;
        let host_raw = auth_host.rsplit_once('@').map(|(_, h)| h).unwrap_or(auth_host);
        let host = if is_https {
            host_raw.strip_suffix(":443").unwrap_or(host_raw)
        } else {
            host_raw.strip_suffix(":80").unwrap_or(host_raw)
        };
        if !valid_remote_host(host, true) {
            return None;
        }
        let proj = clean_remote_project_path(path_raw)?;
        return Some((host.to_ascii_lowercase(), proj));
    }
    if let Some(rest) = trimmed.strip_prefix("ssh://") {
        let (auth_host, path_raw) = rest.split_once('/')?;
        let host_raw = auth_host.rsplit_once('@').map(|(_, h)| h).unwrap_or(auth_host);
        let host = match host_raw.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host_raw,
        };
        if !valid_remote_host(host, false) {
            return None;
        }
        let proj = clean_remote_project_path(path_raw)?;
        return Some((host.to_ascii_lowercase(), proj));
    }
    if trimmed.contains("://") {
        return None;
    }
    let (user_part, after_at) = trimmed.split_once('@')?;
    if user_part.is_empty()
        || user_part.contains(['/', '\\', ':'])
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
    {
        return None;
    }
    let (host, path_raw) = after_at.split_once(':')?;
    if !valid_remote_host(host, false) {
        return None;
    }
    let proj = clean_remote_project_path(path_raw)?;
    Some((host.to_ascii_lowercase(), proj))
}

fn percent_encode_project_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len() + 8);
    for b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn find_glab_binary() -> Result<String, (String, String)> {
    if let Some(p) = rio::which_in_path("glab") {
        return Ok(p);
    }
    if cfg!(windows) {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let cand = Path::new(&local_app_data)
                .join("Programs")
                .join("glab")
                .join("glab.exe");
            if cand.is_file() {
                return Ok(cand.to_string_lossy().into_owned());
            }
        }
    }
    Err((
        "glab_not_found".to_string(),
        "glab CLI was not found on PATH or standard install location".to_string(),
    ))
}

fn run_glab_api_with_bin(
    glab: &str,
    git_root: &str,
    host: &str,
    endpoint: &str,
) -> Result<String, (String, String)> {
    let args = vec![
        "api".to_string(),
        "--hostname".to_string(),
        host.to_string(),
        endpoint.to_string(),
    ];
    let res = win32_sqlite::run_command_with_job(
        glab,
        &args,
        Some(Path::new(git_root)),
        &[],
        None,
        Some(GLAB_API_TIMEOUT_MS),
    )
    .map_err(|e| ("glab_exec_error".to_string(), carbon_memory::redact_secrets(&e)))?;
    if res.timed_out {
        return Err((
            "glab_api_timeout".to_string(),
            format!("glab api '{}' timed out after {}ms", endpoint, GLAB_API_TIMEOUT_MS),
        ));
    }
    if res.code != 0 {
        let stderr = carbon_memory::redact_secrets(res.stderr_str().trim());
        let detail = if stderr.is_empty() {
            format!("glab api '{}' exited with code {}", endpoint, res.code)
        } else {
            format!(
                "glab api '{}' failed (exit {}): {}",
                endpoint,
                res.code,
                rio::truncate_chars(&stderr, 400)
            )
        };
        return Err(("glab_api_error".to_string(), detail));
    }
    Ok(res.stdout_str())
}

fn parse_mr_merge_ref(git_ref: &str) -> Option<u64> {
    let rest = git_ref.trim().strip_prefix("refs/merge-requests/")?;
    let (id_part, suffix) = rest.split_once('/')?;
    if !matches!(suffix, "merge" | "train") {
        return None;
    }
    id_part.parse::<u64>().ok().filter(|&n| n > 0)
}

fn strip_ansi_csi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while j < bytes.len() && !(0x40..=0x7E).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() {
                i = j + 1;
                continue;
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn skip_leading_cr_and_csi(line: &str) -> usize {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            i += 1;
            continue;
        }
        if bytes[i] == 0x1B && bytes.get(i + 1) == Some(&b'[') {
            let mut j = i + 2;
            while j < bytes.len() && !(0x40..=0x7E).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() {
                i = j + 1;
                continue;
            }
        }
        break;
    }
    i
}

fn section_line_candidate(line: &str) -> Option<Cow<'_, str>> {
    let start = skip_leading_cr_and_csi(line);
    let tail = &line[start..];
    if !tail.starts_with('s') {
        return None;
    }
    if !tail.as_bytes().contains(&0x1B) {
        Some(Cow::Borrowed(tail))
    } else {
        Some(Cow::Owned(strip_ansi_csi(tail)))
    }
}

fn is_section_marker(stripped_line: &str, prefix: &str, name: &str) -> bool {
    let Some(after_prefix) = stripped_line.trim_start_matches('\r').strip_prefix(prefix) else {
        return false;
    };
    let Some((digits, rest)) = after_prefix.split_once(':') else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match rest.strip_prefix(name) {
        Some("") => true,
        Some(tail) => tail.starts_with('['),
        None => false,
    }
}

fn trim_runner_prefix(mut line: &str) -> &str {
    loop {
        if let Some(s) = line.strip_prefix('\r') {
            line = s;
        } else if let Some(s) = line.strip_prefix("\x1b[0K") {
            line = s;
        } else {
            return line;
        }
    }
}

fn tokenize_shell_words(seg: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut quote: Option<char> = None;
    let mut chars = seg.chars();
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == '\\' && q == '"' {
                if let Some(nxt) = chars.next() {
                    cur.push(nxt);
                }
                continue;
            }
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '\\' {
            in_tok = true;
            if let Some(nxt) = chars.next() {
                cur.push(nxt);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_tok = true;
            quote = Some(ch);
            continue;
        }
        if ch.is_whitespace() {
            if in_tok {
                out.push(std::mem::take(&mut cur));
                in_tok = false;
            }
            continue;
        }
        in_tok = true;
        cur.push(ch);
    }
    if in_tok {
        out.push(cur);
    }
    out
}

fn skip_shell_introducers(words: &[String], skip_exec: bool) -> usize {
    let mut i = 0usize;
    while i < words.len() {
        let raw = words[i].as_str();
        if i == 0 && raw.ends_with(')') && raw != ")" {
            i += 1;
            continue;
        }
        let w = raw.trim_start_matches('(');
        if w.is_empty()
            || matches!(
                w,
                "builtin"
                    | "command"
                    | "if"
                    | "then"
                    | "elif"
                    | "else"
                    | "do"
                    | "while"
                    | "until"
                    | "!"
                    | "{"
            )
            || (skip_exec && w == "exec")
            || (w.contains('=') && !w.starts_with('-') && !w.starts_with('+'))
        {
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn command_disables_errexit(cmd: &str) -> bool {
    for (_, seg) in cwg_mark::split_shell_segments(cmd, true) {
        let words = tokenize_shell_words(&seg);
        let i = skip_shell_introducers(&words, true);
        let Some(head) = words.get(i).map(|s| s.trim_start_matches('(')) else {
            continue;
        };
        if head.eq_ignore_ascii_case("set") {
            let mut j = i + 1;
            while let Some(tok) = words.get(j).map(String::as_str) {
                if tok == "--" || tok == "-" {
                    break;
                }
                if tok == "+o" {
                    if words
                        .get(j + 1)
                        .is_some_and(|opt| opt.eq_ignore_ascii_case("errexit"))
                    {
                        return true;
                    }
                    j += 2;
                    continue;
                }
                if tok == "-o" {
                    if words
                        .get(j + 1)
                        .is_some_and(|opt| opt.eq_ignore_ascii_case("noerrexit"))
                    {
                        return true;
                    }
                    j += 2;
                    continue;
                }
                if tok.starts_with('+')
                    && !tok.starts_with("++")
                    && tok.len() > 1
                    && tok[1..].bytes().all(|b| b.is_ascii_alphanumeric())
                    && tok[1..].contains('e')
                {
                    return true;
                }
                j += 1;
            }
        } else if head.eq_ignore_ascii_case("shopt") {
            let tail = &words[i + 1..];
            let has_u = tail
                .iter()
                .any(|t| t.starts_with('-') && !t.starts_with("--") && t.contains('u'));
            let has_o = tail
                .iter()
                .any(|t| t.starts_with('-') && !t.starts_with("--") && t.contains('o'));
            let has_errexit = tail.iter().any(|t| t.eq_ignore_ascii_case("errexit"));
            if has_u && has_o && has_errexit {
                return true;
            }
        }
    }
    false
}

fn line_contains_non_standalone_nav(cmd: &str) -> bool {
    cwg_mark::split_shell_segments(cmd, true)
        .into_iter()
        .any(|(_, sub)| cwg_mark::nav_segment_re().is_match(&sub))
}

fn classify_entry_shell_risk(entry: &str) -> (bool, bool) {
    let mut has_early_exit = false;
    let mut has_shell_hijack = false;
    for line in entry.split(['\r', '\n']) {
        for (_, seg) in cwg_mark::split_shell_segments(line, true) {
            let words = tokenize_shell_words(&seg);
            let i = skip_shell_introducers(&words, false);
            let Some(w) = words.get(i).map(|s| s.trim_start_matches('(')) else {
                continue;
            };
            if matches!(w, "exec" | "eval" | "trap" | "source" | "." | "return") {
                has_shell_hijack = true;
            } else if w == "exit" {
                let is_nonzero_literal = words
                    .get(i + 1)
                    .and_then(|n| n.trim_end_matches(')').parse::<u8>().ok())
                    .is_some_and(|code| code > 0);
                if !is_nonzero_literal {
                    has_early_exit = true;
                }
            }
        }
    }
    (has_early_exit, has_shell_hijack)
}

fn entry_has_early_exit_or_shell_hijack(entry: &str) -> bool {
    let (early_exit, hijack) = classify_entry_shell_risk(entry);
    early_exit || hijack
}

struct TraceParseState {
    in_step_script: bool,
    saw_step_script_start: bool,
    saw_step_script_end: bool,
    saw_job_succeeded: bool,
    echoed_cmds: Vec<String>,
}

fn process_trace_segment(
    st: &mut TraceParseState,
    line: &str,
) -> Result<(), (&'static str, String)> {
    if let Some(stripped) = section_line_candidate(line) {
        if is_section_marker(&stripped, "section_start:", "step_script") {
            if st.saw_step_script_start {
                return Err((
                    "duplicate_step_script",
                    "GitLab trace contains multiple `step_script` sections".to_string(),
                ));
            }
            st.saw_step_script_start = true;
            st.in_step_script = true;
            return Ok(());
        }
        if is_section_marker(&stripped, "section_end:", "step_script") {
            if !st.in_step_script && st.saw_step_script_end {
                return Err((
                    "duplicate_step_script",
                    "GitLab trace contains multiple `step_script` end markers".to_string(),
                ));
            }
            if st.in_step_script {
                st.in_step_script = false;
                st.saw_step_script_end = true;
                return Ok(());
            }
        }
    }
    if st.in_step_script {
        let trimmed = trim_runner_prefix(line);
        if let Some(after_dollar) = trimmed.strip_prefix("\x1b[32;1m$ ") {
            let cmd_opt = after_dollar
                .strip_suffix("\x1b[0;m")
                .or_else(|| after_dollar.strip_suffix("\x1b[0m"));
            let Some(cmd) = cmd_opt else {
                return Ok(());
            };
            if cmd.is_empty()
                || cmd.contains('\x1b')
                || cmd.contains('\r')
                || cmd.contains('\0')
            {
                return Err((
                    "malformed_runner_command",
                    "GitLab step_script command contains unsafe control characters".to_string(),
                ));
            }
            if command_disables_errexit(cmd) {
                return Err((
                    "errexit_disabled_in_step_script",
                    format!(
                        "GitLab step_script disables errexit via `{}`",
                        rio::truncate_chars(cmd, 120)
                    ),
                ));
            }
            st.echoed_cmds.push(cmd.to_string());
        }
    } else if st.saw_step_script_end {
        let trimmed = trim_runner_prefix(line);
        if matches!(
            trimmed,
            "\x1b[32;1mJob succeeded\x1b[0;m" | "\x1b[32;1mJob succeeded\x1b[0m"
        ) {
            st.saw_job_succeeded = true;
        }
    }
    Ok(())
}

fn parse_gitlab_step_script_trace(trace: &str) -> Result<Vec<String>, (&'static str, String)> {
    let mut st = TraceParseState {
        in_step_script: false,
        saw_step_script_start: false,
        saw_step_script_end: false,
        saw_job_succeeded: false,
        echoed_cmds: Vec::new(),
    };

    for raw_line in trace.split('\n') {
        let trimmed_eol = raw_line.trim_end_matches('\r');
        let is_runner_cmd_line =
            st.in_step_script && trim_runner_prefix(trimmed_eol).starts_with("\x1b[32;1m$ ");
        if is_runner_cmd_line {
            process_trace_segment(&mut st, trimmed_eol)?;
        } else {
            for seg in raw_line.split('\r') {
                process_trace_segment(&mut st, seg)?;
            }
        }
    }

    if !st.saw_step_script_start || !st.saw_step_script_end || !st.saw_job_succeeded {
        return Err((
            "trace_missing_step_script_or_success",
            "GitLab trace is missing complete `step_script` section or trailing runner `Job succeeded` line".to_string(),
        ));
    }

    Ok(st.echoed_cmds)
}

fn analyze_authoritative_ci_job(
    authoritative_entries: &[String],
    echoed_cmds: &[String],
    git_root: &str,
    credit_ts: f64,
) -> Result<TraceAnalysis, (&'static str, String)> {
    for entry in authoritative_entries {
        for raw_l in entry.split('\n') {
            let line = raw_l.trim_end_matches('\r');
            if command_disables_errexit(line) {
                return Err((
                    "errexit_disabled_in_job_script",
                    format!(
                        "authoritative GitLab job script disables errexit via `{}`",
                        rio::truncate_chars(line.trim(), 120)
                    ),
                ));
            }
        }
    }

    let git_root_folded = rio::fold_path(git_root);
    let mut cur_ci_dir = rio::normalize_path(git_root);
    let mut checks: Vec<TraceCheckEntry> = Vec::new();
    let mut trace_pos = 0usize;

    for entry in authoritative_entries {
        if entry.contains('\n') {
            let has_nav = entry.split('\n').any(|l| {
                let t = l.trim_end_matches('\r');
                cwg_mark::nav_segment_re().is_match(t) || line_contains_non_standalone_nav(t)
            });
            if entry_has_early_exit_or_shell_hijack(entry) || has_nav {
                break;
            }
            continue;
        }
        let entry_line = entry.trim_end_matches('\r');
        let Some(rel_pos) = echoed_cmds
            .get(trace_pos..)
            .and_then(|slice| slice.iter().position(|e| e == entry_line))
        else {
            break;
        };
        trace_pos += rel_pos + 1;

        let (has_early_exit, has_hijack) = classify_entry_shell_risk(entry_line);
        if has_hijack || has_early_exit {
            break;
        }

        if cwg_mark::nav_segment_re().is_match(entry_line) {
            let Some(next) = cwg_mark::parse_literal_nav_target(entry_line)
                .and_then(|t| cwg_mark::resolve_lexical_dir(Some(cur_ci_dir.as_str()), &t))
            else {
                break;
            };
            let next_f = rio::fold_path(&next);
            if next_f != git_root_folded && !next_f.starts_with(&format!("{}/", git_root_folded)) {
                break;
            }
            cur_ci_dir = rio::normalize_path(&next);
            continue;
        }
        let (pol, has_val, _) =
            cwg_mark::classify_gate_check_with_val_and_guard(entry_line, Some(cur_ci_dir.as_str()));
        if pol == "VALIDATION" && has_val {
            let canon_cmd = cwg_mark::canonical_shell_snap_cmd(entry_line);
            let cmd_sha = cwg_mark::canonical_cmd_sha(&canon_cmd);
            let mut meta = cwg_stop::CheckMeta::from_sha_and_cwd(
                &cmd_sha,
                Some(cur_ci_dir.as_str()),
                &canon_cmd,
                true,
            );
            meta.from_ci = true;
            let outcome = meta.into_outcome(true, credit_ts, credit_ts);
            checks.push(TraceCheckEntry {
                canon_cmd,
                cmd_sha,
                cwd: cur_ci_dir.clone(),
                outcome,
            });
        }
        if line_contains_non_standalone_nav(entry_line) {
            break;
        }
    }

    if checks.is_empty() {
        return Err((
            "no_validation_commands_in_trace",
            "authoritative GitLab job script contains zero executed standalone VALIDATION commands"
                .to_string(),
        ));
    }

    Ok(TraceAnalysis {
        commands_seen: echoed_cmds.len(),
        checks,
    })
}

fn check_already_resolved_by_job(
    want_id: &str,
    ledger_recs: &[Value],
    outcomes: &[cwg_stop::CheckOutcome],
    job_id: u64,
    git_root: &str,
) -> usize {
    let mut job_metas: Vec<cwg_stop::CheckMeta> = Vec::new();
    for rec in ledger_recs {
        if !rio::json_truthy(rec.get("passed"))
            || rec.get("ci_job_id").and_then(Value::as_u64) != Some(job_id)
        {
            continue;
        }
        let sha = rio::val_to_str(rec.get("cmd_sha")).trim().to_string();
        let rcwd = rio::val_to_str(rec.get("cwd"));
        let rcmd = rio::val_to_str(rec.get("cmd"));
        let eff_cwd = if rcwd.trim().is_empty() {
            git_root
        } else {
            rcwd.trim()
        };
        let mut meta = cwg_stop::CheckMeta::from_sha_and_cwd(&sha, Some(eff_cwd), &rcmd, false);
        if rec.get("source").and_then(Value::as_str) == Some("gitlab-ci") {
            meta.from_ci = true;
        }
        if cwg_stop::check_outcome_id(meta.cmd_key()) == want_id {
            return 1;
        }
        job_metas.push(meta);
    }
    if job_metas.is_empty() {
        return 0;
    }
    let Some(fail_o) = outcomes
        .iter()
        .rev()
        .find(|o| !o.passed && cwg_stop::check_outcome_id(&o.cmd_key) == want_id)
    else {
        return 0;
    };
    if !fail_o.truncated && !fail_o.targets.is_empty() {
        let synth_ts = fail_o.effective_done_ts() + 1.0;
        return job_metas
            .into_iter()
            .map(|meta| meta.into_outcome(true, synth_ts, synth_ts))
            .filter(|synth| {
                fail_o
                    .targets
                    .iter()
                    .any(|req| cwg_stop::target_matches_outcome(req, synth))
            })
            .count();
    }
    0
}

fn target_in_repo(t: &cwg_stop::CheckTarget, check_root_folded: &str) -> bool {
    let eff = t.effective_cwd();
    if !eff.is_empty() && cwg_common::path_in_folded_root(eff, check_root_folded) {
        return true;
    }
    if !t.runner_target_dir.is_empty()
        && cwg_common::path_in_folded_root(&t.runner_target_dir, check_root_folded)
    {
        return true;
    }
    let rps = cwg_stop::target_resolved_path_args(t);
    !rps.is_empty()
        && rps
            .iter()
            .all(|p| cwg_common::path_in_folded_root(p, check_root_folded))
}

fn check_in_repo(fc: &cwg_stop::FailingCheckInfo, check_root_folded: &str) -> bool {
    let f = fc.cwd.trim();
    if f.is_empty() || cwg_common::path_in_folded_root(f, check_root_folded) {
        return true;
    }
    let nf = fc.nav_cwd.trim();
    if !nf.is_empty() && cwg_common::path_in_folded_root(nf, check_root_folded) {
        return true;
    }
    fc.targets
        .iter()
        .any(|t| target_in_repo(t, check_root_folded))
}

fn collect_head_package_manifests(api_git_root: &str, head_low: &str) -> HashSet<String> {
    if api_git_root.trim().is_empty() || head_low.trim().is_empty() {
        return HashSet::new();
    }
    let (rc, out, _) = rio::run_git(
        api_git_root,
        &["-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", head_low],
        5.0,
    );
    if rc != 0 {
        return HashSet::new();
    }
    out.lines()
        .map(str::trim)
        .filter(|line| {
            line.eq_ignore_ascii_case("package.json")
                || line.to_ascii_lowercase().ends_with("/package.json")
        })
        .map(fold_rel_repo_path)
        .collect()
}

fn is_safe_explicit_ws_path(val: &str) -> bool {
    !val.is_empty()
        && val.contains('/')
        && !val.starts_with('@')
        && !val.starts_with('/')
        && !val.ends_with('/')
        && !val.contains("//")
        && !val.contains("..")
        && !val.contains(['\\', '*', '?', '[', ']', '{', '}', '^', '!', ':'])
        && !val.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn ci_entry_touches_diff_paths(
    ci_e: &TraceCheckEntry,
    check_root_folded: &str,
    diff_paths: &HashSet<String>,
    head_pkg_manifests: &mut Option<HashSet<String>>,
    api_git_root: &str,
    head_low: &str,
) -> bool {
    if diff_paths.is_empty() {
        return false;
    }
    let root_trimmed = check_root_folded.trim_end_matches('/');
    let diff_has_any_pkg = diff_paths
        .iter()
        .any(|dp| dp == "package.json" || dp.ends_with("/package.json"));
    for t in &ci_e.outcome.targets {
        for abs_f in cwg_stop::target_resolved_path_args(t) {
            if let Some(rel) = cwg_common::strip_folded_root_prefix(&abs_f, check_root_folded) {
                let rel_f = fold_rel_repo_path(rel);
                if diff_paths.contains(&rel_f)
                    || diff_paths
                        .iter()
                        .any(|dp| cwg_common::path_in_folded_root(dp, &rel_f))
                {
                    return true;
                }
            }
        }
        let head = t.label.split_whitespace().next().unwrap_or("");
        if matches!(head, "npm" | "pnpm" | "yarn" | "bun") {
            if !diff_has_any_pkg {
                continue;
            }
            let eff = t.effective_cwd().trim().trim_end_matches('/');
            let eff_rel = if eff.is_empty() || eff == root_trimmed {
                ""
            } else if let Some(rel_dir) = cwg_common::strip_folded_root_prefix(eff, check_root_folded) {
                rel_dir
            } else {
                // INVARIANT: Fail closed when package-manager script runs outside the verified repository root.
                return true;
            };
            let eff_rel_folded = fold_rel_repo_path(eff_rel);
            let head_manifests = head_pkg_manifests
                .get_or_insert_with(|| collect_head_package_manifests(api_git_root, head_low));
            let stop_at_nearest = t.pkg_scope.is_empty();
            let mut cur = eff_rel_folded.as_str();
            loop {
                let manifest = if cur.is_empty() {
                    "package.json".to_string()
                } else {
                    fold_rel_repo_path(&format!("{}/package.json", cur))
                };
                if diff_paths.contains(&manifest) {
                    return true;
                }
                if stop_at_nearest && head_manifests.contains(&manifest) {
                    break;
                }
                if cur.is_empty() {
                    break;
                }
                cur = cur.rsplit_once('/').map_or("", |(p, _)| p);
            }
            if !t.pkg_scope.is_empty() {
                for scope in t.pkg_scope.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    match scope {
                        "ws-root" => {}
                        "all-ws" | "recursive" => return true,
                        _ => {
                            let Some(val) = scope
                                .strip_prefix("w:")
                                .or_else(|| scope.strip_prefix("f:"))
                            else {
                                return true;
                            };
                            if !is_safe_explicit_ws_path(val) {
                                return true;
                            }
                            let root_ws_dir = fold_rel_repo_path(val);
                            let cwd_ws_dir = (!eff_rel_folded.is_empty())
                                .then(|| fold_rel_repo_path(&format!("{}/{}", eff_rel_folded, val)));
                            let ws_hit = diff_paths.iter().any(|dp| {
                                dp.ends_with("/package.json")
                                    && (cwg_common::path_in_folded_root(dp, &root_ws_dir)
                                        || cwd_ws_dir
                                            .as_ref()
                                            .is_some_and(|dir| cwg_common::path_in_folded_root(dp, dir)))
                            });
                            if ws_hit {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn unresolved_remaining_in_memory(
    repo_unresolved: &[cwg_stop::FailingCheckInfo],
    checks_ev: &cwg_stop::ChecksEvidence,
    extra_outcomes: &[cwg_stop::CheckOutcome],
) -> Vec<Value> {
    let mut rem = Vec::new();
    for fc in repo_unresolved {
        if fc.truncated || fc.targets.is_empty() {
            rem.push(failing_check_summary(fc));
            continue;
        }
        if !fc.missing_targets(&checks_ev.outcomes, extra_outcomes).is_empty() {
            rem.push(failing_check_summary(fc));
        }
    }
    rem
}

struct RemovedCleanWorktreeProof {
    worktree_norm: String,
    worktree_folded: String,
    head_low: String,
    common_git_dir: String,
    common_git_dir_folded: String,
    candidate_rel_paths: Vec<String>,
}

fn extract_single_repo_candidate_rel_paths(
    m: &Value,
    root_folded: &str,
    require_missing: bool,
) -> Option<Vec<String>> {
    let dpaths = cwg_common::durable_paths_from_val(m.get("paths"));
    if dpaths.is_empty() {
        return None;
    }
    let m_cwd = rio::val_to_str(m.get("cwd"));
    let known_roots = cwg_common::known_git_roots_from_marker(m);
    let groups = cwg_common::group_paths_by_git_root(&dpaths, &m_cwd, &known_roots);
    if groups.len() != 1 || !groups.contains_key(root_folded) {
        return None;
    }
    let mut candidate_rel_paths = Vec::with_capacity(dpaths.len());
    for p in &dpaths {
        let abs_p = cwg_common::resolve_against_cwd(p, &m_cwd);
        if require_missing && Path::new(&abs_p).exists() {
            return None;
        }
        let abs_fold = rio::fold_path(&abs_p);
        let rel = cwg_common::strip_folded_root_prefix(&abs_fold, root_folded)?;
        candidate_rel_paths.push(fold_rel_repo_path(rel));
    }
    candidate_rel_paths.sort();
    candidate_rel_paths.dedup();
    Some(candidate_rel_paths)
}

fn try_match_removed_clean_worktree(
    m: &Value,
    durable_ts: f64,
) -> Option<RemovedCleanWorktreeProof> {
    let m_root = rio::val_to_str(m.get("git_root"));
    let m_root_trim = m_root.trim();
    if m_root_trim.is_empty() || Path::new(m_root_trim).exists() {
        return None;
    }
    let m_root_norm = rio::normalize_path(m_root_trim);
    let m_root_fold = rio::fold_path(&m_root_norm);
    let removed_entry = m
        .get("removed_clean_worktrees")?
        .as_object()?
        .get(&m_root_fold)?
        .as_object()?;
    let removed_head = rio::val_to_str(removed_entry.get("head"))
        .trim()
        .to_ascii_lowercase();
    if !cwg_common::is_git_oid(&removed_head) {
        return None;
    }
    let common_git_dir = rio::val_to_str(removed_entry.get("common_git_dir"))
        .trim()
        .to_string();
    let common_fold = rio::fold_path(&common_git_dir);
    let anchor_ts = rio::val_to_f64(removed_entry.get("anchor_ts"));
    if common_git_dir.is_empty() || common_fold.is_empty() || anchor_ts <= 0.0 {
        return None;
    }
    if durable_ts > anchor_ts + cwg_common::TS_EPS
        || cwg_common::last_mark_cause(m) != Some(cwg_common::CAUSE_CLEAN_WORKTREE_REMOVE)
    {
        return None;
    }
    let candidate_rel_paths = extract_single_repo_candidate_rel_paths(m, &m_root_fold, true)?;
    Some(RemovedCleanWorktreeProof {
        worktree_norm: m_root_norm,
        worktree_folded: m_root_fold,
        head_low: removed_head,
        common_git_dir: rio::normalize_path(&common_git_dir),
        common_git_dir_folded: common_fold,
        candidate_rel_paths,
    })
}

fn read_gitlab_remote(api_git_root: &str, remote: &str) -> Result<(String, String), Value> {
    let (rem_rc, rem_out, rem_err) =
        rio::run_git(api_git_root, &["remote", "get-url", remote], 5.0);
    if rem_rc != 0 || rem_out.trim().is_empty() {
        return Err(err_json(
            "remote_not_found",
            &format!("failed to read git remote '{}': {}", remote, rem_err.trim()),
            json!({}),
        ));
    }
    parse_gitlab_remote_url(&rem_out).ok_or_else(|| {
        err_json(
            "unsupported_remote_url",
            &format!("remote '{}' URL is not a supported GitLab remote", remote),
            json!({}),
        )
    })
}

struct LazyTranscript {
    tp_s: String,
    loaded: Option<(Vec<Value>, bool)>,
}

impl LazyTranscript {
    fn new(session: &str) -> Self {
        let tp = rio::member_transcript_path(&rio::resolve_brain_root(""), session);
        Self {
            tp_s: tp.to_string_lossy().into_owned(),
            loaded: None,
        }
    }

    fn steps_and_path(&mut self) -> (&[Value], Option<&str>) {
        let tp_s = &self.tp_s;
        let (steps, exists) = self.loaded.get_or_insert_with(|| {
            if Path::new(tp_s).is_file() {
                (
                    rio::read_transcript_steps(tp_s, MAX_TRANSCRIPT_SCAN_LINES),
                    true,
                )
            } else {
                (Vec::new(), false)
            }
        });
        (steps.as_slice(), exists.then_some(self.tp_s.as_str()))
    }
}

fn resolve_removed_worktree_api_root(
    cwd: &str,
    removed: &RemovedCleanWorktreeProof,
) -> Result<String, Value> {
    if let Some(live_root) = rio::git_toplevel(cwd, false) {
        let live_common = cwg_common::resolve_git_common_dir(&live_root).unwrap_or_default();
        if live_common.is_empty()
            || rio::fold_path(&live_common) != removed.common_git_dir_folded
        {
            return Err(err_json(
                "repo_mismatch",
                "session marker cleanly removed worktree common git directory does not match --cwd git repository",
                json!({
                    "expected_common_git_dir": removed.common_git_dir,
                    "actual_common_git_dir": live_common,
                    "actual_git_root": rio::normalize_path(&live_root),
                }),
            ));
        }
        return Ok(live_root);
    }
    if Path::new(cwd).exists()
        || !cwg_common::path_in_folded_root(&rio::fold_path(cwd), &removed.worktree_folded)
    {
        return Err(err_json(
            "not_a_git_repo",
            &format!("directory '{}' is not inside a git worktree", cwd),
            json!({}),
        ));
    }
    let common_p = Path::new(&removed.common_git_dir);
    let derived = if common_p.file_name().and_then(|s| s.to_str()) == Some(".git") {
        common_p.parent()
    } else {
        Some(common_p)
    };
    let Some(derived_dir) = derived.filter(|p| p.is_dir()) else {
        return Err(err_json(
            "not_a_git_repo",
            &format!(
                "directory '{}' was removed and parent repository is unavailable",
                cwd
            ),
            json!({}),
        ));
    };
    let derived_s = derived_dir.to_string_lossy().into_owned();
    let derived_common = cwg_common::resolve_git_common_dir(&derived_s).unwrap_or_default();
    if derived_common.is_empty()
        || rio::fold_path(&derived_common) != removed.common_git_dir_folded
    {
        return Err(err_json(
            "not_a_git_repo",
            &format!(
                "directory '{}' parent repository common git directory mismatch",
                cwd
            ),
            json!({}),
        ));
    }
    Ok(derived_s)
}

fn resolve_removed_worktree_repo(
    args: &CliArgs,
    removed: RemovedCleanWorktreeProof,
    first_ts: f64,
    durable_ts: f64,
) -> Result<VerifiedRepo, Value> {
    let api_git_root = resolve_removed_worktree_api_root(&args.cwd, &removed)?;
    let (cat_rc, cat_out, _) =
        rio::run_git(&api_git_root, &["cat-file", "-t", &removed.head_low], 4.0);
    if cat_rc != 0 || cat_out.trim() != "commit" {
        return Err(err_json(
            "missing_head",
            "unable to verify removed clean worktree commit OID in repository objects",
            json!({
                "git_root": rio::normalize_path(&api_git_root),
                "head_oid": removed.head_low,
            }),
        ));
    }
    let (host, project_path) = read_gitlab_remote(&api_git_root, &args.remote)?;
    Ok(VerifiedRepo {
        api_git_root,
        check_root: removed.worktree_norm,
        check_root_folded: removed.worktree_folded,
        head_low: removed.head_low,
        host,
        project_path,
        first_ts,
        durable_ts,
        candidate_rel_paths: removed.candidate_rel_paths,
    })
}

fn resolve_verified_repo(
    args: &CliArgs,
    transcript: &mut LazyTranscript,
) -> Result<VerifiedRepo, Value> {
    let mut marker = cwg_common::read_marker_with_pending(&args.session);
    if let Some(ref m) = marker {
        if m.get("pending_clean_wt_removals")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        {
            let needs_tx = m["pending_clean_wt_removals"]
                .as_array()
                .is_some_and(|arr| {
                    arr.iter().any(|e| {
                        e.get("state").and_then(Value::as_str)
                            == Some(cwg_common::PENDING_WT_STATE_BG_LAUNCHED)
                    })
                });
            let (steps_slice, tp_opt): (&[Value], Option<&str>) = if needs_tx {
                transcript.steps_and_path()
            } else {
                (&[], None)
            };
            if let Some(reconciled) = cwg_common::reconcile_clean_worktree_removals_with_ctx(
                m,
                win32_sqlite::now_sec(),
                Some(steps_slice),
                tp_opt,
            ) {
                marker = Some(reconciled);
            }
        }
    }
    let first_ts = marker
        .as_ref()
        .map(|m| rio::val_to_f64(m.get("first_ts")))
        .unwrap_or(0.0);
    let last_durable_ts = marker
        .as_ref()
        .map(|m| rio::val_to_f64(m.get("last_durable_ts")))
        .unwrap_or(0.0);
    let durable_ts = if last_durable_ts > 0.0 {
        last_durable_ts
    } else {
        first_ts
    };

    if let Some(removed) = marker
        .as_ref()
        .and_then(|m| try_match_removed_clean_worktree(m, durable_ts))
    {
        return resolve_removed_worktree_repo(args, removed, first_ts, durable_ts);
    }

    let Some(git_root) = rio::git_toplevel(&args.cwd, false) else {
        return Err(err_json(
            "not_a_git_repo",
            &format!("directory '{}' is not inside a git worktree", args.cwd),
            json!({}),
        ));
    };
    let git_root_norm = rio::normalize_path(&git_root);
    let git_root_folded = rio::fold_path(&git_root);

    let head_oid = rio::git_head_oid(&git_root);
    if !cwg_common::is_git_oid(&head_oid) {
        return Err(err_json(
            "missing_head",
            "unable to resolve clean commit OID for HEAD",
            json!({ "git_root": git_root_norm }),
        ));
    }
    let head_low = head_oid.to_ascii_lowercase();

    let (st_rc, st_out, st_err) = rio::run_git(
        &git_root,
        &["status", "--porcelain", "--untracked-files=normal"],
        5.0,
    );
    if st_rc != 0 {
        return Err(err_json(
            "git_status_failed",
            &format!("git status failed: {}", st_err.trim()),
            json!({ "git_root": git_root_norm }),
        ));
    }
    if !st_out.trim().is_empty() {
        return Err(err_json(
            "dirty_worktree",
            "worktree has uncommitted or untracked changes; commit before verifying CI against HEAD",
            json!({ "git_root": git_root_norm }),
        ));
    }

    if let Some(ref m) = marker {
        let m_root = rio::val_to_str(m.get("git_root"));
        if !m_root.trim().is_empty() && rio::fold_path(&m_root) != git_root_folded {
            return Err(err_json(
                "repo_mismatch",
                "session marker git_root does not match --cwd git repository",
                json!({
                    "expected_git_root": rio::normalize_path(&m_root),
                    "actual_git_root": git_root_norm,
                }),
            ));
        }
    }

    let (host, project_path) = read_gitlab_remote(&git_root, &args.remote)?;
    let candidate_rel_paths = marker
        .as_ref()
        .and_then(|m| extract_single_repo_candidate_rel_paths(m, &git_root_folded, false))
        .unwrap_or_default();

    Ok(VerifiedRepo {
        api_git_root: git_root,
        check_root: git_root_norm,
        check_root_folded: git_root_folded,
        head_low,
        host,
        project_path,
        first_ts,
        durable_ts,
        candidate_rel_paths,
    })
}

fn fetch_json<F>(
    api_fetch: &mut F,
    git_root: &str,
    host: &str,
    endpoint: &str,
    extra: Value,
    invalid_code: &str,
    invalid_msg: &str,
) -> Result<Value, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let raw = api_fetch(git_root, host, endpoint).map_err(|(c, m)| err_json(&c, &m, extra))?;
    serde_json::from_str::<Value>(&raw).map_err(|_| err_json(invalid_code, invalid_msg, json!({})))
}

fn mr_head_matches(mr_json: &Value, expected_head: &str) -> bool {
    let mr_sha = rio::val_to_str(mr_json.get("sha"))
        .trim()
        .to_ascii_lowercase();
    let mr_diff_head = rio::val_to_str(mr_json.get("diff_refs").and_then(|d| d.get("head_sha")))
        .trim()
        .to_ascii_lowercase();
    if !mr_sha.is_empty() {
        mr_sha == expected_head
    } else {
        mr_diff_head == expected_head
    }
}

fn mr_landed_commit_sha(mr_json: &Value) -> String {
    let msha = rio::val_to_str(mr_json.get("merge_commit_sha"))
        .trim()
        .to_ascii_lowercase();
    if !msha.is_empty() {
        msha
    } else {
        rio::val_to_str(mr_json.get("squash_commit_sha"))
            .trim()
            .to_ascii_lowercase()
    }
}

#[derive(Default)]
struct CompareDiffs {
    all_paths: HashSet<String>,
    added_paths: HashSet<String>,
    deleted_paths: HashSet<String>,
    unknown_existence_paths: HashSet<String>,
}

fn fetch_and_parse_compare_diffs<F>(
    api_fetch: &mut F,
    api_git_root: &str,
    host: &str,
    project_id: u64,
    from_oid: &str,
    to_oid: &str,
) -> Result<CompareDiffs, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let compare_json = fetch_json(
        api_fetch,
        api_git_root,
        host,
        &format!(
            "projects/{}/repository/compare?from={}&to={}&straight=true",
            project_id, from_oid, to_oid
        ),
        json!({ "head_oid": from_oid, "ci_commit_id": to_oid }),
        "invalid_compare_json",
        "GitLab compare response is not valid JSON",
    )?;
    if compare_json.get("compare_timeout").and_then(Value::as_bool) != Some(false)
        || rio::json_truthy(compare_json.get("overflow"))
    {
        return Err(err_json(
            "mr_tree_compare_incomplete",
            "GitLab repository/compare timed out or overflowed before proving tree equality",
            json!({ "head_oid": from_oid, "ci_commit_id": to_oid }),
        ));
    }
    let Some(diffs) = compare_json.get("diffs").and_then(Value::as_array) else {
        return Err(err_json(
            "invalid_compare_json",
            "GitLab compare response is missing diffs array",
            json!({ "head_oid": from_oid, "ci_commit_id": to_oid }),
        ));
    };
    let mut out = CompareDiffs {
        all_paths: HashSet::with_capacity(diffs.len()),
        ..Default::default()
    };
    for entry in diffs {
        let old_p = rio::val_to_str(entry.get("old_path"));
        let new_p = rio::val_to_str(entry.get("new_path"));
        let old_t = old_p.trim();
        let new_t = new_p.trim();
        if old_t.is_empty() && new_t.is_empty() {
            return Err(err_json(
                "invalid_compare_json",
                "GitLab compare diff entry is missing old_path and new_path",
                json!({ "head_oid": from_oid, "ci_commit_id": to_oid }),
            ));
        }
        let old_f = (!old_t.is_empty()).then(|| fold_rel_repo_path(old_t));
        let new_f = (!new_t.is_empty()).then(|| fold_rel_repo_path(new_t));
        if let Some(ref p) = old_f {
            out.all_paths.insert(p.clone());
        }
        if let Some(ref p) = new_f {
            out.all_paths.insert(p.clone());
        }
        let nf = entry.get("new_file").and_then(Value::as_bool);
        let df = entry.get("deleted_file").and_then(Value::as_bool);
        let rf = entry.get("renamed_file").and_then(Value::as_bool);
        match (nf, df, rf) {
            (Some(is_new), Some(is_del), Some(is_ren)) => {
                let path_changed = matches!((&old_f, &new_f), (Some(o), Some(n)) if o != n);
                if is_new || is_ren || path_changed {
                    if let Some(p) = new_f {
                        out.added_paths.insert(p);
                    }
                }
                if is_del || is_ren || path_changed {
                    if let Some(p) = old_f {
                        out.deleted_paths.insert(p);
                    }
                }
            }
            _ => {
                if let Some(p) = old_f {
                    out.unknown_existence_paths.insert(p);
                }
                if let Some(p) = new_f {
                    out.unknown_existence_paths.insert(p);
                }
            }
        }
    }
    Ok(out)
}

fn validate_non_empty_merge_diffs(
    repo: &VerifiedRepo,
    diff_paths: &HashSet<String>,
    mr_target_branch: &str,
    project_default_branch: &str,
    ci_commit_id: &str,
) -> Result<(), Value> {
    if project_default_branch.is_empty() || mr_target_branch != project_default_branch {
        return Err(err_json(
            "mr_tree_mismatch",
            "GitLab merged commit differs from clean worktree HEAD and MR target_branch is not project default_branch",
            json!({
                "head_oid": repo.head_low,
                "ci_commit_id": ci_commit_id,
                "mr_target_branch": mr_target_branch,
                "default_branch": project_default_branch,
            }),
        ));
    }
    if repo.candidate_rel_paths.is_empty() {
        return Err(err_json(
            "mr_candidate_files_modified",
            "unable to map candidate paths within repository to prove merge left candidate files untouched",
            json!({ "head_oid": repo.head_low, "ci_commit_id": ci_commit_id }),
        ));
    }
    let touched: Vec<&str> = repo
        .candidate_rel_paths
        .iter()
        .filter(|rel| diff_paths.contains(*rel))
        .map(String::as_str)
        .collect();
    if !touched.is_empty() {
        return Err(err_json(
            "mr_candidate_files_modified",
            "concurrent merge commits modified candidate file(s); cannot verify candidate against post-merge CI tree",
            json!({
                "head_oid": repo.head_low,
                "ci_commit_id": ci_commit_id,
                "touched_candidate_paths": touched,
            }),
        ));
    }
    Ok(())
}

struct CiConfigDriftCheck {
    first_parent: String,
    added_paths: HashSet<String>,
    deleted_paths: HashSet<String>,
    unknown_existence_paths: HashSet<String>,
}

struct MatchedJobCommit {
    match_mode: &'static str,
    lint_content_ref: String,
    tree_verified: bool,
    diff_paths: HashSet<String>,
    ci_config_check: Option<CiConfigDriftCheck>,
}

fn parent_oid(parent_ids: &[Value], idx: usize) -> String {
    parent_ids
        .get(idx)
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn verify_first_parent_on_default_branch<F>(
    repo: &VerifiedRepo,
    api_fetch: &mut F,
    project_id: u64,
    project_default_branch: &str,
    first_parent: &str,
    job_commit_id: &str,
) -> Result<(), Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let mut ctx = json!({
        "head_oid": repo.head_low,
        "ci_commit_id": job_commit_id,
        "first_parent": first_parent,
        "default_branch": project_default_branch,
    });
    if !cwg_common::is_git_oid(first_parent) || project_default_branch.trim().is_empty() {
        return Err(err_json(
            "mr_tree_mismatch",
            "GitLab merged-result commit is missing valid first parent or project default_branch",
            ctx,
        ));
    }
    let mb_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!(
            "projects/{}/repository/merge_base?refs[]={}&refs[]={}",
            project_id,
            first_parent,
            percent_encode_project_path(project_default_branch),
        ),
        ctx.clone(),
        "invalid_merge_base_json",
        "GitLab merge_base response is not valid JSON",
    )?;
    let mb_id = rio::val_to_str(mb_json.get("id"))
        .trim()
        .to_ascii_lowercase();
    if mb_id != first_parent {
        ctx["merge_base_id"] = json!(mb_id);
        return Err(err_json(
            "mr_tree_mismatch",
            "GitLab merged-result first parent is not an ancestor of project default_branch",
            ctx,
        ));
    }
    Ok(())
}

fn ref_tracks_mutable_tree(
    extra_ref: &str,
    project_default_branch: &str,
    first_parent: &str,
) -> bool {
    let r = extra_ref.trim();
    if r.is_empty() || r.eq_ignore_ascii_case("HEAD") || r.contains('$') {
        return true;
    }
    let db = project_default_branch.trim();
    if !db.is_empty() && (r == db || r.strip_prefix("refs/heads/") == Some(db)) {
        return true;
    }
    let fp = first_parent.trim().to_ascii_lowercase();
    let r_low = r.to_ascii_lowercase();
    !fp.is_empty()
        && (r_low == fp
            || (r_low.len() >= 7
                && r_low.bytes().all(|b| b.is_ascii_hexdigit())
                && fp.starts_with(&r_low)))
}

fn component_tracks_same_repo_mutable(
    raw_loc: &str,
    ctx_proj: &str,
    proj: &str,
    project_default_branch: &str,
    first_parent: &str,
) -> bool {
    let loc_trim = raw_loc.trim();
    if proj.is_empty() || loc_trim.is_empty() {
        return false;
    }
    let (loc_part, ref_part) = loc_trim
        .rsplit_once('@')
        .map_or((loc_trim, ""), |(l, r)| (l.trim(), r.trim()));
    if !ref_part.is_empty()
        && !ref_part.eq_ignore_ascii_case("~latest")
        && !ref_tracks_mutable_tree(ref_part, project_default_branch, first_parent)
    {
        return false;
    }
    let loc_low = loc_part.to_ascii_lowercase();
    let proj_low = proj.trim_matches('/').to_ascii_lowercase();
    loc_trim.contains('$')
        || loc_low.contains(&format!("/{}/", proj_low))
        || loc_low.starts_with(&format!("{}/", proj_low))
        || (ctx_proj.trim().eq_ignore_ascii_case(proj) && !loc_part.contains('/'))
}

#[derive(Default)]
struct LintIncludesSummary {
    paths: HashSet<String>,
    raw_paths: Vec<String>,
    globs: Vec<String>,
    has_unbounded: bool,
}

fn collect_same_repo_includes(
    lint_json: &Value,
    project_path: &str,
    project_default_branch: &str,
    first_parent: &str,
    head_low: &str,
    job_commit_id: &str,
) -> Result<LintIncludesSummary, Value> {
    let proj = project_path.trim();
    let proj_matches = |p: &str| !proj.is_empty() && !p.is_empty() && p.eq_ignore_ascii_case(proj);
    let mut summary = LintIncludesSummary::default();
    let arr = match lint_json.get("includes") {
        None | Some(Value::Null) => return Ok(summary),
        Some(Value::Array(a)) => a,
        Some(_) => {
            return Err(err_json(
                "invalid_ci_lint_json",
                "GitLab ci/lint includes must be an array",
                json!({ "head_oid": head_low, "ci_commit_id": job_commit_id }),
            ));
        }
    };
    for inc in arr {
        let inc_type = rio::val_to_str(inc.get("type")).trim().to_ascii_lowercase();
        let raw_loc = rio::val_to_str(inc.get("location"));
        let extra = inc.get("extra").and_then(Value::as_object);
        let extra_proj = extra
            .and_then(|m| m.get("project"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let tracks_mutable = match extra.and_then(|m| m.get("ref")) {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => {
                ref_tracks_mutable_tree(s.trim(), project_default_branch, first_parent)
            }
            Some(_) => true,
        };
        let ctx_proj = rio::val_to_str(inc.get("context_project"));
        let ctx_proj_t = ctx_proj.trim();
        let same_project = proj_matches(extra_proj)
            || (extra_proj.is_empty() && proj_matches(ctx_proj_t));
        let same_repo = inc_type == "local"
            || (matches!(inc_type.as_str(), "file" | "project")
                && same_project
                && tracks_mutable);
        if inc_type == "component"
            && component_tracks_same_repo_mutable(
                &raw_loc,
                ctx_proj_t,
                proj,
                project_default_branch,
                first_parent,
            )
        {
            summary.has_unbounded = true;
        }
        if same_repo {
            let raw_clean = clean_rel_repo_path(&raw_loc);
            let loc = fold_rel_repo_path(&raw_loc);
            if loc.is_empty() || raw_clean.starts_with(':') || raw_loc.contains('$') {
                summary.has_unbounded = true;
            } else if loc.contains(['*', '?', '[', '{']) {
                summary.globs.push(loc);
            } else {
                summary.paths.insert(loc);
                if !raw_clean.is_empty() {
                    summary.raw_paths.push(raw_clean);
                }
            }
        }
    }
    Ok(summary)
}

fn is_yaml_dash_item(trimmed: &str) -> bool {
    trimmed.starts_with('-')
        && (trimmed.len() == 1 || matches!(trimmed.as_bytes()[1], b' ' | b'\t'))
}

fn is_remote_url(s: &str) -> bool {
    let low = s.trim().to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

fn is_yaml_special_val(raw: &str) -> bool {
    let t = raw.trim_start();
    t.starts_with(['*', '{', '&', '|', '>'])
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_ws = true;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            prev_ws = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                prev_ws = false;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            prev_ws = false;
            i += 1;
            continue;
        }
        match b {
            b'\'' => {
                in_single = true;
                prev_ws = false;
            }
            b'"' => {
                in_double = true;
                prev_ws = false;
            }
            b'#' if prev_ws => return &line[..i],
            b' ' | b'\t' => prev_ws = true,
            _ => prev_ws = false,
        }
        i += 1;
    }
    line
}

fn unquote_yaml_scalar(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || is_yaml_special_val(t) {
        return None;
    }
    if t.starts_with('\'') {
        return (t.len() >= 2 && t.ends_with('\''))
            .then(|| t[1..t.len() - 1].replace("''", "'"));
    }
    if t.starts_with('"') {
        if t.len() < 2 || !t.ends_with('"') {
            return None;
        }
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('/') => out.push('/'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return None,
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    Some(t.to_string())
}

fn split_yaml_key_val(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b':' if i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t') => {
                let key = unquote_yaml_scalar(&s[..i])?.trim().to_ascii_lowercase();
                let val = s[i + 1..].trim();
                return Some((key, val));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_inline_yaml_list(s: &str) -> Option<Vec<String>> {
    let inner = s.trim().strip_prefix('[')?.strip_suffix(']')?;
    let mut items = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0;
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'[' | b'{' => return None,
            b',' => {
                let tok = inner[start..i].trim();
                if tok.is_empty() {
                    return None;
                }
                items.push(unquote_yaml_scalar(tok)?);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if in_single || in_double {
        return None;
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(unquote_yaml_scalar(tail)?);
    } else if !items.is_empty() {
        return None;
    }
    Some(items)
}

const MAX_CI_INCLUDE_SCAN_FILES: usize = 256;

#[derive(Default)]
struct IncludeEntry {
    local_paths: Vec<String>,
    file_paths: Vec<String>,
    project: Option<String>,
    has_project_key: bool,
    ref_val: Option<String>,
    has_ref_key: bool,
    component_locs: Vec<String>,
    has_unbounded_path: bool,
    exists_groups: Vec<Vec<String>>,
    has_unbounded_exists: bool,
    changes_patterns: Vec<String>,
    has_unbounded_changes: bool,
}

#[derive(Default)]
struct HeadIncludeScan {
    declared_paths: HashSet<String>,
    declared_raw_paths: Vec<String>,
    declared_globs: Vec<String>,
    has_unbounded_path: bool,
    exists_groups: Vec<Vec<String>>,
    has_unbounded_exists: bool,
    changes_patterns: Vec<String>,
    has_unbounded_changes: bool,
}

enum EntryMode {
    Top,
    IgnoredSub { sub_col: usize },
    PathList { key_col: usize, is_file: bool },
    Rules {
        rules_col: usize,
        rule_pat_col: Option<(usize, bool)>,
        vars_col: Option<usize>,
    },
}

fn record_declared_include_path(raw: &str, scan: &mut HeadIncludeScan) {
    let raw_clean = clean_rel_repo_path(raw);
    let folded = fold_rel_repo_path(raw);
    if folded.is_empty() || raw.contains('$') || raw_clean.starts_with(':') {
        scan.has_unbounded_path = true;
    } else if folded.contains(['*', '?', '[', '{']) {
        scan.declared_globs.push(folded);
    } else {
        scan.declared_paths.insert(folded);
        scan.declared_raw_paths.push(raw_clean);
    }
}

fn finalize_include_entry(
    entry: IncludeEntry,
    project_path: &str,
    project_default_branch: &str,
    first_parent: &str,
    scan: &mut HeadIncludeScan,
) {
    scan.has_unbounded_exists |= entry.has_unbounded_exists;
    scan.exists_groups.extend(entry.exists_groups);
    scan.has_unbounded_changes |= entry.has_unbounded_changes;
    scan.changes_patterns.extend(entry.changes_patterns);
    scan.has_unbounded_path |= entry.has_unbounded_path;
    for p in &entry.local_paths {
        record_declared_include_path(p, scan);
    }
    let proj = project_path.trim();
    let same_project = !entry.has_project_key
        || entry.project.as_deref().is_some_and(|ep| {
            let e = ep.trim();
            e.is_empty() || e.contains('$') || (!proj.is_empty() && e.eq_ignore_ascii_case(proj))
        });
    let mutable_ref = !entry.has_ref_key
        || entry
            .ref_val
            .as_deref()
            .is_some_and(|r| ref_tracks_mutable_tree(r, project_default_branch, first_parent));
    if same_project && mutable_ref {
        for p in &entry.file_paths {
            record_declared_include_path(p, scan);
        }
    }
    for comp in entry.component_locs {
        if component_tracks_same_repo_mutable(
            &comp,
            proj,
            proj,
            project_default_branch,
            first_parent,
        ) {
            scan.has_unbounded_path = true;
        }
    }
}

fn push_yaml_paths_val(val: &str, out: &mut Vec<String>, unbounded: &mut bool) -> bool {
    if val.is_empty() {
        return true;
    }
    if is_yaml_special_val(val) {
        *unbounded = true;
        return false;
    }
    if val.starts_with('[') {
        if let Some(items) = parse_inline_yaml_list(val) {
            out.extend(items);
        } else {
            *unbounded = true;
        }
        return false;
    }
    if let Some(s) = unquote_yaml_scalar(val) {
        out.push(s);
    } else {
        *unbounded = true;
    }
    false
}

fn push_yaml_exists_val(val: &str, groups: &mut Vec<Vec<String>>, unbounded: &mut bool) -> bool {
    if val.is_empty() {
        groups.push(Vec::new());
        return true;
    }
    let mut items = Vec::new();
    push_yaml_paths_val(val, &mut items, unbounded);
    if !items.is_empty() {
        groups.push(items);
    }
    false
}

fn apply_entry_key(entry: &mut IncludeEntry, mode: &mut EntryMode, k: &str, v: &str, key_col: usize) {
    match k {
        "local" => {
            if push_yaml_paths_val(v, &mut entry.local_paths, &mut entry.has_unbounded_path) {
                *mode = EntryMode::PathList {
                    key_col,
                    is_file: false,
                };
            } else {
                entry.local_paths.retain(|p| !is_remote_url(p));
            }
        }
        "file" => {
            if push_yaml_paths_val(v, &mut entry.file_paths, &mut entry.has_unbounded_path) {
                *mode = EntryMode::PathList {
                    key_col,
                    is_file: true,
                };
            }
        }
        "project" => {
            entry.has_project_key = true;
            if is_yaml_special_val(v) {
                entry.has_unbounded_path = true;
            } else {
                entry.project = unquote_yaml_scalar(v);
                if entry.project.is_none() {
                    entry.has_unbounded_path = true;
                }
            }
        }
        "ref" => {
            entry.has_ref_key = true;
            if is_yaml_special_val(v) {
                entry.has_unbounded_path = true;
            } else {
                entry.ref_val = unquote_yaml_scalar(v);
                if entry.ref_val.is_none() {
                    entry.has_unbounded_path = true;
                }
            }
        }
        "component" => {
            if let Some(s) = unquote_yaml_scalar(v) {
                entry.component_locs.push(s);
            } else {
                entry.has_unbounded_path = true;
            }
        }
        "rules" => {
            if v.is_empty() {
                *mode = EntryMode::Rules {
                    rules_col: key_col,
                    rule_pat_col: None,
                    vars_col: None,
                };
            } else if v != "[]" {
                entry.has_unbounded_exists = true;
                entry.has_unbounded_changes = true;
            }
        }
        "inputs" | "integrity" if v.is_empty() => {
            *mode = EntryMode::IgnoredSub { sub_col: key_col };
        }
        "<<" => {
            entry.has_unbounded_path = true;
            entry.has_unbounded_exists = true;
            entry.has_unbounded_changes = true;
        }
        _ => {}
    }
}

fn rest_column(clean: &str, rest: &str) -> usize {
    let base = clean.as_ptr() as usize;
    let ptr = rest.as_ptr() as usize;
    ptr.saturating_sub(base)
}

fn scan_head_ci_include_block(
    src: &str,
    project_path: &str,
    project_default_branch: &str,
    first_parent: &str,
) -> HeadIncludeScan {
    let mut scan = HeadIncludeScan::default();
    let mut in_include = false;
    let mut seq_col: Option<usize> = None;
    let mut pending: Option<IncludeEntry> = None;
    let mut mode = EntryMode::Top;

    for raw_line in src.trim_start_matches('\u{feff}').lines() {
        let clean = strip_yaml_comment(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = clean.bytes().take_while(|&b| b == b' ').count();
        if indent == 0 && matches!(trimmed, "---" | "...") {
            if let Some(entry) = pending.take() {
                finalize_include_entry(entry, project_path, project_default_branch, first_parent, &mut scan);
            }
            in_include = false;
            seq_col = None;
            mode = EntryMode::Top;
            continue;
        }

        if in_include {
            let ended_seq = match seq_col {
                Some(sc) => indent < sc || (indent == sc && !is_yaml_dash_item(trimmed)),
                None => indent == 0 && !is_yaml_dash_item(trimmed),
            };
            if ended_seq {
                if let Some(entry) = pending.take() {
                    finalize_include_entry(entry, project_path, project_default_branch, first_parent, &mut scan);
                }
                in_include = false;
                seq_col = None;
                mode = EntryMode::Top;
            }
        }

        if !in_include {
            if indent == 0 {
                if let Some((k, v)) = split_yaml_key_val(trimmed) {
                    if k == "include" {
                        if v.is_empty() {
                            in_include = true;
                            seq_col = None;
                            pending = None;
                            mode = EntryMode::Top;
                        } else if is_yaml_special_val(v) {
                            scan.has_unbounded_exists = true;
                            scan.has_unbounded_changes = true;
                            scan.has_unbounded_path = true;
                        } else {
                            let mut entry = IncludeEntry::default();
                            push_yaml_paths_val(v, &mut entry.local_paths, &mut entry.has_unbounded_path);
                            if v.starts_with('[') && entry.has_unbounded_path {
                                entry.has_unbounded_exists = true;
                                entry.has_unbounded_changes = true;
                            }
                            entry.local_paths.retain(|p| !is_remote_url(p));
                            finalize_include_entry(
                                entry,
                                project_path,
                                project_default_branch,
                                first_parent,
                                &mut scan,
                            );
                        }
                    }
                }
            }
            continue;
        }

        if seq_col.is_none() && pending.is_none() && is_yaml_dash_item(trimmed) {
            seq_col = Some(indent);
        }
        if seq_col == Some(indent) && is_yaml_dash_item(trimmed) {
            if let Some(prev) = pending.take() {
                finalize_include_entry(prev, project_path, project_default_branch, first_parent, &mut scan);
            }
            let mut entry = IncludeEntry::default();
            mode = EntryMode::Top;
            let rest = trimmed[1..].trim();
            if !rest.is_empty() {
                if is_yaml_special_val(rest) {
                    entry.has_unbounded_path = true;
                    entry.has_unbounded_exists = true;
                    entry.has_unbounded_changes = true;
                } else if let Some((k, v)) = split_yaml_key_val(rest) {
                    let kc = rest_column(clean, rest);
                    apply_entry_key(&mut entry, &mut mode, &k, v, kc);
                } else if let Some(s) = unquote_yaml_scalar(rest) {
                    if !is_remote_url(&s) {
                        entry.local_paths.push(s);
                    }
                } else {
                    entry.has_unbounded_path = true;
                    entry.has_unbounded_exists = true;
                    entry.has_unbounded_changes = true;
                }
            }
            pending = Some(entry);
            continue;
        }

        let entry = pending.get_or_insert_with(IncludeEntry::default);
        let mut reprocess = true;
        while reprocess {
            reprocess = false;
            match &mut mode {
                EntryMode::IgnoredSub { sub_col } => {
                    if indent <= *sub_col {
                        mode = EntryMode::Top;
                        reprocess = true;
                    }
                }
                EntryMode::PathList { key_col, is_file } => {
                    if indent > *key_col || (indent == *key_col && is_yaml_dash_item(trimmed)) {
                        if is_yaml_dash_item(trimmed) {
                            let rest = trimmed[1..].trim();
                            if is_yaml_special_val(rest) {
                                entry.has_unbounded_path = true;
                            } else if let Some(s) = unquote_yaml_scalar(rest) {
                                if *is_file {
                                    entry.file_paths.push(s);
                                } else if !is_remote_url(&s) {
                                    entry.local_paths.push(s);
                                }
                            } else {
                                entry.has_unbounded_path = true;
                            }
                        } else {
                            entry.has_unbounded_path = true;
                        }
                    } else {
                        mode = EntryMode::Top;
                        reprocess = true;
                    }
                }
                EntryMode::Rules {
                    rules_col,
                    rule_pat_col,
                    vars_col,
                } => {
                    if indent < *rules_col || (indent == *rules_col && !is_yaml_dash_item(trimmed)) {
                        mode = EntryMode::Top;
                        reprocess = true;
                    } else if vars_col.is_some_and(|vc| indent > vc) {
                        continue;
                    } else {
                        *vars_col = None;
                        if let Some((ec, is_changes)) = *rule_pat_col {
                            if is_yaml_dash_item(trimmed) && indent >= ec {
                                let rest = trimmed[1..].trim();
                                if let Some(s) = unquote_yaml_scalar(rest) {
                                    if is_changes {
                                        entry.changes_patterns.push(s);
                                    } else if let Some(grp) = entry.exists_groups.last_mut() {
                                        grp.push(s);
                                    } else {
                                        entry.exists_groups.push(vec![s]);
                                    }
                                } else if is_changes {
                                    entry.has_unbounded_changes = true;
                                } else {
                                    entry.has_unbounded_exists = true;
                                }
                                continue;
                            }
                            if !is_yaml_dash_item(trimmed) && indent > ec {
                                if let Some((ek, ev)) = split_yaml_key_val(trimmed) {
                                    if ek == "paths" {
                                        if is_changes {
                                            push_yaml_paths_val(
                                                ev,
                                                &mut entry.changes_patterns,
                                                &mut entry.has_unbounded_changes,
                                            );
                                        } else {
                                            if entry.exists_groups.is_empty() {
                                                entry.exists_groups.push(Vec::new());
                                            }
                                            if let Some(grp) = entry.exists_groups.last_mut() {
                                                push_yaml_paths_val(
                                                    ev,
                                                    grp,
                                                    &mut entry.has_unbounded_exists,
                                                );
                                            }
                                        }
                                    } else if !(is_changes && ek == "compare_to") {
                                        if is_changes {
                                            entry.has_unbounded_changes = true;
                                        } else {
                                            entry.has_unbounded_exists = true;
                                        }
                                    }
                                } else if is_changes {
                                    entry.has_unbounded_changes = true;
                                } else {
                                    entry.has_unbounded_exists = true;
                                }
                                continue;
                            }
                            *rule_pat_col = None;
                        }
                        let mut handle_rule_key = |rk: &str, rv: &str, rcol: usize| {
                            if rk == "exists" {
                                if push_yaml_exists_val(
                                    rv,
                                    &mut entry.exists_groups,
                                    &mut entry.has_unbounded_exists,
                                ) {
                                    *rule_pat_col = Some((rcol, false));
                                }
                            } else if rk == "changes" {
                                if push_yaml_paths_val(
                                    rv,
                                    &mut entry.changes_patterns,
                                    &mut entry.has_unbounded_changes,
                                ) {
                                    *rule_pat_col = Some((rcol, true));
                                }
                            } else if rk == "variables" && rv.is_empty() {
                                *vars_col = Some(rcol);
                            } else if rk == "<<" {
                                entry.has_unbounded_exists = true;
                                entry.has_unbounded_changes = true;
                            }
                        };
                        if is_yaml_dash_item(trimmed) {
                            let rest = trimmed[1..].trim();
                            if rest.is_empty() {
                                continue;
                            }
                            if is_yaml_special_val(rest) {
                                entry.has_unbounded_exists = true;
                                entry.has_unbounded_changes = true;
                                continue;
                            }
                            if let Some((rk, rv)) = split_yaml_key_val(rest) {
                                let rcol = rest_column(clean, rest);
                                handle_rule_key(&rk, rv, rcol);
                            }
                        } else if let Some((rk, rv)) = split_yaml_key_val(trimmed) {
                            handle_rule_key(&rk, rv, indent);
                        }
                    }
                }
                EntryMode::Top => {
                    if let Some((k, v)) = split_yaml_key_val(trimmed) {
                        apply_entry_key(entry, &mut mode, &k, v, indent);
                    } else if is_yaml_special_val(trimmed) {
                        entry.has_unbounded_path = true;
                        entry.has_unbounded_exists = true;
                        entry.has_unbounded_changes = true;
                    }
                }
            }
        }
    }

    if let Some(entry) = pending {
        finalize_include_entry(entry, project_path, project_default_branch, first_parent, &mut scan);
    }
    scan
}

fn find_head_ci_files_with_include(
    api_git_root: &str,
    head_low: &str,
    candidate_ci_paths: &[String],
) -> Result<Vec<String>, ()> {
    if api_git_root.trim().is_empty() || head_low.trim().is_empty() || candidate_ci_paths.is_empty() {
        return Ok(Vec::new());
    }
    let prefix = format!("{}:", head_low);
    let mut found = Vec::new();
    for chunk in candidate_ci_paths.chunks(64) {
        let mut args = vec![
            "-c",
            "core.quotepath=false",
            "grep",
            "-l",
            "-E",
            "(^|[[:space:]{])['\"]?include['\"]?[[:space:]]*:",
            head_low,
            "--",
        ];
        for p in chunk {
            args.push(p.as_str());
        }
        let (rc, out, _) = rio::run_git(api_git_root, &args, 5.0);
        if rc == 0 {
            for line in out.lines() {
                let t = line.trim();
                if let Some(rel) = t.strip_prefix(&prefix) {
                    if !rel.is_empty() {
                        found.push(rel.to_string());
                    }
                }
            }
        } else if rc != 1 {
            return Err(());
        }
    }
    Ok(found)
}

fn collect_head_tree_files(api_git_root: &str, head_low: &str) -> Result<Vec<(String, String)>, ()> {
    if api_git_root.trim().is_empty() || head_low.trim().is_empty() {
        return Err(());
    }
    let (rc, out, _) = rio::run_git(
        api_git_root,
        &["-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", head_low],
        5.0,
    );
    if rc != 0 {
        return Err(());
    }
    Ok(out
        .lines()
        .map(clean_rel_repo_path)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let folded = fold_rel_repo_path(&raw);
            (raw, folded)
        })
        .collect())
}

fn exists_pat_matches(pat: &str, matcher: &globset::GlobMatcher, dp: &str) -> bool {
    matcher.is_match(dp)
        || (!pat.contains(['*', '?', '[', '{'])
            && cwg_common::path_in_folded_root(dp, pat.trim_end_matches('/')))
}

fn expand_and_compile_include_glob(
    glob_pat: String,
    repo: &VerifiedRepo,
    job_commit_id: &str,
    head_tree_cache: &mut Option<Vec<(String, String)>>,
    expand_into: Option<(&mut HashSet<String>, &mut Vec<String>)>,
    compiled_include_globs: &mut Vec<(String, globset::GlobMatcher)>,
    unbounded_flag: &mut bool,
) -> Result<(), Value> {
    let Ok(glob) = globset::GlobBuilder::new(&glob_pat)
        .literal_separator(true)
        .build()
    else {
        *unbounded_flag = true;
        return Ok(());
    };
    let matcher = glob.compile_matcher();
    if let Some((seen_folded, target_frontier)) = expand_into {
        if head_tree_cache.is_none() {
            let Ok(tree) = collect_head_tree_files(&repo.api_git_root, &repo.head_low) else {
                return Err(err_json(
                    "mr_ci_config_modified",
                    "failed to list HEAD tree while expanding CI glob includes",
                    json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
                ));
            };
            *head_tree_cache = Some(tree);
        }
        if let Some(ref tree) = *head_tree_cache {
            for (raw_f, folded_f) in tree {
                if !raw_f.starts_with(':')
                    && exists_pat_matches(&glob_pat, &matcher, folded_f)
                    && seen_folded.insert(folded_f.clone())
                {
                    target_frontier.push(raw_f.clone());
                }
            }
        }
    }
    compiled_include_globs.push((glob_pat, matcher));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_ci_config_unchanged<F>(
    repo: &VerifiedRepo,
    api_fetch: &mut F,
    project_id: u64,
    project_default_branch: &str,
    project_ci_config_path: &str,
    diff_paths: &HashSet<String>,
    lint_json: &Value,
    drift: &CiConfigDriftCheck,
    job_commit_id: &str,
) -> Result<(), Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let first_parent = drift.first_parent.as_str();
    let proj = repo.project_path.trim();
    let proj_matches = |p: &str| !p.is_empty() && p.eq_ignore_ascii_case(proj);
    let mut protected: HashSet<String> = [
        fold_rel_repo_path(".gitlab-ci.yml"),
        fold_rel_repo_path(".gitlab-ci.yaml"),
    ]
    .into_iter()
    .collect();
    let cfg_t = project_ci_config_path.trim();
    let mut is_remote_root_cfg = false;
    let root_raw_paths: Vec<String> = if cfg_t.is_empty() {
        vec![".gitlab-ci.yml".to_string(), ".gitlab-ci.yaml".to_string()]
    } else if let Some((path_part, remote_part)) = cfg_t.split_once('@') {
        let remote_proj = remote_part.split(':').next().unwrap_or("").trim();
        if proj_matches(remote_proj) {
            let raw_clean = clean_rel_repo_path(path_part);
            if !raw_clean.is_empty() {
                protected.insert(fold_rel_repo_path(&raw_clean));
                vec![raw_clean]
            } else {
                is_remote_root_cfg = true;
                Vec::new()
            }
        } else {
            is_remote_root_cfg = true;
            Vec::new()
        }
    } else {
        let raw_clean = clean_rel_repo_path(cfg_t);
        if !raw_clean.is_empty() {
            protected.insert(fold_rel_repo_path(&raw_clean));
            vec![raw_clean]
        } else {
            vec![".gitlab-ci.yml".to_string(), ".gitlab-ci.yaml".to_string()]
        }
    };

    let head_inc = collect_same_repo_includes(
        lint_json,
        &repo.project_path,
        project_default_branch,
        first_parent,
        &repo.head_low,
        job_commit_id,
    )?;

    let base_lint_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!(
            "projects/{}/ci/lint?content_ref={}&include_jobs=true",
            project_id, first_parent
        ),
        json!({
            "head_oid": repo.head_low,
            "ci_commit_id": job_commit_id,
            "first_parent": first_parent,
        }),
        "invalid_ci_lint_json",
        "GitLab ci/lint response for default-branch parent is not valid JSON",
    )?;
    let base_valid = base_lint_json.get("valid").and_then(Value::as_bool) == Some(true);
    let mut base_inc = LintIncludesSummary::default();
    if base_valid {
        base_inc = collect_same_repo_includes(
            &base_lint_json,
            &repo.project_path,
            project_default_branch,
            first_parent,
            &repo.head_low,
            job_commit_id,
        )?;
    } else if is_remote_root_cfg {
        return Err(err_json(
            "mr_ci_config_modified",
            "GitLab ci/lint on merged-result default-branch parent is invalid; rebase/merge target branch into HEAD and re-verify",
            json!({
                "head_oid": repo.head_low,
                "ci_commit_id": job_commit_id,
                "first_parent": first_parent,
            }),
        ));
    }

    let mut seen_folded: HashSet<String> = HashSet::new();
    let mut frontier = Vec::new();
    for p in root_raw_paths.into_iter().chain(head_inc.raw_paths.into_iter()) {
        if !p.is_empty() && !p.starts_with(':') && seen_folded.insert(fold_rel_repo_path(&p)) {
            frontier.push(p);
        }
    }

    let mut compiled_include_globs: Vec<(String, globset::GlobMatcher)> = Vec::new();
    let mut has_unbounded_local_include = head_inc.has_unbounded || base_inc.has_unbounded;
    let mut head_scan = HeadIncludeScan::default();
    let mut scanned_count = 0usize;
    let mut head_tree_cache: Option<Vec<(String, String)>> = None;
    for glob_pat in head_inc.globs {
        expand_and_compile_include_glob(
            glob_pat,
            repo,
            job_commit_id,
            &mut head_tree_cache,
            Some((&mut seen_folded, &mut frontier)),
            &mut compiled_include_globs,
            &mut has_unbounded_local_include,
        )?;
    }
    for glob_pat in base_inc.globs {
        expand_and_compile_include_glob(
            glob_pat,
            repo,
            job_commit_id,
            &mut head_tree_cache,
            None,
            &mut compiled_include_globs,
            &mut has_unbounded_local_include,
        )?;
    }
    while !frontier.is_empty() {
        let Ok(files_with_include) =
            find_head_ci_files_with_include(&repo.api_git_root, &repo.head_low, &frontier)
        else {
            return Err(err_json(
                "mr_ci_config_modified",
                "failed to inspect HEAD GitLab CI include blocks; rebase/merge target branch into HEAD and re-verify",
                json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
            ));
        };
        let mut next_frontier = Vec::new();
        for raw_path in files_with_include {
            scanned_count += 1;
            if scanned_count > MAX_CI_INCLUDE_SCAN_FILES {
                return Err(err_json(
                    "mr_ci_config_modified",
                    "HEAD GitLab CI include graph exceeded scan limit; rebase/merge target branch into HEAD and re-verify",
                    json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
                ));
            }
            let (rc, out, _) = rio::run_git(
                &repo.api_git_root,
                &["-c", "core.quotepath=false", "show", &format!("{}:{}", repo.head_low, raw_path)],
                5.0,
            );
            if rc != 0 {
                return Err(err_json(
                    "mr_ci_config_modified",
                    "failed to read HEAD GitLab CI file for conditional include verification",
                    json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id, "path": raw_path }),
                ));
            }
            let one = scan_head_ci_include_block(
                &out,
                &repo.project_path,
                project_default_branch,
                first_parent,
            );
            head_scan.has_unbounded_path |= one.has_unbounded_path;
            head_scan.has_unbounded_exists |= one.has_unbounded_exists;
            head_scan.has_unbounded_changes |= one.has_unbounded_changes;
            head_scan.declared_paths.extend(one.declared_paths);
            head_scan.exists_groups.extend(one.exists_groups);
            head_scan.changes_patterns.extend(one.changes_patterns);
            for nr in one.declared_raw_paths {
                if !nr.is_empty()
                    && !nr.starts_with(':')
                    && seen_folded.insert(fold_rel_repo_path(&nr))
                {
                    next_frontier.push(nr);
                }
            }
            for glob_pat in one.declared_globs {
                expand_and_compile_include_glob(
                    glob_pat,
                    repo,
                    job_commit_id,
                    &mut head_tree_cache,
                    Some((&mut seen_folded, &mut next_frontier)),
                    &mut compiled_include_globs,
                    &mut head_scan.has_unbounded_path,
                )?;
            }
        }
        frontier = next_frontier;
    }

    if head_scan.has_unbounded_changes {
        return Err(err_json(
            "mr_ci_config_modified",
            "GitLab CI include rules contain dynamic/unbounded changes patterns; rebase/merge target branch into HEAD and re-verify",
            json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
        ));
    }
    let mut compiled_changes: Vec<(String, globset::GlobMatcher)> = Vec::new();
    for raw_pat in &head_scan.changes_patterns {
        let folded = fold_rel_repo_path(raw_pat);
        if folded.is_empty() || raw_pat.contains('$') {
            return Err(err_json(
                "mr_ci_config_modified",
                "GitLab CI include rules contain dynamic/unbounded changes patterns; rebase/merge target branch into HEAD and re-verify",
                json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
            ));
        }
        let Ok(glob) = globset::GlobBuilder::new(&folded).literal_separator(true).build() else {
            return Err(err_json(
                "mr_ci_config_modified",
                "GitLab CI include rules contain invalid changes glob pattern; rebase/merge target branch into HEAD and re-verify",
                json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
            ));
        };
        compiled_changes.push((folded, glob.compile_matcher()));
    }

    let has_existence_change = !drift.added_paths.is_empty()
        || !drift.deleted_paths.is_empty()
        || !drift.unknown_existence_paths.is_empty();
    if head_scan.has_unbounded_exists && has_existence_change {
        return Err(err_json(
            "mr_ci_config_modified",
            "GitLab CI include rules contain dynamic/unbounded exists patterns; rebase/merge target branch into HEAD and re-verify",
            json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
        ));
    }

    let mut flipped_exists_paths: HashSet<String> = HashSet::new();
    for group in &head_scan.exists_groups {
        let mut compiled_group: Vec<(String, globset::GlobMatcher)> = Vec::with_capacity(group.len());
        let mut group_valid = true;
        for raw_pat in group {
            let folded = fold_rel_repo_path(raw_pat);
            if folded.is_empty() || raw_pat.contains('$') {
                group_valid = false;
                break;
            }
            let Ok(glob) = globset::GlobBuilder::new(&folded).literal_separator(true).build() else {
                group_valid = false;
                break;
            };
            compiled_group.push((folded, glob.compile_matcher()));
        }
        if !group_valid {
            if has_existence_change {
                return Err(err_json(
                    "mr_ci_config_modified",
                    "GitLab CI include rules contain invalid or dynamic exists pattern; rebase/merge target branch into HEAD and re-verify",
                    json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
                ));
            }
            continue;
        }
        if compiled_group.is_empty() {
            continue;
        }
        let group_matches = |p: &str| {
            compiled_group
                .iter()
                .any(|(pat, matcher)| exists_pat_matches(pat, matcher, p))
        };
        let mut unknown_hits: Vec<String> = drift
            .unknown_existence_paths
            .iter()
            .filter(|dp| group_matches(dp))
            .cloned()
            .collect();
        if !unknown_hits.is_empty() {
            flipped_exists_paths.extend(unknown_hits.drain(..));
            continue;
        }
        let hit_paths: Vec<String> = drift
            .added_paths
            .iter()
            .chain(drift.deleted_paths.iter())
            .filter(|dp| group_matches(dp))
            .cloned()
            .collect();
        if hit_paths.is_empty() {
            continue;
        }
        if head_tree_cache.is_none() {
            let Ok(tree) = collect_head_tree_files(&repo.api_git_root, &repo.head_low) else {
                return Err(err_json(
                    "mr_ci_config_modified",
                    "failed to list HEAD tree for CI rules:exists verification",
                    json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
                ));
            };
            head_tree_cache = Some(tree);
        }
        let Some(ref head_tree) = head_tree_cache else {
            return Err(err_json(
                "mr_ci_config_modified",
                "failed to list HEAD tree for CI rules:exists verification",
                json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
            ));
        };
        let in_head = head_tree.iter().any(|(_, f)| group_matches(f));
        let in_m = drift.added_paths.iter().any(|f| group_matches(f))
            || head_tree
                .iter()
                .any(|(_, f)| !drift.deleted_paths.contains(f) && group_matches(f));
        if in_head != in_m {
            flipped_exists_paths.extend(hit_paths);
        }
    }

    protected.extend(head_inc.paths);
    protected.extend(base_inc.paths);
    protected.extend(head_scan.declared_paths);
    has_unbounded_local_include |= head_scan.has_unbounded_path;

    let gitlab_dir = fold_rel_repo_path(".gitlab");
    let mut touched: Vec<String> = diff_paths
        .iter()
        .filter(|dp| {
            protected.contains(dp.as_str())
                || cwg_common::path_in_folded_root(dp, &gitlab_dir)
                || flipped_exists_paths.contains(dp.as_str())
                || compiled_include_globs
                    .iter()
                    .any(|(pat, matcher)| exists_pat_matches(pat, matcher, dp))
                || compiled_changes
                    .iter()
                    .any(|(pat, matcher)| exists_pat_matches(pat, matcher, dp))
                || (has_unbounded_local_include && {
                    let low = dp.to_ascii_lowercase();
                    low.ends_with(".yml") || low.ends_with(".yaml")
                })
        })
        .cloned()
        .collect();
    if !touched.is_empty() {
        touched.sort();
        return Err(err_json(
            "mr_ci_config_modified",
            "concurrent default-branch commits modified CI configuration; rebase/merge target branch into HEAD and re-verify",
            json!({
                "head_oid": repo.head_low,
                "ci_commit_id": job_commit_id,
                "touched_ci_paths": touched,
            }),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn match_mr_merged_result_commit<F>(
    repo: &VerifiedRepo,
    api_fetch: &mut F,
    project_id: u64,
    project_default_branch: &str,
    mr_iid: u64,
    job_commit_id: &str,
    parent_ids: &[Value],
    second_parent: &str,
) -> Result<MatchedJobCommit, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let mr_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!("projects/{}/merge_requests/{}", project_id, mr_iid),
        json!({ "mr_iid": mr_iid }),
        "invalid_mr_json",
        "GitLab MR response is not valid JSON",
    )?;
    let mr_state = rio::val_to_str(mr_json.get("state"));
    let mr_target_branch = rio::val_to_str(mr_json.get("target_branch"))
        .trim()
        .to_string();
    let mr_landed_sha = mr_landed_commit_sha(&mr_json);
    let mr_head_ok = mr_head_matches(&mr_json, &repo.head_low);
    if mr_json.get("iid").and_then(Value::as_u64) != Some(mr_iid)
        || mr_json.get("target_project_id").and_then(Value::as_u64) != Some(project_id)
        || !matches!(mr_state.as_str(), "opened" | "merged" | "locked")
    {
        return Err(err_json(
            "mr_head_mismatch",
            "GitLab MR state/project does not match current HEAD",
            json!({ "mr_iid": mr_iid, "mr_state": mr_state, "head_oid": repo.head_low }),
        ));
    }
    let branch_head_match =
        parent_ids.len() == 2 && second_parent == repo.head_low && mr_head_ok;
    let merged_commit_match = mr_state == "merged"
        && !mr_landed_sha.is_empty()
        && mr_landed_sha == repo.head_low;
    if !branch_head_match && !merged_commit_match {
        if parent_ids.len() != 2 || second_parent != repo.head_low {
            return Err(err_json(
                "mr_commit_mismatch",
                "GitLab merged-result MR commit second parent does not match HEAD",
                json!({ "head_oid": repo.head_low, "parent_ids": parent_ids }),
            ));
        }
        return Err(err_json(
            "mr_head_mismatch",
            "GitLab MR state/project/HEAD SHA does not match current HEAD",
            json!({ "mr_iid": mr_iid, "mr_state": mr_state, "head_oid": repo.head_low }),
        ));
    }
    let diffs = fetch_and_parse_compare_diffs(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        project_id,
        &repo.head_low,
        job_commit_id,
    )?;
    if diffs.all_paths.is_empty() {
        return Ok(MatchedJobCommit {
            match_mode: "mr_merged_result",
            lint_content_ref: repo.head_low.clone(),
            tree_verified: true,
            diff_paths: HashSet::new(),
            ci_config_check: None,
        });
    }
    if branch_head_match && mr_state == "merged" && cwg_common::is_git_oid(&mr_landed_sha) {
        let merge_diffs = fetch_and_parse_compare_diffs(
            api_fetch,
            &repo.api_git_root,
            &repo.host,
            project_id,
            &mr_landed_sha,
            job_commit_id,
        )?;
        if merge_diffs.all_paths.is_empty() {
            validate_non_empty_merge_diffs(
                repo,
                &diffs.all_paths,
                &mr_target_branch,
                project_default_branch,
                job_commit_id,
            )?;
            return Ok(MatchedJobCommit {
                match_mode: "mr_merged_result",
                lint_content_ref: mr_landed_sha,
                tree_verified: false,
                diff_paths: diffs.all_paths,
                ci_config_check: None,
            });
        }
    }
    // INVARIANT: Restrict default-branch drift fallback strictly to unmerged MRs (`opened | locked`);
    // `merged` MRs with non-empty `merge_diffs` against `mr_landed_sha` fail closed so post-job merge-time CI/code changes cannot be bypassed.
    if branch_head_match
        && matches!(mr_state.as_str(), "opened" | "locked")
        && mr_json.get("has_conflicts").and_then(Value::as_bool) != Some(true)
    {
        let first_parent = parent_oid(parent_ids, 0);
        validate_non_empty_merge_diffs(
            repo,
            &diffs.all_paths,
            &mr_target_branch,
            project_default_branch,
            job_commit_id,
        )?;
        verify_first_parent_on_default_branch(
            repo,
            api_fetch,
            project_id,
            project_default_branch,
            &first_parent,
            job_commit_id,
        )?;
        return Ok(MatchedJobCommit {
            match_mode: "mr_merged_result",
            lint_content_ref: repo.head_low.clone(),
            tree_verified: false,
            diff_paths: diffs.all_paths,
            ci_config_check: Some(CiConfigDriftCheck {
                first_parent,
                added_paths: diffs.added_paths,
                deleted_paths: diffs.deleted_paths,
                unknown_existence_paths: diffs.unknown_existence_paths,
            }),
        });
    }
    Err(mr_tree_mismatch_err(
        &repo.head_low,
        job_commit_id,
        diffs.all_paths.len(),
    ))
}

fn match_mr_post_merge_commit<F>(
    repo: &VerifiedRepo,
    api_fetch: &mut F,
    project_id: u64,
    project_default_branch: &str,
    job_commit_id: &str,
    job_ref: &str,
) -> Result<MatchedJobCommit, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let mrs_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!(
            "projects/{}/repository/commits/{}/merge_requests",
            project_id, repo.head_low
        ),
        json!({ "head_oid": repo.head_low, "ci_commit_id": job_commit_id }),
        "invalid_commit_mrs_json",
        "GitLab commit merge_requests response is not valid JSON",
    )?;
    let Some(mrs_arr) = mrs_json.as_array() else {
        return Err(err_json(
            "invalid_commit_mrs_json",
            "GitLab commit merge_requests response is not a JSON array",
            json!({ "head_oid": repo.head_low }),
        ));
    };
    let matched_mr = mrs_arr.iter().find(|mr| {
        let st = rio::val_to_str(mr.get("state"));
        let tp = mr.get("target_project_id").and_then(Value::as_u64);
        let landed_sha = mr_landed_commit_sha(mr);
        let tb = rio::val_to_str(mr.get("target_branch")).trim().to_string();
        st == "merged"
            && tp == Some(project_id)
            && mr_head_matches(mr, &repo.head_low)
            && landed_sha == job_commit_id
            && tb == job_ref
    });
    let Some(mr_val) = matched_mr else {
        return Err(commit_mismatch_err(&repo.head_low, job_commit_id));
    };
    let mr_target_branch = rio::val_to_str(mr_val.get("target_branch"))
        .trim()
        .to_string();
    let diffs = fetch_and_parse_compare_diffs(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        project_id,
        &repo.head_low,
        job_commit_id,
    )?;
    if diffs.all_paths.is_empty() {
        return Ok(MatchedJobCommit {
            match_mode: "mr_post_merge_commit",
            lint_content_ref: job_commit_id.to_string(),
            tree_verified: true,
            diff_paths: HashSet::new(),
            ci_config_check: None,
        });
    }
    validate_non_empty_merge_diffs(
        repo,
        &diffs.all_paths,
        &mr_target_branch,
        project_default_branch,
        job_commit_id,
    )?;
    Ok(MatchedJobCommit {
        match_mode: "mr_post_merge_commit",
        lint_content_ref: job_commit_id.to_string(),
        tree_verified: false,
        diff_paths: diffs.all_paths,
        ci_config_check: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn resolve_job_commit_match<F>(
    repo: &VerifiedRepo,
    api_fetch: &mut F,
    project_id: u64,
    project_default_branch: &str,
    job_json: &Value,
    pipeline: &Value,
    commit_obj: &Value,
    job_commit_id: &str,
) -> Result<MatchedJobCommit, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    if job_commit_id == repo.head_low {
        return Ok(MatchedJobCommit {
            match_mode: "exact_commit",
            lint_content_ref: repo.head_low.clone(),
            tree_verified: true,
            diff_paths: HashSet::new(),
            ci_config_check: None,
        });
    }
    let p_source = rio::val_to_str(pipeline.get("source"));
    let job_ref = rio::val_to_str(job_json.get("ref")).trim().to_string();
    let pipeline_ref = rio::val_to_str(pipeline.get("ref")).trim().to_string();
    let parent_ids = commit_obj
        .get("parent_ids")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let second_parent = parent_oid(&parent_ids, 1);

    if let Some(mr_iid) = (p_source == "merge_request_event")
        .then(|| parse_mr_merge_ref(&job_ref))
        .flatten()
    {
        return match_mr_merged_result_commit(
            repo,
            api_fetch,
            project_id,
            project_default_branch,
            mr_iid,
            job_commit_id,
            &parent_ids,
            &second_parent,
        );
    }
    if p_source != "merge_request_event" && !job_ref.is_empty() && job_ref == pipeline_ref {
        return match_mr_post_merge_commit(
            repo,
            api_fetch,
            project_id,
            project_default_branch,
            job_commit_id,
            &job_ref,
        );
    }
    Err(commit_mismatch_err(&repo.head_low, job_commit_id))
}

#[allow(clippy::too_many_arguments)]
fn resolve_verified_commit_and_lint<F>(
    repo: &VerifiedRepo,
    args: &CliArgs,
    api_fetch: &mut F,
    project_id: u64,
    project_default_branch: &str,
    job_json: &Value,
    pipeline: &Value,
    commit_obj: &Value,
    job_commit_id: &str,
) -> Result<(MatchedJobCommit, Value), Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let matched = resolve_job_commit_match(
        repo,
        api_fetch,
        project_id,
        project_default_branch,
        job_json,
        pipeline,
        commit_obj,
        job_commit_id,
    )?;
    // INVARIANT: GitLab GET /ci/lint reads YAML from content_ref (not ref); lint_content_ref already has proven tree equality or verified post-merge candidate parity.
    let lint_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!(
            "projects/{}/ci/lint?content_ref={}&include_jobs=true",
            project_id, matched.lint_content_ref
        ),
        json!({ "job_id": args.gitlab_job, "content_ref": matched.lint_content_ref }),
        "invalid_ci_lint_json",
        "GitLab ci/lint response is not valid JSON",
    )?;
    Ok((matched, lint_json))
}

fn fetch_verified_gitlab_job<F>(
    repo: &VerifiedRepo,
    args: &CliArgs,
    api_fetch: &mut F,
) -> Result<VerifiedGitLabJob, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let encoded_proj = percent_encode_project_path(&repo.project_path);
    let proj_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!("projects/{}", encoded_proj),
        json!({ "host": repo.host }),
        "invalid_project_json",
        "GitLab project response is not valid JSON",
    )?;
    let Some(project_id) = proj_json.get("id").and_then(Value::as_u64).filter(|&n| n > 0) else {
        return Err(err_json(
            "project_id_missing",
            "GitLab project response missing valid id",
            json!({}),
        ));
    };
    let path_ns = rio::val_to_str(proj_json.get("path_with_namespace"));
    if !path_ns.eq_ignore_ascii_case(&repo.project_path) {
        return Err(err_json(
            "project_mismatch",
            "GitLab project path_with_namespace does not match git remote",
            json!({ "expected": repo.project_path, "actual": path_ns }),
        ));
    }
    let project_default_branch = rio::val_to_str(proj_json.get("default_branch"))
        .trim()
        .to_string();
    let project_ci_config_path = rio::val_to_str(proj_json.get("ci_config_path"))
        .trim()
        .to_string();

    let job_json = fetch_json(
        api_fetch,
        &repo.api_git_root,
        &repo.host,
        &format!("projects/{}/jobs/{}", project_id, args.gitlab_job),
        json!({ "job_id": args.gitlab_job }),
        "invalid_job_json",
        "GitLab job response is not valid JSON",
    )?;
    if job_json.get("id").and_then(Value::as_u64) != Some(args.gitlab_job) {
        return Err(err_json(
            "job_id_mismatch",
            "GitLab job id does not match requested --gitlab-job",
            json!({}),
        ));
    }
    let job_name = rio::val_to_str(job_json.get("name")).trim().to_string();
    if job_name.is_empty() {
        return Err(err_json(
            "job_name_missing",
            "GitLab job response is missing job name",
            json!({ "job_id": args.gitlab_job }),
        ));
    }
    let job_status = rio::val_to_str(job_json.get("status"));
    if job_status != "success" {
        return Err(err_json(
            "job_not_succeeded",
            &format!(
                "GitLab job {} status is '{}', expected 'success'",
                args.gitlab_job, job_status
            ),
            json!({ "status": job_status }),
        ));
    }
    if job_json.get("allow_failure").and_then(Value::as_bool) != Some(false) {
        return Err(err_json(
            "job_allow_failure_not_false",
            "GitLab job allow_failure must be strictly false",
            json!({}),
        ));
    }
    let pipeline = job_json.get("pipeline").unwrap_or(&Value::Null);
    if pipeline.get("project_id").and_then(Value::as_u64) != Some(project_id) {
        return Err(err_json(
            "job_project_mismatch",
            "GitLab job pipeline.project_id does not match repository project_id",
            json!({}),
        ));
    }
    let pipeline_id = pipeline.get("id").and_then(Value::as_u64).unwrap_or(0);

    let started_at = rio::val_to_str(job_json.get("started_at"));
    let finished_at = rio::val_to_str(job_json.get("finished_at"));
    let job_start_ts = rio::parse_iso_ts(&started_at);
    let job_done_ts = rio::parse_iso_ts(&finished_at);
    if job_start_ts <= 0.0 || job_done_ts < job_start_ts {
        return Err(err_json(
            "invalid_job_timestamps",
            "GitLab job has invalid started_at / finished_at timestamps",
            json!({ "started_at": started_at, "finished_at": finished_at }),
        ));
    }
    if repo.durable_ts > 0.0 && job_start_ts + cwg_common::TS_EPS < repo.durable_ts {
        return Err(err_json(
            "job_predates_latest_edit",
            "GitLab job started before latest candidate durable change",
            json!({ "job_start_ts": job_start_ts, "durable_ts": repo.durable_ts }),
        ));
    }
    if repo.first_ts > 0.0 && job_start_ts + 1.0 < repo.first_ts {
        return Err(err_json(
            "job_predates_session",
            "GitLab job started before current session began",
            json!({ "job_start_ts": job_start_ts, "first_ts": repo.first_ts }),
        ));
    }

    let commit_obj = job_json.get("commit").unwrap_or(&Value::Null);
    let job_commit_id = rio::val_to_str(commit_obj.get("id")).trim().to_ascii_lowercase();
    let pipeline_sha = rio::val_to_str(pipeline.get("sha")).trim().to_ascii_lowercase();
    if job_commit_id.is_empty() || job_commit_id != pipeline_sha {
        return Err(err_json(
            "pipeline_commit_mismatch",
            "GitLab job commit.id does not match pipeline.sha",
            json!({ "job_commit_id": job_commit_id, "pipeline_sha": pipeline_sha }),
        ));
    }
    if !cwg_common::is_git_oid(&job_commit_id) {
        return Err(err_json(
            "invalid_job_commit",
            "GitLab job commit.id is not a valid hex Git OID",
            json!({ "job_commit_id": job_commit_id }),
        ));
    }

    let (matched, lint_json) = resolve_verified_commit_and_lint(
        repo,
        args,
        api_fetch,
        project_id,
        &project_default_branch,
        &job_json,
        pipeline,
        commit_obj,
        &job_commit_id,
    )?;
    if lint_json.get("valid").and_then(Value::as_bool) != Some(true) {
        return Err(err_json(
            "ci_lint_invalid",
            "GitLab ci/lint reports invalid pipeline configuration for CI commit",
            json!({ "job_id": args.gitlab_job, "content_ref": matched.lint_content_ref }),
        ));
    }
    if let Some(ref drift) = matched.ci_config_check {
        validate_ci_config_unchanged(
            repo,
            api_fetch,
            project_id,
            &project_default_branch,
            &project_ci_config_path,
            &matched.diff_paths,
            &lint_json,
            drift,
            &job_commit_id,
        )?;
    }
    let lint_jobs = lint_json
        .get("jobs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            err_json(
                "ci_lint_job_not_found",
                "GitLab ci/lint response missing jobs list",
                json!({ "job_name": job_name }),
            )
        })?;
    let matching_lint_jobs: Vec<&Value> = lint_jobs
        .iter()
        .filter(|j| j.get("name").and_then(Value::as_str) == Some(job_name.as_str()))
        .collect();
    if matching_lint_jobs.len() != 1 {
        return Err(err_json(
            "ci_lint_job_not_found",
            "GitLab ci/lint response must contain exactly one definition matching job name",
            json!({ "job_name": job_name, "matches": matching_lint_jobs.len() }),
        ));
    }
    let lint_job = matching_lint_jobs[0];
    if lint_job.get("allow_failure").and_then(Value::as_bool) == Some(true) {
        return Err(err_json(
            "job_allow_failure_not_false",
            "GitLab ci/lint job allow_failure must not be true",
            json!({ "job_name": job_name }),
        ));
    }
    let mut authoritative_entries: Vec<String> = Vec::new();
    match lint_job.get("before_script") {
        None | Some(Value::Null) => {}
        Some(Value::Array(arr)) => {
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(err_json(
                        "invalid_ci_lint_job_script",
                        "GitLab ci/lint before_script entry is not a string",
                        json!({ "job_name": job_name }),
                    ));
                };
                authoritative_entries.push(s.to_string());
            }
        }
        Some(_) => {
            return Err(err_json(
                "invalid_ci_lint_job_script",
                "GitLab ci/lint before_script must be an array",
                json!({ "job_name": job_name }),
            ));
        }
    }
    let Some(script_arr) = lint_job.get("script").and_then(Value::as_array) else {
        return Err(err_json(
            "invalid_ci_lint_job_script",
            "GitLab ci/lint script must be a non-empty array",
            json!({ "job_name": job_name }),
        ));
    };
    if script_arr.is_empty() {
        return Err(err_json(
            "invalid_ci_lint_job_script",
            "GitLab ci/lint script must not be empty",
            json!({ "job_name": job_name }),
        ));
    }
    for item in script_arr {
        let Some(s) = item.as_str() else {
            return Err(err_json(
                "invalid_ci_lint_job_script",
                "GitLab ci/lint script entry is not a string",
                json!({ "job_name": job_name }),
            ));
        };
        authoritative_entries.push(s.to_string());
    }

    let trace_raw = api_fetch(
        &repo.api_git_root,
        &repo.host,
        &format!("projects/{}/jobs/{}/trace", project_id, args.gitlab_job),
    )
    .map_err(|(c, m)| err_json(&c, &m, json!({ "job_id": args.gitlab_job })))?;
    let echoed_cmds = parse_gitlab_step_script_trace(&trace_raw)
        .map_err(|(code, msg)| err_json(code, &msg, json!({ "job_id": args.gitlab_job })))?;
    let trace_analysis = analyze_authoritative_ci_job(
        &authoritative_entries,
        &echoed_cmds,
        &repo.check_root,
        job_done_ts,
    )
    .map_err(|(code, msg)| err_json(code, &msg, json!({ "job_id": args.gitlab_job })))?;

    Ok(VerifiedGitLabJob {
        project_id,
        pipeline_id,
        match_mode: matched.match_mode,
        job_commit_id,
        started_at,
        finished_at,
        job_start_ts,
        job_done_ts,
        tree_verified: matched.tree_verified,
        diff_paths: matched.diff_paths,
        trace_analysis,
    })
}

struct SuccessResponseOutcome {
    matched_checks: Vec<String>,
    recorded_count: usize,
    already_recorded_count: usize,
    recorded: Vec<Value>,
    remaining_unresolved: Vec<Value>,
}

fn build_success_response(
    args: &CliArgs,
    repo: &VerifiedRepo,
    job: &VerifiedGitLabJob,
    outcome: SuccessResponseOutcome,
) -> Value {
    let mut out = json!({
        "ok": true,
        "dry_run": args.dry_run,
        "ci_provider": "gitlab",
        "host": repo.host,
        "project_path": repo.project_path,
        "project_id": job.project_id,
        "pipeline_id": job.pipeline_id,
        "job_id": args.gitlab_job,
        "match_mode": job.match_mode,
        "tree_verified": job.tree_verified,
        "head_oid": repo.head_low,
        "ci_commit_id": job.job_commit_id,
        "job_started_at": job.started_at,
        "job_finished_at": job.finished_at,
        "step_script_commands": job.trace_analysis.commands_seen,
        "validation_commands_in_trace": job.trace_analysis.checks.len(),
        "matched_checks": outcome.matched_checks,
        "recorded_count": outcome.recorded_count,
        "already_recorded_count": outcome.already_recorded_count,
        "recorded": outcome.recorded,
        "remaining_unresolved": outcome.remaining_unresolved,
    });
    if !job.tree_verified {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("candidate_paths_verified".to_string(), json!(true));
        }
    }
    out
}

fn verify_gitlab_job_inner<F>(args: &CliArgs, mut api_fetch: F) -> Result<Value, Value>
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    let mut transcript = LazyTranscript::new(&args.session);
    let repo = resolve_verified_repo(args, &mut transcript)?;
    let job = fetch_verified_gitlab_job(&repo, args, &mut api_fetch)?;

    let (steps, _) = transcript.steps_and_path();
    let ledger_path = cwg_common::checks_ledger_path(&args.session);
    let ledger_recs = rio::read_jsonl_with_rotated(&ledger_path, Some(MAX_LEDGER_SCAN_LINES));
    let checks_ev = cwg_stop::read_checks_evidence_with_steps_and_ledger(
        repo.first_ts,
        steps,
        &repo.check_root,
        &ledger_recs,
    );

    let repo_unresolved: Vec<cwg_stop::FailingCheckInfo> = checks_ev
        .unresolved_unmasked_failing_checks(repo.durable_ts)
        .into_iter()
        .filter(|fc| check_in_repo(fc, &repo.check_root_folded))
        .collect();

    let mut idempotent_already_cnt = 0usize;
    let scoped_unresolved: Vec<cwg_stop::FailingCheckInfo> = match args.check_id {
        Some(ref want_id) => {
            if let Some(found) = repo_unresolved.iter().find(|fc| &fc.id == want_id).cloned() {
                vec![found]
            } else {
                let already = check_already_resolved_by_job(
                    want_id,
                    &ledger_recs,
                    &checks_ev.outcomes,
                    args.gitlab_job,
                    &repo.check_root,
                );
                if already == 0 {
                    return Err(err_json(
                        "check_id_not_unresolved",
                        &format!(
                            "failing check '{}' is not currently unresolved in this repo",
                            want_id
                        ),
                        json!({ "check_id": want_id }),
                    ));
                }
                idempotent_already_cnt = already;
                Vec::new()
            }
        }
        None => repo_unresolved.clone(),
    };

    if idempotent_already_cnt > 0 {
        let rem_json: Vec<Value> = repo_unresolved.iter().map(failing_check_summary).collect();
        return Ok(build_success_response(
            args,
            &repo,
            &job,
            SuccessResponseOutcome {
                matched_checks: args.check_id.iter().cloned().collect(),
                recorded_count: 0,
                already_recorded_count: idempotent_already_cnt,
                recorded: Vec::new(),
                remaining_unresolved: rem_json,
            },
        ));
    }

    let mut planned: Vec<PlannedRecord> = Vec::new();
    let mut matched_check_ids: Vec<String> = Vec::new();
    let mut extra_outcomes: Vec<cwg_stop::CheckOutcome> = Vec::new();
    let mut head_pkg_manifests: Option<HashSet<String>> = None;

    if !scoped_unresolved.is_empty() {
        let mut saw_time_eligible = false;
        let mut saw_time_rejected = false;
        let mut saw_diff_script_rejected = false;

        for fc in &scoped_unresolved {
            if job.job_done_ts <= fc.fail_done_ts + cwg_common::TS_EPS {
                saw_time_rejected = true;
                continue;
            }
            saw_time_eligible = true;
            if fc.truncated || fc.targets.is_empty() {
                continue;
            }
            let missing_reqs = fc.missing_targets(&checks_ev.outcomes, &[]);
            let mut fc_matched_any = false;

            for req in missing_reqs {
                let mut matched_any = false;
                let mut selected_ci: Option<&TraceCheckEntry> = None;
                for ci_e in &job.trace_analysis.checks {
                    if !cwg_stop::target_matches_outcome(req, &ci_e.outcome) {
                        continue;
                    }
                    matched_any = true;
                    if !ci_entry_touches_diff_paths(
                        ci_e,
                        &repo.check_root_folded,
                        &job.diff_paths,
                        &mut head_pkg_manifests,
                        &repo.api_git_root,
                        &repo.head_low,
                    ) {
                        selected_ci = Some(ci_e);
                        break;
                    }
                }
                if let Some(ci_e) = selected_ci {
                    fc_matched_any = true;
                    extra_outcomes.push(ci_e.outcome.clone());
                    planned.push(PlannedRecord {
                        check_id: Some(fc.id.clone()),
                        cmd: ci_e.canon_cmd.clone(),
                        cmd_sha: ci_e.cmd_sha.clone(),
                        cwd: ci_e.cwd.clone(),
                    });
                } else if matched_any {
                    saw_diff_script_rejected = true;
                }
            }
            if fc_matched_any {
                matched_check_ids.push(fc.id.clone());
            }
        }

        if planned.is_empty() {
            if !saw_time_eligible && saw_time_rejected {
                return Err(err_json(
                    "job_predates_local_failure",
                    "GitLab job finished before the local check failure",
                    json!({ "job_finished_at": job.finished_at, "job_done_ts": job.job_done_ts }),
                ));
            }
            let (code, msg) = if saw_diff_script_rejected {
                (
                    "mr_check_script_modified",
                    "concurrent merge commits modified the check script invoked by CI",
                )
            } else {
                (
                    "ci_check_not_matched",
                    "passing GitLab step_script commands do not match unresolved failing check(s)",
                )
            };
            return Err(err_json(
                code,
                msg,
                json!({
                    "unresolved": scoped_unresolved.iter().map(failing_check_summary).collect::<Vec<_>>(),
                    "ci_validation_commands": job.trace_analysis.checks.iter().map(|c| c.canon_cmd.as_str()).collect::<Vec<_>>(),
                }),
            ));
        }
    } else {
        for ci_e in job
            .trace_analysis
            .checks
            .iter()
            .filter(|e| {
                !ci_entry_touches_diff_paths(
                    e,
                    &repo.check_root_folded,
                    &job.diff_paths,
                    &mut head_pkg_manifests,
                    &repo.api_git_root,
                    &repo.head_low,
                )
            })
            .take(MAX_UNMATCHED_CI_RECORDS)
        {
            planned.push(PlannedRecord {
                check_id: None,
                cmd: ci_e.canon_cmd.clone(),
                cmd_sha: ci_e.cmd_sha.clone(),
                cwd: ci_e.cwd.clone(),
            });
        }
    }

    let mut existing_ci_keys: HashSet<(String, String)> = HashSet::new();
    for rec in &ledger_recs {
        if rio::json_truthy(rec.get("passed"))
            && rec.get("ci_job_id").and_then(Value::as_u64) == Some(args.gitlab_job)
        {
            let sha = rio::val_to_str(rec.get("cmd_sha")).trim().to_string();
            let rcwd = rio::fold_path(&rio::val_to_str(rec.get("cwd")));
            if !sha.is_empty() {
                existing_ci_keys.insert((sha, rcwd));
            }
        }
    }

    let mut seen_batch: HashSet<(String, String)> = HashSet::new();
    let mut recorded_count = 0usize;
    let mut already_recorded_count = 0usize;
    let mut recorded_cmds: Vec<Value> = Vec::new();

    for item in &planned {
        let dedup_key = (item.cmd_sha.clone(), rio::fold_path(&item.cwd));
        if !seen_batch.insert(dedup_key.clone()) {
            continue;
        }
        if existing_ci_keys.contains(&dedup_key) {
            already_recorded_count += 1;
            continue;
        }
        let rec = json!({
            "kind": cwg_mark::CHECK_KIND_CHECK,
            "passed": true,
            "cmd": item.cmd,
            "cmd_sha": item.cmd_sha,
            "cwd": item.cwd,
            "start_ts": job.job_done_ts,
            "ci_start_ts": job.job_start_ts,
            "ts": job.job_done_ts,
            "error": "",
            "source": "gitlab-ci",
            "ci_provider": "gitlab",
            "ci_host": repo.host,
            "ci_project_id": job.project_id,
            "ci_pipeline_id": job.pipeline_id,
            "ci_job_id": args.gitlab_job,
            "ci_head_oid": repo.head_low,
            "ci_commit_id": job.job_commit_id,
        });
        if !args.dry_run {
            rio::append_jsonl(&ledger_path, &rec, cwg_mark::CHECKS_LEDGER_MAX_BYTES)
                .map_err(|e| err_json("ledger_write_failed", &e, json!({})))?;
        }
        recorded_count += 1;
        recorded_cmds.push(json!({
            "check_id": item.check_id,
            "cmd": item.cmd,
            "cmd_sha": item.cmd_sha,
            "cwd": item.cwd,
        }));
    }

    let remaining_unresolved = if args.dry_run {
        unresolved_remaining_in_memory(
            &repo_unresolved,
            &checks_ev,
            &extra_outcomes,
        )
    } else if recorded_count == 0 {
        repo_unresolved.iter().map(failing_check_summary).collect()
    } else {
        let post_ev = cwg_stop::read_checks_evidence_with_steps_in_cwd(
            &args.session,
            repo.first_ts,
            steps,
            &repo.check_root,
        );
        post_ev
            .unresolved_unmasked_failing_checks(repo.durable_ts)
            .into_iter()
            .filter(|fc| check_in_repo(fc, &repo.check_root_folded))
            .map(|fc| failing_check_summary(&fc))
            .collect()
    };

    Ok(build_success_response(
        args,
        &repo,
        &job,
        SuccessResponseOutcome {
            matched_checks: matched_check_ids,
            recorded_count,
            already_recorded_count,
            recorded: recorded_cmds,
            remaining_unresolved,
        },
    ))
}

pub(crate) fn verify_gitlab_job_with_api<F>(args: &CliArgs, api_fetch: F) -> Value
where
    F: FnMut(&str, &str, &str) -> Result<String, (String, String)>,
{
    verify_gitlab_job_inner(args, api_fetch).unwrap_or_else(|e| e)
}

pub fn run_cli(args: &[String]) -> i32 {
    let parsed = match parse_cli_args(args) {
        Ok(Some(a)) => a,
        Ok(None) => {
            println!("{}", USAGE);
            return 0;
        }
        Err(msg) => {
            eprintln!("{}\n{}", msg, USAGE);
            return 2;
        }
    };
    let mut cached_glab: Option<Result<String, (String, String)>> = None;
    let out = verify_gitlab_job_with_api(&parsed, |api_git_root, host, endpoint| {
        let bin = match cached_glab.get_or_insert_with(find_glab_binary) {
            Ok(b) => b.as_str(),
            Err(e) => return Err(e.clone()),
        };
        run_glab_api_with_bin(bin, api_git_root, host, endpoint)
    });
    rio::print_cli_json(&out, parsed.pretty);
    if rio::json_truthy(out.get("ok")) {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn run_git_ok(dir: &Path, args: &[&str]) {
        let s = dir.to_string_lossy().into_owned();
        let (rc, out, err) = rio::run_git(&s, args, 10.0);
        assert_eq!(rc, 0, "git {:?} failed: {}\n{}", args, out, err);
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "carbon-ci-verify-{}-{}-{}-{}",
                tag,
                std::process::id(),
                (win32_sqlite::now_sec() * 1000.0) as u64,
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<OsString>,
    }
    impl EnvVarGuard {
        fn set(key: &'static str, val: &Path) -> Self {
            let prev = std::env::var_os(key);
            std::env::set_var(key, val);
            Self { key, prev }
        }
    }
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match self.prev.take() {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn init_repo_with_origin(repo: &Path, remote_url: &str) -> String {
        fs::create_dir_all(repo.join("scripts/ci")).unwrap();
        fs::write(
            repo.join("scripts/ci/test-deploy-workflows.js"),
            "console.log('ok');\n",
        )
        .unwrap();
        fs::write(
            repo.join("scripts/ci/test-pipeline-priority.js"),
            "console.log('ok');\n",
        )
        .unwrap();
        run_git_ok(repo, &["init"]);
        run_git_ok(repo, &["config", "user.email", "test@example.com"]);
        run_git_ok(repo, &["config", "user.name", "Test"]);
        run_git_ok(repo, &["remote", "add", "origin", remote_url]);
        run_git_ok(repo, &["add", "."]);
        run_git_ok(repo, &["commit", "-m", "init"]);
        rio::git_head_oid(&repo.to_string_lossy())
    }

    fn write_session_marker(sess: &str, repo_s: &str, tracked_s: &str, first_ts: f64, durable_ts: f64, fp: &str) -> Value {
        let marker = json!({
            "session": sess,
            "cwd": repo_s,
            "git_root": repo_s,
            "paths": [tracked_s],
            "first_ts": first_ts,
            "last_durable_ts": durable_ts,
            "content_marks": [{"ts": durable_ts, "fp": fp}],
            "edits": 1,
            "closed": false,
        });
        rio::write_json(&cwg_common::marker_path(sess), &marker).unwrap();
        marker
    }

    fn append_failing_check(sess: &str, cmd: &str, cwd: &str, start_ts: f64, ts: f64) -> String {
        let sha = cwg_mark::canonical_cmd_sha(cmd);
        rio::append_jsonl(
            &cwg_common::checks_ledger_path(sess),
            &json!({
                "kind": cwg_mark::CHECK_KIND_CHECK,
                "passed": false,
                "cmd": cmd,
                "cmd_sha": sha,
                "cwd": cwd,
                "start_ts": start_ts,
                "ts": ts,
                "error": "nonzero_exit_code",
            }),
            cwg_mark::CHECKS_LEDGER_MAX_BYTES,
        )
        .unwrap();
        sha
    }

    fn make_mock_api_with_ci(
        project_id: u64,
        job_json: Value,
        mr_json: Option<Value>,
        ci_lint_json: Option<Value>,
        compare_json: Option<Value>,
        trace_txt: String,
    ) -> impl FnMut(&str, &str, &str) -> Result<String, (String, String)> {
        move |_cwd: &str, _host: &str, ep: &str| {
            if ep.starts_with("projects/charon%2Fcharon") {
                Ok(json!({ "id": project_id, "path_with_namespace": "charon/charon" }).to_string())
            } else if ep.ends_with("/trace") {
                Ok(trace_txt.clone())
            } else if ep.contains("/ci/lint") {
                assert!(
                    ep.contains("content_ref=")
                        && ep.contains("include_jobs=true")
                        && !ep.contains("?ref="),
                    "ci/lint must use content_ref + include_jobs=true, got: {}",
                    ep
                );
                if let Some(ref lint) = ci_lint_json {
                    return Ok(lint.to_string());
                }
                let job_name = rio::val_to_str(job_json.get("name"));
                let mut cmds: Vec<String> = trace_txt
                    .split(['\r', '\n'])
                    .filter_map(|l| {
                        trim_runner_prefix(l)
                            .strip_prefix("\x1b[32;1m$ ")
                            .and_then(|s| s.strip_suffix("\x1b[0;m").or_else(|| s.strip_suffix("\x1b[0m")))
                            .map(str::to_string)
                    })
                    .filter(|c| !command_disables_errexit(c))
                    .collect();
                if cmds.is_empty() {
                    cmds.push("node scripts/ci/test-deploy-workflows.js".to_string());
                }
                Ok(json!({
                    "valid": true,
                    "jobs": [{
                        "name": job_name,
                        "allow_failure": false,
                        "before_script": [],
                        "script": cmds
                    }]
                })
                .to_string())
            } else if ep.contains("/repository/compare") {
                Ok(compare_json
                    .clone()
                    .unwrap_or_else(|| json!({ "compare_timeout": false, "overflow": false, "diffs": [] }))
                    .to_string())
            } else if ep.contains("/repository/commits/") && ep.ends_with("/merge_requests") {
                Ok("[]".to_string())
            } else if ep.contains("/jobs/") {
                Ok(job_json.clone().to_string())
            } else if ep.contains("/merge_requests/") {
                mr_json
                    .clone()
                    .map(|v| v.to_string())
                    .ok_or_else(|| ("missing_mr".to_string(), "no mr fixture".to_string()))
            } else {
                Err(("unknown_endpoint".to_string(), ep.to_string()))
            }
        }
    }

    fn make_mock_api(
        project_id: u64,
        job_json: Value,
        mr_json: Option<Value>,
        trace_txt: String,
    ) -> impl FnMut(&str, &str, &str) -> Result<String, (String, String)> {
        make_mock_api_with_ci(project_id, job_json, mr_json, None, None, trace_txt)
    }

    #[test]
    fn test_parse_gitlab_remote_url() {
        assert_eq!(
            parse_gitlab_remote_url("https://gitlab.lemnos.ru/charon/charon.git"),
            Some(("gitlab.lemnos.ru".into(), "charon/charon".into()))
        );
        assert_eq!(
            parse_gitlab_remote_url("https://oauth2:secret@gitlab.lemnos.ru:8443/team/sub/repo"),
            Some(("gitlab.lemnos.ru:8443".into(), "team/sub/repo".into()))
        );
        assert_eq!(
            parse_gitlab_remote_url("ssh://git@gitlab.lemnos.ru:2222/charon/charon.git"),
            Some(("gitlab.lemnos.ru".into(), "charon/charon".into()))
        );
        assert_eq!(
            parse_gitlab_remote_url("git@gitlab.lemnos.ru:charon/charon.git"),
            Some(("gitlab.lemnos.ru".into(), "charon/charon".into()))
        );
        assert_eq!(parse_gitlab_remote_url("C:\\local\\repo"), None);
        assert_eq!(parse_gitlab_remote_url("/tmp/local/repo"), None);
        assert_eq!(parse_gitlab_remote_url("https://gitlab.lemnos.ru/onlyone"), None);
        assert_eq!(parse_gitlab_remote_url("https://gitlab.lemnos.ru/a/../b"), None);
    }

    #[test]
    fn test_parse_gitlab_trace_security_guards_and_bare_generic_target() {
        let git_root = "C:/repo";
        let done_ts = 200.0;
        let run_auth_trace = |trace: &str| {
            let echoed = parse_gitlab_step_script_trace(trace)?;
            analyze_authoritative_ci_job(&echoed, &echoed, git_root, done_ts)
        };
        let assert_trace_err = |trace: &str, want: &str| {
            let err = run_auth_trace(trace).expect_err("expected trace error");
            assert_eq!(err.0, want, "trace error: {:?}", err);
        };

        // Leading \r + CSI before section_start, mid-token CSI inside section_end, unterminated ESC not confused
        let mixed_csi = concat!(
            "\r\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "section_end:1797333898:\x1b[0Kstep_script[collapsed=true]\n",
            "\r\x1b[0K\x1b[32;1mJob succeeded\x1b[0m\n"
        );
        let parsed = run_auth_trace(mixed_csi).expect("mixed CSI section markers must parse");
        assert_eq!(parsed.checks.len(), 1);

        // GitLab Runner 18.x CR-delimited section transitions on a single LF line
        let cr_section_trace = concat!(
            "section_end:1797333382:get_sources\r\x1b[0Ksection_start:1797333382:step_script\r\x1b[0K\x1b[0K\x1b[36;1mExecuting \"step_script\" stage of the job script\x1b[0;m\x1b[0;m\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "section_end:1797333898:step_script\r\x1b[0Ksection_start:1797333898:cleanup_file_variables\r\x1b[0K\x1b[0K\x1b[36;1mCleaning up\x1b[0;m\x1b[0;m\n",
            "section_end:1797333899:cleanup_file_variables\r\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        let cr_parsed = run_auth_trace(cr_section_trace).expect("CR-delimited section markers must parse");
        assert_eq!(cr_parsed.checks.len(), 1);

        // Embedded CR inside an echoed runner command line must stay fail-closed
        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "\x1b[32;1m$ echo foo\r\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
                "section_end:1797333898:step_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "malformed_runner_command",
        );

        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "\x1b[32;1m$ echo hi\x1b[0;m\n",
                "section_end:1797333898:step_script\n",
                "\x1b[0Ksection_start:1797333898:after_script\n",
                "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
                "section_end:1797333899:after_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "no_validation_commands_in_trace",
        );
        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js || true\x1b[0;m\n",
                "section_end:1797333898:step_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "no_validation_commands_in_trace",
        );
        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "\x1b[32;1m$ set +e\x1b[0;m\n",
                "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
                "section_end:1797333898:step_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "errexit_disabled_in_step_script",
        );
        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "$ node scripts/ci/test-deploy-workflows.js\n",
                "section_end:1797333898:step_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "no_validation_commands_in_trace",
        );
        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "\x1b[0Ksection_start:1797333383:step_script\n",
                "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
                "section_end:1797333898:step_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "duplicate_step_script",
        );
        assert_trace_err(
            concat!(
                "\x1b[0Ksection_start:1797333382:step_script\n",
                "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
                "section_end:1797333898:step_script\n",
                "section_end:1797333899:step_script\n",
                "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
            ),
            "duplicate_step_script",
        );

        // Bare generic label with empty args_sig must fail closed
        let bare_req = cwg_stop::CheckTarget {
            label: "node".to_string(),
            cwd: "c:/repo".to_string(),
            ..Default::default()
        };
        let bare_ci_o = cwg_stop::CheckOutcome {
            passed: true,
            targets: vec![bare_req.clone()],
            ..Default::default()
        };
        assert!(!cwg_stop::target_matches_outcome(&bare_req, &bare_ci_o));
    }

    #[test]
    fn test_anom_f7a1ed47_gitlab_ci_verification_and_security_guards() {
        let _guard = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("f7a1ed47");
        let shome = tmp.0.join("stack_home");
        let _env = EnvVarGuard::set("CARBON_STACK_HOME", &shome);

        let repo = tmp.0.join("repo");
        let head_oid = init_repo_with_origin(&repo, "https://gitlab.lemnos.ru/charon/charon.git");
        let repo_s = rio::normalize_path(&repo.to_string_lossy());

        let first_ts = rio::parse_iso_ts("2026-12-15T10:00:00Z");
        let durable_ts = rio::parse_iso_ts("2026-12-15T11:09:38Z");
        let fail_start_ts = rio::parse_iso_ts("2026-12-15T11:10:01Z");
        let fail_done_ts = rio::parse_iso_ts("2026-12-15T11:12:12Z");
        let job_started_iso = "2026-12-15T11:15:56.534Z";
        let job_finished_iso = "2026-12-15T11:24:59.663Z";
        let merge_sha = "a355c7dbc74d6234b7223f632fee4504a05a9153";
        let parent_target = "78ba7b9222a4496f73d3d220d6daf021524efa2b";

        let tracked_file = repo.join("scripts/ci/test-deploy-workflows.js");
        let tracked_s = tracked_file.to_string_lossy().into_owned();
        let fp = cwg_common::content_fingerprint(std::slice::from_ref(&tracked_s), 4_000_000);

        let sess = "sess-anom-f7a1ed47";
        let fail_cmd = "node scripts/ci/test-deploy-workflows.js";
        append_failing_check(sess, fail_cmd, &repo_s, fail_start_ts, fail_done_ts);
        let marker = write_session_marker(sess, &repo_s, &tracked_s, first_ts, durable_ts, &fp);

        let pre_ev = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess, first_ts, &[], &repo_s);
        let pre_unres = pre_ev.unresolved_unmasked_failing_checks(durable_ts);
        assert_eq!(pre_unres.len(), 1);
        let chk_id = pre_unres[0].id.clone();

        let ok_trace = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "deploy-workflows: all 140 tests passed\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0Ksection_start:1797333898:cleanup_file_variables\n",
            "section_end:1797333899:cleanup_file_variables\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        )
        .to_string();

        let ok_job = json!({
            "id": 128818,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "refs/merge-requests/1706/merge",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": merge_sha, "parent_ids": [parent_target, head_oid] },
            "pipeline": { "id": 8527, "project_id": 78, "sha": merge_sha, "source": "merge_request_event" }
        });
        let ok_mr = json!({
            "iid": 1706,
            "state": "merged",
            "target_project_id": 78,
            "sha": head_oid,
            "diff_refs": { "head_sha": head_oid }
        });

        let args_base = CliArgs {
            session: sess.into(),
            cwd: repo_s.clone(),
            gitlab_job: 128818,
            check_id: Some(chk_id.clone()),
            remote: "origin".into(),
            dry_run: false,
            pretty: false,
        };

        // 1. Positive end-to-end replay + Stop closure approval + idempotent reruns (with and without --check).
        let res = verify_gitlab_job_with_api(
            &args_base,
            make_mock_api(78, ok_job.clone(), Some(ok_mr.clone()), ok_trace.clone()),
        );
        assert_eq!(res["ok"], json!(true), "expected ok: {}", res);
        assert_eq!(res["match_mode"], json!("mr_merged_result"));
        assert_eq!(res["tree_verified"], json!(true));
        assert_eq!(res["recorded_count"], json!(1));
        assert_eq!(res["remaining_unresolved"], json!([]));

        let post_ev = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess, first_ts, &[], &repo_s);
        let rcp_std = cwg_common::parse_terminal_receipt("[gate] verified: STANDARD; ci").unwrap();
        let simp_sw = cwg_stop::SwarmEvidence {
            simplify_runs: vec![cwg_stop::SwarmSimplifyRun {
                lane: cwg_common::SIMPLIFY_LANE,
                worker: cwg_common::simplify_swarm_worker_for_lane(cwg_common::SIMPLIFY_LANE)
                    .to_string(),
                model: cwg_common::SONNET_HIGH_MODEL.to_string(),
                launch_ts: durable_ts + 9.0,
                tier_launch_ts: 0.0,
                done_ts: durable_ts + 10.0,
                has_fixed_prompt: true,
            }],
            ..Default::default()
        };
        let (closed_ok, closed_why) =
            cwg_stop::validate_candidate_closure(cwg_stop::CandidateClosureInput {
                receipt: Some(&rcp_std),
                marker_in: &marker,
                checks_ev: &post_ev,
                sub_ev: &cwg_stop::SubagentEvidence::default(),
                swarm_ev: &simp_sw,
                codex_reviews: &[],
                ctx: None,
                steps: None,
                transcript_path: None,
            });
        assert!(closed_ok, "Stop must accept verified CI pass: {}", closed_why);

        let res_idem = verify_gitlab_job_with_api(
            &args_base,
            make_mock_api(78, ok_job.clone(), Some(ok_mr.clone()), ok_trace.clone()),
        );
        assert_eq!(res_idem["ok"], json!(true));
        assert_eq!(res_idem["recorded_count"], json!(0));
        assert_eq!(res_idem["already_recorded_count"], json!(1));

        let res_idem_no_chk = verify_gitlab_job_with_api(
            &CliArgs { check_id: None, ..args_base.clone() },
            make_mock_api(78, ok_job.clone(), Some(ok_mr.clone()), ok_trace.clone()),
        );
        assert_eq!(res_idem_no_chk["ok"], json!(true));
        assert_eq!(res_idem_no_chk["recorded_count"], json!(0));
        assert_eq!(res_idem_no_chk["already_recorded_count"], json!(1));
        assert_eq!(res_idem_no_chk["remaining_unresolved"], json!([]));

        // 2. Windows backslash normalization test
        let sess_win = "sess-anom-f7a1ed47-win";
        write_session_marker(sess_win, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(
            sess_win,
            r"node scripts\ci\test-deploy-workflows.js",
            &repo_s,
            fail_start_ts,
            fail_done_ts,
        );
        let res_win = verify_gitlab_job_with_api(
            &CliArgs { session: sess_win.into(), check_id: None, ..args_base.clone() },
            make_mock_api(78, ok_job.clone(), Some(ok_mr.clone()), ok_trace.clone()),
        );
        assert_eq!(res_win["ok"], json!(true), "Windows backslash path must clear: {}", res_win);
        assert_eq!(res_win["remaining_unresolved"], json!([]));
        let win_post =
            cwg_stop::read_checks_evidence_with_steps_in_cwd(sess_win, first_ts, &[], &repo_s);
        assert!(!win_post.has_unresolved_unmasked_check_failure(durable_ts));

        // 3. Subdir cd packages/a vs packages/b in trace
        let pkg_a = repo.join("packages/a");
        let pkg_b = repo.join("packages/b");
        fs::create_dir_all(&pkg_a).unwrap();
        fs::create_dir_all(&pkg_b).unwrap();
        fs::write(pkg_a.join("package.json"), r#"{"name":"a","scripts":{"test":"echo a"}}"#)
            .unwrap();
        fs::write(pkg_b.join("package.json"), r#"{"name":"b","scripts":{"test":"echo b"}}"#)
            .unwrap();
        run_git_ok(&repo, &["add", "packages"]);
        run_git_ok(&repo, &["commit", "-m", "pkgs"]);
        let head_pkgs = rio::git_head_oid(&repo.to_string_lossy());
        let sess_sub = "sess-anom-f7a1ed47-sub";
        write_session_marker(sess_sub, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(
            sess_sub,
            "Set-Location packages/a; npm test",
            &repo_s,
            fail_start_ts,
            fail_done_ts,
        );
        append_failing_check(
            sess_sub,
            "Set-Location packages/b; npm test",
            &repo_s,
            fail_start_ts + 1.0,
            fail_done_ts + 1.0,
        );
        let cd_trace = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ cd packages/a\x1b[0;m\n",
            "\x1b[32;1m$ npm test\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        )
        .to_string();
        let exact_job = json!({
            "id": 999, "name": "static-ci", "status": "success", "allow_failure": false, "ref": "wa-tg-tun",
            "started_at": job_started_iso, "finished_at": job_finished_iso,
            "commit": { "id": head_pkgs }, "pipeline": { "id": 1, "project_id": 78, "sha": head_pkgs, "source": "push" }
        });
        let res_sub = verify_gitlab_job_with_api(
            &CliArgs { session: sess_sub.into(), gitlab_job: 999, check_id: None, ..args_base.clone() },
            make_mock_api(78, exact_job, None, cd_trace),
        );
        assert_eq!(res_sub["ok"], json!(true), "sub res: {}", res_sub);
        assert_eq!(res_sub["matched_checks"].as_array().map(Vec::len), Some(1));
        assert_eq!(res_sub["remaining_unresolved"].as_array().map(Vec::len), Some(1));

        // 4. Negative security rejections on API/git metadata + wired trace failure + dirty worktree
        let sess_neg = "sess-anom-f7a1ed47-neg";
        write_session_marker(sess_neg, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(sess_neg, fail_cmd, &repo_s, fail_start_ts, fail_done_ts);
        let neg_args = CliArgs { session: sess_neg.into(), check_id: None, ..args_base.clone() };
        let base_head_job = json!({
            "id": 128818, "name": "static-ci", "status": "success", "allow_failure": false, "ref": "wa-tg-tun",
            "started_at": job_started_iso, "finished_at": job_finished_iso,
            "commit": { "id": head_pkgs }, "pipeline": { "id": 8527, "project_id": 78, "sha": head_pkgs, "source": "push" }
        });

        let assert_err = |res: Value, want_err: &str| {
            assert_eq!(res["ok"], json!(false), "expected fail '{}' got: {}", want_err, res);
            assert_eq!(res["error"], json!(want_err), "res: {}", res);
        };

        let mut allow_fail = base_head_job.clone();
        allow_fail["allow_failure"] = json!(true);
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, allow_fail, None, ok_trace.clone())), "job_allow_failure_not_false");

        let mut failed_st = base_head_job.clone();
        failed_st["status"] = json!("failed");
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, failed_st, None, ok_trace.clone())), "job_not_succeeded");

        let mut wrong_proj = base_head_job.clone();
        wrong_proj["pipeline"]["project_id"] = json!(9999);
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, wrong_proj, None, ok_trace.clone())), "job_project_mismatch");

        let mut wrong_sha = base_head_job.clone();
        wrong_sha["commit"]["id"] = json!("deadbeef".repeat(5));
        wrong_sha["pipeline"]["sha"] = json!("deadbeef".repeat(5));
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, wrong_sha, None, ok_trace.clone())), "commit_mismatch");

        let mut old_start = base_head_job.clone();
        old_start["started_at"] = json!("2026-12-15T10:30:00Z");
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, old_start, None, ok_trace.clone())), "job_predates_latest_edit");

        let mut early_done = base_head_job.clone();
        early_done["started_at"] = json!("2026-12-15T11:10:00Z");
        early_done["finished_at"] = json!("2026-12-15T11:11:00Z");
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, early_done, None, ok_trace.clone())), "job_predates_local_failure");

        // Finding 3: parallel CI started after durable_ts (< fail_done_ts) and finished after fail_done_ts succeeds + closes Stop.
        let sess_par = "sess-anom-f7a1ed47-parallel";
        let par_marker = write_session_marker(sess_par, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(sess_par, fail_cmd, &repo_s, fail_start_ts, fail_done_ts);
        let mut parallel_job = base_head_job.clone();
        parallel_job["started_at"] = json!("2026-12-15T11:11:00Z");
        parallel_job["finished_at"] = json!("2026-12-15T11:24:00Z");
        let res_par = verify_gitlab_job_with_api(
            &CliArgs { session: sess_par.into(), check_id: None, ..args_base.clone() },
            make_mock_api(78, parallel_job, None, ok_trace.clone()),
        );
        assert_eq!(res_par["ok"], json!(true), "parallel CI finishing after failure must pass: {}", res_par);
        assert_eq!(res_par["remaining_unresolved"], json!([]));
        let par_post = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess_par, first_ts, &[], &repo_s);
        let (par_ok, par_why) = cwg_stop::validate_candidate_closure(cwg_stop::CandidateClosureInput {
            receipt: Some(&rcp_std),
            marker_in: &par_marker,
            checks_ev: &par_post,
            sub_ev: &cwg_stop::SubagentEvidence::default(),
            swarm_ev: &simp_sw,
            codex_reviews: &[],
            ctx: None,
            steps: None,
            transcript_path: None,
        });
        assert!(par_ok, "Stop must accept parallel CI closure: {}", par_why);

        // Finding 1a: child process printing ANSI "$ node ..." is rejected when authoritative ci/lint does not define it.
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(
                    78,
                    base_head_job.clone(),
                    None,
                    Some(json!({ "valid": true, "jobs": [{ "name": "static-ci", "allow_failure": false, "before_script": [], "script": ["echo hi"] }] })),
                    None,
                    ok_trace.clone(),
                ),
            ),
            "no_validation_commands_in_trace",
        );

        // Finding 1b: any early-exit-capable guard (including before_script[0]) fails closed for both skipped and echoed traces.
        let cond_guard = r#"if [ "${CI_PIPELINE_SOURCE:-}" = "push" ]; then echo "$SPOOF"; exit 0; fi"#;
        let cond_lint = json!({
            "valid": true,
            "jobs": [{
                "name": "static-ci",
                "allow_failure": false,
                "before_script": [cond_guard],
                "script": ["node scripts/ci/test-deploy-workflows.js"]
            }]
        });
        let cond_skipped_trace = format!(
            "\x1b[0Ksection_start:1797333382:step_script\n\x1b[32;1m$ {}\x1b[0;m\nsection_end:1797333898:step_script\n\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n",
            cond_guard
        );
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(78, base_head_job.clone(), None, Some(cond_lint.clone()), None, cond_skipped_trace),
            ),
            "no_validation_commands_in_trace",
        );
        let cond_ran_trace = format!(
            "\x1b[0Ksection_start:1797333382:step_script\n\x1b[32;1m$ {}\x1b[0;m\n\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\nsection_end:1797333898:step_script\n\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n",
            cond_guard
        );
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(78, base_head_job.clone(), None, Some(cond_lint), None, cond_ran_trace),
            ),
            "no_validation_commands_in_trace",
        );

        // Finding 1c: mid-script exit 0 (idx > 0), nested conditional exit 0, and non-builtin idx==0 guard halt crediting.
        let ext_guard = "if node evil.js; then exit 0; fi";
        let ext_guard_lint = json!({
            "valid": true,
            "jobs": [{
                "name": "static-ci",
                "allow_failure": false,
                "before_script": [ext_guard],
                "script": ["node scripts/ci/test-deploy-workflows.js"]
            }]
        });
        let ext_guard_trace = format!(
            "\x1b[0Ksection_start:1797333382:step_script\n\x1b[32;1m$ {}\x1b[0;m\n\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\nsection_end:1797333898:step_script\n\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n",
            ext_guard
        );
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(78, base_head_job.clone(), None, Some(ext_guard_lint), None, ext_guard_trace),
            ),
            "no_validation_commands_in_trace",
        );

        let nested_mid_exit_lint = json!({
            "valid": true,
            "jobs": [{
                "name": "static-ci",
                "allow_failure": false,
                "before_script": [],
                "script": ["echo ok", "if true; then exit 0; fi", "node scripts/ci/test-deploy-workflows.js"]
            }]
        });
        let nested_mid_exit_trace = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ echo ok\x1b[0;m\n",
            "\x1b[32;1m$ if true; then exit 0; fi\x1b[0;m\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        )
        .to_string();
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(78, base_head_job.clone(), None, Some(nested_mid_exit_lint), None, nested_mid_exit_trace),
            ),
            "no_validation_commands_in_trace",
        );
        let mid_exit_lint = json!({
            "valid": true,
            "jobs": [{
                "name": "static-ci",
                "allow_failure": false,
                "before_script": [],
                "script": ["echo ok", "exit 0", "node scripts/ci/test-deploy-workflows.js"]
            }]
        });
        let mid_exit_trace = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ echo ok\x1b[0;m\n",
            "\x1b[32;1m$ exit 0\x1b[0;m\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        )
        .to_string();
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(78, base_head_job.clone(), None, Some(mid_exit_lint), None, mid_exit_trace),
            ),
            "no_validation_commands_in_trace",
        );

        // Finding 2: mr_merged_result enforces compare?straight=true empty diffs and complete compare; merged HEAD == merge_commit_sha passes.
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(
                    78,
                    json!({
                        "id": 128818, "name": "static-ci", "status": "success", "allow_failure": false,
                        "ref": "refs/merge-requests/1706/merge", "started_at": job_started_iso, "finished_at": job_finished_iso,
                        "commit": { "id": merge_sha, "parent_ids": [parent_target, head_pkgs] },
                        "pipeline": { "id": 8527, "project_id": 78, "sha": merge_sha, "source": "merge_request_event" }
                    }),
                    Some(json!({
                        "iid": 1706, "state": "merged", "target_project_id": 78,
                        "sha": head_pkgs, "diff_refs": { "head_sha": head_pkgs }
                    })),
                    None,
                    Some(json!({ "compare_timeout": false, "overflow": false, "diffs": [{ "new_path": "a.txt" }] })),
                    ok_trace.clone(),
                ),
            ),
            "mr_tree_mismatch",
        );
        assert_err(
            verify_gitlab_job_with_api(
                &neg_args,
                make_mock_api_with_ci(
                    78,
                    json!({
                        "id": 128818, "name": "static-ci", "status": "success", "allow_failure": false,
                        "ref": "refs/merge-requests/1706/merge", "started_at": job_started_iso, "finished_at": job_finished_iso,
                        "commit": { "id": merge_sha, "parent_ids": [parent_target, head_pkgs] },
                        "pipeline": { "id": 8527, "project_id": 78, "sha": merge_sha, "source": "merge_request_event" }
                    }),
                    Some(json!({
                        "iid": 1706, "state": "merged", "target_project_id": 78,
                        "sha": head_pkgs, "diff_refs": { "head_sha": head_pkgs }
                    })),
                    None,
                    Some(json!({ "compare_timeout": true, "overflow": false, "diffs": [] })),
                    ok_trace.clone(),
                ),
            ),
            "mr_tree_compare_incomplete",
        );
        let sess_merged_head = "sess-anom-f7a1ed47-merged-head";
        write_session_marker(sess_merged_head, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(sess_merged_head, fail_cmd, &repo_s, fail_start_ts, fail_done_ts);
        let res_merged_head = verify_gitlab_job_with_api(
            &CliArgs { session: sess_merged_head.into(), check_id: None, ..args_base.clone() },
            make_mock_api_with_ci(
                78,
                json!({
                    "id": 128818, "name": "static-ci", "status": "success", "allow_failure": false,
                    "ref": "refs/merge-requests/1706/merge", "started_at": job_started_iso, "finished_at": job_finished_iso,
                    "commit": { "id": merge_sha, "parent_ids": [parent_target, "0000000000000000000000000000000000000000"] },
                    "pipeline": { "id": 8527, "project_id": 78, "sha": merge_sha, "source": "merge_request_event" }
                }),
                Some(json!({
                    "iid": 1706, "state": "merged", "target_project_id": 78,
                    "sha": "0000000000000000000000000000000000000000",
                    "merge_commit_sha": head_pkgs,
                    "diff_refs": { "head_sha": "0000000000000000000000000000000000000000" }
                })),
                None,
                Some(json!({ "compare_timeout": false, "overflow": false, "diffs": [] })),
                ok_trace.clone(),
            ),
        );
        assert_eq!(res_merged_head["ok"], json!(true), "merged HEAD == merge_commit_sha with diffs=[] must pass: {}", res_merged_head);

        // Finding 4: non-path regex/filter arg must not slash-match.
        let sess_go = "sess-anom-f7a1ed47-go-regex";
        write_session_marker(sess_go, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(sess_go, r"go test -run Test\v1", &repo_s, fail_start_ts, fail_done_ts);
        let go_trace = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ go test -run Test/v1\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        )
        .to_string();
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_go.into(), check_id: None, ..args_base.clone() },
                make_mock_api(78, base_head_job.clone(), None, go_trace),
            ),
            "ci_check_not_matched",
        );

        // Finding 5: compound Windows failing check resolves across two separate POSIX CI commands + Stop approves.
        fs::write(repo.join("scripts/ci/test-mr-routing.js"), "process.exit(0);\n").unwrap();
        run_git_ok(&repo, &["add", "scripts/ci/test-mr-routing.js"]);
        run_git_ok(&repo, &["commit", "-m", "add mr routing test"]);
        let head_cmp = rio::git_head_oid(&repo.to_string_lossy());
        let sess_cmp = "sess-anom-f7a1ed47-compound";
        let cmp_marker = write_session_marker(sess_cmp, &repo_s, &tracked_s, first_ts, durable_ts, &fp);
        append_failing_check(
            sess_cmp,
            r"node scripts\ci\test-deploy-workflows.js && node scripts\ci\test-mr-routing.js",
            &repo_s,
            fail_start_ts,
            fail_done_ts,
        );
        let cmp_trace = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "\x1b[32;1m$ node scripts/ci/test-mr-routing.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        )
        .to_string();
        let mut cmp_job = base_head_job.clone();
        cmp_job["commit"]["id"] = json!(head_cmp);
        cmp_job["pipeline"]["sha"] = json!(head_cmp);
        let res_cmp = verify_gitlab_job_with_api(
            &CliArgs { session: sess_cmp.into(), check_id: None, ..args_base.clone() },
            make_mock_api(78, cmp_job, None, cmp_trace),
        );
        assert_eq!(res_cmp["ok"], json!(true), "compound Windows check must resolve: {}", res_cmp);
        assert_eq!(res_cmp["remaining_unresolved"], json!([]));
        let cmp_post = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess_cmp, first_ts, &[], &repo_s);
        let (cmp_ok, cmp_why) = cwg_stop::validate_candidate_closure(cwg_stop::CandidateClosureInput {
            receipt: Some(&rcp_std),
            marker_in: &cmp_marker,
            checks_ev: &cmp_post,
            sub_ev: &cwg_stop::SubagentEvidence::default(),
            swarm_ev: &simp_sw,
            codex_reviews: &[],
            ctx: None,
            steps: None,
            transcript_path: None,
        });
        assert!(cmp_ok, "Stop must accept resolved compound Windows CI check: {}", cmp_why);

        // Recompute base_head_job with head_cmp now that repo advanced to head_cmp.
        let mut base_cmp_job = base_head_job;
        base_cmp_job["commit"]["id"] = json!(head_cmp);
        base_cmp_job["pipeline"]["sha"] = json!(head_cmp);

        let set_plus_e = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ set +e\x1b[0;m\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        ).to_string();
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, base_cmp_job.clone(), None, set_plus_e)), "errexit_disabled_in_step_script");

        let unrelated_pass = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node scripts/ci/test-pipeline-priority.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        ).to_string();
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, base_cmp_job.clone(), None, unrelated_pass)), "ci_check_not_matched");

        fs::write(&tracked_file, "console.log('dirty');\n").unwrap();
        assert_err(verify_gitlab_job_with_api(&neg_args, make_mock_api(78, base_cmp_job, None, ok_trace)), "dirty_worktree");
    }

    #[test]
    fn test_anom_65a9bb0a_removed_worktree_post_merge_and_cross_cwd_ci_verify() {
        let _guard = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("65a9bb0a");
        let shome = tmp.0.join("stack_home");
        let _env = EnvVarGuard::set("CARBON_STACK_HOME", &shome);

        let main_repo = tmp.0.join("main_repo");
        fs::create_dir_all(main_repo.join("backend/src")).unwrap();
        fs::create_dir_all(main_repo.join("packages/a")).unwrap();
        fs::create_dir_all(main_repo.join("packages/b")).unwrap();
        fs::create_dir_all(main_repo.join("packages/web")).unwrap();
        fs::create_dir_all(main_repo.join("web")).unwrap();
        fs::create_dir_all(main_repo.join("apps/packages/web")).unwrap();
        fs::create_dir_all(main_repo.join("frontend/src")).unwrap();
        fs::write(main_repo.join("backend/src/worker.ts"), "export const v = 1;\n").unwrap();
        fs::write(main_repo.join("frontend/src/index.ts"), "export const ui = 1;\n").unwrap();
        fs::write(
            main_repo.join("package.json"),
            r#"{"name":"root","scripts":{"lint":"echo root"}}"#,
        )
        .unwrap();
        fs::write(
            main_repo.join("frontend/package.json"),
            r#"{"name":"frontend","scripts":{"lint":"echo frontend"}}"#,
        )
        .unwrap();
        fs::write(
            main_repo.join("packages/a/package.json"),
            r#"{"name":"a","scripts":{"lint":"echo a"}}"#,
        )
        .unwrap();
        fs::write(
            main_repo.join("packages/b/package.json"),
            r#"{"name":"b","scripts":{"lint":"echo b"}}"#,
        )
        .unwrap();
        fs::write(
            main_repo.join("packages/web/package.json"),
            r#"{"name":"web","scripts":{"lint":"echo pkg-web"}}"#,
        )
        .unwrap();
        fs::write(
            main_repo.join("web/package.json"),
            r#"{"name":"web-dir","scripts":{"lint":"echo web-dir"}}"#,
        )
        .unwrap();
        fs::write(
            main_repo.join("apps/packages/web/package.json"),
            r#"{"name":"apps-web","scripts":{"lint":"echo apps-web"}}"#,
        )
        .unwrap();
        let base_oid = init_repo_with_origin(
            &main_repo,
            "https://gitlab.lemnos.ru/charon/charon.git",
        );
        let main_s = rio::normalize_path(&main_repo.to_string_lossy());
        let main_common = cwg_common::resolve_git_common_dir(&main_s).unwrap();

        let wt = main_repo.join("codex-worktrees/daily-gitlab-458");
        let wt_s_raw = wt.to_string_lossy().into_owned();
        let wt_norm = rio::normalize_path(&wt_s_raw);
        let wt_fold = rio::fold_path(&wt_norm);
        run_git_ok(
            &main_repo,
            &["worktree", "add", "-b", "in/write-first-ai-deadline-458", &wt_s_raw],
        );
        let wt_worker = wt.join("backend/src/worker.ts");
        fs::write(&wt_worker, "export const v = 2;\n").unwrap();
        run_git_ok(&wt, &["add", "backend/src/worker.ts"]);
        run_git_ok(&wt, &["commit", "-m", "feat: write-first deadline"]);
        let head_wt = rio::git_head_oid(&wt_norm);
        let wt_worker_norm = rio::normalize_path(&wt_worker.to_string_lossy());

        // Dirty main repo intentionally: post-removal verify-ci must ignore unrelated sibling WIP.
        fs::write(main_repo.join("backend/src/worker.ts"), "export const v = 99;\n").unwrap();
        fs::write(main_repo.join("untracked_wip.txt"), "wip\n").unwrap();

        let first_ts = rio::parse_iso_ts("2026-12-16T05:00:00Z");
        let durable_ts = rio::parse_iso_ts("2026-12-16T06:10:00Z");
        let fail_start_ts = rio::parse_iso_ts("2026-12-16T06:20:00Z");
        let fail_done_ts = rio::parse_iso_ts("2026-12-16T06:22:00Z");
        let job_started_iso = "2026-12-16T07:58:35.683Z";
        let job_finished_iso = "2026-12-16T08:07:38.511Z";
        let mr_merge_sha = "1970fcdfdbf810df85b86d9eb228b4fbda45016d";
        let landed_merge_sha = "9389436c63220a5d23ed1ed1cbf7d1120e11ecf9";

        let pre_fp = cwg_common::content_fingerprint(
            std::slice::from_ref(&wt_worker_norm),
            cwg_common::MAX_FINGERPRINT_FILE_BYTES,
        );
        let dpaths = vec![wt_worker_norm.clone()];
        let groups = cwg_common::group_paths_by_git_root(
            &dpaths,
            &wt_norm,
            std::slice::from_ref(&wt_norm),
        );
        let (computed_fp, root_fps) = cwg_common::compute_fingerprint_and_per_root(&dpaths, &groups);
        assert_eq!(computed_fp, pre_fp);
        let pre_marker = json!({
            "session": "sess-anom-65a9bb0a-reconcile",
            "cwd": wt_norm,
            "git_root": wt_norm,
            "known_git_roots": [wt_norm],
            "paths": [wt_worker_norm],
            "first_ts": first_ts,
            "last_durable_ts": durable_ts,
            "current_diff_hash": pre_fp,
            "content_marks": [{"ts": durable_ts, "fp": pre_fp}],
            "edits": 1,
            "closed": false,
            "pending_clean_wt_removals": [{
                "call_id": "call-wt-rm-1",
                "worktree": wt_norm,
                "wt_head": head_wt,
                "common_git_dir": main_common,
                "pre_fp": pre_fp,
                "anchor_ts": durable_ts,
                "root_fps": root_fps,
                "state": cwg_common::PENDING_WT_STATE_CONFIRMED,
                "ts": durable_ts + 10.0,
            }],
        });

        // Remove linked worktree cleanly from disk and reconcile via real cwg_common logic.
        run_git_ok(&main_repo, &["worktree", "remove", &wt_s_raw]);
        assert!(!wt.exists());
        let reconciled_marker = cwg_common::reconcile_clean_worktree_removals_with_ctx(
            &pre_marker,
            durable_ts + 20.0,
            None,
            None,
        )
        .expect("reconcile must populate removed_clean_worktrees");
        assert!(
            reconciled_marker["removed_clean_worktrees"][&wt_fold]["head"]
                == json!(head_wt.to_ascii_lowercase())
        );

        const OK_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "\x1b[32;1m$ npm run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const PYTEST_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ pytest tests/integration\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NODE_TEST_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node --test tests/api.test.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NODE_CHECK_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ node --check scripts/check.js\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NPM_PREFIX_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ npm --prefix frontend run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const CD_FRONTEND_NPM_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ cd frontend/src\x1b[0;m\n",
            "\x1b[32;1m$ npm run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const PYTEST_DD_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ pytest -c pytest.ini -- tests/test_api.py\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const PYTEST_CFG_ONLY_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ pytest -c pytest.ini\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NPM_WS_A_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ npm --workspace ./packages/a run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NPM_WS_ORG_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ npm --workspace @org/web run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NPM_WS_PARENT_DIR_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ npm --workspace ./apps/packages run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NPM_WS_BARE_WEB_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ npm --workspace web run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );
        const NPM_WS_DOT_TRACE_65: &str = concat!(
            "\x1b[0Ksection_start:1797333382:step_script\n",
            "\x1b[32;1m$ npm --workspace . run lint\x1b[0;m\n",
            "section_end:1797333898:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );

        let make_65_api_custom = |trace: &'static str,
                                  scripts: &'static [&'static str],
                                  job_json: Value,
                                  mr_by_iid: Option<Value>,
                                  commit_mrs: Value,
                                  diffs_for_compare: Vec<(String, String, Value)>,
                                  expected_lint_ref: Option<String>| {
            move |_cwd: &str, _host: &str, ep: &str| {
                if ep.starts_with("projects/charon%2Fcharon") {
                    Ok(json!({
                        "id": 78,
                        "path_with_namespace": "charon/charon",
                        "default_branch": "wa-tg-tun"
                    })
                    .to_string())
                } else if ep.ends_with("/trace") {
                    Ok(trace.to_string())
                } else if ep.contains("/ci/lint") {
                    if let Some(ref want_ref) = expected_lint_ref {
                        assert!(
                            ep.contains(&format!("content_ref={}", want_ref)),
                            "expected lint content_ref={}, got: {}",
                            want_ref,
                            ep
                        );
                    }
                    let job_name = rio::val_to_str(job_json.get("name"));
                    Ok(json!({
                        "valid": true,
                        "jobs": [{
                            "name": job_name,
                            "allow_failure": false,
                            "before_script": [],
                            "script": scripts
                        }]
                    })
                    .to_string())
                } else if let Some(q) = ep.strip_prefix("projects/78/repository/compare?") {
                    for (from_k, to_k, resp) in &diffs_for_compare {
                        if q.contains(&format!("from={}", from_k)) && q.contains(&format!("to={}", to_k)) {
                            return Ok(resp.to_string());
                        }
                    }
                    Ok(json!({ "compare_timeout": false, "overflow": false, "diffs": [] }).to_string())
                } else if ep.contains("/repository/commits/") && ep.ends_with("/merge_requests") {
                    Ok(commit_mrs.to_string())
                } else if ep.contains("/jobs/") {
                    Ok(job_json.to_string())
                } else if ep.contains("/merge_requests/") {
                    mr_by_iid
                        .clone()
                        .map(|v| v.to_string())
                        .ok_or_else(|| ("missing_mr".to_string(), "no mr fixture".to_string()))
                } else {
                    Err(("unknown_endpoint".to_string(), ep.to_string()))
                }
            }
        };

        let make_65_api = |job_json: Value,
                           mr_by_iid: Option<Value>,
                           commit_mrs: Value,
                           diffs_for_compare: Vec<(String, String, Value)>,
                           expected_lint_ref: Option<String>| {
            make_65_api_custom(
                OK_TRACE_65,
                &["node scripts/ci/test-deploy-workflows.js", "npm run lint"],
                job_json,
                mr_by_iid,
                commit_mrs,
                diffs_for_compare,
                expected_lint_ref,
            )
        };

        let merged_mr_obj = |target_branch: &str| {
            json!({
                "iid": 1713,
                "state": "merged",
                "target_project_id": 78,
                "target_branch": target_branch,
                "sha": head_wt,
                "merge_commit_sha": landed_merge_sha,
                "diff_refs": { "head_sha": head_wt }
            })
        };
        let push_job_130260 = json!({
            "id": 130260,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "wa-tg-tun",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": landed_merge_sha, "parent_ids": [base_oid, head_wt] },
            "pipeline": {
                "id": 8698,
                "project_id": 78,
                "sha": landed_merge_sha,
                "ref": "wa-tg-tun",
                "source": "push"
            }
        });
        let mr_job_130179 = json!({
            "id": 130179,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "refs/merge-requests/1713/merge",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": mr_merge_sha, "parent_ids": [base_oid, head_wt] },
            "pipeline": {
                "id": 8682,
                "project_id": 78,
                "sha": mr_merge_sha,
                "ref": "refs/merge-requests/1713/merge",
                "source": "merge_request_event"
            }
        });
        let unrelated_diffs = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [
                { "old_path": ".agents/skills/planner/SKILL.md", "new_path": ".agents/skills/planner/SKILL.md" },
                { "old_path": "scripts/planner/planner-cli.mjs", "new_path": "scripts/planner/planner-cli.mjs" }
            ]
        });

        let assert_err = |res: Value, want_err: &str| {
            assert_eq!(res["ok"], json!(false), "expected fail '{}' got: {}", want_err, res);
            assert_eq!(res["error"], json!(want_err), "res: {}", res);
        };

        let sim_sw = cwg_stop::SwarmEvidence {
            simplify_runs: vec![cwg_stop::SwarmSimplifyRun {
                lane: cwg_common::SIMPLIFY_LANE,
                worker: cwg_common::simplify_swarm_worker_for_lane(cwg_common::SIMPLIFY_LANE)
                    .to_string(),
                model: cwg_common::SONNET_HIGH_MODEL.to_string(),
                launch_ts: durable_ts + 9.0,
                tier_launch_ts: 0.0,
                done_ts: durable_ts + 10.0,
                has_fixed_prompt: true,
            }],
            ..Default::default()
        };
        let rcp_std = cwg_common::parse_terminal_receipt("[gate] verified: STANDARD; ci").unwrap();
        let write_reconciled = |sess: &str| -> Value {
            let mut m = reconciled_marker.clone();
            m["session"] = json!(sess);
            rio::write_json(&cwg_common::marker_path(sess), &m).unwrap();
            m
        };

        // 1. Exact anom-65a9bb0a replay: parent-CWD `node <deleted_wt>/scripts/ci/test-deploy-workflows.js`
        // cleared by post-merge push job 130260 (`--cwd <dirty main_repo>`), idempotent reruns, and Stop closure.
        let sess1 = "sess-anom-65a9bb0a-push";
        let m1 = write_reconciled(sess1);
        let cross_cmd = format!("node {}/scripts/ci/test-deploy-workflows.js", wt_norm);
        append_failing_check(sess1, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let pre1 = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess1, first_ts, &[], &wt_norm);
        let unres1 = pre1.unresolved_unmasked_failing_checks(durable_ts);
        assert_eq!(unres1.len(), 1);
        let chk1 = unres1[0].id.clone();

        let args1 = CliArgs {
            session: sess1.into(),
            cwd: main_s.clone(),
            gitlab_job: 130260,
            check_id: Some(chk1),
            remote: "origin".into(),
            dry_run: false,
            pretty: false,
        };
        let res1 = verify_gitlab_job_with_api(
            &args1,
            make_65_api(
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                Some(landed_merge_sha.into()),
            ),
        );
        assert_eq!(res1["ok"], json!(true), "res1: {}", res1);
        assert_eq!(res1["match_mode"], json!("mr_post_merge_commit"));
        assert_eq!(res1["tree_verified"], json!(false));
        assert_eq!(res1["candidate_paths_verified"], json!(true));
        assert_eq!(res1["recorded_count"], json!(1));
        assert_eq!(res1["remaining_unresolved"], json!([]));

        let post1 = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess1, first_ts, &[], &wt_norm);
        let (ok1, why1) = cwg_stop::validate_candidate_closure(cwg_stop::CandidateClosureInput {
            receipt: Some(&rcp_std),
            marker_in: &m1,
            checks_ev: &post1,
            sub_ev: &cwg_stop::SubagentEvidence::default(),
            swarm_ev: &sim_sw,
            codex_reviews: &[],
            ctx: None,
            steps: None,
            transcript_path: None,
        });
        assert!(ok1, "Stop closure must succeed after post-merge CI verify: {}", why1);

        let res1_idem_chk = verify_gitlab_job_with_api(
            &args1,
            make_65_api(
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res1_idem_chk["ok"], json!(true));
        assert_eq!(res1_idem_chk["recorded_count"], json!(0));
        assert_eq!(res1_idem_chk["already_recorded_count"], json!(1));
        assert_eq!(res1_idem_chk["remaining_unresolved"], json!([]));

        let res1_no_chk_unmatched = verify_gitlab_job_with_api(
            &CliArgs { check_id: None, ..args1.clone() },
            make_65_api(
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res1_no_chk_unmatched["ok"], json!(true));
        assert_eq!(res1_no_chk_unmatched["recorded_count"], json!(1));
        assert_eq!(res1_no_chk_unmatched["already_recorded_count"], json!(1));

        let res1_no_chk_idem = verify_gitlab_job_with_api(
            &CliArgs { check_id: None, ..args1.clone() },
            make_65_api(
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res1_no_chk_idem["ok"], json!(true));
        assert_eq!(res1_no_chk_idem["recorded_count"], json!(0));
        assert_eq!(res1_no_chk_idem["already_recorded_count"], json!(2));
        assert_eq!(res1_no_chk_idem["remaining_unresolved"], json!([]));

        // 2. `--cwd <deleted_wt>` with MR merged-result job 130179 (`tree_equal` to `merge_commit_sha`).
        let sess2 = "sess-anom-65a9bb0a-mr";
        write_reconciled(sess2);
        append_failing_check(sess2, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let res2 = verify_gitlab_job_with_api(
            &CliArgs {
                session: sess2.into(),
                cwd: wt_norm.clone(),
                gitlab_job: 130179,
                check_id: None,
                remote: "origin".into(),
                dry_run: false,
                pretty: false,
            },
            make_65_api(
                mr_job_130179.clone(),
                Some(merged_mr_obj("wa-tg-tun")),
                json!([]),
                vec![
                    (head_wt.clone(), mr_merge_sha.into(), unrelated_diffs.clone()),
                    (
                        landed_merge_sha.into(),
                        mr_merge_sha.into(),
                        json!({ "compare_timeout": false, "overflow": false, "diffs": [] }),
                    ),
                ],
                Some(landed_merge_sha.into()),
            ),
        );
        assert_eq!(res2["ok"], json!(true), "res2: {}", res2);
        assert_eq!(res2["match_mode"], json!("mr_merged_result"));
        assert_eq!(res2["tree_verified"], json!(false));
        assert_eq!(res2["candidate_paths_verified"], json!(true));
        assert_eq!(res2["remaining_unresolved"], json!([]));

        // 3. Same-CWD Windows backslash relative check on deleted worktree resolves via `verify-ci`.
        let sess3 = "sess-anom-65a9bb0a-bs";
        write_reconciled(sess3);
        append_failing_check(
            sess3,
            r"node scripts\ci\test-deploy-workflows.js",
            &wt_norm,
            fail_start_ts,
            fail_done_ts,
        );
        let res3 = verify_gitlab_job_with_api(
            &CliArgs {
                session: sess3.into(),
                cwd: main_s.clone(),
                gitlab_job: 130260,
                check_id: None,
                remote: "origin".into(),
                dry_run: false,
                pretty: false,
            },
            make_65_api(
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), json!({ "compare_timeout": false, "overflow": false, "diffs": [] }))],
                None,
            ),
        );
        assert_eq!(res3["ok"], json!(true), "res3: {}", res3);
        assert_eq!(res3["tree_verified"], json!(true));
        assert_eq!(res3["remaining_unresolved"], json!([]));

        // 4. `check_in_repo` accepts `npm --prefix <wt> run lint` invoked from parent CWD.
        let sess4 = "sess-anom-65a9bb0a-prefix";
        write_reconciled(sess4);
        append_failing_check(
            sess4,
            &format!("npm --prefix {} run lint", wt_norm),
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        let res4 = verify_gitlab_job_with_api(
            &CliArgs {
                session: sess4.into(),
                cwd: main_s.clone(),
                gitlab_job: 130260,
                check_id: None,
                remote: "origin".into(),
                dry_run: false,
                pretty: false,
            },
            make_65_api(
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res4["ok"], json!(true), "npm --prefix <wt> must resolve: {}", res4);
        assert_eq!(res4["remaining_unresolved"], json!([]));

        // Negative 1: unverified deletion (no `removed_clean_worktrees`) fails closed.
        let sess_unv = "sess-anom-65a9bb0a-unverified";
        let mut m_unv = reconciled_marker.clone();
        m_unv["session"] = json!(sess_unv);
        m_unv.as_object_mut().unwrap().remove("removed_clean_worktrees");
        rio::write_json(&cwg_common::marker_path(sess_unv), &m_unv).unwrap();
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_unv.into(), ..args1.clone() },
                make_65_api(push_job_130260.clone(), None, json!([]), vec![], None),
            ),
            "dirty_worktree",
        );
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_unv.into(), cwd: wt_norm.clone(), ..args1.clone() },
                make_65_api(push_job_130260.clone(), None, json!([]), vec![], None),
            ),
            "not_a_git_repo",
        );

        // Negative 2: unrelated clone (`common_git_dir` mismatch) -> `repo_mismatch`.
        let sess_other_clone = "sess-anom-65a9bb0a-neg2";
        write_reconciled(sess_other_clone);
        let other_repo = tmp.0.join("other_repo");
        let _other_head =
            init_repo_with_origin(&other_repo, "https://gitlab.lemnos.ru/charon/charon.git");
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_other_clone.into(),
                    cwd: rio::normalize_path(&other_repo.to_string_lossy()),
                    ..args1.clone()
                },
                make_65_api(push_job_130260.clone(), None, json!([]), vec![], None),
            ),
            "repo_mismatch",
        );

        // Negative 3: post-removal edit/stale anchor_ts invalidates removed_clean_worktrees.
        let sess_stale = "sess-anom-65a9bb0a-stale";
        let mut m_stale = reconciled_marker.clone();
        m_stale["session"] = json!(sess_stale);
        m_stale["last_durable_ts"] = json!(durable_ts + 50.0);
        rio::write_json(&cwg_common::marker_path(sess_stale), &m_stale).unwrap();
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_stale.into(), ..args1.clone() },
                make_65_api(push_job_130260.clone(), None, json!([]), vec![], None),
            ),
            "dirty_worktree",
        );

        // Negative 4: candidate edits spanning both <wt> and <main_repo> fail closed.
        let sess_span = "sess-anom-65a9bb0a-span";
        let mut m_span = reconciled_marker.clone();
        m_span["session"] = json!(sess_span);
        let main_file = rio::normalize_path(&main_repo.join("package.json").to_string_lossy());
        m_span["paths"] = json!([wt_worker_norm, main_file]);
        m_span["known_git_roots"] = json!([wt_norm, main_s]);
        rio::write_json(&cwg_common::marker_path(sess_span), &m_span).unwrap();
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_span.into(), cwd: wt_norm.clone(), ..args1.clone() },
                make_65_api(push_job_130260.clone(), None, json!([]), vec![], None),
            ),
            "not_a_git_repo",
        );

        // Negative 5: non-default target_branch with non-empty diffs -> `mr_tree_mismatch`.
        let sess_nondef = "sess-anom-65a9bb0a-neg5";
        write_reconciled(sess_nondef);
        append_failing_check(sess_nondef, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let mut non_def_push = push_job_130260.clone();
        non_def_push["ref"] = json!("release/v2");
        non_def_push["pipeline"]["ref"] = json!("release/v2");
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_nondef.into(), check_id: None, ..args1.clone() },
                make_65_api(
                    non_def_push,
                    None,
                    json!([merged_mr_obj("release/v2")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                    None,
                ),
            ),
            "mr_tree_mismatch",
        );

        // Negative 6: candidate file modified in concurrent diffs -> `mr_candidate_files_modified`.
        let sess_cand_diff = "sess-anom-65a9bb0a-neg6";
        write_reconciled(sess_cand_diff);
        append_failing_check(sess_cand_diff, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let cand_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "backend/src/worker.ts", "new_path": "backend/src/worker.ts" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_cand_diff.into(), check_id: None, ..args1.clone() },
                make_65_api(
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), cand_diff.clone())],
                    None,
                ),
            ),
            "mr_candidate_files_modified",
        );

        // Negative 7: matched failing script path modified in concurrent diffs -> `mr_check_script_modified`.
        let sess_script_diff = "sess-anom-65a9bb0a-script-diff";
        write_reconciled(sess_script_diff);
        append_failing_check(sess_script_diff, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let script_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "scripts/ci/test-deploy-workflows.js", "new_path": "scripts/ci/test-deploy-workflows.js" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_script_diff.into(),
                    check_id: None,
                    ..args1.clone()
                },
                make_65_api(
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), script_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        // 5. Clean existing worktree also passes post-merge default-branch job with unrelated concurrent diffs.
        let sess_live = "sess-anom-65a9bb0a-live";
        let live_repo = tmp.0.join("live_repo");
        let live_head =
            init_repo_with_origin(&live_repo, "https://gitlab.lemnos.ru/charon/charon.git");
        let live_s = rio::normalize_path(&live_repo.to_string_lossy());
        let live_tracked = live_repo.join("scripts/ci/test-deploy-workflows.js");
        let live_tracked_s = rio::normalize_path(&live_tracked.to_string_lossy());
        let live_fp = cwg_common::content_fingerprint(
            std::slice::from_ref(&live_tracked_s),
            cwg_common::MAX_FINGERPRINT_FILE_BYTES,
        );
        write_session_marker(sess_live, &live_s, &live_tracked_s, first_ts, durable_ts, &live_fp);
        append_failing_check(
            sess_live,
            "node scripts/ci/test-deploy-workflows.js",
            &live_s,
            fail_start_ts,
            fail_done_ts,
        );
        let live_push_job = json!({
            "id": 130260,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "wa-tg-tun",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": landed_merge_sha, "parent_ids": [base_oid, live_head] },
            "pipeline": { "id": 8698, "project_id": 78, "sha": landed_merge_sha, "ref": "wa-tg-tun", "source": "push" }
        });
        let live_mr = json!({
            "iid": 1713,
            "state": "merged",
            "target_project_id": 78,
            "target_branch": "wa-tg-tun",
            "sha": live_head,
            "merge_commit_sha": landed_merge_sha,
            "diff_refs": { "head_sha": live_head }
        });
        let res_live = verify_gitlab_job_with_api(
            &CliArgs {
                session: sess_live.into(),
                cwd: live_s.clone(),
                gitlab_job: 130260,
                check_id: None,
                remote: "origin".into(),
                dry_run: false,
                pretty: false,
            },
            make_65_api(
                live_push_job.clone(),
                None,
                json!([live_mr.clone()]),
                vec![(live_head.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res_live["ok"], json!(true), "live clean worktree post-merge must succeed: {}", res_live);
        assert_eq!(res_live["match_mode"], json!("mr_post_merge_commit"));
        assert_eq!(res_live["tree_verified"], json!(false));
        assert_eq!(res_live["candidate_paths_verified"], json!(true));
        assert_eq!(res_live["remaining_unresolved"], json!([]));

        // 6. Squash merge and fast-forward squash merge to default branch verify via merged MR metadata.
        let squash_landed = "1111111111111111111111111111111111111111";
        let squash_sha = "2222222222222222222222222222222222222222";
        let sess_squash = "sess-anom-65a9bb0a-squash";
        write_reconciled(sess_squash);
        append_failing_check(sess_squash, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let squash_job = json!({
            "id": 130261,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "wa-tg-tun",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": squash_landed, "parent_ids": [base_oid, squash_sha] },
            "pipeline": { "id": 8699, "project_id": 78, "sha": squash_landed, "ref": "wa-tg-tun", "source": "push" }
        });
        let squash_mr = json!({
            "iid": 1714,
            "state": "merged",
            "target_project_id": 78,
            "target_branch": "wa-tg-tun",
            "sha": head_wt,
            "merge_commit_sha": squash_landed,
            "diff_refs": { "head_sha": head_wt }
        });
        let res_squash = verify_gitlab_job_with_api(
            &CliArgs { session: sess_squash.into(), gitlab_job: 130261, check_id: None, ..args1.clone() },
            make_65_api(
                squash_job,
                None,
                json!([squash_mr]),
                vec![(head_wt.clone(), squash_landed.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res_squash["ok"], json!(true), "squash merge post-merge CI must pass: {}", res_squash);
        assert_eq!(res_squash["match_mode"], json!("mr_post_merge_commit"));
        assert_eq!(res_squash["candidate_paths_verified"], json!(true));
        assert_eq!(res_squash["remaining_unresolved"], json!([]));

        let ff_squash_sha = "3333333333333333333333333333333333333333";
        let ff_squash_job = json!({
            "id": 130262,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "wa-tg-tun",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": ff_squash_sha, "parent_ids": [base_oid] },
            "pipeline": { "id": 8700, "project_id": 78, "sha": ff_squash_sha, "ref": "wa-tg-tun", "source": "push" }
        });
        let ff_squash_mr = json!({
            "iid": 1715,
            "state": "merged",
            "target_project_id": 78,
            "target_branch": "wa-tg-tun",
            "sha": head_wt,
            "merge_commit_sha": Value::Null,
            "squash_commit_sha": ff_squash_sha,
            "diff_refs": { "head_sha": head_wt }
        });
        let sess_ff_cand = "sess-anom-65a9bb0a-ff-squash-cand";
        write_reconciled(sess_ff_cand);
        append_failing_check(sess_ff_cand, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ff_cand.into(), gitlab_job: 130262, check_id: None, ..args1.clone() },
                make_65_api(
                    ff_squash_job.clone(),
                    None,
                    json!([ff_squash_mr.clone()]),
                    vec![(head_wt.clone(), ff_squash_sha.into(), cand_diff)],
                    None,
                ),
            ),
            "mr_candidate_files_modified",
        );
        let sess_ff_squash = "sess-anom-65a9bb0a-ff-squash";
        write_reconciled(sess_ff_squash);
        append_failing_check(sess_ff_squash, &cross_cmd, &main_s, fail_start_ts, fail_done_ts);
        let res_ff_squash = verify_gitlab_job_with_api(
            &CliArgs { session: sess_ff_squash.into(), gitlab_job: 130262, check_id: None, ..args1.clone() },
            make_65_api(
                ff_squash_job,
                None,
                json!([ff_squash_mr]),
                vec![(head_wt.clone(), ff_squash_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res_ff_squash["ok"], json!(true), "ff squash merge post-merge CI must pass: {}", res_ff_squash);
        assert_eq!(res_ff_squash["match_mode"], json!("mr_post_merge_commit"));
        assert_eq!(res_ff_squash["candidate_paths_verified"], json!(true));
        assert_eq!(res_ff_squash["remaining_unresolved"], json!([]));

        // 7. Cross-CWD `node --test <wt>/tests/api.test.js` cleared by CI `node --test tests/api.test.js`.
        let sess_node_test = "sess-anom-65a9bb0a-node-test";
        write_reconciled(sess_node_test);
        append_failing_check(
            sess_node_test,
            &format!("node --test {}/tests/api.test.js", wt_norm),
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        let res_node_test = verify_gitlab_job_with_api(
            &CliArgs { session: sess_node_test.into(), check_id: None, ..args1.clone() },
            make_65_api_custom(
                NODE_TEST_TRACE_65,
                &["node --test tests/api.test.js"],
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res_node_test["ok"], json!(true), "cross-CWD node --test must pass: {}", res_node_test);
        assert_eq!(res_node_test["recorded_count"], json!(1));
        assert_eq!(res_node_test["remaining_unresolved"], json!([]));

        // Negative 8: live clean worktree rejects non-ancestor first_parent via merge_base (`mr_tree_mismatch`) and candidate diff (`mr_candidate_files_modified`).
        let sess_live_open = "sess-anom-65a9bb0a-live-open";
        write_session_marker(sess_live_open, &live_s, &live_tracked_s, first_ts, durable_ts, &live_fp);
        append_failing_check(
            sess_live_open,
            "node scripts/ci/test-deploy-workflows.js",
            &live_s,
            fail_start_ts,
            fail_done_ts,
        );
        let live_open_mr_job = json!({
            "id": 130179,
            "name": "static-ci",
            "status": "success",
            "allow_failure": false,
            "ref": "refs/merge-requests/1713/merge",
            "started_at": job_started_iso,
            "finished_at": job_finished_iso,
            "commit": { "id": mr_merge_sha, "parent_ids": [base_oid, live_head] },
            "pipeline": { "id": 8682, "project_id": 78, "sha": mr_merge_sha, "source": "merge_request_event" }
        });
        let live_open_mr = json!({
            "iid": 1713,
            "state": "opened",
            "target_project_id": 78,
            "target_branch": "wa-tg-tun",
            "sha": live_head,
            "diff_refs": { "head_sha": live_head }
        });
        let neg8_base_api = make_65_api(
            live_open_mr_job,
            Some(live_open_mr),
            json!([]),
            vec![(live_head.clone(), mr_merge_sha.into(), unrelated_diffs.clone())],
            None,
        );
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_live_open.into(),
                    cwd: live_s.clone(),
                    gitlab_job: 130179,
                    check_id: None,
                    remote: "origin".into(),
                    dry_run: false,
                    pretty: false,
                },
                move |cwd: &str, host: &str, ep: &str| {
                    if ep.contains("/repository/merge_base") {
                        Ok(json!({ "id": "9999999999999999999999999999999999999999" }).to_string())
                    } else {
                        neg8_base_api(cwd, host, ep)
                    }
                },
            ),
            "mr_tree_mismatch",
        );

        let sess_live_cand = "sess-anom-65a9bb0a-live-cand";
        write_session_marker(sess_live_cand, &live_s, &live_tracked_s, first_ts, durable_ts, &live_fp);
        append_failing_check(
            sess_live_cand,
            "node scripts/ci/test-deploy-workflows.js",
            &live_s,
            fail_start_ts,
            fail_done_ts,
        );
        let live_cand_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "scripts/ci/test-deploy-workflows.js", "new_path": "scripts/ci/test-deploy-workflows.js" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_live_cand.into(),
                    cwd: live_s,
                    gitlab_job: 130260,
                    check_id: None,
                    remote: "origin".into(),
                    dry_run: false,
                    pretty: false,
                },
                make_65_api(
                    live_push_job,
                    None,
                    json!([live_mr]),
                    vec![(live_head, landed_merge_sha.into(), live_cand_diff)],
                    None,
                ),
            ),
            "mr_candidate_files_modified",
        );

        // Negative 9: failing script inside another repo (`other_repo`) is not scoped to `wt`.
        let sess_other = "sess-anom-65a9bb0a-other-script";
        write_reconciled(sess_other);
        let other_cmd = format!(
            "node {}/scripts/ci/test-deploy-workflows.js",
            rio::normalize_path(&other_repo.to_string_lossy())
        );
        append_failing_check(sess_other, &other_cmd, &main_s, fail_start_ts, fail_done_ts);
        let pre_other =
            cwg_stop::read_checks_evidence_with_steps_in_cwd(sess_other, first_ts, &[], &main_s);
        let other_chk = pre_other.unresolved_unmasked_failing_checks(durable_ts)[0]
            .id
            .clone();
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_other.into(),
                    check_id: Some(other_chk),
                    ..args1.clone()
                },
                make_65_api(
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                    None,
                ),
            ),
            "check_id_not_unresolved",
        );

        // Negative 10: directory-prefix path target (`pytest tests/integration`) matches file diff inside that directory.
        let sess_dir_diff = "sess-anom-65a9bb0a-dir-diff";
        write_reconciled(sess_dir_diff);
        append_failing_check(
            sess_dir_diff,
            r"pytest tests\integration",
            &wt_norm,
            fail_start_ts,
            fail_done_ts,
        );
        let dir_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "tests/integration/test_api.py", "new_path": "tests/integration/test_api.py" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_dir_diff.into(),
                    cwd: main_s.clone(),
                    gitlab_job: 130260,
                    check_id: None,
                    remote: "origin".into(),
                    dry_run: false,
                    pretty: false,
                },
                make_65_api_custom(
                    PYTEST_TRACE_65,
                    &["pytest tests/integration"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), dir_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        // Negative 11: `node --check scripts/check.js` is rejected when concurrent diff touches `scripts/check.js`.
        let sess_node_check = "sess-anom-65a9bb0a-node-check";
        write_reconciled(sess_node_check);
        append_failing_check(
            sess_node_check,
            &format!("node --check {}/scripts/check.js", wt_norm),
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        let check_script_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "scripts/check.js", "new_path": "scripts/check.js" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_node_check.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NODE_CHECK_TRACE_65,
                    &["node --check scripts/check.js"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), check_script_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        // Negative 12: `npm run lint` and `npm --prefix frontend run lint` are rejected when concurrent diff touches their `package.json`.
        let sess_npm_root = "sess-anom-65a9bb0a-npm-root";
        write_reconciled(sess_npm_root);
        append_failing_check(sess_npm_root, "npm run lint", &wt_norm, fail_start_ts, fail_done_ts);
        let root_pkg_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "package.json", "new_path": "package.json" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_npm_root.into(), check_id: None, ..args1.clone() },
                make_65_api(
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), root_pkg_diff.clone())],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_npm_prefix = "sess-anom-65a9bb0a-npm-prefix";
        write_reconciled(sess_npm_prefix);
        append_failing_check(
            sess_npm_prefix,
            "npm --prefix frontend run lint",
            &wt_norm,
            fail_start_ts,
            fail_done_ts,
        );
        let fe_pkg_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "frontend/package.json", "new_path": "frontend/package.json" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_npm_prefix.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NPM_PREFIX_TRACE_65,
                    &["npm --prefix frontend run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), fe_pkg_diff.clone())],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        // Negative 13 (Round 2 Finding 1): `cd frontend/src && npm run lint` rejects ancestor `frontend/package.json`
        // and new closer `frontend/src/package.json`, while ignoring unrelated root `package.json`.
        let fe_src_cwd = format!("{}/frontend/src", wt_norm);
        let sess_fe_src_anc = "sess-anom-65a9bb0a-fe-src-anc";
        write_reconciled(sess_fe_src_anc);
        append_failing_check(sess_fe_src_anc, "npm run lint", &fe_src_cwd, fail_start_ts, fail_done_ts);
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_fe_src_anc.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    CD_FRONTEND_NPM_TRACE_65,
                    &["cd frontend/src", "npm run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), fe_pkg_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let fe_src_pkg_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "frontend/src/package.json", "new_path": "frontend/src/package.json" }]
        });
        let sess_fe_src_new = "sess-anom-65a9bb0a-fe-src-new";
        write_reconciled(sess_fe_src_new);
        append_failing_check(sess_fe_src_new, "npm run lint", &fe_src_cwd, fail_start_ts, fail_done_ts);
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_fe_src_new.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    CD_FRONTEND_NPM_TRACE_65,
                    &["cd frontend/src", "npm run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), fe_src_pkg_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_fe_src_root_ok = "sess-anom-65a9bb0a-fe-src-root-ok";
        write_reconciled(sess_fe_src_root_ok);
        append_failing_check(sess_fe_src_root_ok, "npm run lint", &fe_src_cwd, fail_start_ts, fail_done_ts);
        let res_fe_src_root = verify_gitlab_job_with_api(
            &CliArgs { session: sess_fe_src_root_ok.into(), check_id: None, ..args1.clone() },
            make_65_api_custom(
                CD_FRONTEND_NPM_TRACE_65,
                &["cd frontend/src", "npm run lint"],
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), root_pkg_diff.clone())],
                None,
            ),
        );
        assert_eq!(res_fe_src_root["ok"], json!(true), "root package.json beyond nearest frontend/package.json must pass: {}", res_fe_src_root);
        assert_eq!(res_fe_src_root["remaining_unresolved"], json!([]));

        // Positive 8 & Negative 14 (Round 2 Finding 2): cross-CWD `pytest -c <wt>/pytest.ini -- ...` enforces post-`--` paths.
        let sess_pytest_rel_mismatch = "sess-anom-65a9bb0a-pytest-dd-rel";
        write_reconciled(sess_pytest_rel_mismatch);
        append_failing_check(
            sess_pytest_rel_mismatch,
            &format!("pytest -c {}/pytest.ini -- tests/test_api.py", wt_norm),
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        let pre_rel = cwg_stop::read_checks_evidence_with_steps_in_cwd(
            sess_pytest_rel_mismatch,
            first_ts,
            &[],
            &wt_norm,
        );
        let chk_rel = pre_rel.unresolved_unmasked_failing_checks(durable_ts)[0]
            .id
            .clone();
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess_pytest_rel_mismatch.into(),
                    check_id: Some(chk_rel),
                    ..args1.clone()
                },
                make_65_api_custom(
                    PYTEST_DD_TRACE_65,
                    &["pytest -c pytest.ini -- tests/test_api.py"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                    None,
                ),
            ),
            "check_id_not_unresolved",
        );
        let res_rel_unmatched = verify_gitlab_job_with_api(
            &CliArgs {
                session: sess_pytest_rel_mismatch.into(),
                check_id: None,
                ..args1.clone()
            },
            make_65_api_custom(
                PYTEST_DD_TRACE_65,
                &["pytest -c pytest.ini -- tests/test_api.py"],
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                None,
            ),
        );
        assert_eq!(res_rel_unmatched["ok"], json!(true), "res_rel_unmatched: {}", res_rel_unmatched);
        assert_eq!(res_rel_unmatched["matched_checks"], json!([]));
        let post_rel = cwg_stop::read_checks_evidence_with_steps_in_cwd(
            sess_pytest_rel_mismatch,
            first_ts,
            &[],
            &wt_norm,
        );
        assert_eq!(post_rel.unresolved_unmasked_failing_checks(durable_ts).len(), 1);

        let sess_pytest_cfg_only = "sess-anom-65a9bb0a-pytest-cfg-only";
        write_reconciled(sess_pytest_cfg_only);
        append_failing_check(
            sess_pytest_cfg_only,
            &format!("pytest -c {}/pytest.ini", wt_norm),
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_pytest_cfg_only.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    PYTEST_CFG_ONLY_TRACE_65,
                    &["pytest -c pytest.ini"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs.clone())],
                    None,
                ),
            ),
            "ci_check_not_matched",
        );

        let pytest_dd_abs_cmd = "pytest -c codex-worktrees/daily-gitlab-458/pytest.ini -- codex-worktrees/daily-gitlab-458/tests/test_api.py";
        let sess_pytest_dd_diff = "sess-anom-65a9bb0a-pytest-dd-diff";
        write_reconciled(sess_pytest_dd_diff);
        append_failing_check(
            sess_pytest_dd_diff,
            pytest_dd_abs_cmd,
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        let pytest_file_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "tests/test_api.py", "new_path": "tests/test_api.py" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_pytest_dd_diff.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    PYTEST_DD_TRACE_65,
                    &["pytest -c pytest.ini -- tests/test_api.py"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), pytest_file_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_pytest_dd_ok = "sess-anom-65a9bb0a-pytest-dd-ok";
        write_reconciled(sess_pytest_dd_ok);
        append_failing_check(
            sess_pytest_dd_ok,
            pytest_dd_abs_cmd,
            &main_s,
            fail_start_ts,
            fail_done_ts,
        );
        let res_pytest_dd_ok = verify_gitlab_job_with_api(
            &CliArgs { session: sess_pytest_dd_ok.into(), check_id: None, ..args1.clone() },
            make_65_api_custom(
                PYTEST_DD_TRACE_65,
                &["pytest -c pytest.ini -- tests/test_api.py"],
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), unrelated_diffs)],
                None,
            ),
        );
        assert_eq!(res_pytest_dd_ok["ok"], json!(true), "cross-CWD pytest with matching abs post-`--` path must pass: {}", res_pytest_dd_ok);
        assert_eq!(res_pytest_dd_ok["remaining_unresolved"], json!([]));

        // Positive 9 & Negative 15 (Round 2 Finding 3): explicit workspace `npm --workspace ./packages/a run lint`
        // ignores unrelated `packages/b/package.json`, while rejecting `packages/a/package.json` and root `package.json`,
        // and falling back to broad rejection for non-path package names (`@org/web`).
        let pkg_a_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "packages/a/package.json", "new_path": "packages/a/package.json" }]
        });
        let pkg_b_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "packages/b/package.json", "new_path": "packages/b/package.json" }]
        });

        let sess_ws_b_ok = "sess-anom-65a9bb0a-ws-b-ok";
        write_reconciled(sess_ws_b_ok);
        append_failing_check(sess_ws_b_ok, "npm --workspace ./packages/a run lint", &wt_norm, fail_start_ts, fail_done_ts);
        let res_ws_b_ok = verify_gitlab_job_with_api(
            &CliArgs { session: sess_ws_b_ok.into(), check_id: None, ..args1.clone() },
            make_65_api_custom(
                NPM_WS_A_TRACE_65,
                &["npm --workspace ./packages/a run lint"],
                push_job_130260.clone(),
                None,
                json!([merged_mr_obj("wa-tg-tun")]),
                vec![(head_wt.clone(), landed_merge_sha.into(), pkg_b_diff.clone())],
                None,
            ),
        );
        assert_eq!(res_ws_b_ok["ok"], json!(true), "unrelated packages/b diff must not block ./packages/a: {}", res_ws_b_ok);
        assert_eq!(res_ws_b_ok["remaining_unresolved"], json!([]));

        let sess_ws_a_diff = "sess-anom-65a9bb0a-ws-a-diff";
        write_reconciled(sess_ws_a_diff);
        append_failing_check(sess_ws_a_diff, "npm --workspace ./packages/a run lint", &wt_norm, fail_start_ts, fail_done_ts);
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ws_a_diff.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NPM_WS_A_TRACE_65,
                    &["npm --workspace ./packages/a run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), pkg_a_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_ws_root_diff = "sess-anom-65a9bb0a-ws-root-diff";
        write_reconciled(sess_ws_root_diff);
        append_failing_check(sess_ws_root_diff, "npm --workspace ./packages/a run lint", &wt_norm, fail_start_ts, fail_done_ts);
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ws_root_diff.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NPM_WS_A_TRACE_65,
                    &["npm --workspace ./packages/a run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), root_pkg_diff.clone())],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_ws_org_diff = "sess-anom-65a9bb0a-ws-org-diff";
        write_reconciled(sess_ws_org_diff);
        append_failing_check(sess_ws_org_diff, "npm --workspace @org/web run lint", &wt_norm, fail_start_ts, fail_done_ts);
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ws_org_diff.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NPM_WS_ORG_TRACE_65,
                    &["npm --workspace @org/web run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), pkg_b_diff.clone())],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        // Round 3 Finding tests: descendant directory `--workspace ./apps/packages`, bare name `--workspace web`, and `--workspace .`.
        let sess_ws_parent_dir = "sess-anom-65a9bb0a-ws-parent-dir";
        write_reconciled(sess_ws_parent_dir);
        append_failing_check(
            sess_ws_parent_dir,
            "npm --workspace ./apps/packages run lint",
            &wt_norm,
            fail_start_ts,
            fail_done_ts,
        );
        let apps_web_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "apps/packages/web/package.json", "new_path": "apps/packages/web/package.json" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ws_parent_dir.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NPM_WS_PARENT_DIR_TRACE_65,
                    &["npm --workspace ./apps/packages run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), apps_web_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_ws_bare_web = "sess-anom-65a9bb0a-ws-bare-web";
        write_reconciled(sess_ws_bare_web);
        append_failing_check(
            sess_ws_bare_web,
            "npm --workspace web run lint",
            &wt_norm,
            fail_start_ts,
            fail_done_ts,
        );
        let pkg_web_diff = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [{ "old_path": "packages/web/package.json", "new_path": "packages/web/package.json" }]
        });
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ws_bare_web.into(), check_id: None, ..args1.clone() },
                make_65_api_custom(
                    NPM_WS_BARE_WEB_TRACE_65,
                    &["npm --workspace web run lint"],
                    push_job_130260.clone(),
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt.clone(), landed_merge_sha.into(), pkg_web_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );

        let sess_ws_dot = "sess-anom-65a9bb0a-ws-dot";
        write_reconciled(sess_ws_dot);
        append_failing_check(
            sess_ws_dot,
            "npm --workspace . run lint",
            &wt_norm,
            fail_start_ts,
            fail_done_ts,
        );
        assert_err(
            verify_gitlab_job_with_api(
                &CliArgs { session: sess_ws_dot.into(), check_id: None, ..args1 },
                make_65_api_custom(
                    NPM_WS_DOT_TRACE_65,
                    &["npm --workspace . run lint"],
                    push_job_130260,
                    None,
                    json!([merged_mr_obj("wa-tg-tun")]),
                    vec![(head_wt, landed_merge_sha.into(), pkg_b_diff)],
                    None,
                ),
            ),
            "mr_check_script_modified",
        );
    }

    #[test]
    fn test_anom_925290f4_opened_mr_merged_result_default_branch_drift() {
        let _guard = win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("anom-925290f4");
        let _home_guard = EnvVarGuard::set("CARBON_STACK_HOME", &tmp.0);

        let main_repo = tmp.0.join("wa-tg-tun-new");
        let p1_default = init_repo_with_origin(&main_repo, "https://gitlab.lemnos.ru/charon/charon.git");
        let main_s = rio::normalize_path(&main_repo.to_string_lossy());
        let wt_rel = "codex-worktrees/daily-gitlab-813";
        let wt = main_repo.join(wt_rel);
        run_git_ok(
            &main_repo,
            &["worktree", "add", "-b", "in/cutover-autoscaler-813", wt_rel],
        );
        let wt_s = rio::normalize_path(&wt.to_string_lossy());
        fs::create_dir_all(wt.join("deploy/nomad")).unwrap();
        let migr_file = wt.join("deploy/nomad/charon-nomad-migrate.sh");
        fs::write(&migr_file, "#!/bin/sh\necho pause autoscaler\n").unwrap();
        run_git_ok(&wt, &["add", "."]);
        run_git_ok(&wt, &["commit", "-m", "fix(nomad): pause autoscaler"]);
        let head_wt = rio::git_head_oid(&wt.to_string_lossy());
        let migr_s = rio::normalize_path(&migr_file.to_string_lossy());
        let fp = cwg_common::content_fingerprint(
            std::slice::from_ref(&migr_s),
            cwg_common::MAX_FINGERPRINT_FILE_BYTES,
        );

        let first_ts = rio::parse_iso_ts("2026-12-17T04:20:00Z");
        let durable_ts = rio::parse_iso_ts("2026-12-17T06:00:00Z");
        let fail_start_ts = rio::parse_iso_ts("2026-12-17T06:10:00Z");
        let fail_done_ts = rio::parse_iso_ts("2026-12-17T06:11:00Z");
        let job_started_iso = "2026-12-17T07:45:00.000Z";
        let job_finished_iso = "2026-12-17T07:55:00.000Z";
        let mr_merge_sha = "f9511908fbc31e4459112526c63e9508b9a38956";
        let landed_merge_sha = "8ce7d59534beef4363e718d07248c85c832206ae";

        const TRACE_9252: &str = concat!(
            "\x1b[0Ksection_start:1797493500:step_script\n",
            "\x1b[32;1m$ node scripts/ci/test-deploy-workflows.js\x1b[0;m\n",
            "deploy-workflows: all 140 tests passed\n",
            "section_end:1797494100:step_script\n",
            "\x1b[0K\x1b[32;1mJob succeeded\x1b[0;m\n"
        );

        let drift_diffs_11 = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [
                { "old_path": "docs/pulse/candidates/cloud-first-month-discount.yaml", "new_path": "docs/pulse/candidates/cloud-first-month-discount.yaml" },
                { "old_path": "landing-legacy/pricing.test.js", "new_path": "landing-legacy/pricing.test.js" },
                { "old_path": "landing-legacy/public/app.js", "new_path": "landing-legacy/public/app.js" },
                { "old_path": "landing-legacy/public/js/pricing-engine.js", "new_path": "landing-legacy/public/js/pricing-engine.js" },
                { "old_path": "landing-legacy/server.js", "new_path": "landing-legacy/server.js" },
                { "old_path": "license-server/src/services/pricing-catalog.service.ts", "new_path": "license-server/src/services/pricing-catalog.service.ts" },
                { "old_path": "license-server/src/services/promotion-engine.ts", "new_path": "license-server/src/services/promotion-engine.ts" },
                { "old_path": "license-server/src/services/public-pricing.ts", "new_path": "license-server/src/services/public-pricing.ts" },
                { "old_path": "license-server/test/integration/cloud-renewal-db.test.js", "new_path": "license-server/test/integration/cloud-renewal-db.test.js" },
                { "old_path": "license-server/test/pricing-control.test.js", "new_path": "license-server/test/pricing-control.test.js" },
                { "old_path": "license-server/test/public-pricing-catalog.test.js", "new_path": "license-server/test/public-pricing-catalog.test.js" }
            ]
        });

        struct Api9252Opts<'a> {
            mr_obj: Value,
            ci_cfg_path: Option<&'a str>,
            head_includes: Value,
            base_includes: Option<Value>,
            base_lint_valid: bool,
            merge_base_id: String,
            head_compare_diffs: Value,
            landed_compare_diffs: Option<Value>,
            job_head_sha: Option<String>,
        }
        let make_9252_api = |opts: Api9252Opts<'_>| {
            let head_for_assert = opts.job_head_sha.unwrap_or_else(|| head_wt.clone());
            let p1_for_job = p1_default.clone();
            let mr_obj = opts.mr_obj;
            let ci_cfg_path = opts.ci_cfg_path.map(str::to_string);
            let head_includes = opts.head_includes;
            let base_includes = opts.base_includes.unwrap_or_else(|| head_includes.clone());
            let base_lint_valid = opts.base_lint_valid;
            let merge_base_id = opts.merge_base_id;
            let head_compare_diffs = opts.head_compare_diffs;
            let landed_compare_diffs = opts.landed_compare_diffs;
            move |_cwd: &str, _host: &str, ep: &str| {
                if ep.starts_with("projects/charon%2Fcharon") {
                    let mut p = json!({
                        "id": 78,
                        "path_with_namespace": "charon/charon",
                        "default_branch": "wa-tg-tun"
                    });
                    if let Some(ref cfg) = ci_cfg_path {
                        p["ci_config_path"] = json!(cfg);
                    }
                    Ok(p.to_string())
                } else if ep.contains("/jobs/") && !ep.ends_with("/trace") {
                    Ok(json!({
                        "id": 132091,
                        "name": "static-ci",
                        "status": "success",
                        "allow_failure": false,
                        "ref": "refs/merge-requests/1721/merge",
                        "started_at": job_started_iso,
                        "finished_at": job_finished_iso,
                        "commit": { "id": mr_merge_sha, "parent_ids": [p1_for_job, head_for_assert] },
                        "pipeline": {
                            "id": 8916,
                            "project_id": 78,
                            "sha": mr_merge_sha,
                            "ref": "refs/merge-requests/1721/merge",
                            "source": "merge_request_event"
                        }
                    })
                    .to_string())
                } else if ep.contains("/merge_requests/1721") {
                    Ok(mr_obj.to_string())
                } else if ep.contains("/repository/merge_base") {
                    Ok(json!({ "id": merge_base_id }).to_string())
                } else if let Some(q) = ep.strip_prefix("projects/78/repository/compare?") {
                    if q.contains(&format!("from={}", landed_merge_sha)) {
                        Ok(landed_compare_diffs
                            .clone()
                            .unwrap_or_else(|| json!({ "compare_timeout": false, "overflow": false, "diffs": [] }))
                            .to_string())
                    } else {
                        Ok(head_compare_diffs.to_string())
                    }
                } else if ep.contains("/ci/lint") {
                    let req_ref = ep
                        .split("content_ref=")
                        .nth(1)
                        .and_then(|s| s.split('&').next())
                        .unwrap_or("");
                    assert!(
                        req_ref == head_for_assert || req_ref == p1_for_job,
                        "expected MR lint content_ref={} or first_parent={}, got {}",
                        head_for_assert,
                        p1_for_job,
                        ep
                    );
                    let (is_valid, includes_val) = if req_ref == p1_for_job {
                        (base_lint_valid, base_includes.clone())
                    } else {
                        (true, head_includes.clone())
                    };
                    Ok(json!({
                        "valid": is_valid,
                        "includes": includes_val,
                        "jobs": [{
                            "name": "static-ci",
                            "allow_failure": false,
                            "before_script": [],
                            "script": ["node scripts/ci/test-deploy-workflows.js"]
                        }]
                    })
                    .to_string())
                } else if ep.ends_with("/trace") {
                    Ok(TRACE_9252.to_string())
                } else {
                    Err(("unknown_endpoint".to_string(), ep.to_string()))
                }
            }
        };

        let make_mr_for = |sha: &str, state: &str, target_branch: &str, has_conflicts: bool, merge_sha: Option<&str>| {
            let mut m = json!({
                "iid": 1721,
                "state": state,
                "target_project_id": 78,
                "target_branch": target_branch,
                "has_conflicts": has_conflicts,
                "sha": sha,
                "diff_refs": { "head_sha": sha }
            });
            if let Some(ms) = merge_sha {
                m["merge_commit_sha"] = json!(ms);
            }
            m
        };
        let make_mr = |state: &str, target_branch: &str, has_conflicts: bool, merge_sha: Option<&str>| {
            make_mr_for(&head_wt, state, target_branch, has_conflicts, merge_sha)
        };

        let default_includes = json!([
            { "type": "local", "location": ".gitlab/ci/static.yml", "context_project": "charon/charon" }
        ]);
        let wt_fail_cmd = format!("node {}/scripts/ci/test-deploy-workflows.js", wt_s);
        let setup_sess_in = |sess: &str, work_s: &str, cand_s: &str, cand_fp: &str| {
            let mut marker = write_session_marker(sess, work_s, cand_s, first_ts, durable_ts, cand_fp);
            marker["cwd"] = json!(main_s.clone());
            rio::write_json(&cwg_common::marker_path(sess), &marker).unwrap();
            let fcmd = format!("node {}/scripts/ci/test-deploy-workflows.js", work_s);
            append_failing_check(sess, &fcmd, &main_s, fail_start_ts, fail_done_ts);
            marker
        };
        let _ = &wt_fail_cmd;
        let setup_sess = |sess: &str| setup_sess_in(sess, &wt_s, &migr_s, &fp);
        let make_args = |sess: &str| CliArgs {
            session: sess.into(),
            cwd: wt_s.clone(),
            gitlab_job: 132091,
            check_id: None,
            remote: "origin".into(),
            dry_run: false,
            pretty: false,
        };
        let assert_err = |res: Value, want: &str| {
            assert_eq!(res["ok"], json!(false), "expected '{}', got: {}", want, res);
            assert_eq!(res["error"], json!(want), "res: {}", res);
        };

        // Positive 1: exact anom-925290f4 opened MR replay + Stop closure.
        let sess_open = "sess-anom-925290f4-open";
        let m_open = setup_sess(sess_open);
        let res_open = verify_gitlab_job_with_api(
            &make_args(sess_open),
            make_9252_api(Api9252Opts {
                mr_obj: make_mr("opened", "wa-tg-tun", false, None),
                ci_cfg_path: None,
                head_includes: default_includes.clone(),
                base_includes: None,
                base_lint_valid: true,
                merge_base_id: p1_default.clone(),
                head_compare_diffs: drift_diffs_11.clone(),
                landed_compare_diffs: None,
                job_head_sha: None,
            }),
        );
        assert_eq!(res_open["ok"], json!(true), "opened MR with drift must pass: {}", res_open);
        assert_eq!(res_open["match_mode"], json!("mr_merged_result"));
        assert_eq!(res_open["tree_verified"], json!(false));
        assert_eq!(res_open["candidate_paths_verified"], json!(true));
        assert_eq!(res_open["recorded_count"], json!(1));
        assert_eq!(res_open["remaining_unresolved"], json!([]));

        let post_open = cwg_stop::read_checks_evidence_with_steps_in_cwd(sess_open, first_ts, &[], &wt_s);
        let sim_sw = cwg_stop::SwarmEvidence {
            simplify_runs: vec![cwg_stop::SwarmSimplifyRun {
                lane: cwg_common::SIMPLIFY_LANE,
                worker: cwg_common::simplify_swarm_worker_for_lane(cwg_common::SIMPLIFY_LANE).to_string(),
                model: cwg_common::SONNET_HIGH_MODEL.to_string(),
                launch_ts: durable_ts + 9.0,
                tier_launch_ts: 0.0,
                done_ts: durable_ts + 10.0,
                has_fixed_prompt: true,
            }],
            ..Default::default()
        };
        let rcp_std = cwg_common::parse_terminal_receipt("[gate] verified: STANDARD; !1721").unwrap();
        let (ok_close, why_close) = cwg_stop::validate_candidate_closure(cwg_stop::CandidateClosureInput {
            receipt: Some(&rcp_std),
            marker_in: &m_open,
            checks_ev: &post_open,
            sub_ev: &cwg_stop::SubagentEvidence::default(),
            swarm_ev: &sim_sw,
            codex_reviews: &[],
            ctx: None,
            steps: None,
            transcript_path: None,
        });
        assert!(ok_close, "Stop closure must succeed after verify-ci credit: {}", why_close);

        let diff_entry = |p: &str, nf: bool, df: bool, rf: bool| {
            json!({
                "old_path": p,
                "new_path": p,
                "new_file": nf,
                "deleted_file": df,
                "renamed_file": rf
            })
        };
        let one_diff = |p: &str| {
            json!({
                "compare_timeout": false,
                "overflow": false,
                "diffs": [{ "old_path": p, "new_path": p }]
            })
        };
        let one_diff_flags = |p: &str, nf: bool, df: bool, rf: bool| {
            json!({
                "compare_timeout": false,
                "overflow": false,
                "diffs": [diff_entry(p, nf, df, rf)]
            })
        };

        // Positive 2: locked MR and remote @other/project ci_config_path.
        for (tag, st, msha, cfg_p, head_d, mdiffs) in [
            ("locked", "locked", None, None, drift_diffs_11.clone(), None),
            (
                "remote-ci-cfg",
                "opened",
                None,
                Some("ci/remote.yml@other/project"),
                one_diff("ci/remote.yml"),
                None,
            ),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            let res = verify_gitlab_job_with_api(
                &make_args(&sess),
                make_9252_api(Api9252Opts {
                    mr_obj: make_mr(st, "wa-tg-tun", false, msha),
                    ci_cfg_path: cfg_p,
                    head_includes: default_includes.clone(),
                    base_includes: None,
                    base_lint_valid: true,
                    merge_base_id: p1_default.clone(),
                    head_compare_diffs: head_d,
                    landed_compare_diffs: mdiffs,
                    job_head_sha: None,
                }),
            );
            assert_eq!(res["ok"], json!(true), "{} MR must pass: {}", tag, res);
            assert_eq!(res["remaining_unresolved"], json!([]));
        }

        // Negatives 1..3: untrusted first_parent (not ancestor of default_branch), non-default target_branch, has_conflicts.
        for (tag, mr_obj, mb_id, want_err) in [
            (
                "neg-non-ancestor",
                make_mr("opened", "wa-tg-tun", false, None),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                "mr_tree_mismatch",
            ),
            (
                "neg-target-branch",
                make_mr("opened", "release/v2", false, None),
                p1_default.clone(),
                "mr_tree_mismatch",
            ),
            (
                "neg-conflicts",
                make_mr("opened", "wa-tg-tun", true, None),
                p1_default.clone(),
                "mr_tree_mismatch",
            ),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            assert_err(
                verify_gitlab_job_with_api(
                    &make_args(&sess),
                    make_9252_api(Api9252Opts {
                        mr_obj,
                        ci_cfg_path: None,
                        head_includes: default_includes.clone(),
                        base_includes: None,
                        base_lint_valid: true,
                        merge_base_id: mb_id,
                        head_compare_diffs: drift_diffs_11.clone(),
                        landed_compare_diffs: None,
                        job_head_sha: None,
                    }),
                ),
                want_err,
            );
        }

        // Negatives 3b..3d: merged MRs with non-empty merge_diffs or missing merge_commit_sha fail closed.
        for (tag, msha, mdiffs) in [
            ("neg-merged-ci-drift", Some(landed_merge_sha), Some(one_diff(".gitlab-ci.yml"))),
            ("neg-merged-tree-drift", Some(landed_merge_sha), Some(one_diff("docs/other.md"))),
            ("neg-merged-no-sha", None, None),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            assert_err(
                verify_gitlab_job_with_api(
                    &make_args(&sess),
                    make_9252_api(Api9252Opts {
                        mr_obj: make_mr("merged", "wa-tg-tun", false, msha),
                        ci_cfg_path: None,
                        head_includes: default_includes.clone(),
                        base_includes: None,
                        base_lint_valid: true,
                        merge_base_id: p1_default.clone(),
                        head_compare_diffs: drift_diffs_11.clone(),
                        landed_compare_diffs: mdiffs,
                        job_head_sha: None,
                    }),
                ),
                "mr_tree_mismatch",
            );
        }

        // Negatives 4..5: candidate file or check script touched by concurrent default-branch diff.
        for (tag, path, want_err) in [
            ("neg-cand", "deploy/nomad/charon-nomad-migrate.sh", "mr_candidate_files_modified"),
            ("neg-script", "scripts/ci/test-deploy-workflows.js", "mr_check_script_modified"),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            assert_err(
                verify_gitlab_job_with_api(
                    &make_args(&sess),
                    make_9252_api(Api9252Opts {
                        mr_obj: make_mr("opened", "wa-tg-tun", false, None),
                        ci_cfg_path: None,
                        head_includes: default_includes.clone(),
                        base_includes: None,
                        base_lint_valid: true,
                        merge_base_id: p1_default.clone(),
                        head_compare_diffs: one_diff(path),
                        landed_compare_diffs: None,
                        job_head_sha: None,
                    }),
                ),
                want_err,
            );
        }

        // Negatives 6..11: CI config protection & malformed ci/lint includes.
        let ci_cases = [
            ("neg-ci-root", None, default_includes.clone(), ".gitlab-ci.yml", "mr_ci_config_modified"),
            ("neg-ci-dir", None, default_includes.clone(), ".gitlab/ci/static.yml", "mr_ci_config_modified"),
            ("neg-ci-custom", Some("ci/custom-pipeline.yml"), default_includes.clone(), "ci/custom-pipeline.yml", "mr_ci_config_modified"),
            (
                "neg-ci-local-inc",
                None,
                json!([{ "type": "local", "location": "ops/ci/extra.yml" }]),
                "ops/ci/extra.yml",
                "mr_ci_config_modified",
            ),
            (
                "neg-ci-glob-inc",
                None,
                json!([{ "type": "local", "location": "ops/ci/*.yml" }]),
                "ops/ci/extra.yml",
                "mr_ci_config_modified",
            ),
            (
                "neg-ci-dynamic-inc",
                None,
                json!([{ "type": "local", "location": "ops/ci/$ENV.yml" }]),
                "docs/unrelated-config.yml",
                "mr_ci_config_modified",
            ),
            (
                "neg-ci-bad-inc",
                None,
                json!("not-an-array"),
                "docs/other.md",
                "invalid_ci_lint_json",
            ),
        ];
        for (tag, cfg_p, incs, diff_path, want_err) in ci_cases {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            assert_err(
                verify_gitlab_job_with_api(
                    &make_args(&sess),
                    make_9252_api(Api9252Opts {
                        mr_obj: make_mr("opened", "wa-tg-tun", false, None),
                        ci_cfg_path: cfg_p,
                        head_includes: incs,
                        base_includes: None,
                        base_lint_valid: true,
                        merge_base_id: p1_default.clone(),
                        head_compare_diffs: one_diff(diff_path),
                        landed_compare_diffs: None,
                        job_head_sha: None,
                    }),
                ),
                want_err,
            );
        }
        let sess_glob_unrel = "sess-anom-925290f4-pos-ci-glob-unrel";
        setup_sess(sess_glob_unrel);
        let res_glob_unrel = verify_gitlab_job_with_api(
            &make_args(sess_glob_unrel),
            make_9252_api(Api9252Opts {
                mr_obj: make_mr("opened", "wa-tg-tun", false, None),
                ci_cfg_path: None,
                head_includes: json!([{ "type": "local", "location": "ops/ci/*.yml" }]),
                base_includes: None,
                base_lint_valid: true,
                merge_base_id: p1_default.clone(),
                head_compare_diffs: one_diff("docs/unrelated-config.yml"),
                landed_compare_diffs: None,
                job_head_sha: None,
            }),
        );
        assert_eq!(res_glob_unrel["ok"], json!(true), "unrelated YAML with valid glob must pass: {}", res_glob_unrel);

        // Finding 2 regression tests: same-repo include:file/project with mutable refs vs pinned/other-project refs.
        for (tag, inc_type, proj_name, ref_val, want_ok) in [
            ("f2-default-branch", "file", "charon/charon", "wa-tg-tun", false),
            ("f2-refs-heads", "project", "charon/charon", "refs/heads/wa-tg-tun", false),
            ("f2-head-ref", "file", "charon/charon", "HEAD", false),
            ("f2-ci-var-ref", "file", "charon/charon", "$CI_DEFAULT_BRANCH", false),
            ("f2-first-parent", "file", "charon/charon", p1_default.as_str(), false),
            ("f2-pinned-tag-ok", "file", "charon/charon", "v1.2.3", true),
            ("f2-other-project-ok", "file", "other/repo", "wa-tg-tun", true),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            let res = verify_gitlab_job_with_api(
                &make_args(&sess),
                make_9252_api(Api9252Opts {
                    mr_obj: make_mr("opened", "wa-tg-tun", false, None),
                    ci_cfg_path: None,
                    head_includes: json!([{
                        "type": inc_type,
                        "location": "ci/test.yml",
                        "extra": { "project": proj_name, "ref": ref_val },
                        "context_project": "charon/charon"
                    }]),
                    base_includes: None,
                    base_lint_valid: true,
                    merge_base_id: p1_default.clone(),
                    head_compare_diffs: one_diff("ci/test.yml"),
                    landed_compare_diffs: None,
                    job_head_sha: None,
                }),
            );
            if want_ok {
                assert_eq!(res["ok"], json!(true), "{} must pass: {}", tag, res);
            } else {
                assert_err(res, "mr_ci_config_modified");
            }
        }

        // Round 3 Finding 1 regression tests:
        // - base_inc still protects base-only includes (e.g. ops/ci/release.yml) when touched in diff
        // - MR itself adding include:local: ci/coverage.yml passes safe drift (README.md / docs/new.md)
        // - remote-only ci_config_path fails closed on invalid base lint; local ci config allows fixing broken base lint
        let with_release_inc = json!([
            { "type": "local", "location": ".gitlab/ci/static.yml", "context_project": "charon/charon" },
            { "type": "local", "location": "ops/ci/release.yml", "context_project": "charon/charon" }
        ]);
        let with_cov_inc = json!([
            { "type": "local", "location": ".gitlab/ci/static.yml", "context_project": "charon/charon" },
            { "type": "local", "location": "ci/coverage.yml", "context_project": "charon/charon" }
        ]);
        let f1_diff_marker_and_yml = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [
                diff_entry("release.flag", true, false, false),
                diff_entry("ops/ci/release.yml", false, false, false)
            ]
        });
        for (tag, cfg_p, h_inc, b_inc, b_valid, diffs_v, want_ok) in [
            ("f1-1a-both", None, default_includes.clone(), with_release_inc, true, f1_diff_marker_and_yml, false),
            ("f1-mr-add-inc-readme-ok", None, with_cov_inc.clone(), default_includes.clone(), true, one_diff_flags("README.md", false, false, false), true),
            ("f1-mr-add-inc-newdoc-ok", None, with_cov_inc.clone(), default_includes.clone(), true, one_diff_flags("docs/new.md", true, false, false), true),
            ("f1-mr-add-inc-cov-touched", None, with_cov_inc, default_includes.clone(), true, one_diff_flags("ci/coverage.yml", false, false, false), false),
            ("f1-local-base-invalid-ok", None, default_includes.clone(), default_includes.clone(), false, one_diff_flags("docs/other.md", false, false, false), true),
            ("f1-remote-base-invalid", Some("ci/remote.yml@other/project"), default_includes.clone(), default_includes.clone(), false, one_diff_flags("docs/other.md", false, false, false), false),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess(&sess);
            let res = verify_gitlab_job_with_api(
                &make_args(&sess),
                make_9252_api(Api9252Opts {
                    mr_obj: make_mr("opened", "wa-tg-tun", false, None),
                    ci_cfg_path: cfg_p,
                    head_includes: h_inc,
                    base_includes: Some(b_inc),
                    base_lint_valid: b_valid,
                    merge_base_id: p1_default.clone(),
                    head_compare_diffs: diffs_v,
                    landed_compare_diffs: None,
                    job_head_sha: None,
                }),
            );
            if want_ok {
                assert_eq!(res["ok"], json!(true), "{} must pass: {}", tag, res);
            } else {
                assert_err(res, "mr_ci_config_modified");
            }
        }

        // Round 3 Findings 2 & 3 regression tests in real HEAD tree:
        // - Transitive MR-only nested includes (root -> ci/mr.yml -> ci/nested-cov.yml + rules:exists nested.flag)
        // - Exact rules:exists truth-value change detection (Dockerfile edit vs delete, markers/extra.flag vs markers/keep.flag)
        let wt_cond_rel = "codex-worktrees/daily-gitlab-cond-813";
        let wt_cond = main_repo.join(wt_cond_rel);
        run_git_ok(
            &main_repo,
            &["worktree", "add", "-b", "in/cond-include-813", wt_cond_rel],
        );
        let wt_cond_s = rio::normalize_path(&wt_cond.to_string_lossy());
        fs::create_dir_all(wt_cond.join("deploy/nomad")).unwrap();
        fs::create_dir_all(wt_cond.join("ci/jobs")).unwrap();
        fs::create_dir_all(wt_cond.join("markers")).unwrap();
        let cond_migr = wt_cond.join("deploy/nomad/charon-nomad-migrate.sh");
        fs::write(&cond_migr, "#!/bin/sh\necho cond autoscaler\n").unwrap();
        fs::write(wt_cond.join("Dockerfile"), "FROM node:24-slim\n").unwrap();
        fs::write(wt_cond.join("markers/keep.flag"), "1\n").unwrap();
        fs::write(
            wt_cond.join("ci/mr.yml"),
            concat!(
                "include:\n",
                "  - local: ci/nested-cov.yml\n",
                "  - local: \"ci/jobs/*.yml\"\n",
                "  - local: ci/billing.yml\n",
                "    rules:\n",
                "      - changes:\n",
                "          paths:\n",
                "            - \"services/billing/**\"\n",
                "          compare_to: refs/tags/ci-baseline\n",
                "  - local: ci/nested-cond.yml\n",
                "    rules:\n",
                "      - exists:\n",
                "          - nested.flag\n",
            ),
        )
        .unwrap();
        fs::write(wt_cond.join("ci/jobs/build.yml"), "job:\n  script: [\"echo job\"]\n").unwrap();
        fs::write(wt_cond.join("ci/nested-cov.yml"), "cov:\n  script: [\"echo cov\"]\n").unwrap();
        fs::write(wt_cond.join("ci/nested-cond.yml"), "ncond:\n  script: [\"echo ncond\"]\n").unwrap();
        fs::write(
            wt_cond.join(".gitlab-ci.yml"),
            concat!(
                "include:\n",
                "  - local: .gitlab/ci/static.yml\n",
                "  - local: ci/mr.yml\n",
                "    rules:\n",
                "      - if: '$CI_PIPELINE_SOURCE == \"merge_request_event\"'\n",
                "  - local: ops/ci/docker.yml\n",
                "    rules:\n",
                "      - exists:\n",
                "          - Dockerfile\n",
                "  - local: ops/ci/markers.yml\n",
                "    rules:\n",
                "      - exists:\n",
                "          - \"markers/*.flag\"\n",
                "  - local: ops/ci/release.yml\n",
                "    rules:\n",
                "      - exists:\n",
                "          - release.flag\n",
                "  - local: ops/ci/strict.yml\n",
                "    rules:\n",
                "      - exists:\n",
                "          - skip-strict.flag\n",
                "        when: never\n",
                "      - when: always\n",
                "  - local: ops/ci/zero.yml\n",
                "    rules:\n",
                "    - exists:\n",
                "      - zero-indent.flag\n",
                "  - project: charon/charon\n",
                "    ref: v1.2.3\n",
                "    file: ci/pinned.yml\n",
            ),
        )
        .unwrap();
        run_git_ok(&wt_cond, &["add", "."]);
        run_git_ok(&wt_cond, &["commit", "-m", "ci: transitive and conditional includes"]);
        let head_cond = rio::git_head_oid(&wt_cond.to_string_lossy());
        let cond_migr_s = rio::normalize_path(&cond_migr.to_string_lossy());
        let fp_cond = cwg_common::content_fingerprint(
            std::slice::from_ref(&cond_migr_s),
            cwg_common::MAX_FINGERPRINT_FILE_BYTES,
        );
        let cond_resolved_includes = json!([
            { "type": "local", "location": ".gitlab/ci/static.yml", "context_project": "charon/charon" },
            { "type": "file", "location": "ci/pinned.yml", "extra": { "project": "charon/charon", "ref": "v1.2.3" }, "context_project": "charon/charon" }
        ]);
        let pinned_and_doc = json!({
            "compare_timeout": false,
            "overflow": false,
            "diffs": [
                diff_entry("ci/pinned.yml", false, false, false),
                diff_entry("docs/other.md", false, false, false)
            ]
        });
        for (tag, diffs_v, want_ok) in [
            ("f2-nested-cov", one_diff_flags("ci/nested-cov.yml", false, false, false), false),
            ("f2-nested-flag", one_diff_flags("nested.flag", true, false, false), false),
            ("f3-docker-edit-ok", one_diff_flags("Dockerfile", false, false, false), true),
            ("f3-docker-delete", one_diff_flags("Dockerfile", false, true, false), false),
            ("f3-release-create", one_diff_flags("release.flag", true, false, false), false),
            ("f3-strict-create", one_diff_flags("skip-strict.flag", true, false, false), false),
            ("f3-zero-indent-create", one_diff_flags("zero-indent.flag", true, false, false), false),
            ("f3-markers-extra-ok", one_diff_flags("markers/extra.flag", true, false, false), true),
            ("f3-markers-keep-del", one_diff_flags("markers/keep.flag", false, true, false), false),
            ("f3-pinned-ok", pinned_and_doc, true),
            ("r4-changes-billing-hit", one_diff_flags("services/billing/index.js", false, false, false), false),
            ("r4-glob-jobs-hit", one_diff_flags("ci/jobs/new-job.yml", true, false, false), false),
            ("r4-glob-unrelated-yml-ok", one_diff_flags("docs/examples/settings.yml", false, false, false), true),
        ] {
            let sess = format!("sess-anom-925290f4-{}", tag);
            setup_sess_in(&sess, &wt_cond_s, &cond_migr_s, &fp_cond);
            let res = verify_gitlab_job_with_api(
                &CliArgs {
                    session: sess,
                    cwd: wt_cond_s.clone(),
                    gitlab_job: 132091,
                    check_id: None,
                    remote: "origin".into(),
                    dry_run: false,
                    pretty: false,
                },
                make_9252_api(Api9252Opts {
                    mr_obj: make_mr_for(&head_cond, "opened", "wa-tg-tun", false, None),
                    ci_cfg_path: None,
                    head_includes: cond_resolved_includes.clone(),
                    base_includes: None,
                    base_lint_valid: true,
                    merge_base_id: p1_default.clone(),
                    head_compare_diffs: diffs_v,
                    landed_compare_diffs: None,
                    job_head_sha: Some(head_cond.clone()),
                }),
            );
            if want_ok {
                assert_eq!(res["ok"], json!(true), "{} must pass: {}", tag, res);
            } else {
                assert_err(res, "mr_ci_config_modified");
            }
        }
    }
}
