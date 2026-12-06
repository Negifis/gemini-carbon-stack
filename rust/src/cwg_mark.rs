use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::cwg_common;
use crate::rio::{self, json_truthy, meta_mtime_ns, sha256_hex};
use crate::win32_sqlite::{is_link_or_junction, now_sec, run_command_with_job};

pub const EDIT_TOOLS: &[&str] = &[
    "edit_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "write_to_file",
];
pub const SHELL_TOOLS: &[&str] = &["run_command"];
pub const CHECK_KIND_BG_LAUNCH: &str = "bg_launch";
pub const CHECK_KIND_CHECK: &str = "check";
pub const CHECK_KIND_UNCERTAIN: &str = "uncertain_check";
pub const CHECK_KIND_SKIPPED: &str = "check_skipped";

const CHECKS_LEDGER_MAX_BYTES: u64 = 2_000_000;

const NON_GIT_SCAN_MAX_FILES: usize = 400;
const NON_GIT_SCAN_MAX_DEPTH: usize = 4;
const MAX_HASHED_SNAPSHOT_BYTES: u64 = cwg_common::MAX_FINGERPRINT_FILE_BYTES;
const MAX_VAR_VALUE_LEN: usize = 1024;
const MAX_EXPANDED_SEG_LEN: usize = 8192;
const CLAIM_TTL_SECONDS: f64 = 600.0;
const ANON_SNAP_TTL_SECONDS: f64 = 3600.0;
const MAX_ANON_SNAP_QUEUE: usize = 16;

const NON_GIT_SKIP_DIRS: &[&str] = &[
    ".git",
    ".gemini",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "test-results",
    "playwright-report",
    "blob-report",
    ".playwright",
];

const PS_BOOL_SWITCHES: &[&str] = &[
    "-force",
    "-recurse",
    "-r",
    "-confirm",
    "-whatif",
    "-passthru",
    "-verbose",
    "-debug",
    "-noclobber",
    "-append",
    "-nonewline",
    "-asbytestream",
    "-raw",
    "-container",
];

const PS_NON_PATH_VALUE_FLAGS: &[&str] = &[
    "-itemtype",
    "-type",
    "-value",
    "-encoding",
    "-erroraction",
    "-ea",
    "-warningaction",
    "-wa",
    "-informationaction",
    "-outvariable",
    "-ov",
    "-errorvariable",
    "-ev",
    "-filter",
    "-include",
    "-exclude",
    "-depth",
    "-delimiter",
    "-stream",
];

const PS_PATH_FLAGS: &[&str] = &["-path", "-p", "-literalpath", "-lp", "-filepath"];
const PS_DEST_FLAGS: &[&str] = &["-destination", "-dest", "-destinationpath"];

fn exe_pat_followed_by_space(names_pat: &str, ext_pat: &str, allow_dq_vars: bool) -> String {
    // INVARIANT: Allow quoted/path-qualified Windows executables while keeping `dq_char` branches disjoint (O(N)) and blocking `$`/backticks on allowlists.
    let dq_char = if allow_dq_vars {
        r#"(?:`[^\r\n]|""|[^"`\r\n])"#
    } else {
        r#"[^"`$\r\n]"#
    };
    let dq_sep = if allow_dq_vars { r"`?[/\\]" } else { r"[/\\]" };
    format!(
        r#"(?:'(?:(?:''|[^'\r\n])*[/\\])?(?:{names}){ext}'|"(?:{dq_char}*{dq_sep})?(?:{names}){ext}"|(?:[^\s|;&"'`$()\r\n]*[/\\])?(?:{names}){ext})"#,
        names = names_pat,
        ext = ext_pat,
        dq_char = dq_char,
        dq_sep = dq_sep,
    )
}

fn exe_pat_split_groups(names_pat: &str, ext_pat: &str, allow_dq_vars: bool) -> String {
    let dq_char = if allow_dq_vars {
        r#"(?:`[^\r\n]|""|[^"`\r\n])"#
    } else {
        r#"[^"`$\r\n]"#
    };
    let dq_sep = if allow_dq_vars { r"`?[/\\]" } else { r"[/\\]" };
    format!(
        r#"(?:(?P<q>'(?:(?:''|[^'\r\n])*[/\\])?(?:{names}){ext}'|"(?:{dq_char}*{dq_sep})?(?:{names}){ext}")|(?P<u>(?:[^\s|;&"'`$()\r\n]*[/\\])?(?:{names}){ext}))"#,
        names = names_pat,
        ext = ext_pat,
        dq_char = dq_char,
        dq_sep = dq_sep,
    )
}

fn py_interp_pat(allow_dq_vars: bool) -> String {
    let py_tok = exe_pat_followed_by_space(r"python(?:\d+(?:\.\d+)?)?", r"(?:\.exe)?", allow_dq_vars);
    let launcher_tok = exe_pat_followed_by_space("py", r"(?:\.exe)?", allow_dq_vars);
    format!(r"(?:{}|{}(?:\s+-3(?:\.\d+)?)?)", py_tok, launcher_tok)
}

const EXT_PY: &str = r"\.py";
const EXT_CMD_EXE: &str = r"(?:\.cmd|\.exe)?";
const PS_DQ_PAT: &str = r#""(?:`[\s\S]|""|[^"`])*""#;
const PS_SQ_PAT: &str = r"'(?:''|[^'])*'";
const PS_SAFE_BARE_PAT: &str = r"[A-Za-z0-9_./\\:-]+";
const PS_VAR_NAME_PAT: &str = r"[A-Za-z_]\w*(?::[A-Za-z_]\w*)?";
const PS_DQ_LITERAL_PAT: &str = r#""[^"`$]*""#;
const PS_MUT_CLAUSE_LEADER: &str = r"\A\s*(?:\$[A-Za-z_]\w*\s*=\s*)?(?:\$null\s*\|\s*)?(?:&\s*)?";
const CONTINUITY_BK_SUB: &str = r"(?:checkpoint|show|handoff)\b";
const CODEX_LANE_BK_SUB: &str = r"(?:check|status|reset|review|dispose)\b";
const CHAT_BUS_BK_SUB: &str = r"(?:wait|inbox|list|read|search|send|reply|configure|status)\b";
const WT_RO_SUB: &str = r"(?:audit|status)\b";
const WT_MUT_TAIL: &str = r"[^\r\n;|&]*\b(?:snapshot|remove|restore)\b";
const CHIP_MUT_TAIL: &str = r"[^\r\n;|&]*--merge\b";

fn cache_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // INVARIANT: Playwright output dirs (`test-results`, `playwright-report`, `blob-report`, `.playwright`) are intentionally omitted here and filtered untracked-only (`??`) via `cwg_common::is_untracked_test_output_path` so tracked/committed files under those directories stay gated.
        Regex::new(
            r"(?i)(^|/)(__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.coverage|node_modules/\.cache|\.swarm)(/|$)|\.(?:pyc|tokenade-original)$",
        )
        .expect("cache_path_re")
    })
}

fn bookkeeping_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let py = py_interp_pat(false);
        let bk_scripts = exe_pat_followed_by_space(
            "carbon_memory|gate_inbox|chip_handoff|swarm_cache|swarm_ctl",
            EXT_PY,
            false,
        );
        let continuity = exe_pat_followed_by_space("continuity", EXT_PY, false);
        let codex_lane = exe_pat_followed_by_space("codex_lane", EXT_PY, false);
        let chat_bus_py = exe_pat_followed_by_space("chat_bus_cli", EXT_PY, false);
        let carbon_stack_bin = exe_pat_followed_by_space("carbon-stack", r"(?:\.exe)?", false);
        let chat_bus_bin = exe_pat_followed_by_space("chat-bus", r"(?:\.exe)?", false);
        let bk_tail = format!(r#"(?:\s+(?:[^|;&\r\n"']|{}|{})*)?"#, PS_DQ_PAT, PS_SQ_PAT);
        let pat = format!(
            r"(?i)\A\s*(?:\$null\s*\|\s*)?(?:&\s*)?(?:{py}\s+(?:-(?:X\s+utf8|[uBEsSO])\s+)*(?:{bk}|(?:{cont}\s+{cont_sub}|{cl}\s+{cl_sub}|{cb_py}\s+{cb_sub}))|{cs}\s+(?:(?:carbon[-_]memory|gate[-_]inbox|chip[-_]handoff|swarm[-_]cache|swarm[-_]ctl)\b|continuity\s+{cont_sub}|codex[-_]lane\s+{cl_sub})|{cb}\s+{cb_sub}){tail}\z",
            py = py,
            bk = bk_scripts,
            cont = continuity,
            cl = codex_lane,
            cb_py = chat_bus_py,
            cs = carbon_stack_bin,
            cb = chat_bus_bin,
            cont_sub = CONTINUITY_BK_SUB,
            cl_sub = CODEX_LANE_BK_SUB,
            cb_sub = CHAT_BUS_BK_SUB,
            tail = bk_tail,
        );
        Regex::new(&pat).expect("bookkeeping_cmd_re")
    })
}

pub fn nav_segment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A\s*(?:cd|chdir|Set-Location|sl|Push-Location|pushd|Pop-Location|popd)\b(?:\s+[^|;&\r\n]*)?\z",
        )
        .expect("nav_segment_re")
    })
}

fn ps_safe_filter_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A\s*(?:Select-Object|select|Where-Object|where|Measure-Object|measure|Sort-Object|sort|Format-Table|ft|Format-List|fl|Out-String|ConvertFrom-Json|ConvertTo-Json|Get-Unique)\b(?:\s+[^|;&\r\n]*)?\z",
        )
        .expect("ps_safe_filter_re")
    })
}

fn read_only_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let py = py_interp_pat(false);
        let git_tok = exe_pat_followed_by_space("git", r"(?:\.exe)?", false);
        let rg_tok = exe_pat_followed_by_space("rg", r"(?:\.exe)?", false);
        let codex_tok = exe_pat_followed_by_space("codex", EXT_CMD_EXE, false);
        let agy_tok = exe_pat_followed_by_space("agy", EXT_CMD_EXE, false);
        let tokenade_tok = exe_pat_followed_by_space("tokenade", EXT_CMD_EXE, false);
        let ro_scripts = exe_pat_followed_by_space("code_search|stack_doctor", EXT_PY, false);
        let wt_guard = exe_pat_followed_by_space("worktree_guard", EXT_PY, false);
        let cs_tok = exe_pat_followed_by_space("carbon-stack", r"(?:\.exe)?", false);
        let pat = format!(
            r#"(?i)\A\s*(?:\$null\s*\|\s*)?(?:(?:(?:&\s*)?{git}\s+(?:--no-pager\s+)?(?:-C\s+["']?[^"'|;&\r\n]+["']?\s+)?(?:status|diff|log|show|rev-parse|ls-files|ls-tree|check-ignore|remote\s+-v|worktree\s+list)|(?:&\s*)?{rg}|findstr(?:\.exe)?\b|where(?:\.exe)?\b|Get-ChildItem\b|gci\b|Get-Content\b|gc\b|Select-String\b|sls\b|Get-Command\b|gcm\b|Test-Path\b|Get-Item\b|gi\b|Get-ItemProperty\b|gp\b|Get-ItemPropertyValue\b|gpv\b|Get-CimInstance\b|gcim\b|Get-WmiObject\b|gwmi\b|Get-WinEvent\b|Get-EventLog\b|Get-Process\b|gps\b|Get-Service\b|gsv\b|Get-Location\b|gl\b|Write-Output\b|(?:&\s*)?{codex}\s+(?:--version|login\s+status|exec\b[^|;&\r\n]*-s\s+read-only\b)|(?:&\s*)?{agy}\s+(?:--help|--version|plugin\s+(?:list|help)|mcp\s+(?:list|help)|models\b)|(?:&\s*)?{tok}\s+(?:--version|--help|help|map|query|skeleton|semantic|ask|sem|impact|search|web|read|expand-ref|gain|dashboard|healthcheck|detect|measure|statusline)\b|(?:&\s*)?{py}\s+(?:-(?:X\s+utf8|[uBEsSO])\s+)*(?:{ro}|{wt}\s+{wt_ro})|(?:&\s*)?{cs}\s+(?:code[-_]search\b|stack[-_]doctor\b|worktree[-_]guard\s+{wt_ro}))(?:\s+[^|;&\r\n]*)?|(?:&\s*)?{git}\s+(?:--no-pager\s+)?(?:-C\s+["']?[^"'|;&\r\n]+["']?\s+)?branch(?:\s+(?:--list|-l|-a|--all|-r|--remotes|-v|-vv|--show-current|--no-color))*)\z"#,
            git = git_tok,
            rg = rg_tok,
            codex = codex_tok,
            agy = agy_tok,
            tok = tokenade_tok,
            py = py,
            ro = ro_scripts,
            wt = wt_guard,
            cs = cs_tok,
            wt_ro = WT_RO_SUB,
        );
        Regex::new(&pat).expect("read_only_cmd_re")
    })
}

fn node_script_arg_pat(basename_pat: &str) -> String {
    // SAFETY: Support relative, Windows drive (`C:\`), POSIX absolute (`/`), dot-dir (`.gemini\`), and matched quoted paths while rejecting `..` traversal segments, unmatched quotes, and `$`/backtick expansion.
    let rp = r"(?:[A-Za-z]:[/\\]|[/\\]|\.[/\\])?";
    let bare_dir = r"(?:(?:[A-Za-z0-9_][A-Za-z0-9_.-]*|\.[A-Za-z0-9_][A-Za-z0-9_.-]*)[/\\])*";
    let dq_dir = r"(?:(?:[A-Za-z0-9_][A-Za-z0-9_ .'-]*|\.[A-Za-z0-9_][A-Za-z0-9_ .'-]*)[/\\])*";
    let sq_dir = r"(?:(?:[A-Za-z0-9_](?:''|[A-Za-z0-9_ .-])*|\.[A-Za-z0-9_](?:''|[A-Za-z0-9_ .-])*)[/\\])*";
    format!(
        r#"(?:"{rp}{dq}{b}"|'{rp}{sq}{b}'|{rp}{bd}{b})(?:\z|[\s|;&])"#,
        rp = rp,
        dq = dq_dir,
        sq = sq_dir,
        bd = bare_dir,
        b = basename_pat,
    )
}

fn validation_non_runner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // WORKAROUND: `install_diag_tail` uses `\s` after `install.py\s+` instead of `(?<!\S)`, preserving exact boundary without lookbehind.
        let py = py_interp_pat(false);
        let ruff = exe_pat_followed_by_space("ruff", r"(?:\.exe)?", false);
        let install = exe_pat_followed_by_space("install", EXT_PY, false);
        let mcp_exec = exe_pat_followed_by_space("mcp_env_exec", EXT_PY, false);
        let cs = exe_pat_followed_by_space("carbon-stack", r"(?:\.exe)?", false);
        let agy = exe_pat_followed_by_space("agy", EXT_CMD_EXE, false);
        let node = exe_pat_followed_by_space("node", r"(?:\.exe)?", false);
        let node_test_arg = node_script_arg_pat(
            r"(?:test[-_][A-Za-z0-9_.-]*|[A-Za-z0-9_][A-Za-z0-9_.-]*[-_.]tests?|[A-Za-z0-9_][A-Za-z0-9_.-]*\.spec)\.(?:c?js|mjs)",
        );
        let pat = format!(
            r#"(?i)\A\s*(?:\$null\s*\|\s*)?(?:&\s*)?(?:{ruff}\s+check\b|{py}\s+(?:-(?:X\s+utf8|[uBEsSO])\s+)*(?:-m\s+(?:pytest|unittest|py_compile|compileall|mypy|ruff|flake8)\b|{inst}\s+(?:[^\r\n|;&]*\s)?(?:--diagnose|--dry-run)(?:\z|[\s|;&])|{mcp}\s+--semgrep-scan\b)|{cs}\s+install\s+(?:[^\r\n|;&]*\s)?(?:--diagnose|--dry-run)(?:\z|[\s|;&])|(?:uvx(?:\.exe)?\s+(?:--offline\s+)?--from\s+semgrep\s+)?semgrep(?:\.exe)?\s+(?:--legacy\s+)?scan\b|{node}\s+(?:(?:--no-warnings|--(?:no-)?experimental-[A-Za-z0-9_-]+)\s+)*(?:(?:--test|--check)(?:\z|[\s|;&])|{node_test_arg})|deno(?:\.exe)?\s+(?:test|check|lint)(?:\z|[\s|;&])|(?:flutter|dart)(?:\.bat|\.exe)?\s+(?:test|analyze)\b|cargo(?:\.exe)?\s+(?:\+[A-Za-z0-9._-]+\s+)?(?:test|check|clippy)\b|go(?:\.exe)?\s+(?:test|vet)\b|dotnet(?:\.exe)?\s+(?:test|build)\b|{agy}\s+plugin\s+validate\b)"#,
            ruff = ruff,
            py = py,
            inst = install,
            mcp = mcp_exec,
            cs = cs,
            agy = agy,
            node = node,
            node_test_arg = node_test_arg,
        );
        Regex::new(&pat).expect("validation_non_runner_re")
    })
}

const EXTENDED_VALIDATION_VERBS: &[&str] = &["validate", "verify", "check", "lint"];

fn extended_gate_validation_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // SAFETY: Gate check tracking recognizes additional standalone Node validation scripts (`validate`/`verify`/`check`/`lint`) WITHOUT widening `classify_shell_command` (File Ownership Guard).
        let node = exe_pat_followed_by_space("node", r"(?:\.exe)?", false);
        let node_verbs = EXTENDED_VALIDATION_VERBS.join("|");
        let node_val_arg = node_script_arg_pat(&format!(
            r"(?:(?:{nv})(?:[-_][A-Za-z0-9_.-]*)?|[A-Za-z0-9_][A-Za-z0-9_.-]*[-_.](?:{nv}))\.(?:c?js|mjs)",
            nv = node_verbs,
        ));
        let pat = format!(
            r#"(?i)\A\s*(?:\$null\s*\|\s*)?(?:&\s*)?{node}\s+(?:(?:--no-warnings|--(?:no-)?experimental-[A-Za-z0-9_-]+)\s+)*{node_val_arg}"#,
            node = node,
            node_val_arg = node_val_arg,
        );
        Regex::new(&pat).expect("extended_gate_validation_re")
    })
}

fn extended_pkg_script_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // SAFETY: Gate check tracking only accepts package-manager `validate|verify` scripts after verifying the script exists in the resolved nearest `package.json` (eliminating `.npmrc` `if-present=true` silent exit-0 skips) without widening File Ownership Guard.
        let s = r"(?:[A-Za-z0-9_.-]+:)*(?:validate|verify)(?:[:_-][A-Za-z0-9_:.-]+)*";
        let pat = format!(
            r#"(?i)\A\s*(?:\$null\s*\|\s*)?(?:&\s*)?(?:bun(?:\.exe)?\s+run|npm(?:\.cmd)?\s+run|(?:pnpm|yarn)(?:\.cmd)?(?:\s+run)?)\s+(?:'(?P<sq>{s})'|"(?P<dq>{s})"|(?P<bare>{s}))(?P<tail>(?:\z|[\s|;&][\s\S]*))"#,
            s = s,
        );
        Regex::new(&pat).expect("extended_pkg_script_re")
    })
}

fn double_dash_sep_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:\A|\s)--(?:\z|\s)").expect("double_dash_sep_re"))
}

fn nav_target_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // SAFETY: Accept only native PowerShell directory-change syntax (at most one `-LiteralPath`/`-Path` flag; never cmd.exe `/d`, which PowerShell rejects while continuing in the original directory).
        Regex::new(
            r#"(?i)\A\s*(?:cd|chdir|Set-Location|sl|Push-Location|pushd)\s+(?:(?:-LiteralPath|-Path)\s+)?(?:'(?P<sq>(?:''|[^'])+)'|"(?P<dq>[^"$`\r\n]+)"|(?P<bare>[^\s|;&"'`$()\r\n/-][^\s|;&"'`$()\r\n]*))\s*\z"#,
        )
        .expect("nav_target_re")
    })
}

fn advance_shell_nav_cwd(prev_cwd: Option<PathBuf>, seg: &str) -> Option<PathBuf> {
    // SAFETY: Advance per-segment shell cwd only for valid literal PowerShell navigation targets (never `git -C` or `cd /d`); fail closed (`None`) on `Pop-Location`, bare `cd`, wildcards, variables, drive-relative paths (`C:` / `C:sub`), or non-existent dirs so package-script verification inspects the exact executing package.
    let caps = nav_target_re().captures(seg)?;
    let raw = if let Some(m) = caps.name("sq") {
        m.as_str().replace("''", "'")
    } else if let Some(m) = caps.name("dq") {
        m.as_str().to_string()
    } else {
        caps.name("bare")?.as_str().to_string()
    };
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let is_drive_relative = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'\\' | b'/'));
    if trimmed.is_empty()
        || trimmed == "-"
        || trimmed == "+"
        || trimmed.starts_with('~')
        || is_drive_relative
        || trimmed
            .chars()
            .any(|ch| matches!(ch, '$' | '`' | '*' | '?' | '[' | ']'))
    {
        return None;
    }
    let p = Path::new(trimmed);
    let resolved = if p.is_absolute() {
        p.to_path_buf()
    } else {
        prev_cwd?.join(p)
    };
    resolved.is_dir().then(|| rio::resolve_abs_path(&resolved))
}

struct LazyShellCwd<'a> {
    base: Option<&'a str>,
    nav_segs: Vec<&'a str>,
    resolved: Option<Option<PathBuf>>,
}

impl<'a> LazyShellCwd<'a> {
    fn new(base: Option<&'a str>) -> Self {
        Self {
            base,
            nav_segs: Vec::new(),
            resolved: None,
        }
    }

    fn push_nav(&mut self, seg: &'a str) {
        if let Some(ref mut cur) = self.resolved {
            *cur = advance_shell_nav_cwd(cur.take(), seg);
        } else {
            self.nav_segs.push(seg);
        }
    }

    fn current(&mut self) -> Option<&Path> {
        let cur = self.resolved.get_or_insert_with(|| {
            let mut c = initial_shell_cwd(self.base);
            for seg in self.nav_segs.drain(..) {
                c = advance_shell_nav_cwd(c, seg);
            }
            c
        });
        cur.as_deref()
    }
}

fn ini_unsafe(raw: &str) -> String {
    // INVARIANT: Mirror npm's `ini` (`lib/ini.js:unsafe`) so quoted keys/values (`"workspaces"=true`, `'workspaces'=true`, JSON `\uXXXX` escapes, inline `;`/`#` comments, and `\\`/`\;`/`\#` escapes) decode identically to `@npmcli/config`.
    let val = raw.trim();
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        return serde_json::from_str::<String>(val)
            .unwrap_or_else(|_| val[1..val.len() - 1].to_string());
    }
    if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
        let inner = &val[1..val.len() - 1];
        return serde_json::from_str::<String>(inner).unwrap_or_else(|_| inner.to_string());
    }
    let mut out = String::with_capacity(val.len());
    let mut esc = false;
    for ch in val.chars() {
        if esc {
            if matches!(ch, '\\' | ';' | '#') {
                out.push(ch);
            } else {
                out.push('\\');
                out.push(ch);
            }
            esc = false;
        } else if matches!(ch, ';' | '#') {
            break;
        } else if ch == '\\' {
            esc = true;
        } else {
            out.push(ch);
        }
    }
    if esc {
        out.push('\\');
    }
    out.trim().to_string()
}

fn npmrc_kv_redirects_target(key: &str, val: Option<&str>) -> bool {
    match key {
        "workspaces" | "ws" | "recursive" | "global" | "g" | "include-workspace-root" | "iwr"
        | "ignore-scripts" => !matches!(
            val,
            Some("" | "false" | "0" | "no" | "off" | "null")
        ),
        "location" | "l" => !matches!(val, Some("project" | "user" | "")),
        "workspace" | "w" | "filter" | "dir" | "cwd" => !matches!(val, Some("" | "null")),
        _ => false,
    }
}

fn npmrc_file_redirects_target(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if meta.len() > 262_144 {
        return true;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return true;
    };
    let clean_text = text.trim_start_matches('\u{feff}');
    for raw_line in clean_text.split(['\r', '\n']) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            continue;
        }
        // SAFETY: `@npmcli/config` substitutes `${ENV}` inside both `.npmrc` keys and values; fail closed on any `${` interpolation rather than guessing runtime env expansion.
        if line.contains("${") {
            return true;
        }
        let (key_part, val_opt) = match line.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (line, None),
        };
        let mut key_dec = ini_unsafe(key_part);
        let val_dec = val_opt.map(ini_unsafe);
        if key_dec.contains("${") || val_dec.as_deref().is_some_and(|v| v.contains("${")) {
            return true;
        }
        if key_dec.len() > 2 && key_dec.ends_with("[]") {
            key_dec.truncate(key_dec.len() - 2);
        }
        let key = key_dec.to_ascii_lowercase();
        let val = val_dec.map(|v| v.to_ascii_lowercase());
        if matches!(key.as_str(), "userconfig" | "globalconfig") {
            if !matches!(val.as_deref(), Some("" | "null")) {
                return true;
            }
            continue;
        }
        if npmrc_kv_redirects_target(&key, val.as_deref()) {
            return true;
        }
    }
    false
}

fn npmrc_redirects_pkg_target(cmd_cwd: &Path, pkg_dir: &Path) -> bool {
    // SAFETY: Fail closed when env or any active `.npmrc` (project/ancestor/user/global) enables `workspaces`, `workspace`, `recursive`, `filter`, `ignore-scripts`, `dir`/`cwd`, `global`, or `${ENV}` redirection, because npm/pnpm can redirect `run <script>` into child packages lacking the script and exit 0 under `if-present=true`.
    let mut env_rc_paths: Vec<PathBuf> = Vec::new();
    for (k, v) in std::env::vars() {
        const PREFIX: &str = "NPM_CONFIG_";
        if k.len() <= PREFIX.len() || !k.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes()) {
            continue;
        }
        let norm_key = k[PREFIX.len()..].to_ascii_lowercase().replace('_', "-");
        if matches!(norm_key.as_str(), "userconfig" | "globalconfig") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                env_rc_paths.push(PathBuf::from(trimmed));
            }
            continue;
        }
        let low_v = v.trim().to_ascii_lowercase();
        if npmrc_kv_redirects_target(&norm_key, Some(low_v.as_str())) {
            return true;
        }
    }
    let mut seen_rc: HashSet<String> = HashSet::new();
    let mut check_rc = |p: PathBuf| -> bool {
        let key = rio::fold_path(&p.to_string_lossy());
        seen_rc.insert(key) && npmrc_file_redirects_target(&p)
    };
    for p in env_rc_paths {
        if check_rc(p) {
            return true;
        }
    }
    let mut cur = Some(cmd_cwd);
    let mut reached_pkg = false;
    for _ in 0..32 {
        let Some(dir) = cur else {
            break;
        };
        if dir == pkg_dir {
            reached_pkg = true;
        }
        if check_rc(dir.join(".npmrc")) {
            return true;
        }
        if reached_pkg && dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    if check_rc(rio::home_dir().join(".npmrc")) {
        return true;
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        let t = appdata.trim();
        if !t.is_empty() && check_rc(PathBuf::from(t).join("npm").join("etc").join("npmrc")) {
            return true;
        }
    }
    false
}

fn package_json_defines_script(cmd_cwd: &Path, script_name: &str) -> bool {
    if script_name.is_empty() {
        return false;
    }
    let mut cur = Some(cmd_cwd);
    for _ in 0..32 {
        let Some(dir) = cur else {
            break;
        };
        let pkg_path = dir.join("package.json");
        if pkg_path.is_file() {
            // INVARIANT: Stop at the nearest ancestor `package.json` (`localPrefix`), short-circuit if the script is missing/empty, then reject workspace-redirected configs (`.npmrc`/env) so child packages missing the script can never silently exit 0 under `if-present=true`.
            let defined = rio::read_json(&pkg_path)
                .and_then(|v| {
                    v.get("scripts")
                        .and_then(Value::as_object)
                        .and_then(|scripts| scripts.get(script_name))
                        .and_then(Value::as_str)
                        .map(|body| !body.trim().is_empty())
                })
                .unwrap_or(false);
            return defined && !npmrc_redirects_pkg_target(cmd_cwd, dir);
        }
        // INVARIANT: Mirror `@npmcli/config` `loadLocalPrefix` — a closer `node_modules` directory without `package.json` anchors `localPrefix` there instead of walking further up.
        if dir.join("node_modules").is_dir() {
            return false;
        }
        cur = dir.parent();
    }
    false
}

fn is_confirmed_extended_pkg_script(seg: &str, lazy_cwd: &mut LazyShellCwd<'_>) -> bool {
    let Some(caps) = extended_pkg_script_re().captures(seg) else {
        return false;
    };
    let tail = caps.name("tail").map_or("", |m| m.as_str());
    let before_dd = double_dash_sep_re()
        .find(tail)
        .map_or(tail, |m| &tail[..m.start()]);
    // SAFETY: Reject ANY package-manager argument/flag before `--` (covering npm `nopt` flag abbreviations like `--prefi`, `-w`, `--ws`, `--if-present`, pnpm `-r`/`--filter`, yarn `--cwd`, etc.) instead of maintaining a fragile option denylist.
    if !before_dd.trim().is_empty() {
        return false;
    }
    let script_name = caps
        .name("sq")
        .or_else(|| caps.name("dq"))
        .or_else(|| caps.name("bare"))
        .map(|m| m.as_str())
        .unwrap_or("");
    let Some(cwd) = lazy_cwd.current() else {
        return false;
    };
    package_json_defines_script(cwd, script_name)
}

fn if_present_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:\A|[\s"'])--if-present(?:\z|[=\s"'])"#).expect("if_present_flag_re")
    })
}

fn validation_runner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let runners = exe_pat_split_groups(r"pytest|py\.test|mypy|flake8", r"(?:\.exe)?", false);
        let pat = format!(r"(?i)\A\s*(?:\$null\s*\|\s*)?(?:&\s*)?{}", runners);
        Regex::new(&pat).expect("validation_runner_re")
    })
}

fn quoted_boundary_ok(after: &str) -> bool {
    match after.chars().next() {
        None => true,
        Some(c) => c.is_whitespace() || matches!(c, '|' | ';' | '&'),
    }
}

fn unquoted_boundary_ok(after: &str) -> bool {
    match after.chars().next() {
        None => true,
        Some(c) => !(c.is_alphanumeric() || matches!(c, '_' | '.' | '-')),
    }
}

fn exe_caps_boundary_ok(caps: &regex::Captures<'_>, full_str: &str) -> bool {
    let end = caps.get(0).map_or(full_str.len(), |m| m.end());
    let after = &full_str[end..];
    if caps.name("q").is_some() {
        quoted_boundary_ok(after)
    } else {
        unquoted_boundary_ok(after)
    }
}

fn semgrep_autofix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\A|\s)(?:--autofix(?:\z|=|\s)|-a(?:\z|\s))").expect("semgrep_autofix_re")
    })
}

fn benign_ps_env_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\A\s*\$(?:env:(?P<env>[A-Za-z_][A-Za-z0-9_]*)|(?P<pref>ErrorActionPreference|ProgressPreference|WarningPreference|VerbosePreference|InformationPreference|PSNativeCommandUseErrorActionPreference))\s*=\s*(?P<val>'(?:''|[^'])*'|"(?:""|[^"$`\r\n])*"|\$true|\$false|\$null|[A-Za-z0-9_./:\\;-]+)\s*\z"#,
        )
        .expect("benign_ps_env_assign_re")
    })
}

fn is_bounded_uint_flag(tok: &str, prefix: &str, range: std::ops::RangeInclusive<u32>) -> bool {
    tok.strip_prefix(prefix).is_some_and(|raw| {
        raw.bytes().all(|b| b.is_ascii_digit())
            && raw.parse::<u32>().is_ok_and(|n| range.contains(&n))
    })
}

fn is_safe_node_option_token(tok: &str) -> bool {
    matches!(
        tok,
        "--no-experimental-webstorage"
            | "--experimental-vm-modules"
            | "--no-warnings"
            | "--no-deprecation"
    ) || is_bounded_uint_flag(tok, "--max-old-space-size=", 128..=131_072)
        || is_bounded_uint_flag(tok, "--max-semi-space-size=", 1..=4096)
}

fn is_safe_node_options_val(raw_rhs: &str) -> bool {
    // SAFETY: Allow only strictly non-code-executing, non-hook `NODE_OPTIONS` tokens (needed for Vitest under Node 26 `--no-experimental-webstorage`); block `-r`/`--require`/`--import`/`--loader`/`--eval`/`--inspect`/`--env-file` and all unknown flags.
    let trimmed = raw_rhs.trim();
    if trimmed.eq_ignore_ascii_case("$null") {
        return true;
    }
    let unq = if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        trimmed[1..trimmed.len() - 1].replace("\"\"", "\"")
    } else {
        trimmed.to_string()
    };
    if unq.chars().any(|c| !c.is_ascii() || c.is_ascii_control()) {
        return false;
    }
    unq.split_ascii_whitespace().all(is_safe_node_option_token)
}

fn is_benign_ps_env_assign(seg: &str) -> bool {
    // INVARIANT: Allow literal `$env:VAR=...` / PowerShell preference prefixes before validation runners while rejecting binary-search, loader-preload, compiler-wrapper, Git-dir, and gate-home hijack variables.
    let Some(caps) = benign_ps_env_assign_re().captures(seg) else {
        return false;
    };
    if caps.name("pref").is_some() {
        return true;
    }
    let Some(env_m) = caps.name("env") else {
        return false;
    };
    let up = env_m.as_str().to_ascii_uppercase();
    if up == "NODE_OPTIONS" {
        return caps
            .name("val")
            .is_some_and(|m| is_safe_node_options_val(m.as_str()));
    }
    !matches!(
        up.as_str(),
        "PATH"
            | "PATHEXT"
            | "PSMODULEPATH"
            | "COMSPEC"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
            | "PYTHONSTARTUP"
            | "PYTHONPATH"
            | "PYTHONHOME"
            | "PYTHONOPTIMIZE"
            | "PYTHONINSPECT"
            | "PYTHONUSERBASE"
            | "RUBYOPT"
            | "PERL5OPT"
            | "JAVA_TOOL_OPTIONS"
            | "JDK_JAVA_OPTIONS"
            | "DOTNET_STARTUP_HOOKS"
            | "RUSTC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "PLUGIN_ROOT"
    ) && !up.starts_with("GIT_")
        && !up.starts_with("CARBON_")
        && !up.starts_with("CARGO_BUILD_")
        && !up.starts_with("CARGO_TARGET_")
        && !up.starts_with("NPM_CONFIG_")
}

fn is_ps_typographic_syntax_char(ch: char) -> bool {
    // SAFETY: PowerShell `CharTraits.cs` normalizes Unicode curly/smart quotes (`‘’‚‛“”„`) and dashes (`–—―`) in its lexer; fail closed on them so copy-pasted or crafted typographic syntax can never smuggle flags past ASCII quote/flag analysis.
    matches!(
        ch,
        '\u{2018}'
            | '\u{2019}'
            | '\u{201A}'
            | '\u{201B}'
            | '\u{201C}'
            | '\u{201D}'
            | '\u{201E}'
            | '\u{2013}'
            | '\u{2014}'
            | '\u{2015}'
    )
}

fn tokenize_validation_segment(seg: &str) -> Option<Vec<String>> {
    tokenize_ps_segment(seg, false)
}

fn tokenize_ps_segment(seg: &str, reject_unquoted_meta: bool) -> Option<Vec<String>> {
    let body = rio::leading_null_pipe_re().replace(seg.trim_start(), "");
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = body.chars().peekable();
    while let Some(ch) = chars.next() {
        if is_ps_typographic_syntax_char(ch) {
            return None;
        }
        if let Some(q) = quote {
            if q == '\'' && ch == '\'' && chars.peek() == Some(&'\'') {
                cur.push('\'');
                chars.next();
            } else if q == '"' && ch == '"' && chars.peek() == Some(&'"') {
                cur.push('"');
                chars.next();
            } else if q == '"' && ch == '`' {
                if reject_unquoted_meta {
                    // SAFETY: PowerShell backtick escapes inside double quotes (`n, `r, `t, `u{...}) alter the runtime string (e.g. injecting newlines into remote `ssh` commands); fail closed on strict standalone commands.
                    return None;
                }
                let nc = chars.next()?;
                if is_ps_typographic_syntax_char(nc) {
                    return None;
                }
                cur.push(nc);
            } else if q == '"' && ch == '$' {
                // SAFETY: Unescaped `$` inside double quotes performs runtime PowerShell variable expansion (e.g. `"$env:F"` -> `--listTests`); fail closed.
                return None;
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '$' {
            // SAFETY: Unquoted `$` performs runtime PowerShell variable expansion (e.g. `$env:F` -> `--listTests`); fail closed.
            return None;
        }
        if reject_unquoted_meta
            && matches!(ch, ';' | '|' | '&' | '<' | '>' | '`' | '(' | ')' | '{' | '}' | '\r' | '\n')
        {
            return None;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            in_token = true;
        } else if ch.is_whitespace() {
            if !ch.is_ascii_whitespace() {
                return None;
            }
            if in_token {
                out.push(std::mem::take(&mut cur));
                in_token = false;
            }
        } else {
            cur.push(ch);
            in_token = true;
        }
    }
    if quote.is_some() {
        return None;
    }
    if in_token {
        out.push(cur);
    }
    Some(out)
}

fn match_js_validation_runner(tokens: &[String], i: usize) -> Option<(&'static str, usize)> {
    let runner = tokens.get(i)?.to_ascii_lowercase();
    match runner.as_str() {
        "tsc" => Some(("tsc", i + 1)),
        "vitest" => Some(("vitest", i + 1)),
        "jest" => Some(("jest", i + 1)),
        "eslint" => Some(("eslint", i + 1)),
        "playwright" => tokens
            .get(i + 1)
            .is_some_and(|t| t.eq_ignore_ascii_case("test"))
            .then_some(("playwright", i + 2)),
        _ => None,
    }
}

const NPM_VALUE_FLAGS: &[&str] = &["--prefix", "-w", "--workspace"];
const NPM_VALUE_FLAGS_EQ: &[&str] = &["--prefix=", "-w=", "--workspace="];

fn runner_has_explicit_target_flag(runner: &str, args: &[String]) -> bool {
    let (exact, eq): (&[&str], &[&str]) = match runner {
        "playwright" | "jest" | "eslint" => (&["-c", "--config"], &["--config="]),
        "vitest" => (&["-c", "--config", "--root"], &["--config=", "--root="]),
        "tsc" => (&["-p", "--project"], &["--project="]),
        _ => return false,
    };
    let mut j = 0usize;
    let mut saw_valid = false;
    while j < args.len() {
        if args[j] == "--" {
            break;
        }
        match consume_flag_value(args, &mut j, exact, eq) {
            FlagScan::Consumed => saw_valid = true,
            FlagScan::Malformed => return false,
            FlagScan::NotValueFlag => j += 1,
        }
    }
    saw_valid
}

fn prefix_lacks_explicit_target(
    counts: &NpmFlagCounts,
    runner: &str,
    args: &[String],
) -> bool {
    // INVARIANT (R1 #1): `--prefix <dir>` without `-w`/`--workspace` requires an explicit config/project/root target flag before `--` on `npx` and `npm exec`.
    counts.prefix > 0 && counts.ws == 0 && !runner_has_explicit_target_flag(runner, args)
}

fn parse_npx_or_bunx_validation_runner(tokens: &[String]) -> Option<(&'static str, usize)> {
    // INVARIANT: Single unified parser for `npx`/`bunx` validation admission AND runner-specific argument filtering so the admitted runner name (rejecting `@version`, unknown pre-flags, or empty workspaces) can never diverge from the non-executing flag filter.
    let head = tokens.first()?.to_ascii_lowercase();
    let is_bunx = matches!(head.as_str(), "bunx" | "bunx.exe");
    if !is_bunx && !matches!(head.as_str(), "npx" | "npx.cmd") {
        return None;
    }
    let allow_npx_flags = !is_bunx;
    let mut i = 1usize;
    let mut counts = NpmFlagCounts::default();
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        let t = raw.to_ascii_lowercase();
        if allow_npx_flags && matches!(t.as_str(), "--no" | "--no-install") {
            i += 1;
            continue;
        }
        if allow_npx_flags {
            match consume_flag_value(tokens, &mut i, NPM_VALUE_FLAGS, NPM_VALUE_FLAGS_EQ) {
                FlagScan::Consumed => {
                    if !count_npm_flag_within_limit(raw, &mut counts) {
                        return None;
                    }
                    continue;
                }
                FlagScan::Malformed => return None,
                FlagScan::NotValueFlag => {}
            }
        }
        if t == "--" {
            i += 1;
            break;
        }
        if t.starts_with('-') {
            return None;
        }
        break;
    }
    let (runner, arg_start) = match_js_validation_runner(tokens, i)?;
    if prefix_lacks_explicit_target(&counts, runner, &tokens[arg_start..]) {
        return None;
    }
    Some((runner, arg_start))
}

fn pkg_script_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\A(?:[A-Za-z0-9_.-]+:)*(?:test|tests|lint|build|typecheck|check)(?:[:_-][A-Za-z0-9_:.-]+)*\z",
        )
        .expect("pkg_script_name_re")
    })
}

#[derive(Clone, Copy)]
enum PkgMgr {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

fn pkg_mgr_kind(name: &str) -> Option<PkgMgr> {
    if name.eq_ignore_ascii_case("npm") || name.eq_ignore_ascii_case("npm.cmd") {
        Some(PkgMgr::Npm)
    } else if name.eq_ignore_ascii_case("pnpm") || name.eq_ignore_ascii_case("pnpm.cmd") {
        Some(PkgMgr::Pnpm)
    } else if name.eq_ignore_ascii_case("yarn") || name.eq_ignore_ascii_case("yarn.cmd") {
        Some(PkgMgr::Yarn)
    } else if name.eq_ignore_ascii_case("bun") || name.eq_ignore_ascii_case("bun.exe") {
        Some(PkgMgr::Bun)
    } else {
        None
    }
}

fn is_flag_value(v: &str) -> bool {
    !v.is_empty() && !v.starts_with('-')
}

enum FlagScan {
    Consumed,
    NotValueFlag,
    Malformed,
}

fn consume_flag_value(
    tokens: &[String],
    i: &mut usize,
    exact_flags: &[&str],
    eq_prefixes: &[&str],
) -> FlagScan {
    let raw = tokens[*i].as_str();
    if exact_flags.contains(&raw) {
        let Some(val) = tokens.get(*i + 1) else {
            return FlagScan::Malformed;
        };
        if !is_flag_value(val) {
            return FlagScan::Malformed;
        }
        *i += 2;
        return FlagScan::Consumed;
    }
    for pfx in eq_prefixes {
        if let Some(val) = raw.strip_prefix(pfx) {
            if !is_flag_value(val) {
                return FlagScan::Malformed;
            }
            *i += 1;
            return FlagScan::Consumed;
        }
    }
    FlagScan::NotValueFlag
}

fn consume_short_opt_value(
    tokens: &[String],
    i: &mut usize,
    flag: &str,
    validate: fn(&str) -> bool,
) -> FlagScan {
    let Some(rest) = tokens[*i].strip_prefix(flag) else {
        return FlagScan::NotValueFlag;
    };
    let (val, step) = if rest.is_empty() {
        let Some(next) = tokens.get(*i + 1) else {
            return FlagScan::Malformed;
        };
        (next.as_str(), 2)
    } else {
        (rest, 1)
    };
    if !validate(val) {
        return FlagScan::Malformed;
    }
    *i += step;
    FlagScan::Consumed
}

#[derive(Clone, Copy)]
enum NpmFlagMode {
    TestOrRun,
    Exec,
}

#[derive(Default)]
struct NpmFlagCounts {
    ws: usize,
    prefix: usize,
}

type FlagSpecs = (&'static [&'static str], &'static [&'static str], &'static [&'static str]);

fn pkg_mgr_flag_specs(mgr: PkgMgr, npm_mode: NpmFlagMode) -> FlagSpecs {
    // SAFETY: `npm --prefix <dir> exec` requires either a single `-w`/`--workspace` selector OR an explicit runner target flag (`-c`/`--config`/`-p`/`--project`/`--root`), enforced via `prefix_lacks_explicit_target`.
    match mgr {
        PkgMgr::Npm => match npm_mode {
            NpmFlagMode::Exec => (
                &["--silent", "-s", "--no", "--no-install"],
                NPM_VALUE_FLAGS,
                NPM_VALUE_FLAGS_EQ,
            ),
            NpmFlagMode::TestOrRun => (
                &["--silent", "-s"],
                NPM_VALUE_FLAGS,
                NPM_VALUE_FLAGS_EQ,
            ),
        },
        PkgMgr::Pnpm => (&["--silent", "-s"], &["--dir", "-C"], &["--dir="]),
        PkgMgr::Yarn => (&["--silent", "-s"], &["--cwd"], &["--cwd="]),
        PkgMgr::Bun => (&[], &["--cwd"], &["--cwd="]),
    }
}

fn is_workspace_selector_flag(raw: &str) -> bool {
    raw == "-w"
        || raw == "--workspace"
        || raw.starts_with("-w=")
        || raw.starts_with("--workspace=")
}

fn is_prefix_flag(raw: &str) -> bool {
    raw == "--prefix" || raw.starts_with("--prefix=")
}

fn count_npm_flag_within_limit(raw: &str, counts: &mut NpmFlagCounts) -> bool {
    if is_workspace_selector_flag(raw) {
        counts.ws += 1;
        counts.ws <= 1
    } else if is_prefix_flag(raw) {
        counts.prefix += 1;
        counts.prefix <= 1
    } else {
        true
    }
}

fn scan_flag_run(
    tokens: &[String],
    mut i: usize,
    (silent, exact, eq): FlagSpecs,
    stop_at_double_dash: bool,
    counts: &mut NpmFlagCounts,
) -> Option<(usize, bool)> {
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if stop_at_double_dash && raw == "--" {
            return Some((i + 1, true));
        }
        if silent.contains(&raw) {
            i += 1;
            continue;
        }
        match consume_flag_value(tokens, &mut i, exact, eq) {
            FlagScan::Consumed => {
                if !count_npm_flag_within_limit(raw, counts) {
                    return None;
                }
                continue;
            }
            FlagScan::Malformed => return None,
            FlagScan::NotValueFlag => {}
        }
        if raw.starts_with('-') {
            return None;
        }
        break;
    }
    Some((i, false))
}

fn scan_pkg_mgr_prefix(
    tokens: &[String],
    npm_mode: NpmFlagMode,
) -> Option<(PkgMgr, FlagSpecs, usize, NpmFlagCounts)> {
    let mgr = tokens.first().and_then(|h| pkg_mgr_kind(h.as_str()))?;
    let specs = pkg_mgr_flag_specs(mgr, npm_mode);
    let mut counts = NpmFlagCounts::default();
    let (mut i, _) = scan_flag_run(tokens, 1, specs, false, &mut counts)?;
    if matches!(mgr, PkgMgr::Yarn)
        && tokens
            .get(i)
            .is_some_and(|t| t.eq_ignore_ascii_case("workspace"))
    {
        if !tokens.get(i + 1).is_some_and(|ws| is_flag_value(ws)) {
            return None;
        }
        counts.ws += 1;
        i += 2;
    }
    Some((mgr, specs, i, counts))
}

fn npm_trailing_flags_safe(
    tokens: &[String],
    mut i: usize,
    (silent, exact, eq): FlagSpecs,
    counts: &mut NpmFlagCounts,
) -> bool {
    while i < tokens.len() {
        let raw = tokens[i].as_str();
        if raw == "--" {
            break;
        }
        if silent.contains(&raw) {
            i += 1;
            continue;
        }
        match consume_flag_value(tokens, &mut i, exact, eq) {
            FlagScan::Consumed => {
                if !count_npm_flag_within_limit(raw, counts) {
                    return false;
                }
                continue;
            }
            FlagScan::Malformed => return false,
            FlagScan::NotValueFlag => {}
        }
        if raw.starts_with('-') {
            return false;
        }
        i += 1;
    }
    true
}

fn parse_js_exec_validation_runner(tokens: &[String]) -> Option<(&'static str, usize)> {
    // INVARIANT: Unified syntactic parser for `npx`/`bunx` and `npm|pnpm|yarn exec` / `bun x` enforcing at most one workspace selector and one `--prefix` across all positions before `--`, rejecting `--prefix` without a workspace selector on `npm exec` (since bare `--prefix` leaves child CWD unchanged), and passing exact `(runner_name, arg_start)` to `has_non_executing_validation_arg_tokens`.
    if let Some(hit) = parse_npx_or_bunx_validation_runner(tokens) {
        return Some(hit);
    }
    let (mgr, specs, sub_i, mut counts) = scan_pkg_mgr_prefix(tokens, NpmFlagMode::Exec)?;
    let sub = tokens.get(sub_i)?;
    let is_exec = match mgr {
        PkgMgr::Npm | PkgMgr::Pnpm | PkgMgr::Yarn => sub.eq_ignore_ascii_case("exec"),
        PkgMgr::Bun => sub.eq_ignore_ascii_case("x"),
    };
    if !is_exec {
        return None;
    }
    let after_exec = sub_i + 1;
    let (runner_i, needs_npm_trailing_check) = match mgr {
        PkgMgr::Npm => {
            let (next_i, saw_dd) = scan_flag_run(tokens, after_exec, specs, true, &mut counts)?;
            (next_i, !saw_dd)
        }
        PkgMgr::Pnpm | PkgMgr::Yarn | PkgMgr::Bun => {
            if tokens.get(after_exec).is_some_and(|t| t == "--") {
                (after_exec + 1, false)
            } else if tokens.get(after_exec).is_some_and(|t| t.starts_with('-')) {
                return None;
            } else {
                (after_exec, false)
            }
        }
    };
    let (runner, arg_start) = match_js_validation_runner(tokens, runner_i)?;
    if needs_npm_trailing_check && !npm_trailing_flags_safe(tokens, arg_start, specs, &mut counts) {
        return None;
    }
    if matches!(mgr, PkgMgr::Npm) && prefix_lacks_explicit_target(&counts, runner, &tokens[arg_start..]) {
        return None;
    }
    Some((runner, arg_start))
}

fn parse_pkg_mgr_validation_runner(tokens: &[String]) -> bool {
    // INVARIANT: Unified token-based validation admission for npm/pnpm/yarn/bun allowing at most one workspace selector and one `--prefix` flag (plus single-target directory flags) while failing closed on multi-package filters (`--filter`/`-F`) and unknown/abbreviated npm flags before `--`.
    let Some((mgr, specs, i, mut counts)) = scan_pkg_mgr_prefix(tokens, NpmFlagMode::TestOrRun) else {
        return false;
    };
    let Some(sub) = tokens.get(i) else {
        return false;
    };
    match mgr {
        PkgMgr::Npm => {
            let tail_i = if sub.eq_ignore_ascii_case("test") {
                i + 1
            } else if sub.eq_ignore_ascii_case("run")
                && tokens
                    .get(i + 1)
                    .is_some_and(|s| pkg_script_name_re().is_match(s))
            {
                i + 2
            } else {
                return false;
            };
            npm_trailing_flags_safe(tokens, tail_i, specs, &mut counts)
        }
        PkgMgr::Bun => {
            sub.eq_ignore_ascii_case("test")
                || (sub.eq_ignore_ascii_case("run")
                    && tokens
                        .get(i + 1)
                        .is_some_and(|s| pkg_script_name_re().is_match(s)))
        }
        PkgMgr::Pnpm | PkgMgr::Yarn => {
            if sub.eq_ignore_ascii_case("run") {
                tokens
                    .get(i + 1)
                    .is_some_and(|s| pkg_script_name_re().is_match(s))
            } else {
                pkg_script_name_re().is_match(sub)
            }
        }
    }
}

fn cmd_basename_lower(tok: &str) -> String {
    Path::new(tok)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(tok)
        .to_ascii_lowercase()
}

fn tokenize_standalone_ps_cmd(raw: &str, expected_bins: Option<&[&str]>) -> Option<(String, Vec<String>)> {
    let trimmed_raw = raw.trim_start();
    let stripped_null = if trimmed_raw.starts_with('$') {
        rio::leading_null_pipe_re().replace(trimmed_raw, "")
    } else {
        std::borrow::Cow::Borrowed(trimmed_raw)
    };
    let trimmed = stripped_null.trim_start();
    let body = trimmed
        .strip_prefix('&')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
        .unwrap_or(trimmed)
        .trim();
    if body.is_empty() {
        return None;
    }
    if let Some(bins) = expected_bins {
        // Fast-reject pure unquoted ASCII first tokens before allocating a full token vector.
        let mut end = 0usize;
        let mut simple_ascii = true;
        for (idx, b) in body.bytes().enumerate() {
            if b.is_ascii_whitespace() {
                end = idx;
                break;
            }
            if !b.is_ascii()
                || matches!(
                    b,
                    b'\'' | b'"' | b'$' | b';' | b'|' | b'&' | b'<' | b'>' | b'`' | b'(' | b')' | b'{' | b'}'
                )
            {
                simple_ascii = false;
                break;
            }
            end = idx + 1;
        }
        if simple_ascii && end > 0 {
            let head_raw = &body[..end];
            let head_file = Path::new(head_raw)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(head_raw);
            if !bins.iter().any(|b| head_file.eq_ignore_ascii_case(b)) {
                return None;
            }
        }
    }
    let tokens = tokenize_ps_segment(body, true)?;
    let bin_base = cmd_basename_lower(tokens.first()?);
    if let Some(bins) = expected_bins {
        if !bins.iter().any(|b| bin_base == *b) {
            return None;
        }
    }
    Some((bin_base, tokens))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PhpRunnerTool {
    PhpUnit,
    Pest,
    PhpStan,
    Psalm,
    Phpcs,
}

fn is_versioned_interp(cmd_base: &str, prefix: &str) -> bool {
    let stem = cmd_base.strip_suffix(".exe").unwrap_or(cmd_base);
    let Some(rest) = stem.strip_prefix(prefix) else {
        return false;
    };
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    rest.is_empty()
        || match rest.split_once('.') {
            Some((major, minor)) => is_digits(major) && is_digits(minor),
            None => is_digits(rest),
        }
}

fn is_php_interp(cmd_base: &str) -> bool {
    is_versioned_interp(cmd_base, "php")
}

fn is_py_launcher(cmd_base: &str) -> bool {
    matches!(cmd_base, "py" | "py.exe")
}

fn is_python_interp(cmd_base: &str) -> bool {
    is_versioned_interp(cmd_base, "python") || is_py_launcher(cmd_base)
}

fn php_runner_tool(cmd_base: &str, allow_win_wrappers: bool) -> Option<PhpRunnerTool> {
    let stem = cmd_base
        .strip_suffix(".phar")
        .or_else(|| allow_win_wrappers.then(|| cmd_base.strip_suffix(".bat")).flatten())
        .or_else(|| allow_win_wrappers.then(|| cmd_base.strip_suffix(".exe")).flatten())
        .unwrap_or(cmd_base);
    match stem {
        "phpunit" => Some(PhpRunnerTool::PhpUnit),
        "pest" => Some(PhpRunnerTool::Pest),
        "phpstan" => Some(PhpRunnerTool::PhpStan),
        "psalm" => Some(PhpRunnerTool::Psalm),
        "phpcs" => Some(PhpRunnerTool::Phpcs),
        _ => None,
    }
}

fn is_safe_php_ini_override(val: &str) -> bool {
    let Some((k, v)) = val.split_once('=') else {
        return false;
    };
    let key = k.trim().to_ascii_lowercase();
    !v.trim().is_empty()
        && matches!(
            key.as_str(),
            "memory_limit"
                | "display_errors"
                | "display_startup_errors"
                | "error_reporting"
                | "date.timezone"
                | "zend.assertions"
                | "assert.exception"
                | "opcache.enable_cli"
                | "xdebug.mode"
        )
}

fn is_safe_script_target_path(path: &str) -> bool {
    let p = path.trim();
    if p.is_empty()
        || p.starts_with('-')
        || p.contains(['\r', '\n', '$', '`', '*', '?', '[', ']'])
        || p.as_bytes()
            .get(..6)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"php://"))
    {
        return false;
    }
    let mut segs = [""; 4];
    let mut n = 0usize;
    for seg in p.split(['/', '\\']) {
        if seg == ".." {
            return false;
        }
        if !seg.is_empty() && seg != "." {
            if n < segs.len() {
                segs[n] = seg;
            }
            n += 1;
        }
    }
    !match n {
        1 => ["nul", "nul:", "con", "con:"]
            .iter()
            .any(|d| segs[0].eq_ignore_ascii_case(d)),
        2 => segs[0].eq_ignore_ascii_case("dev")
            && (segs[1].eq_ignore_ascii_case("null") || segs[1].eq_ignore_ascii_case("stdin")),
        3 => segs[0].eq_ignore_ascii_case("dev")
            && segs[1].eq_ignore_ascii_case("fd")
            && segs[2] == "0",
        4 => segs[0].eq_ignore_ascii_case("proc")
            && (segs[1].eq_ignore_ascii_case("self")
                || segs[1].eq_ignore_ascii_case("thread-self"))
            && segs[2].eq_ignore_ascii_case("fd")
            && segs[3] == "0",
        _ => false,
    }
}

fn is_validation_script_path(path: &str, ext: &str, allow_extended: bool) -> bool {
    let fname = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    let bytes = fname.as_bytes();
    let ext_bytes = ext.as_bytes();
    if bytes.len() <= ext_bytes.len()
        || !bytes[bytes.len() - ext_bytes.len()..].eq_ignore_ascii_case(ext_bytes)
    {
        return false;
    }
    let stem = &fname[..fname.len() - ext_bytes.len()];
    let sb = stem.as_bytes();
    const STRICT_TEST_PREFIXES: &[&[u8]] = &[b"test_", b"test-"];
    const STRICT_TEST_SUFFIXES: &[&[u8]] = &[
        b"_test", b"-test", b".test", b"_tests", b"-tests", b".tests", b".spec",
    ];
    const STRICT_CAMEL_TEST_SUFFIXES: &[&str] = &["Test", "Tests"];
    let is_strict_test = STRICT_TEST_PREFIXES
        .iter()
        .any(|p| sb.len() > p.len() && sb[..p.len()].eq_ignore_ascii_case(p))
        || STRICT_TEST_SUFFIXES
            .iter()
            .any(|s| sb.len() > s.len() && sb[sb.len() - s.len()..].eq_ignore_ascii_case(s))
        || STRICT_CAMEL_TEST_SUFFIXES
            .iter()
            .any(|s| stem.strip_suffix(s).is_some_and(|r| !r.is_empty()));
    let is_match = is_strict_test
        || (allow_extended
            && EXTENDED_VALIDATION_VERBS.iter().any(|v| {
                let vb = v.as_bytes();
                let is_sep = |b: u8| matches!(b, b'-' | b'_' | b'.');
                sb.eq_ignore_ascii_case(vb)
                    || (sb.len() > vb.len() + 1
                        && ((sb[..vb.len()].eq_ignore_ascii_case(vb) && is_sep(sb[vb.len()]))
                            || (sb[sb.len() - vb.len()..].eq_ignore_ascii_case(vb)
                                && is_sep(sb[sb.len() - vb.len() - 1]))))
            }));
    is_match && is_safe_script_target_path(path)
}

fn is_py_launcher_version_flag(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix("-3") else {
        return false;
    };
    let ver = rest
        .strip_suffix("-64")
        .or_else(|| rest.strip_suffix("-32"))
        .unwrap_or(rest);
    if ver.is_empty() {
        return true;
    }
    let Some(minor) = ver.strip_prefix('.') else {
        return false;
    };
    !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit())
}

fn is_safe_python_x_opt(val: &str) -> bool {
    ["utf8", "utf8=1", "utf8=0", "dev", "faulthandler", "warn_default_encoding"]
        .iter()
        .any(|opt| val.eq_ignore_ascii_case(opt))
}

fn is_safe_python_w_opt(val: &str) -> bool {
    if val.is_empty() || val.contains(['\r', '\n', '$', '`']) {
        return false;
    }
    let action = val.split(':').next().unwrap_or("");
    ["default", "error", "always", "module", "once", "ignore"]
        .iter()
        .any(|opt| action.eq_ignore_ascii_case(opt))
}

fn parse_python_pre_flags(tokens: &[String], is_launcher: bool) -> Option<usize> {
    // SAFETY: Allow only assert-preserving, non-code-executing Python CLI flags before a script path. Explicitly rejects `-O`/`-OO` (which strip `assert` statements), `-c`, `-m`, `-i`, `-V`/`-h`/`-?`/`--*`, and `py -0`/`--list*`.
    let mut i = 1usize;
    if is_launcher && tokens.get(i).is_some_and(|t| is_py_launcher_version_flag(t)) {
        i += 1;
    }
    type ValueFlag = (&'static str, fn(&str) -> bool);
    const PY_VALUE_FLAGS: &[ValueFlag] = &[
        ("-X", is_safe_python_x_opt),
        ("-W", is_safe_python_w_opt),
    ];
    'outer: while i < tokens.len() {
        for &(flag, validate) in PY_VALUE_FLAGS {
            match consume_short_opt_value(tokens, &mut i, flag, validate) {
                FlagScan::Consumed => continue 'outer,
                FlagScan::Malformed => return None,
                FlagScan::NotValueFlag => {}
            }
        }
        let t = tokens[i].as_str();
        // Reject `-` (stdin), `--*` long options (contain `-`), and any unallowlisted short flag (`-O`, `-c`, `-m`, `-i`, `-V`, `-h`, `-v`, etc.).
        if let Some(cluster) = t.strip_prefix('-') {
            if cluster.is_empty()
                || !cluster.bytes().all(|b| {
                    matches!(
                        b,
                        b'u' | b'B' | b'E' | b's' | b'S' | b'I' | b'P' | b'b' | b'q'
                    )
                })
            {
                return None;
            }
            i += 1;
        } else {
            break;
        }
    }
    Some(i)
}

fn parse_python_validation_script(seg: &str, tokens: &[String], cmd_base: &str) -> bool {
    // SAFETY: Gate-check-only (`allow_extended=true`) recognition for direct Python test scripts (`test_*.py`, `*_test.py`, `*.spec.py`, `*Test.py`) and extended validation scripts (`validate*.py`, `verify*.py`, `check*.py`, `lint*.py`) with assert-preserving pre-flags — never widens strict `classify_shell_command` (File Ownership Guard) or bypasses `--output` mutation detection, and blocks PowerShell backtick escapes, `-O`/`-OO`, `-c`, `-m`, stdin `-`, and non-validation scripts.
    let is_launcher = is_py_launcher(cmd_base);
    if !is_launcher && !is_versioned_interp(cmd_base, "python") {
        return false;
    }
    let Some(script_i) = parse_python_pre_flags(tokens, is_launcher) else {
        return false;
    };
    tokens
        .get(script_i)
        .is_some_and(|script| is_validation_script_path(script, ".py", true))
        && !seg.contains('`')
}

fn parse_phpstan_analyse(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let t = args[i].as_str();
        if t.eq_ignore_ascii_case("analyse") || t.eq_ignore_ascii_case("analyze") {
            return true;
        }
        if matches!(t, "-c" | "-l" | "--configuration" | "--level" | "--memory-limit") {
            if !args.get(i + 1).is_some_and(|v| is_flag_value(v)) {
                return false;
            }
            i += 2;
            continue;
        }
        if t.starts_with("--configuration=")
            || t.starts_with("--level=")
            || t.starts_with("--memory-limit=")
            || matches!(t, "--no-progress" | "--no-interaction" | "-n")
        {
            i += 1;
            continue;
        }
        return false;
    }
    false
}

fn parse_php_pre_flags(tokens: &[String]) -> Option<(usize, bool)> {
    let mut i = 1usize;
    let mut lint_mode = false;
    while i < tokens.len() {
        match consume_short_opt_value(tokens, &mut i, "-d", is_safe_php_ini_override) {
            FlagScan::Consumed => continue,
            FlagScan::Malformed => return None,
            FlagScan::NotValueFlag => {}
        }
        let t = tokens[i].as_str();
        if t == "-n" {
            i += 1;
        } else if t == "-l" || t.eq_ignore_ascii_case("--syntax-check") {
            lint_mode = true;
            i += 1;
        } else if t == "-lf" {
            lint_mode = true;
            i += 1;
            break;
        } else if t == "-f" {
            i += 1;
            break;
        } else if t.starts_with('-') {
            return None;
        } else {
            break;
        }
    }
    Some((i, lint_mode))
}

fn parse_php_tool_invocation(
    tokens: &[String],
    cmd_base: &str,
) -> Option<(PhpRunnerTool, usize)> {
    // INVARIANT: Unified parser for direct PHP runner binaries (`phpunit`, `phpunit.bat`, `phpstan`, `phpcs`, ...) AND `php [safe-flags] <runner.phar|vendor/bin/runner>` invocations (excluding `.bat`/`.exe` Windows wrappers under `php`, which PHP prints verbatim and exits 0).
    if let Some(tool) = php_runner_tool(cmd_base, true) {
        return Some((tool, 1));
    }
    if !is_php_interp(cmd_base) {
        return None;
    }
    let (target_i, lint_mode) = parse_php_pre_flags(tokens)?;
    if lint_mode {
        return None;
    }
    let target = tokens.get(target_i)?;
    if !is_safe_script_target_path(target) {
        return None;
    }
    let tool = php_runner_tool(&cmd_basename_lower(target), false)?;
    Some((tool, target_i + 1))
}

fn is_mutating_phpcs_clause(cl: &str) -> bool {
    let Some(raw_tokens) = tokenize_validation_segment(cl) else {
        let low = cl.to_ascii_lowercase();
        return low.contains("phpcs")
            && (low.contains("--config-set") || low.contains("--config-delete"));
    };
    let mut start = 0usize;
    while start < raw_tokens.len() {
        let t = raw_tokens[start].as_str();
        if t.eq_ignore_ascii_case("$null") || t == "|" || t == "&" {
            start += 1;
            continue;
        }
        break;
    }
    let tokens = &raw_tokens[start..];
    let Some(first) = tokens.first() else {
        return false;
    };
    let head = cmd_basename_lower(first);
    let phpcs_arg_start = if php_runner_tool(&head, true) == Some(PhpRunnerTool::Phpcs) {
        Some(1)
    } else if is_php_interp(&head) {
        tokens
            .iter()
            .enumerate()
            .skip(1)
            .find_map(|(idx, t)| {
                (php_runner_tool(&cmd_basename_lower(t), false) == Some(PhpRunnerTool::Phpcs))
                    .then_some(idx + 1)
            })
    } else {
        None
    };
    let Some(arg_start) = phpcs_arg_start else {
        return false;
    };
    tokens.iter().skip(arg_start).any(|tok| {
        let key = tok
            .split_once('=')
            .map_or(tok.as_str(), |(k, _)| k)
            .to_ascii_lowercase();
        matches!(key.as_str(), "--config-set" | "--config-delete")
    })
}

fn parse_php_validation_runner(
    tokens: &[String],
    cmd_base: &str,
    php_runner: Option<(PhpRunnerTool, usize)>,
    allow_extended: bool,
) -> bool {
    // SAFETY: Recognize deterministic PHP validators (`php -l <single-literal-file>`, `phpunit`/`pest`/`phpstan analyse`/`psalm`/`phpcs` directly or via `php <runner.phar>`, and PHP test/validation scripts) while blocking stdin/glob `php -l`, `/dev/null`, `-c`/`-d auto_prepend_file`, `-r` inline code, and non-analyse `phpstan` subcommands.
    if let Some((tool, arg_start)) = php_runner {
        return match tool {
            PhpRunnerTool::PhpStan => parse_phpstan_analyse(&tokens[arg_start..]),
            PhpRunnerTool::PhpUnit
            | PhpRunnerTool::Pest
            | PhpRunnerTool::Psalm
            | PhpRunnerTool::Phpcs => true,
        };
    }
    if !is_php_interp(cmd_base) {
        return false;
    }
    let Some((i, lint_mode)) = parse_php_pre_flags(tokens) else {
        return false;
    };
    if lint_mode {
        // SAFETY: PHP CLI `-l` only syntax-checks the first file argument and silently ignores subsequent arguments; require exactly one literal non-flag, non-stdin, non-glob file path.
        return tokens.len() == i + 1 && is_safe_script_target_path(&tokens[i]);
    }
    tokens
        .get(i)
        .is_some_and(|script| is_validation_script_path(script, ".php", allow_extended))
}

fn has_non_executing_validation_arg_tokens(
    tokens: &[String],
    cmd_base: &str,
    php_runner: Option<(PhpRunnerTool, usize)>,
    npx_runner: Option<(&'static str, usize)>,
) -> bool {
    // SAFETY: Reject test/check runner discovery-only, config-dump, help/version, and no-run flags structurally on quote-unwrapped tokens using the exact same runner parse as admission.
    if tokens.is_empty() {
        return false;
    }
    let is_install_cmd = (cmd_base.starts_with("carbon-stack")
        && tokens.get(1).is_some_and(|t| t.eq_ignore_ascii_case("install")))
        || tokens.iter().skip(1).any(|t| {
            Path::new(t)
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("install.py"))
        });
    let is_dotnet = matches!(cmd_base, "dotnet" | "dotnet.exe");
    let is_go = matches!(cmd_base, "go" | "go.exe");
    let is_node = matches!(cmd_base, "node" | "node.exe");
    let is_pkg_mgr = pkg_mgr_kind(cmd_base).is_some();
    let php_tool = php_runner.map(|(t, _)| t);
    let (is_jest, is_vitest, is_tsc, is_eslint, arg_start) = match npx_runner {
        Some((r, start)) => (r == "jest", r == "vitest", r == "tsc", r == "eslint", start),
        None => (
            matches!(cmd_base, "jest" | "jest.cmd"),
            matches!(cmd_base, "vitest" | "vitest.cmd"),
            matches!(cmd_base, "tsc" | "tsc.cmd"),
            matches!(cmd_base, "eslint" | "eslint.cmd"),
            php_runner.map_or(1usize, |(_, start)| start),
        ),
    };
    let is_js_v_version = is_jest || is_vitest || is_eslint || is_tsc;
    let is_node_flag_mode = is_node
        && tokens
            .iter()
            .skip(1)
            .take_while(|t| t.starts_with('-'))
            .any(|t| matches!(t.to_ascii_lowercase().as_str(), "--test" | "--check"));
    let mut vitest_saw_run = false;
    let mut saw_build_flag = false;
    let mut saw_double_dash = false;
    for tok in tokens.iter().skip(arg_start) {
        if tok == "--" {
            saw_double_dash = true;
            continue;
        }
        let key_raw = tok.split_once('=').map_or(tok.as_str(), |(k, _)| k);
        if matches!(key_raw, "-h" | "-?" | "-V") {
            return true;
        }
        if is_js_v_version && key_raw == "-v" {
            return true;
        }
        if (is_pkg_mgr || is_node_flag_mode) && !saw_double_dash && key_raw == "-v" {
            return true;
        }
        if is_jest && key_raw == "-o" {
            return true;
        }
        if is_dotnet && key_raw == "-t" {
            return true;
        }
        if is_go && matches!(key_raw, "-c" | "-n") {
            return true;
        }
        if php_tool == Some(PhpRunnerTool::Phpcs) && matches!(key_raw, "-i" | "-e") {
            return true;
        }
        let key = key_raw.to_ascii_lowercase();
        if let Some(tool) = php_tool {
            let blocked_php_flag = match tool {
                PhpRunnerTool::PhpUnit => matches!(
                    key.as_str(),
                    "--list-groups"
                        | "--list-suites"
                        | "--list-tests-xml"
                        | "--check-version"
                        | "--generate-configuration"
                        | "--migrate-configuration"
                        | "--atleast-version"
                ),
                PhpRunnerTool::Pest => false,
                PhpRunnerTool::PhpStan => key == "--generate-baseline",
                PhpRunnerTool::Psalm => {
                    matches!(key.as_str(), "--alter" | "--set-baseline" | "--update-baseline")
                }
                PhpRunnerTool::Phpcs => matches!(
                    key.as_str(),
                    "--config-show" | "--config-set" | "--config-delete" | "--generator"
                ),
            };
            if blocked_php_flag {
                return true;
            }
        }
        if is_pkg_mgr
            && !saw_double_dash
            && matches!(key.as_str(), "--ignore-scripts" | "--ignorescripts")
        {
            return true;
        }
        // WORKAROUND: `key` lowercases Python `-B` (`dont_write_bytecode`) to `-b`; exempt Python interpreters so `-B` does not trip TypeScript's `tsc -b --clean` guard.
        if !saw_build_flag
            && matches!(key.as_str(), "-b" | "--build")
            && !is_python_interp(cmd_base)
        {
            saw_build_flag = true;
        }
        if is_go && key == "-list" {
            return true;
        }
        if is_vitest {
            if key == "run" {
                vitest_saw_run = true;
            } else if !vitest_saw_run && matches!(key.as_str(), "list" | "init" | "inspect") {
                return true;
            }
        }
        if is_tsc && key.starts_with('-') && key.len() >= 2 {
            // SAFETY: TypeScript's CLI parser strips either `-` or `--` on long flags (e.g. `tsc -b -dry` == `tsc --build --dry`, `tsc -noCheck` == `tsc --noCheck`).
            let opt = key.trim_start_matches('-');
            if matches!(
                opt,
                "dry"
                    | "clean"
                    | "nocheck"
                    | "no-check"
                    | "listfilesonly"
                    | "showconfig"
                    | "all"
                    | "init"
                    | "version"
                    | "help"
            ) {
                return true;
            }
        }
        if is_eslint && matches!(key.as_str(), "--env-info" | "--inspect-config") {
            return true;
        }
        if saw_build_flag
            && matches!(
                key.as_str(),
                "--clean" | "-clean" | "-dry" | "-nocheck" | "-listfilesonly" | "-showconfig"
            )
        {
            return true;
        }
        if matches!(
            key.as_str(),
            "--help"
                | "--version"
                | "--dry"
                | "--exit-zero"
                | "--exitzero"
                | "--nocheck"
                | "--no-check"
                | "--list"
                | "--list-tests"
                | "--listtests"
                | "--list-files-only"
                | "--listfilesonly"
                | "--collect-only"
                | "--collectonly"
                | "--co"
                | "--no-run"
                | "--norun"
                | "--show-config"
                | "--showconfig"
                | "--print-config"
                | "--printconfig"
                | "--clear-cache"
                | "--clearcache"
                | "--cache-show"
                | "--env-info"
                | "--init"
                | "--fixtures"
                | "--fixtures-per-test"
                | "--markers"
                | "--setup-only"
                | "--setup-plan"
                | "--pass-with-no-tests"
                | "--passwithnotests"
                | "--only-changed"
                | "--onlychanged"
                | "--last-commit"
                | "--lastcommit"
                | "--show-settings"
                | "--show-files"
                | "--fix-only"
        ) {
            return true;
        }
        if !is_install_cmd && matches!(key.as_str(), "--dry-run" | "--dryrun") {
            return true;
        }
    }
    false
}

fn has_unquoted_bg_amp(seg: &str) -> bool {
    // SAFETY: PowerShell 7 runs a command as an asynchronous background `Job` on unquoted `&` (e.g. `python script.py &`), returning before exit status is known. Permit only a single leading `&` call operator and `>&1`..`>&6` stream-merge redirections.
    if !seg.contains('&') {
        return false;
    }
    let unq = strip_quoted(seg);
    let stripped = rio::leading_null_pipe_re().replace(unq.trim_start(), "");
    let trimmed = stripped.trim_start();
    let body = trimmed
        .strip_prefix('&')
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '"'))
        .unwrap_or(trimmed);
    let bytes = body.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'&' {
            continue;
        }
        let is_stream_merge = i > 0
            && bytes[i - 1] == b'>'
            && bytes.get(i + 1).is_some_and(|d| matches!(d, b'1'..=b'6'))
            && bytes.get(i + 2).is_none_or(|c| c.is_ascii_whitespace());
        if !is_stream_merge {
            return true;
        }
    }
    false
}

fn is_validation_segment_with_mode(
    seg: &str,
    allow_extended: bool,
    lazy_cwd: Option<&mut LazyShellCwd<'_>>,
) -> bool {
    if has_unquoted_bg_amp(seg) {
        return false;
    }
    let low = seg.to_ascii_lowercase();
    if low.contains("semgrep") && semgrep_autofix_re().is_match(seg) {
        return false;
    }
    if low.contains("--if-present") && if_present_flag_re().is_match(seg) {
        // SAFETY: `--if-present` lets npm/pnpm/yarn/bun exit 0 without executing a missing script.
        return false;
    }
    let Some(raw_tokens) = tokenize_validation_segment(seg) else {
        return false;
    };
    let mut start = 0usize;
    while start < raw_tokens.len() {
        let t = raw_tokens[start].as_str();
        if t.eq_ignore_ascii_case("$null") || t == "|" || t == "&" {
            start += 1;
            continue;
        }
        break;
    }
    let tokens = &raw_tokens[start..];
    let Some(first_tok) = tokens.first() else {
        return false;
    };
    let cmd_base = cmd_basename_lower(first_tok);
    let php_runner = parse_php_tool_invocation(tokens, &cmd_base);
    let exec_runner = parse_js_exec_validation_runner(tokens);
    if has_non_executing_validation_arg_tokens(tokens, &cmd_base, php_runner, exec_runner) {
        return false;
    }
    if exec_runner.is_some()
        || parse_pkg_mgr_validation_runner(tokens)
        || parse_php_validation_runner(tokens, &cmd_base, php_runner, allow_extended)
        || validation_non_runner_re().is_match(seg)
    {
        return true;
    }
    if allow_extended
        && (parse_python_validation_script(seg, tokens, &cmd_base)
            || extended_gate_validation_re().is_match(seg)
            || lazy_cwd.is_some_and(|lc| is_confirmed_extended_pkg_script(seg, lc)))
    {
        return true;
    }
    if let Some(caps) = validation_runner_re().captures(seg) {
        return exe_caps_boundary_ok(&caps, seg);
    }
    false
}

fn is_validation_segment(seg: &str) -> bool {
    is_validation_segment_with_mode(seg, false, None)
}

fn mutating_cmdlet_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\A|[;|&({\s])(?:Set-Content|sc|Add-Content|ac|Out-File|Export-Csv|Export-Clixml|Remove-Item|ri|rm|del|erase|Move-Item|mi|mv|Copy-Item|ci|cp|New-Item|ni|mkdir|md|Rename-Item|rni|ren|Clear-Content|clc|Tee-Object|rmdir|rd|touch|chmod|chown|mklink|Expand-Archive|Compress-Archive|expand(?:\.exe)?|robocopy(?:\.exe)?|xcopy(?:\.exe)?)\b",
        )
        .expect("mutating_cmdlet_re")
    })
}

fn mutating_git_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bgit(?:\.exe)?[^\S\r\n]+(?:--no-pager[^\S\r\n]+)?(?:-C[^\S\r\n]+\S+[^\S\r\n]+)?(?:(?:add|commit|checkout|restore|reset|clean|merge|rebase|cherry-pick|stash|apply|am|rm|mv|init|clone|pull|push|fetch|worktree[^\S\r\n]+(?:add|remove|prune)|tag[^\S\r\n]+-d)\b|branch[^\S\r\n]+(?:(?:-[A-Za-z]*[fFdDmMcC]|--force|--delete|--move|--copy|--set-upstream-to|--unset-upstream)\b|[^-\s|;&\r\n]))",
        )
        .expect("mutating_git_re")
    })
}

fn mutating_pkg_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:pip|pip3|uv\s+pip|npm|pnpm|yarn|cargo|poetry)\b[^\r\n;|&]*\b(?:install|uninstall|add|remove|upgrade|publish)\b",
        )
        .expect("mutating_pkg_re")
    })
}

fn mutating_stack_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:(?:\bworktree_guard\.py|carbon-stack(?:\.exe)?\s+worktree[-_]guard)\b{}|(?:\bchip_handoff\.py|carbon-stack(?:\.exe)?\s+chip[-_]handoff)\b{})",
            WT_MUT_TAIL, CHIP_MUT_TAIL
        ))
        .expect("mutating_stack_re")
    })
}

fn py_mut_clause_head_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let py = py_interp_pat(true);
        let pat = format!(r"(?i){}{}\s+", PS_MUT_CLAUSE_LEADER, py);
        Regex::new(&pat).expect("py_mut_clause_head_re")
    })
}

fn py_flag_x_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\A-X\s+(\S+)\s+").expect("py_flag_x_re"))
}

fn py_flag_w_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\A-\w+\s+").expect("py_flag_w_re"))
}

fn py_short_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A-\w+\z").expect("py_short_flag_re"))
}

fn skip_py_any_flags(mut rest: &str) -> &str {
    // WORKAROUND: Emulates `_PY_ANY_FLAGS_PAT` (`-(?:X\s+(?!-\w+\s)\S+|\w+)\s+`) without lookahead.
    loop {
        if let Some(caps) = py_flag_x_re().captures(rest) {
            let xarg = caps.get(1).map_or("", |m| m.as_str());
            if !py_short_flag_re().is_match(xarg) {
                rest = &rest[caps.get(0).expect("g0").end()..];
                continue;
            }
        }
        if let Some(m) = py_flag_w_re().find(rest) {
            let tok = m.as_str().trim();
            if tok.eq_ignore_ascii_case("-c") || tok.eq_ignore_ascii_case("-m") {
                break;
            }
            rest = &rest[m.end()..];
            continue;
        }
        break;
    }
    rest
}

fn strip_py_mut_clause_prefix(clause: &str) -> Option<&str> {
    let m = py_mut_clause_head_re().find(clause)?;
    Some(skip_py_any_flags(&clause[m.end()..]))
}

fn wt_guard_mut_tok_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let tok = exe_pat_split_groups("worktree_guard", EXT_PY, true);
        Regex::new(&format!(r"(?i)\A{}", tok)).expect("wt_guard_mut_tok_re")
    })
}

fn wt_mut_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!(r"(?i)\A{}", WT_MUT_TAIL)).expect("wt_mut_tail_re"))
}

fn chip_mut_tok_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let tok = exe_pat_split_groups("chip_handoff", EXT_PY, true);
        Regex::new(&format!(r"(?i)\A{}", tok)).expect("chip_mut_tok_re")
    })
}

fn chip_mut_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!(r"(?i)\A{}", CHIP_MUT_TAIL)).expect("chip_mut_tail_re"))
}

fn install_mut_tok_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let tok = exe_pat_split_groups("install", EXT_PY, true);
        Regex::new(&format!(r"(?i)\A{}", tok)).expect("install_mut_tok_re")
    })
}

fn install_diag_tail_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A[^\r\n|;&]*\s(?:--diagnose|--dry-run)(?:\z|[\s|;&])")
            .expect("install_diag_tail_re")
    })
}

fn cs_mut_clause_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let cs = exe_pat_followed_by_space("carbon-stack", r"(?:\.exe)?", true);
        Regex::new(&format!(
            r"(?i){}{}\s+(?:worktree[-_]guard\b{}|chip[-_]handoff\b{})",
            PS_MUT_CLAUSE_LEADER, cs, WT_MUT_TAIL, CHIP_MUT_TAIL
        ))
        .expect("cs_mut_clause_re")
    })
}

fn cs_install_clause_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let cs = exe_pat_followed_by_space("carbon-stack", r"(?:\.exe)?", true);
        Regex::new(&format!(
            r"(?i){}{}\s+install(?:\z|[\s|;&])",
            PS_MUT_CLAUSE_LEADER, cs
        ))
        .expect("cs_install_clause_re")
    })
}

fn is_mutating_stack_seg(clause: &str) -> bool {
    if cs_mut_clause_re().is_match(clause) {
        return true;
    }
    if let Some(m) = cs_install_clause_re().find(clause) {
        let after_install = &clause[m.end().saturating_sub(1)..];
        if !install_diag_tail_re().is_match(after_install) {
            return true;
        }
    }
    let Some(rest) = strip_py_mut_clause_prefix(clause) else {
        return false;
    };
    if let Some(caps) = wt_guard_mut_tok_re().captures(rest) {
        if exe_caps_boundary_ok(&caps, rest) {
            let end = caps.get(0).expect("g0").end();
            if wt_mut_tail_re().is_match(&rest[end..]) {
                return true;
            }
        }
    }
    if let Some(caps) = chip_mut_tok_re().captures(rest) {
        if exe_caps_boundary_ok(&caps, rest) {
            let end = caps.get(0).expect("g0").end();
            if chip_mut_tail_re().is_match(&rest[end..]) {
                return true;
            }
        }
    }
    false
}

fn is_install_py_mut(clause: &str) -> bool {
    let Some(rest) = strip_py_mut_clause_prefix(clause) else {
        return false;
    };
    let Some(caps) = install_mut_tok_re().captures(rest) else {
        return false;
    };
    if !exe_caps_boundary_ok(&caps, rest) {
        return false;
    }
    let end = caps.get(0).expect("g0").end();
    !install_diag_tail_re().is_match(&rest[end..])
}

fn system_or_net_mutating_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:Stop-Service|Start-Service|Restart-Service|Set-Service|New-Service|Suspend-Service|Resume-Service|Stop-Process|spps|taskkill|Register-ScheduledTask|Unregister-ScheduledTask|Set-ScheduledTask|Start-ScheduledTask|Set-ItemProperty|sp|New-ItemProperty|Remove-ItemProperty|rp|Rename-ItemProperty|rnp|Clear-ItemProperty|clp|Set-Item|Invoke-CimMethod|Invoke-WmiMethod|Invoke-Command|icm|Invoke-Expression|iex|Start-Process|saps|bcdedit|diskpart|pnputil|sfc|takeown|icacls|setx|msiexec|cscript|wscript)\b|\bschtasks(?:\.exe)?\s+/(?:create|delete|change|run|end)\b|\bsc(?:\.exe)?\s+(?:stop|start|pause|continue|control|sdset|config|create|delete|failure)\b|\bnet(?:\.exe)?\s+(?:stop|start|user|localgroup|share|use)\b|\breg(?:\.exe)?\s+(?:add|delete|import|restore|load|unload|copy)\b|\bdism(?:\.exe)?\b[^\r\n;|&]*/(?:online|cleanup-image|enable-feature|disable-feature|add-package|remove-package|restorehealth)\b|\[Environment\]::SetEnvironmentVariable|\[(?:System\.)?IO\.(?:File|Directory)\]::(?:Write|Append|Delete|Copy|Move|Create|Replace|OpenWrite)|\bNew-Object\b[^\r\n;|&]*\bNet\.WebClient\b|\b(?:ssh|scp|rsync|sftp)\b)",
        )
        .expect("system_or_net_mutating_re")
    })
}

fn http_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:Invoke-WebRequest|iwr|Invoke-RestMethod|irm|curl(?:\.exe)?|wget(?:\.exe)?)\b")
            .expect("http_cmd_re")
    })
}

fn http_method_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:-Method\s+|(?:--method(?:=|\s+)|-X\s*|--request(?:=|\s+)))["']?([A-Za-z]+)"#)
            .expect("http_method_flag_re")
    })
}

fn http_mutating_other_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:-(?:OutFile|Body|InFile|Form)\b|(?:\s|\A)(?:-d|--data|--data-raw|--data-binary|--post-data|--post-file|--form|-F|--upload-file|-T|-O|--remote-name)\b)",
        )
        .expect("http_mutating_other_re")
    })
}

fn is_http_mutating(core: &str) -> bool {
    if http_mutating_other_re().is_match(core) {
        return true;
    }
    for caps in http_method_flag_re().captures_iter(core) {
        let method = caps.get(1).map_or("", |m| m.as_str());
        if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
            return true;
        }
    }
    false
}

fn inline_py_search_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let py = py_interp_pat(true);
        Regex::new(&format!(r"(?i)(?:\A|[;&|({{\s]){}\s+", py)).expect("inline_py_search_re")
    })
}

fn inline_py_c_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\A-c\b").expect("inline_py_c_re"))
}

fn has_inline_py(core: &str) -> bool {
    let re = inline_py_search_re();
    let mut pos = 0usize;
    while pos <= core.len() {
        let Some(m) = re.find_at(core, pos) else {
            break;
        };
        let rest = skip_py_any_flags(&core[m.end()..]);
        if inline_py_c_re().is_match(rest) {
            return true;
        }
        if let Some(ch) = core[m.start()..].chars().next() {
            pos = m.start() + ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

fn inline_py_write_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\.write(?:_text|_bytes|lines)?\b|open\s*\(|\b(?:unlink|remove|rename|replace|rmdir|shutil|subprocess|os\.system|urllib|http\.client|requests|httpx|socket|winreg|ctypes|sqlite3|runpy)\b|\.(?:mkdir|makedirs|touch)\s*\(",
        )
        .expect("inline_py_write_re")
    })
}

fn ps_quoted_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!("{}|({})", PS_DQ_PAT, PS_SQ_PAT)).expect("ps_quoted_re")
    })
}

fn output_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\A|\s)(?:--output(?:=|\s)|-o(?:\s|\z)|-outfile(?:\s|\z))")
            .expect("output_flag_re")
    })
}

fn file_redirect_scan_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(>+)\s*(\S+)").expect("file_redirect_scan_re"))
}

fn null_redirect_target_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\A(?:\$null\b|nul\b|/dev/null\b|&[1-6]\b)")
            .expect("null_redirect_target_re")
    })
}

fn has_non_null_file_redirect(unquoted_surface: &str) -> bool {
    // WORKAROUND: Emulates `(?<!>)>>?(?!>)\s*(?!\$null\b|nul\b|/dev/null\b|&[1-6]\b)\S+` without lookaround.
    for caps in file_redirect_scan_re().captures_iter(unquoted_surface) {
        let gts = caps.get(1).map_or("", |m| m.as_str());
        let tgt = caps.get(2).map_or("", |m| m.as_str());
        if gts.len() <= 2 && !null_redirect_target_re().is_match(tgt) {
            return true;
        }
    }
    false
}

fn pre_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(?:\A|\s)--pre(?:=|\s|\z)").expect("pre_flag_re"))
}

fn ps_safe_bare_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!(r"\A{}\z", PS_SAFE_BARE_PAT)).expect("ps_safe_bare_re"))
}

fn ps_var_ref_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(
            r"\$(?:\{{({})\}}|({}))",
            PS_VAR_NAME_PAT, PS_VAR_NAME_PAT
        ))
        .expect("ps_var_ref_re")
    })
}

fn ps_sq_full_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!(r"\A{}\z", PS_SQ_PAT)).expect("ps_sq_full_re"))
}

fn ps_dq_full_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!(r"\A{}\z", PS_DQ_PAT)).expect("ps_dq_full_re"))
}

fn ps_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\A\s*\$(?P<var>[A-Za-z_]\w*)\s*=\s*(?P<rhs>\S[\s\S]*)\z")
            .expect("ps_assign_re")
    })
}

fn ps_join_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let pat = format!(
            r"(?i)\AJoin-Path\s+(?:-Path\s+)?(?P<p1>{}|{}|{})\s+(?:-ChildPath\s+)?(?P<p2>{}|{}|{})\s*\z",
            PS_SQ_PAT,
            PS_DQ_LITERAL_PAT,
            PS_SAFE_BARE_PAT,
            PS_SQ_PAT,
            PS_DQ_LITERAL_PAT,
            PS_SAFE_BARE_PAT,
        );
        Regex::new(&pat).expect("ps_join_path_re")
    })
}

fn ps_redirect_inner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let pat = format!(
            r#"(?s)(>+)\s*(?:({})|({})|([^\s|;&"']+))"#,
            PS_DQ_PAT, PS_SQ_PAT
        );
        Regex::new(&pat).expect("ps_redirect_inner_re")
    })
}

fn amp_digit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A&[1-6]\z").expect("amp_digit_re"))
}

fn win_drive_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\A[A-Za-z]:[\\/]").expect("win_drive_prefix_re"))
}

fn out_null_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\A\s*Out-Null\s*\z").expect("out_null_re"))
}

pub fn strip_single_quoted(text: &str) -> String {
    // INVARIANT: Match PowerShell double-quoted strings first so apostrophes inside "..." never pair as '...'.
    let re = ps_quoted_re();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let whole = caps.get(0).expect("g0");
        out.push_str(&text[last..whole.start()]);
        if caps.get(1).is_some() {
            out.push_str("''");
        } else {
            out.push_str(whole.as_str());
        }
        last = whole.end();
    }
    out.push_str(&text[last..]);
    out
}

pub fn strip_quoted(text: &str) -> String {
    // INVARIANT: In Windows PowerShell 5.1 double quotes escape ONLY via backtick (`.) or doubled quote (""), never backslash (\).
    ps_quoted_re().replace_all(text, r#""""#).into_owned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubMode {
    Hsq,
    Hdq,
    Sq,
    Dq,
    Sub,
}

pub fn extract_ps_subexprs(text: &str) -> Vec<String> {
    // SAFETY: Extract all unescaped PowerShell $(...) bodies (including inside "..." and @"..."@) in linear O(N) time.
    if !text.contains("$(") {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut out: Vec<String> = Vec::new();
    let mut modes: Vec<SubMode> = Vec::new();
    let mut subs: Vec<(usize, String)> = Vec::new();
    let mut i = 0usize;
    while i < n {
        let ch = bytes[i];
        let mode = modes.last().copied();
        match mode {
            Some(SubMode::Hsq) => {
                if ch == b'\''
                    && i > 0
                    && (bytes[i - 1] == b'\n' || bytes[i - 1] == b'\r')
                    && i + 1 < n
                    && bytes[i + 1] == b'@'
                {
                    if let Some((_, buf)) = subs.last_mut() {
                        buf.push_str("'@");
                    }
                    modes.pop();
                    i += 2;
                    continue;
                }
                let step = utf8_char_len(text, i);
                if let Some((_, buf)) = subs.last_mut() {
                    buf.push_str(&text[i..i + step]);
                }
                i += step;
                continue;
            }
            Some(SubMode::Hdq) => {
                if ch == b'`' && i + 1 < n {
                    let step = 1 + utf8_char_len(text, i + 1);
                    if let Some((_, buf)) = subs.last_mut() {
                        buf.push_str(&text[i..i + step]);
                    }
                    i += step;
                    continue;
                }
                if ch == b'$' && i + 1 < n && bytes[i + 1] == b'(' {
                    modes.push(SubMode::Sub);
                    subs.push((1, String::new()));
                    i += 2;
                    continue;
                }
                if ch == b'"'
                    && i > 0
                    && (bytes[i - 1] == b'\n' || bytes[i - 1] == b'\r')
                    && i + 1 < n
                    && bytes[i + 1] == b'@'
                {
                    if let Some((_, buf)) = subs.last_mut() {
                        buf.push_str(r#""@"#);
                    }
                    modes.pop();
                    i += 2;
                    continue;
                }
                let step = utf8_char_len(text, i);
                if let Some((_, buf)) = subs.last_mut() {
                    buf.push_str(&text[i..i + step]);
                }
                i += step;
                continue;
            }
            Some(SubMode::Sq) => {
                if ch == b'\'' && i + 1 < n && bytes[i + 1] == b'\'' {
                    if let Some((_, buf)) = subs.last_mut() {
                        buf.push_str("''");
                    }
                    i += 2;
                    continue;
                }
                let step = utf8_char_len(text, i);
                if let Some((_, buf)) = subs.last_mut() {
                    buf.push_str(&text[i..i + step]);
                }
                if ch == b'\'' {
                    modes.pop();
                }
                i += step;
                continue;
            }
            Some(SubMode::Dq) => {
                if ch == b'`' && i + 1 < n {
                    let step = 1 + utf8_char_len(text, i + 1);
                    if let Some((_, buf)) = subs.last_mut() {
                        buf.push_str(&text[i..i + step]);
                    }
                    i += step;
                    continue;
                }
                if ch == b'"' && i + 1 < n && bytes[i + 1] == b'"' {
                    if let Some((_, buf)) = subs.last_mut() {
                        buf.push_str(r#""""#);
                    }
                    i += 2;
                    continue;
                }
                if ch == b'$' && i + 1 < n && bytes[i + 1] == b'(' {
                    modes.push(SubMode::Sub);
                    subs.push((1, String::new()));
                    i += 2;
                    continue;
                }
                let step = utf8_char_len(text, i);
                if let Some((_, buf)) = subs.last_mut() {
                    buf.push_str(&text[i..i + step]);
                }
                if ch == b'"' {
                    modes.pop();
                }
                i += step;
                continue;
            }
            _ => {}
        }

        if ch == b'`' && i + 1 < n {
            let step = 1 + utf8_char_len(text, i + 1);
            if let Some((_, buf)) = subs.last_mut() {
                buf.push_str(&text[i..i + step]);
            }
            i += step;
            continue;
        }
        if ch == b'$' && i + 1 < n && bytes[i + 1] == b'(' {
            if let Some((_, buf)) = subs.last_mut() {
                buf.push_str(r#" "" "#);
            }
            modes.push(SubMode::Sub);
            subs.push((1, String::new()));
            i += 2;
            continue;
        }
        if ch == b'@' && i + 2 < n && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'"') {
            let nl_len = if bytes[i + 2] == b'\n' {
                1
            } else if bytes[i + 2] == b'\r' && i + 3 < n && bytes[i + 3] == b'\n' {
                2
            } else {
                0
            };
            if nl_len > 0 {
                if let Some((_, buf)) = subs.last_mut() {
                    buf.push_str(&text[i..i + 2 + nl_len]);
                }
                modes.push(if bytes[i + 1] == b'\'' {
                    SubMode::Hsq
                } else {
                    SubMode::Hdq
                });
                i += 2 + nl_len;
                continue;
            }
        }
        if ch == b'\'' || ch == b'"' {
            if let Some((_, buf)) = subs.last_mut() {
                buf.push(ch as char);
            }
            modes.push(if ch == b'\'' {
                SubMode::Sq
            } else {
                SubMode::Dq
            });
            i += 1;
            continue;
        }
        if mode == Some(SubMode::Sub) {
            if ch == b'(' {
                if let Some((depth, buf)) = subs.last_mut() {
                    *depth += 1;
                    buf.push('(');
                }
                i += 1;
                continue;
            }
            if ch == b')' {
                let is_outer = subs.last().is_some_and(|(d, _)| *d <= 1);
                if !is_outer {
                    if let Some((depth, buf)) = subs.last_mut() {
                        *depth -= 1;
                        buf.push(')');
                    }
                } else {
                    modes.pop();
                    if let Some((_, body_raw)) = subs.pop() {
                        let body = body_raw.trim();
                        if !body.is_empty() {
                            out.push(body.to_string());
                        }
                    }
                }
                i += 1;
                continue;
            }
            let step = utf8_char_len(text, i);
            if let Some((_, buf)) = subs.last_mut() {
                buf.push_str(&text[i..i + step]);
            }
            i += step;
            continue;
        }
        i += utf8_char_len(text, i);
    }
    while let Some((_, body_raw)) = subs.pop() {
        let body = body_raw.trim();
        if !body.is_empty() {
            out.push(body.to_string());
        }
    }
    out
}

fn utf8_char_len(s: &str, idx: usize) -> usize {
    s[idx..].chars().next().map_or(1, |c| c.len_utf8())
}

pub fn split_shell_segments(core: &str, split_subclauses: bool) -> Vec<(String, String)> {
    let bytes = core.as_bytes();
    let n = bytes.len();
    let mut parts: Vec<(String, String)> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<u8> = None;
    let mut prev_op = String::new();
    let mut i = 0usize;

    while i < n {
        let ch = bytes[i];
        if let Some(q) = quote {
            if q == b'\'' && ch == b'\'' && i + 1 < n && bytes[i + 1] == b'\'' {
                cur.push_str("''");
                i += 2;
                continue;
            }
            if q == b'"' && ch == b'`' && i + 1 < n {
                let step = 1 + utf8_char_len(core, i + 1);
                cur.push_str(&core[i..i + step]);
                i += step;
                continue;
            }
            if q == b'"' && ch == b'"' && i + 1 < n && bytes[i + 1] == b'"' {
                cur.push_str(r#""""#);
                i += 2;
                continue;
            }
            let step = utf8_char_len(core, i);
            cur.push_str(&core[i..i + step]);
            if ch == q {
                quote = None;
            }
            i += step;
            continue;
        }
        if ch == b'"' || ch == b'\'' {
            quote = Some(ch);
            cur.push(ch as char);
            i += 1;
            continue;
        }
        let mut sep_len = 0usize;
        let mut next_op = ";";
        if (ch == b'&' || ch == b'|') && i + 1 < n && bytes[i + 1] == ch {
            sep_len = 2;
            next_op = if ch == b'&' { "&&" } else { "||" };
        } else if split_subclauses && ch == b'$' && i + 1 < n && bytes[i + 1] == b'(' {
            sep_len = 2;
        } else if matches!(ch, b';' | b'\n' | b'\r' | b'|')
            || (split_subclauses && matches!(ch, b'(' | b')' | b'{' | b'}'))
        {
            sep_len = 1;
            next_op = if ch == b'|' { "|" } else { ";" };
        }
        if sep_len > 0 {
            let seg = cur.trim();
            if !seg.is_empty() {
                parts.push((prev_op, seg.to_string()));
            }
            prev_op = next_op.to_string();
            cur.clear();
            i += sep_len;
            continue;
        }
        let step = utf8_char_len(core, i);
        cur.push_str(&core[i..i + step]);
        i += step;
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        parts.push((prev_op, tail.to_string()));
    }
    parts
}

fn split_ps_clauses(core: &str) -> Vec<String> {
    split_shell_segments(core, true)
        .into_iter()
        .map(|(_, seg)| seg)
        .collect()
}

fn all_ps_clauses(core: &str, subexprs: &[String]) -> Vec<String> {
    let mut clauses = split_ps_clauses(core);
    for sub in subexprs {
        clauses.extend(split_ps_clauses(sub));
    }
    clauses
}

fn shell_scan_surfaces(
    no_single: &str,
    unquoted: &str,
    subexprs: &[String],
) -> (String, String, String) {
    if subexprs.is_empty() {
        return (
            unquoted.to_string(),
            unquoted.to_string(),
            no_single.to_string(),
        );
    }
    let sub_raw = subexprs.join(" ; ");
    let sub_no_single = strip_single_quoted(&sub_raw);
    let sub_unquoted = strip_quoted(&sub_raw);
    (
        format!("{} {}", unquoted, sub_unquoted).trim().to_string(),
        format!("{} {}", unquoted, sub_no_single).trim().to_string(),
        format!("{} {}", no_single, sub_no_single).trim().to_string(),
    )
}

const DYNAMIC_CLAUSE_CHARS: [char; 5] = ['(', ')', '{', '}', '`'];

fn is_unverified_mutating_pkg_clause(cl: &str, strip: fn(&str) -> String) -> bool {
    // SAFETY: Exempt only static verified validation clauses from `mutating_pkg_re` (e.g. `--no-install` or `install.test.ts`); clauses containing dynamic shell syntax are never exempt.
    let cl_surf = strip(cl);
    mutating_pkg_re().is_match(&cl_surf)
        && (cl_surf.contains(DYNAMIC_CLAUSE_CHARS) || !is_validation_segment(cl))
}

fn has_non_cmdlet_mutation(
    core: &str,
    unquoted_surface: &str,
    scan_surface: &str,
    no_single_surface: &str,
    subexprs: &[String],
) -> bool {
    if http_cmd_re().is_match(unquoted_surface) && is_http_mutating(core) {
        return true;
    }
    let has_mut_pkg = || {
        mutating_pkg_re().is_match(scan_surface)
            && (split_ps_clauses(core)
                .iter()
                .any(|cl| is_unverified_mutating_pkg_clause(cl, strip_quoted))
                || subexprs.iter().any(|sub| {
                    split_ps_clauses(sub)
                        .iter()
                        .any(|cl| is_unverified_mutating_pkg_clause(cl, strip_single_quoted))
                }))
    };
    if mutating_git_re().is_match(scan_surface)
        || has_mut_pkg()
        || mutating_stack_re().is_match(scan_surface)
        || system_or_net_mutating_re().is_match(no_single_surface)
    {
        return true;
    }
    let low_core = core.to_lowercase();
    if !low_core.contains("install.py")
        && !low_core.contains("worktree_guard.py")
        && !low_core.contains("chip_handoff.py")
        && !low_core.contains("carbon-stack")
        && !low_core.contains("phpcs")
    {
        return false;
    }
    // INVARIANT: Match quoted script paths (`install.py`, `worktree_guard.py`, `chip_handoff.py`) and mutating `phpcs --config-set/--config-delete` on raw clauses before `_strip_quoted` erases `'...'`.
    all_ps_clauses(core, subexprs)
        .iter()
        .any(|cl| is_install_py_mut(cl) || is_mutating_stack_seg(cl) || is_mutating_phpcs_clause(cl))
}

/// Skips leading `-R`/`--repo` flags; returns `false` only when malformed.
fn skip_forge_repo_flags_ok(tokens: &[String], i: &mut usize) -> bool {
    while *i < tokens.len() {
        match consume_flag_value(tokens, i, &["-R", "--repo"], &["--repo="]) {
            FlagScan::Consumed => continue,
            FlagScan::Malformed => return false,
            FlagScan::NotValueFlag => break,
        }
    }
    true
}

fn forge_subcommand_allowed(is_glab: bool, group: &str, sub: &str) -> bool {
    if is_glab {
        matches!(
            (group, sub),
            ("auth", "status")
                | ("ci", "get" | "list" | "ls" | "status" | "trace" | "lint")
                | ("mr", "view" | "list" | "ls" | "diff" | "issues" | "approvers")
                | ("issue", "view" | "list" | "ls")
                | ("repo", "view" | "list" | "ls" | "search" | "contributors")
                | ("release", "view" | "list" | "ls")
                | ("label", "list" | "ls")
        )
    } else {
        matches!(
            (group, sub),
            ("auth", "status")
                | ("pr", "view" | "list" | "status" | "checks" | "diff")
                | ("issue", "view" | "list" | "status")
                | ("run", "view" | "list" | "watch")
                | ("workflow", "view" | "list")
                | ("repo", "view" | "list")
                | ("release", "view" | "list")
        )
    }
}

fn is_glab_output_format(s: &str) -> bool {
    s.eq_ignore_ascii_case("json") || s.eq_ignore_ascii_case("text")
}

fn forge_tail_flags_safe(tokens: &[String], mut k: usize, is_glab: bool) -> bool {
    while k < tokens.len() {
        let low = tokens[k].to_ascii_lowercase();
        if low.starts_with("-o") {
            return false;
        }
        if low == "--output" {
            let Some(fmt) = tokens.get(k + 1) else {
                return false;
            };
            if !is_glab || !is_glab_output_format(fmt) {
                return false;
            }
            k += 2;
            continue;
        }
        if let Some(fmt) = low.strip_prefix("--output=") {
            if !is_glab || !is_glab_output_format(fmt) {
                return false;
            }
        }
        k += 1;
    }
    true
}

fn is_read_only_forge_cli(seg: &str) -> bool {
    // SAFETY: Strict allowlist for read-only `glab` and `gh` CLI queries so concurrent edits in shared repos are never attributed to remote API reads; excludes mutating subcommands, `api`, `ci view`, artifact downloads, and file-writing output flags.
    let Some((bin_base, tokens)) =
        tokenize_standalone_ps_cmd(seg, Some(&["glab", "glab.exe", "gh", "gh.exe"]))
    else {
        return false;
    };
    let is_glab = matches!(bin_base.as_str(), "glab" | "glab.exe");
    let mut i = 1usize;
    if !skip_forge_repo_flags_ok(&tokens, &mut i) {
        return false;
    }
    let Some(t1_raw) = tokens.get(i) else {
        return false;
    };
    let t1 = t1_raw.to_ascii_lowercase();
    let tail_start = if matches!(
        t1.as_str(),
        "version" | "--version" | "-v" | "help" | "--help" | "-h"
    ) || (!is_glab && t1 == "status")
    {
        i + 1
    } else {
        let mut sub_i = i + 1;
        if !skip_forge_repo_flags_ok(&tokens, &mut sub_i) {
            return false;
        }
        let Some(sub_raw) = tokens.get(sub_i) else {
            return false;
        };
        let sub = sub_raw.to_ascii_lowercase();
        if !forge_subcommand_allowed(is_glab, t1.as_str(), sub.as_str()) {
            return false;
        }
        sub_i + 1
    };
    forge_tail_flags_safe(&tokens, tail_start, is_glab)
}

fn is_read_only_segment(seg: &str) -> bool {
    read_only_cmd_re().is_match(seg) || is_read_only_forge_cli(seg)
}

fn has_output_flag(seg: &str, seg_unq: &str) -> bool {
    !is_validation_segment(seg)
        && output_flag_re().is_match(seg_unq)
        && !is_read_only_forge_cli(seg)
}

fn is_unverified_mutating_cmdlet_clause(cl: &str) -> bool {
    // SAFETY: Exempt only static verified read-only forge CLI clauses (e.g. `glab ci get`, where `ci` is a `glab` subcommand rather than PowerShell's `Copy-Item` alias); clauses with dynamic shell syntax or subexpressions are never exempt.
    let cl_surf = strip_quoted(cl);
    mutating_cmdlet_re().is_match(&cl_surf)
        && (cl_surf.contains(DYNAMIC_CLAUSE_CHARS) || !is_read_only_forge_cli(cl))
}

fn has_unverified_mutating_cmdlet(
    core: &str,
    scan_surface: &str,
    subexprs: &[String],
) -> bool {
    mutating_cmdlet_re().is_match(scan_surface)
        && (split_ps_clauses(core)
            .iter()
            .any(|cl| is_unverified_mutating_cmdlet_clause(cl))
            || subexprs.iter().any(|sub| {
                split_ps_clauses(sub)
                    .iter()
                    .any(|cl| mutating_cmdlet_re().is_match(&strip_single_quoted(cl)))
            }))
}

fn has_mutating_shell_pattern(
    core: &str,
    segments: &[(String, String)],
    no_single: &str,
    unquoted: &str,
    subexprs: &[String],
) -> bool {
    if has_inline_py(core) && inline_py_write_re().is_match(core) {
        return true;
    }
    let (unquoted_surface, scan_surface, no_single_surface) =
        shell_scan_surfaces(no_single, unquoted, subexprs);
    if has_non_null_file_redirect(&unquoted_surface)
        || has_unverified_mutating_cmdlet(core, &scan_surface, subexprs)
        || has_non_cmdlet_mutation(
            core,
            &unquoted_surface,
            &scan_surface,
            &no_single_surface,
            subexprs,
        )
    {
        return true;
    }
    let mut all_segs: Vec<String> = segments.iter().map(|(_, s)| s.clone()).collect();
    for sub in subexprs {
        all_segs.extend(split_ps_clauses(sub));
    }
    for seg in &all_segs {
        if has_output_flag(seg, &strip_quoted(seg)) {
            return true;
        }
    }
    false
}

fn is_bookkeeping_segment(seg: &str) -> bool {
    let low = seg.to_lowercase();
    !low.contains("--merge")
        && !low.contains("--mirror-workspace")
        && bookkeeping_cmd_re().is_match(seg)
}

fn initial_shell_cwd(base_cwd: Option<&str>) -> Option<PathBuf> {
    let trimmed = base_cwd?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    p.is_dir().then(|| rio::resolve_abs_path(p))
}

fn is_null_pipe_feeder(segments: &[(String, String)], idx: usize) -> bool {
    segments.get(idx).is_some_and(|(op, seg)| {
        (op.is_empty() || op == ";" || op == "&&")
            && seg.trim().eq_ignore_ascii_case("$null")
            && segments.get(idx + 1).is_some_and(|(next_op, _)| next_op == "|")
    })
}

fn classify_non_mutating_segments(
    segments: &[(String, String)],
    allow_extended: bool,
    base_cwd: Option<&str>,
) -> (&'static str, bool) {
    if segments.is_empty() {
        return ("READ_ONLY", false);
    }
    let mut val_count = 0usize;
    let mut last_val_idx = 0usize;
    let mut saw_bookkeeping = false;
    let mut has_or_chain = false;
    let mut has_uncertain = false;
    let mut lazy_cwd = LazyShellCwd::new(base_cwd);
    let n_segs = segments.len();

    for (idx, (op, seg)) in segments.iter().enumerate() {
        if op == "||" {
            has_or_chain = true;
        }
        if is_null_pipe_feeder(segments, idx) {
            continue;
        }
        if idx > 0 && op == "|" && ps_safe_filter_re().is_match(seg) {
            continue;
        }
        if is_bookkeeping_segment(seg) {
            saw_bookkeeping = true;
            continue;
        }
        let lc_opt = allow_extended.then_some(&mut lazy_cwd);
        if is_validation_segment_with_mode(seg, allow_extended, lc_opt) {
            let is_null_pipe = idx > 0 && is_null_pipe_feeder(segments, idx - 1);
            val_count += 1;
            last_val_idx = idx;
            if !op.is_empty() && op != ";" && op != "&&" && !is_null_pipe {
                has_uncertain = true;
                if !allow_extended {
                    return ("UNCERTAIN", false);
                }
            }
            continue;
        }
        if nav_segment_re().is_match(seg) {
            if allow_extended {
                lazy_cwd.push_nav(seg);
            }
            continue;
        }
        if is_read_only_segment(seg)
            || ((op.is_empty() || op == ";" || op == "&&") && is_benign_ps_env_assign(seg))
        {
            continue;
        }
        has_uncertain = true;
        if !allow_extended {
            return ("UNCERTAIN", false);
        }
    }
    if val_count > 0 {
        // SAFETY: Conditional `||`, trailing segments/pipes, non-allowlisted segments, or multiple runners can skip or mask a test exit code.
        let pol = if !has_uncertain && !has_or_chain && val_count == 1 && last_val_idx == n_segs - 1
        {
            "VALIDATION"
        } else {
            "UNCERTAIN"
        };
        return (pol, true);
    }
    if has_uncertain {
        return ("UNCERTAIN", false);
    }
    if saw_bookkeeping {
        return ("BOOKKEEPING", false);
    }
    ("READ_ONLY", false)
}

fn segments_have_gate_validation(segments: &[(String, String)], base_cwd: Option<&str>) -> bool {
    let mut lazy_cwd = LazyShellCwd::new(base_cwd);
    for (_, seg) in segments {
        if nav_segment_re().is_match(seg) {
            lazy_cwd.push_nav(seg);
            continue;
        }
        if is_validation_segment_with_mode(seg, true, Some(&mut lazy_cwd)) {
            return true;
        }
    }
    false
}

fn is_safe_ssh_option(raw: &str) -> bool {
    if raw.contains(['\r', '\n']) {
        return false;
    }
    let trimmed = raw.trim();
    let Some(split_pos) = trimmed.find(['=', ' ', '\t']) else {
        return false;
    };
    let key = trimmed[..split_pos].trim().to_ascii_lowercase();
    let val = trimmed[split_pos + 1..].trim_start_matches(['=', ' ', '\t']).trim();
    if val.is_empty() {
        return false;
    }
    matches!(
        key.as_str(),
        "batchmode"
            | "connecttimeout"
            | "stricthostkeychecking"
            | "userknownhostsfile"
            | "identitiesonly"
            | "identityfile"
            | "serveraliveinterval"
            | "serveralivecountmax"
            | "port"
            | "user"
            | "hostname"
            | "connectionattempts"
            | "loglevel"
            | "compression"
            | "addressfamily"
            | "ipqos"
            | "gssapiauthentication"
            | "passwordauthentication"
            | "pubkeyauthentication"
            | "preferredauthentications"
            | "forwardagent"
            | "addkeystoagent"
    )
}

fn parse_ssh_remote_cmd(seg: &str) -> Option<String> {
    // SAFETY: Parse a single standalone `ssh` segment with a strict OpenSSH flag/`-o` allowlist (blocking `-N`/`-f`/`-V`/`-G`/`-F`/`-W`/`-L`/`-R`/`-D`/`-M`/`-O`/`-s`/`-t` and non-connection `-o` options like `RemoteCommand`/`LocalCommand`/`ProxyCommand`/`SessionType`/`Include`) and reconstruct OpenSSH's exact remote command string.
    let (_, tokens) = tokenize_standalone_ps_cmd(seg, Some(&["ssh", "ssh.exe"]))?;
    let mut i = 1usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            i += 1;
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            break;
        }
        if tok.starts_with("--") {
            return None;
        }
        let mut chars = tok[1..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                '4' | '6' | 'A' | 'a' | 'C' | 'k' | 'K' | 'n' | 'q' | 'T' | 'v' | 'x' => {}
                'b' | 'c' | 'i' | 'J' | 'l' | 'm' | 'o' | 'p' => {
                    let rest = chars.as_str();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        tokens.get(i)?.as_str()
                    };
                    if val.trim().is_empty() {
                        return None;
                    }
                    if ch == 'o' && !is_safe_ssh_option(val) {
                        return None;
                    }
                    break;
                }
                _ => return None,
            }
        }
        i += 1;
    }
    let dest = tokens.get(i)?.trim();
    if dest.is_empty() || dest.starts_with('-') {
        return None;
    }
    let remote_tokens = &tokens[i + 1..];
    if remote_tokens.is_empty() {
        return None;
    }
    let remote = remote_tokens.join(" ");
    (!remote.trim().is_empty()).then_some(remote)
}

fn has_unsafe_posix_remote_syntax(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if is_ps_typographic_syntax_char(ch) || matches!(ch, '\r' | '\n') {
            return true;
        }
        if let Some(q) = quote {
            if ch == q {
                // SAFETY: Reject adjacent doubled quotes (`''` / `""`) inside POSIX quotes to prevent PowerShell-vs-POSIX quote-concatenation divergence (e.g. `"/dev/""null"` or `"--list-""tests"`).
                if chars.peek() == Some(&q) {
                    return true;
                }
                quote = None;
            } else if q == '"' && matches!(ch, '$' | '`' | '\\') {
                return true;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '&' => {
                if chars.peek() == Some(&'&') {
                    chars.next();
                } else {
                    return true;
                }
            }
            '$' | '`' | '\\' | '(' | ')' | '{' | '}' | '<' | '>' | '#' | '!' => return true,
            _ => {}
        }
    }
    quote.is_some()
}

fn is_safe_posix_cd(seg: &str) -> bool {
    let Some(tokens) = tokenize_ps_segment(seg, true) else {
        return false;
    };
    tokens.len() == 2
        && tokens[0] == "cd"
        && !tokens[1].is_empty()
        && !tokens[1].starts_with('-')
        && !tokens[1].starts_with('~')
}

fn remote_segs_have_validation(remote_segs: &[(String, String)]) -> bool {
    remote_segs.iter().any(|(_, seg)| {
        !has_unsafe_posix_remote_syntax(seg) && is_validation_segment_with_mode(seg, true, None)
    })
}

fn classify_remote_ssh_cmd(remote_cmd: &str) -> Option<(&'static str, bool)> {
    let remote_segs = split_shell_segments(remote_cmd, false);
    let ((last_op, last_seg), prefix) = remote_segs.split_last()?;
    let standalone_shape = !has_unsafe_posix_remote_syntax(remote_cmd)
        && *last_op == (if prefix.is_empty() { "" } else { "&&" })
        && prefix.iter().enumerate().all(|(idx, (op, seg))| {
            *op == (if idx == 0 { "" } else { "&&" }) && is_safe_posix_cd(seg)
        });
    if standalone_shape {
        if !is_validation_segment_with_mode(last_seg, true, None) {
            return None;
        }
        let no_single = strip_single_quoted(remote_cmd);
        let unquoted = strip_quoted(remote_cmd);
        let subexprs = extract_ps_subexprs(remote_cmd);
        let is_clean = !has_mutating_shell_pattern(
            remote_cmd,
            &remote_segs,
            &no_single,
            &unquoted,
            &subexprs,
        ) && !pre_flag_re().is_match(&unquoted);
        return Some((if is_clean { "VALIDATION" } else { "UNCERTAIN" }, true));
    }
    remote_segs_have_validation(&remote_segs).then_some(("UNCERTAIN", true))
}

fn classify_ssh_remote_gate_check(segments: &[(String, String)]) -> Option<(&'static str, bool)> {
    // INVARIANT: Gate-check-only SSH unwrapper (`allow_extended=true`): `classify_shell_command` keeps `ssh` as `MUTATING` for File Ownership Guard, while runtime check tracking recognizes standalone remote validation commands (and reports chained/non-standalone SSH validation runs as `UNCERTAIN`).
    match segments {
        [(op, seg)] if op.is_empty() => {
            parse_ssh_remote_cmd(seg).and_then(|remote| classify_remote_ssh_cmd(&remote))
        }
        [(op0, seg0), (op1, seg1)]
            if op0.is_empty() && seg0.trim().eq_ignore_ascii_case("$null") && op1 == "|" =>
        {
            parse_ssh_remote_cmd(seg1).and_then(|remote| classify_remote_ssh_cmd(&remote))
        }
        _ if segments.len() <= 1 => None,
        _ => segments
            .iter()
            .any(|(_, seg)| {
                parse_ssh_remote_cmd(seg)
                    .is_some_and(|remote| remote_segs_have_validation(&split_shell_segments(&remote, false)))
            })
            .then_some(("UNCERTAIN", true)),
    }
}

enum StrictShellClass {
    Final(&'static str),
    Mutating(Vec<(String, String)>),
    UncertainDynamic(Vec<(String, String)>),
    UncertainSegments(Vec<(String, String)>),
}

impl StrictShellClass {
    fn policy(&self) -> &'static str {
        match self {
            Self::Final(p) => p,
            Self::Mutating(_) => "MUTATING",
            Self::UncertainDynamic(_) | Self::UncertainSegments(_) => "UNCERTAIN",
        }
    }

    fn into_gate_check(self, cmd_cwd: Option<&str>) -> (&'static str, bool) {
        match self {
            Self::Final(p) => (p, p == "VALIDATION"),
            Self::Mutating(segs) => {
                classify_ssh_remote_gate_check(&segs).unwrap_or(("MUTATING", false))
            }
            Self::UncertainDynamic(segs) => {
                ("UNCERTAIN", segments_have_gate_validation(&segs, cmd_cwd))
            }
            Self::UncertainSegments(segs) => classify_non_mutating_segments(&segs, true, cmd_cwd),
        }
    }
}

fn classify_shell_command_strict(core: &str) -> StrictShellClass {
    if core.is_empty() {
        return StrictShellClass::Final("READ_ONLY");
    }

    let no_single = strip_single_quoted(core);
    let unquoted = strip_quoted(core);
    let segments = split_shell_segments(core, false);
    let subexprs = extract_ps_subexprs(core);

    if has_mutating_shell_pattern(core, &segments, &no_single, &unquoted, &subexprs) {
        return StrictShellClass::Mutating(segments);
    }

    let has_dynamic_syntax = has_inline_py(core)
        || !subexprs.is_empty()
        || unquoted.contains('(')
        || unquoted.contains(')')
        || unquoted.contains('{')
        || unquoted.contains('}')
        || unquoted.contains('`')
        || pre_flag_re().is_match(&unquoted);

    if has_dynamic_syntax {
        return StrictShellClass::UncertainDynamic(segments);
    }

    let (pol, _) = classify_non_mutating_segments(&segments, false, None);
    if pol == "UNCERTAIN" {
        StrictShellClass::UncertainSegments(segments)
    } else {
        StrictShellClass::Final(pol)
    }
}

pub(crate) fn classify_shell_command_core(core: &str) -> &'static str {
    classify_shell_command_strict(core).policy()
}

pub(crate) fn has_extended_pkg_script_segment(core: &str) -> bool {
    if core.trim().is_empty() {
        return false;
    }
    split_shell_segments(core, false)
        .iter()
        .any(|(_, seg)| extended_pkg_script_re().is_match(seg))
}

pub(crate) fn classify_gate_check_with_val(
    core: &str,
    cmd_cwd: Option<&str>,
) -> (&'static str, bool) {
    classify_shell_command_strict(core).into_gate_check(cmd_cwd)
}

pub fn classify_shell_command(cmd: &str) -> &'static str {
    let core = rio::unwrap_tokenade_command(cmd);
    classify_shell_command_core(&core)
}

pub(crate) fn canonical_shell_snap_cmd(core_cmd: &str) -> String {
    // INVARIANT: Normalize line endings, per-line whitespace, and leading `$null | ` per line so raw PreToolUse and Tokenade-rewritten PostToolUse (including indented commands after a leading `Set-Location` line) hash to the exact same anonymous snapshot key.
    core_cmd
        .lines()
        .map(|line| {
            let trimmed = line.trim();
            rio::leading_null_pipe_re()
                .replace(trimmed, "")
                .trim()
                .to_string()
        })
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn abs_path_str(p: &Path) -> String {
    rio::resolve_abs_path(p).to_string_lossy().into_owned()
}

pub fn resolve_command_cwd(cmd: &str, default_cwd: &str, session: &str) -> String {
    let mut fallback_root = String::new();
    if !session.is_empty() {
        if let Some(Value::Object(existing)) = cwg_common::read_marker_with_pending(session) {
            if !json_truthy(existing.get("closed")) {
                fallback_root = existing
                    .get("git_root")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
            }
        }
    }
    rio::resolve_command_cwd(cmd, default_cwd, &fallback_root)
}

const MAX_NESTED_GIT_DEPTH: usize = 2;
const MAX_NESTED_GIT_ENTRIES: usize = 256;

fn meta_mtime_ns_strict(meta: &fs::Metadata) -> Option<u128> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .filter(|&ns| ns > 0)
}

fn parse_porcelain_v1_z_entries(status_bytes: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let records: Vec<&[u8]> = status_bytes.split(|&b| b == 0).collect();
    let mut i = 0usize;
    while i < records.len() {
        let rec = records[i];
        i += 1;
        if rec.len() < 4 {
            continue;
        }
        let xy = String::from_utf8_lossy(&rec[..2]).into_owned();
        let rel = String::from_utf8_lossy(&rec[3..]).into_owned();
        // INVARIANT: `git status --porcelain=v1 -z` emits an extra NUL-terminated original-path slot after rename/copy entries.
        if (xy.contains('R') || xy.contains('C'))
            && i < records.len() {
                i += 1;
            }
        if (xy == "??" && cwg_common::is_untracked_test_output_path(&rel))
            || cache_path_re().is_match(&rel.replace('\\', "/"))
        {
            continue;
        }
        out.push((xy, rel));
    }
    out
}

fn nested_git_dir_token(full: &Path, depth: usize) -> Option<String> {
    // SAFETY: Hash nested git repo/submodule `HEAD` plus bounded `git status --porcelain=v1 -z -uall` entries so untouched nested repos stay unattributed while any inner edit, subdir file, or commit changes the digest; fail closed on timeout, cap, or unverified inner entry.
    if depth >= MAX_NESTED_GIT_DEPTH || !full.join(".git").exists() {
        return None;
    }
    let dir_s = full.to_string_lossy();
    let (rc_h, head_out, _) = rio::run_git(&dir_s, &["rev-parse", "--verify", "-q", "HEAD"], 2.0);
    if matches!(rc_h, 124 | 127) {
        return None;
    }
    let head = if rc_h == 0 { head_out.trim() } else { "" };
    let (rc_s, status_bytes) =
        run_git_bytes(&dir_s, &["status", "--porcelain=v1", "-z", "-uall"], 3.0);
    if rc_s != 0 {
        return None;
    }
    let parsed = parse_porcelain_v1_z_entries(&status_bytes);
    if parsed.len() > MAX_NESTED_GIT_ENTRIES {
        return None;
    }
    let mut inner_entries: Vec<(String, String)> = Vec::with_capacity(parsed.len());
    for (xy, rel) in parsed {
        let inner_full = full.join(&rel);
        let inner_tok = file_entry_token_depth(&inner_full, &format!("{}:", xy), None, depth + 1);
        let inner_ctok = strip_git_xy_prefix(&inner_tok);
        if inner_ctok == "stat_err" || inner_ctok.starts_with("dir:") {
            return None;
        }
        inner_entries.push((rel.replace('\\', "/"), inner_tok));
    }
    inner_entries.sort();
    let mut buf = Vec::with_capacity(64 + inner_entries.len() * 64);
    buf.extend_from_slice(b"head:");
    buf.extend_from_slice(head.as_bytes());
    buf.push(0);
    for (rel, tok) in &inner_entries {
        buf.extend_from_slice(rel.as_bytes());
        buf.push(0);
        buf.extend_from_slice(tok.as_bytes());
        buf.push(0);
    }
    let digest = sha256_hex(&buf);
    Some(format!("gitdir:{}", &digest[..20]))
}

fn file_entry_token(full: &Path, prefix: &str, meta_opt: Option<&fs::Metadata>) -> String {
    file_entry_token_depth(full, prefix, meta_opt, 0)
}

fn file_entry_token_depth(
    full: &Path,
    prefix: &str,
    meta_opt: Option<&fs::Metadata>,
    depth: usize,
) -> String {
    let owned_meta;
    let st = match meta_opt {
        Some(m) => m,
        None => match fs::symlink_metadata(full) {
            Ok(m) => {
                owned_meta = m;
                &owned_meta
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return format!("{}absent", prefix),
            Err(_) => return format!("{}stat_err", prefix),
        },
    };
    if st.file_type().is_symlink() || is_link_or_junction(full) {
        let Ok(target) = fs::read_link(full) else {
            return format!("{}stat_err", prefix);
        };
        let Some(mtime_ns) = meta_mtime_ns_strict(st) else {
            return format!("{}stat_err", prefix);
        };
        let target_hash = sha256_hex(target.to_string_lossy().as_bytes());
        return format!("{}link:{}:{}:{}", prefix, &target_hash[..16], st.len(), mtime_ns);
    }
    if !st.file_type().is_file() {
        if st.file_type().is_dir() {
            if let Some(gtok) = nested_git_dir_token(full, depth) {
                return format!("{}{}", prefix, gtok);
            }
        }
        return format!("{}dir:{}", prefix, meta_mtime_ns(st));
    }
    if st.len() <= MAX_HASHED_SNAPSHOT_BYTES {
        match cwg_common::sha256_file_bounded(full, MAX_HASHED_SNAPSHOT_BYTES) {
            Ok(Some((total_len, digest))) => {
                return format!("{}{}:{}", prefix, total_len, &digest[..20]);
            }
            Ok(None) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return format!("{}absent", prefix),
            Err(_) => return format!("{}stat_err", prefix),
        }
    }
    let Some(mtime_ns) = meta_mtime_ns_strict(st) else {
        return format!("{}stat_err", prefix);
    };
    format!("{}large:{}:{}", prefix, st.len(), mtime_ns)
}

fn scan_non_git_snapshot(cwd: &str) -> Value {
    let norm_cwd = rio::normalize_path(cwd);
    let unmeasured = || -> Value {
        json!({
            "in_git": false,
            "cwd": norm_cwd,
            "unmeasured": true,
        })
    };
    if cwd.is_empty() || !Path::new(cwd).is_dir() {
        return unmeasured();
    }
    let abs_cwd = rio::resolve_abs_path(Path::new(cwd));
    let mut candidates: Vec<(PathBuf, fs::Metadata)> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(abs_cwd.clone(), 0)];

    // INVARIANT: Enforce NON_GIT_SCAN_MAX_FILES before reading/hashing any file bytes, and mark truncated depth unmeasured.
    while let Some((cur_dir, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur_dir) else {
            return unmeasured();
        };
        for ent_res in rd {
            let Ok(ent) = ent_res else {
                return unmeasured();
            };
            let ent_path = ent.path();
            if is_link_or_junction(&ent_path) {
                continue;
            }
            let Ok(ft) = ent.file_type() else {
                return unmeasured();
            };
            if ft.is_dir() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if NON_GIT_SKIP_DIRS.iter().any(|&s| s == name) {
                    continue;
                }
                if depth >= NON_GIT_SCAN_MAX_DEPTH {
                    return unmeasured();
                }
                stack.push((ent_path, depth + 1));
            } else if ft.is_file() {
                let rel = ent_path
                    .strip_prefix(&abs_cwd)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| ent_path.to_string_lossy().replace('\\', "/"));
                if cache_path_re().is_match(&rel) {
                    continue;
                }
                if candidates.len() >= NON_GIT_SCAN_MAX_FILES {
                    return unmeasured();
                }
                let Ok(st) = fs::symlink_metadata(&ent_path) else {
                    return unmeasured();
                };
                candidates.push((ent_path, st));
            }
        }
    }

    let mut entries = Map::new();
    for (fpath, st) in candidates {
        let norm_f = rio::normalize_path(&fpath.to_string_lossy());
        let tok = file_entry_token(&fpath, "F:", Some(&st));
        entries.insert(norm_f, Value::String(tok));
    }
    json!({
        "in_git": false,
        "cwd": norm_cwd,
        "entries": Value::Object(entries),
        "unmeasured": false,
    })
}

fn in_explicit_workspaces(path: &str, workspace_paths: &[String]) -> bool {
    if path.is_empty() || workspace_paths.is_empty() {
        return false;
    }
    let folded = rio::fold_path(path);
    for wp in workspace_paths {
        if !wp.trim().is_empty() {
            let fwp = rio::fold_path(wp);
            if !fwp.is_empty() && (folded == fwp || folded.starts_with(&(fwp + "/"))) {
                return true;
            }
        }
    }
    false
}

fn run_git_bytes(cwd: &str, args: &[&str], timeout_sec: f64) -> (i32, Vec<u8>) {
    let eff_to = timeout_sec.max(0.25);
    let timeout_ms = (eff_to * 1000.0).round() as u64;
    let mut full_args = Vec::with_capacity(args.len() + 1);
    full_args.push("--no-optional-locks".to_string());
    for &a in args {
        full_args.push(a.to_string());
    }
    let env_pairs = [("GIT_TERMINAL_PROMPT", "0"), ("GIT_OPTIONAL_LOCKS", "0")];
    let cwd_opt = if cwd.trim().is_empty() {
        None
    } else {
        Some(Path::new(cwd))
    };
    match run_command_with_job("git", &full_args, cwd_opt, &env_pairs, None, Some(timeout_ms)) {
        Ok(res) => {
            if res.timed_out {
                (124, Vec::new())
            } else {
                (res.code, res.stdout)
            }
        }
        Err(_) => (127, Vec::new()),
    }
}

pub fn take_git_snapshot(
    cwd: &str,
    artifact_dir: &str,
    workspace_paths: &[String],
    known_git_root: Option<&str>,
) -> Value {
    if cwd.is_empty()
        || (rio::is_plugin_runtime_dir(cwd) && !in_explicit_workspaces(cwd, workspace_paths))
    {
        // INVARIANT: Never treat or scan the installed plugin bundle directory as a fallback user project.
        return json!({
            "in_git": false,
            "cwd": "",
            "entries": {},
            "unmeasured": false,
            "no_project": true,
        });
    }
    if cwg_common::is_session_scratch_path(cwd, artifact_dir, workspace_paths) {
        return json!({
            "in_git": false,
            "cwd": rio::normalize_path(cwd),
            "entries": {},
            "unmeasured": false,
            "ephemeral_cwd": true,
        });
    }
    let root_opt = match known_git_root {
        Some(kgr) => {
            if !kgr.is_empty() && Path::new(kgr).join(".git").exists() {
                Some(kgr.to_string())
            } else {
                rio::git_toplevel(cwd, false)
            }
        }
        None => rio::git_toplevel(cwd, false),
    };
    let Some(root) = root_opt.filter(|s| !s.is_empty()) else {
        return scan_non_git_snapshot(cwd);
    };

    let (rc_h, head_out, _) = rio::run_git(&root, &["rev-parse", "--verify", "-q", "HEAD"], 3.0);
    let head = if rc_h == 0 {
        head_out.trim().to_string()
    } else {
        String::new()
    };
    let reflog_len: usize = if !head.is_empty() {
        let (rc_rl, rl_out, _) = rio::run_git(&root, &["rev-list", "--walk-reflogs", "--count", "HEAD"], 3.0);
        if rc_rl == 0 { rl_out.trim().parse().unwrap_or(0) } else { 0 }
    } else {
        0
    };
    let (rc_s, status_bytes) =
        run_git_bytes(&root, &["status", "--porcelain=v1", "-z", "-uall"], 5.0);
    if rc_s != 0 {
        return json!({
            "in_git": true,
            "root": rio::normalize_path(&root),
            "head": head,
            "unmeasured": true,
        });
    }

    let mut entries = Map::new();
    for (xy, rel) in parse_porcelain_v1_z_entries(&status_bytes) {
        let full = Path::new(&root).join(&rel);
        let norm_full = rio::normalize_path(&full.to_string_lossy());
        let tok = file_entry_token(&full, &format!("{}:", xy), None);
        entries.insert(norm_full, Value::String(tok));
    }

    let merge_head = read_git_worktree_oid(&root, "MERGE_HEAD");
    json!({
        "in_git": true,
        "root": rio::normalize_path(&root),
        "head": head,
        "merge_head": merge_head,
        "reflog_len": reflog_len,
        "entries": Value::Object(entries),
        "unmeasured": false,
    })
}

fn read_git_worktree_oid(root: &str, name: &str) -> String {
    let dot_git = Path::new(root).join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let Ok(raw) = fs::read_to_string(&dot_git) else {
            return String::new();
        };
        let Some(rest) = raw
            .lines()
            .next()
            .and_then(|l| l.trim().strip_prefix("gitdir:"))
        else {
            return String::new();
        };
        let gd = Path::new(rest.trim());
        if gd.is_absolute() {
            gd.to_path_buf()
        } else {
            Path::new(root).join(gd)
        }
    } else {
        return String::new();
    };
    let Ok(oid_raw) = fs::read_to_string(git_dir.join(name)) else {
        return String::new();
    };
    let lines: Vec<&str> = oid_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() == 1 && lines[0].len() >= 40 && lines[0].bytes().all(|b| b.is_ascii_hexdigit()) {
        lines[0].to_string()
    } else {
        String::new()
    }
}

fn strip_git_xy_prefix(tok: &str) -> &str {
    let bytes = tok.as_bytes();
    if bytes.len() >= 3 && bytes[2] == b':' {
        &tok[3..]
    } else {
        tok
    }
}

fn git_entry_unchanged_on_disk(path: &str, b_tok: &str, a_tok: Option<&str>) -> bool {
    let b_xy = if b_tok.len() >= 3 && b_tok.as_bytes()[2] == b':' {
        &b_tok[..2]
    } else {
        ""
    };
    let b_ctok = strip_git_xy_prefix(b_tok);
    if b_ctok == "stat_err" || b_ctok.starts_with("dir:") {
        return false;
    }
    if b_ctok.starts_with("gitdir:")
        || b_ctok.starts_with("link:")
        || b_ctok.starts_with("large:")
    {
        // INVARIANT: Verified non-file entries (`gitdir:` state digest, `link:` target+meta, `large:` size+mtime) stay unattributed only when `xy` and token match verbatim across snapshots; bare `dir:`, `stat_err`, changes, or disappearance stay fail-closed.
        return a_tok.is_some_and(|a| a == b_tok);
    }
    if b_ctok == "absent" && !b_xy.contains('D') {
        return false;
    }
    if let Some(a) = a_tok {
        let a_xy = if a.len() >= 3 && a.as_bytes()[2] == b':' {
            &a[..2]
        } else {
            ""
        };
        if b_ctok == "absent" {
            return a_xy.contains('D') && strip_git_xy_prefix(a) == "absent";
        }
        return strip_git_xy_prefix(a) == b_ctok;
    }
    let p = Path::new(path);
    let st = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return b_ctok == "absent",
        Err(_) => return false,
    };
    if b_ctok == "absent"
        || st.file_type().is_symlink()
        || !st.file_type().is_file()
        || is_link_or_junction(p)
        || st.len() > MAX_HASHED_SNAPSHOT_BYTES
        || !b_ctok.starts_with(&format!("{}:", st.len()))
    {
        return false;
    }
    file_entry_token(p, "", Some(&st)) == b_ctok
}

fn is_merge_or_pull_reflog_prefix(subj: &str) -> bool {
    subj.starts_with("merge ")
        || subj.starts_with("merge:")
        || subj.starts_with("pull ")
        || subj.starts_with("pull:")
}

fn clean_upstream_reflog_rel_paths(
    root: &str,
    bh: &str,
    ah: &str,
    b_reflog_len: usize,
    a_reflog_len: usize,
) -> Option<HashSet<String>> {
    // INVARIANT: Prove a clean fast-forward or remote-tracking branch switch (`checkout -B`/`switch -C` onto `refs/remotes/`) optionally followed by local `cherry-pick`/`commit` entries by inspecting EVERY reflog entry in `[b_reflog_len..a_reflog_len]`, returning ONLY `diff-tree(remote_base, ah)` so unrelated upstream files in `bh..remote_base` never leak while all local/cherry-picked edits (including reverts back to `bh`) stay attributed.
    if bh.is_empty() || ah.is_empty() || bh == ah || b_reflog_len == 0 || a_reflog_len <= b_reflog_len {
        return None;
    }
    let delta = a_reflog_len - b_reflog_len;
    if delta == 0 || delta > 64 {
        return None;
    }
    let count_arg = (delta + 1).to_string();
    let (rc_rl, rl_out, _) = rio::run_git(
        root,
        &["reflog", "show", "-n", &count_arg, "--format=%H %gs", "HEAD"],
        3.0,
    );
    if rc_rl != 0 {
        return None;
    }
    let entries: Vec<(&str, &str)> = rl_out.lines().filter_map(|l| l.split_once(' ')).collect();
    if entries.len() != delta + 1 || entries[0].0 != ah || entries[delta].0 != bh {
        return None;
    }
    let base_idx = entries[..delta]
        .iter()
        .position(|&(_, s)| {
            !s.starts_with("cherry-pick: ")
                && !s.starts_with("commit: ")
                && !s.starts_with("commit (amend): ")
        })?;
    let mut saw_ff = false;
    let mut saw_move = false;
    for idx in base_idx..delta {
        let (oid, subj) = entries[idx];
        let is_ff = (is_merge_or_pull_reflog_prefix(subj) && subj.contains(": Fast-forward"))
            || (subj.starts_with("rebase")
                && (subj.contains(": Fast-forward") || subj.contains("Fast-forwarded")));
        let is_move = subj.starts_with("checkout: moving from ");
        let is_paired_branch_reset = subj.starts_with("branch: Reset to ")
            && idx > base_idx
            && entries[idx - 1].0 == oid
            && entries[idx - 1].1.starts_with("checkout: moving from ");
        if is_ff {
            saw_ff = true;
        } else if is_move {
            saw_move = true;
        } else if !is_paired_branch_reset {
            return None;
        }
    }
    if !saw_ff && !saw_move {
        return None;
    }
    let base_oid = entries[base_idx].0;
    if saw_ff && rio::run_git(root, &["merge-base", "--is-ancestor", bh, base_oid], 3.0).0 != 0 {
        return None;
    }
    let (rc_ref, ref_out, _) = rio::run_git(
        root,
        &["for-each-ref", &format!("--contains={}", base_oid), "refs/remotes/"],
        3.0,
    );
    if rc_ref != 0 || ref_out.trim().is_empty() {
        return None;
    }
    if base_oid == ah {
        return Some(HashSet::new());
    }
    let (rc_d, db) = run_git_bytes(
        root,
        &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", base_oid, ah],
        4.0,
    );
    if rc_d != 0 {
        return None;
    }
    Some(
        db.split(|&b| b == 0)
            .filter(|b| !b.is_empty())
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect(),
    )
}

fn merge_tree_diff_rel_paths(
    root: &str,
    left_oid: &str,
    right_oid: &str,
    target_oid: &str,
) -> Option<HashSet<String>> {
    let (rc_m, mo) = run_git_bytes(root, &["merge-tree", "--write-tree", "--no-messages", left_oid, right_oid], 5.0);
    let ms = String::from_utf8_lossy(&mo);
    let mt = ms.lines().next().unwrap_or("").trim();
    if !matches!(rc_m, 0 | 1) || mt.len() < 40 || !mt.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if rc_m == 0 && rio::run_git(root, &["rev-parse", &format!("{}^{{tree}}", target_oid)], 3.0).1.trim() == mt {
        return Some(HashSet::new());
    }
    let (rc_d, db) = run_git_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", mt, target_oid], 4.0);
    if rc_d != 0 {
        return None;
    }
    Some(db.split(|&b| b == 0).filter(|b| !b.is_empty()).map(|b| String::from_utf8_lossy(b).into_owned()).collect())
}

fn clean_rebase_rel_paths(
    root: &str,
    bh: &str,
    ah: &str,
    b_reflog_len: usize,
    a_reflog_len: usize,
) -> Option<HashSet<String>> {
    // INVARIANT: Verify `[commit... -> ] rebase (start..[pick..|finish])` via HEAD reflog + cryptographic `merge-tree(pre_rebase, onto)` vs `ah`, so upstream files from `onto` never leak on clean rebase or mid-rebase conflict pause while local commits, `--ours` conflict resolutions, and `rebase -x` mutations remain attributed.
    if bh.is_empty() || ah.is_empty() || bh == ah || b_reflog_len == 0 || a_reflog_len <= b_reflog_len {
        return None;
    }
    let delta = a_reflog_len - b_reflog_len;
    if delta == 0 || delta > 256 {
        return None;
    }
    let count_arg = (delta + 1).to_string();
    let (rc_rl, rl_out, _) = rio::run_git(root, &["reflog", "show", "-n", &count_arg, "--format=%H %gs", "HEAD"], 3.0);
    if rc_rl != 0 {
        return None;
    }
    let entries: Vec<(&str, &str)> = rl_out.lines().filter_map(|l| l.split_once(' ')).collect();
    if entries.len() != delta + 1 || entries[0].0 != ah || entries[delta].0 != bh {
        return None;
    }
    let start_idx = entries[..delta].iter().position(|&(_, s)| s.starts_with("rebase (start): checkout "))?;
    if !entries[start_idx + 1..delta].iter().all(|&(_, s)| {
        s.starts_with("commit: ") || s.starts_with("commit (amend): ") || s.starts_with("commit (initial): ")
    }) {
        return None;
    }
    let onto_oid = entries[start_idx].0;
    let pre_rebase_oid = entries[start_idx + 1].0;
    let aborted = start_idx > 0 && entries[0].1.starts_with("rebase (abort): ") && ah == pre_rebase_oid;
    let finished = start_idx > 0 && entries[0].1.starts_with("rebase (finish): ");
    let clean_mid_pause = !finished
        && !aborted
        && entries[..start_idx].iter().all(|&(_, s)| s.starts_with("rebase (pick): "));
    let all_rebase_steps = entries[..start_idx]
        .iter()
        .all(|&(_, s)| s.starts_with("rebase (") && !s.starts_with("rebase (start):"));
    let mut local_rel = if aborted {
        HashSet::new()
    } else if finished && all_rebase_steps {
        merge_tree_diff_rel_paths(root, pre_rebase_oid, onto_oid, ah)?
    } else if clean_mid_pause {
        if ah == onto_oid {
            HashSet::new()
        } else {
            let (rc_p, pb) = run_git_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", onto_oid, ah], 4.0);
            let (rc_h, hb) = run_git_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", bh, ah], 4.0);
            if rc_p != 0 || rc_h != 0 {
                return None;
            }
            let bh_set: HashSet<String> = hb.split(|&b| b == 0).filter(|b| !b.is_empty()).map(|b| String::from_utf8_lossy(b).into_owned()).collect();
            pb.split(|&b| b == 0)
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .filter(|p| bh_set.contains(p))
                .collect()
        }
    } else {
        // SAFETY: Any mixed/non-clean rebase (finished or paused after e.g. `rebase -x` `commit (amend)`) fails closed: keep all `bh..ah`, `onto..ah`, and `merge-tree(pre_rebase, onto)..ah` paths so reverting an upstream file back to `bh` content is always attributed.
        let mut full = merge_tree_diff_rel_paths(root, pre_rebase_oid, onto_oid, ah).unwrap_or_default();
        let (rc_all, ab) = run_git_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", bh, ah], 4.0);
        if rc_all != 0 {
            return None;
        }
        for p in ab.split(|&b| b == 0).filter(|b| !b.is_empty()) {
            full.insert(String::from_utf8_lossy(p).into_owned());
        }
        if ah != onto_oid {
            let (rc_o, ob) = run_git_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", onto_oid, ah], 4.0);
            if rc_o != 0 {
                return None;
            }
            for p in ob.split(|&b| b == 0).filter(|b| !b.is_empty()) {
                full.insert(String::from_utf8_lossy(p).into_owned());
            }
        }
        full
    };
    if pre_rebase_oid != bh {
        let (rc_l, lb) = run_git_bytes(root, &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", bh, pre_rebase_oid], 4.0);
        if rc_l != 0 {
            return None;
        }
        for p in lb.split(|&b| b == 0).filter(|b| !b.is_empty()) {
            local_rel.insert(String::from_utf8_lossy(p).into_owned());
        }
    }
    Some(local_rel)
}

fn is_direct_merge_reflog_commit(
    root: &str,
    bh: &str,
    ah: &str,
    b_reflog_len: usize,
    a_reflog_len: usize,
) -> bool {
    // INVARIANT: Allow optional same-OID branch-switch reflog entries immediately before a single confirmed non-FF merge-creation step (`merge`/`pull` merge commit or `commit (merge):`) from `bh` to `ah`, while failing closed on `reset`, OID-changing switches, or rebase finishes.
    if bh.is_empty()
        || ah.is_empty()
        || bh == ah
        || b_reflog_len == 0
        || a_reflog_len <= b_reflog_len
    {
        return false;
    }
    let delta = a_reflog_len - b_reflog_len;
    if delta == 0 || delta > 16 {
        return false;
    }
    let count_arg = (delta + 1).to_string();
    let (rc_rl, rl_out, _) = rio::run_git(
        root,
        &["reflog", "show", "-n", &count_arg, "--format=%H %gs", "HEAD"],
        3.0,
    );
    if rc_rl != 0 {
        return false;
    }
    let entries: Vec<(&str, &str)> = rl_out.lines().filter_map(|l| l.split_once(' ')).collect();
    if entries.len() != delta + 1 || entries[0].0 != ah || entries[delta].0 != bh {
        return false;
    }
    let subj = entries[0].1;
    let is_merge_creation = (is_merge_or_pull_reflog_prefix(subj)
        && (subj.contains(": Merge made by ") || subj.contains(": In-index merge")))
        || subj.starts_with("commit (merge): ");
    if !is_merge_creation {
        return false;
    }
    for idx in 1..delta {
        let (oid, step_subj) = entries[idx];
        if oid != bh {
            return false;
        }
        let is_move = step_subj.starts_with("checkout: moving from ");
        let is_paired_branch_reset = step_subj.starts_with("branch: Reset to ")
            && entries[idx - 1].0 == bh
            && entries[idx - 1].1.starts_with("checkout: moving from ");
        if !is_move && !is_paired_branch_reset {
            return false;
        }
    }
    true
}

fn clean_integration_rel_paths(
    root: &str,
    bh: &str,
    ah: &str,
    b_reflog_len: usize,
    a_reflog_len: usize,
    cmd: &str,
    no_dirty: bool,
) -> Option<HashSet<String>> {
    if let Some(up_rel) = clean_upstream_reflog_rel_paths(root, bh, ah, b_reflog_len, a_reflog_len) {
        return Some(up_rel);
    }
    if is_direct_merge_reflog_commit(root, bh, ah, b_reflog_len, a_reflog_len) {
        if let (0, po, _) = rio::run_git(root, &["rev-list", "--parents", "-n", "1", ah], 3.0) {
            let oids: Vec<&str> = po.split_whitespace().collect();
            if oids.len() >= 3 && oids[1] == bh {
                return merge_tree_diff_rel_paths(root, bh, oids[2], ah);
            }
        }
    }
    if let Some(rebase_rel) = clean_rebase_rel_paths(root, bh, ah, b_reflog_len, a_reflog_len) {
        return Some(rebase_rel);
    }
    if !no_dirty || cmd.trim().is_empty() { return None; }
    let mut saw = false;
    for (_, seg) in split_shell_segments(cmd, false) {
        let s = seg.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("$null") || nav_segment_re().is_match(s) || is_benign_ps_env_assign(s) { continue; }
        let toks = ps_tokens(s);
        let mut i = usize::from(toks.first().is_some_and(|t| t.eq_ignore_ascii_case("$null")));
        if toks.get(i).is_some_and(|t| t == "&") { i += 1; }
        if !matches!(toks.get(i).and_then(|x| x.rsplit(['/', '\\']).next()).unwrap_or("").to_ascii_lowercase().as_str(), "git" | "git.exe") { return None; }
        i += 1;
        let sub = loop {
            let t = toks.get(i)?.as_str();
            if matches!(t, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix" | "--exec-path") { i += 2; continue; }
            if t.starts_with('-') { i += 1; continue; }
            break t.to_ascii_lowercase();
        };
        if sub == "commit" || toks[i + 1..].iter().any(|x| x.eq_ignore_ascii_case("--amend")) { return None; }
        if matches!(sub.as_str(), "pull" | "merge" | "checkout" | "switch") { saw = true; }
        else if sub == "symbolic-ref" {
            let tail = &toks[i + 1..];
            let pos = tail.iter().filter(|x| !x.starts_with('-')).count();
            if pos > 1 || tail.iter().any(|x| matches!(x.as_str(), "-d" | "--delete")) { return None; }
        }
        else if !matches!(sub.as_str(), "status" | "fetch" | "rev-parse" | "rev-list" | "branch" | "log" | "show" | "diff" | "describe" | "merge-base" | "for-each-ref" | "name-rev" | "shortlog" | "ls-remote") { return None; }
    }
    saw.then(HashSet::new)
}

fn is_clean_merge_pause_entry(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 3 || bytes[2] != b':' {
        return false;
    }
    match &tok[..2] {
        "M " | "A " | "R " | "C " | "T " => true,
        "D " => strip_git_xy_prefix(tok) == "absent",
        _ => false,
    }
}

fn is_unmerged_or_untracked_entry(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 3 || bytes[2] != b':' {
        return false;
    }
    matches!(&tok[..2], "UU" | "AA" | "DD" | "AU" | "UA" | "DU" | "UD" | "??")
}

fn is_pure_git_merge_abort_cmd(cmd: &str) -> bool {
    // SAFETY: Allow merge-abort cleanup ONLY when `cmd` is structurally proven to be `git merge --abort` (plus optional benign nav/env/read-only git status), rejecting `git reset --hard`, `git checkout`, redirections, or trailing edits.
    if cmd.trim().is_empty() {
        return false;
    }
    let unquoted = strip_quoted(cmd);
    if unquoted.contains('(')
        || unquoted.contains(')')
        || unquoted.contains('{')
        || unquoted.contains('}')
        || unquoted.contains('`')
    {
        return false;
    }
    let mut saw_abort = false;
    let segments = split_shell_segments(cmd, false);
    for (idx, (op, seg)) in segments.iter().enumerate() {
        let s = seg.trim();
        if idx > 0 && op == "|" && s.eq_ignore_ascii_case("Out-Null") {
            continue;
        }
        if s.is_empty()
            || s.eq_ignore_ascii_case("$null")
            || nav_segment_re().is_match(s)
            || is_benign_ps_env_assign(s)
        {
            continue;
        }
        let toks = ps_tokens(s);
        let mut i = usize::from(toks.first().is_some_and(|t| t.eq_ignore_ascii_case("$null")));
        if toks.get(i).is_some_and(|t| t == "&") {
            i += 1;
        }
        let bin = toks
            .get(i)
            .and_then(|x| x.rsplit(['/', '\\']).next())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(bin.as_str(), "git" | "git.exe") {
            return false;
        }
        i += 1;
        let sub = loop {
            let Some(t) = toks.get(i).map(String::as_str) else {
                return false;
            };
            if matches!(
                t,
                "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix" | "--exec-path"
            ) {
                i += 2;
                continue;
            }
            if t.starts_with('-') {
                i += 1;
                continue;
            }
            break t.to_ascii_lowercase();
        };
        let tail = &toks[i + 1..];
        if tail.iter().any(|t| {
            (t.contains('>') || t.contains('<'))
                && !t.eq_ignore_ascii_case("2>&1")
                && !t.eq_ignore_ascii_case("2>$null")
        }) {
            return false;
        }
        if sub == "merge" {
            let mut has_abort_flag = false;
            for t in tail {
                if t.eq_ignore_ascii_case("2>&1") || t.eq_ignore_ascii_case("2>$null") {
                    continue;
                }
                if t == "--abort" {
                    has_abort_flag = true;
                } else if !matches!(
                    t.as_str(),
                    "-q" | "--quiet" | "-v" | "--verbose" | "--progress" | "--no-progress"
                ) {
                    return false;
                }
            }
            if !has_abort_flag {
                return false;
            }
            saw_abort = true;
        } else if !matches!(
            sub.as_str(),
            "status"
                | "rev-parse"
                | "rev-list"
                | "log"
                | "show"
                | "diff"
                | "describe"
                | "merge-base"
                | "for-each-ref"
                | "name-rev"
                | "shortlog"
                | "ls-remote"
        ) {
            return false;
        }
    }
    saw_abort
}

fn is_synthetic_mt_aside(rel: &str, head: &str, merge_head: &str) -> bool {
    let h_pat = format!("~{}", head);
    let m_pat = format!("~{}", merge_head);
    (!head.is_empty() && rel.contains(&h_pat)) || (!merge_head.is_empty() && rel.contains(&m_pat))
}

fn filter_merge_pause_or_abort_changed(
    root: &str,
    head: &str,
    (b_merge_head, a_merge_head): (&str, &str),
    core_cmd: &str,
    b_entries: &Map<String, Value>,
    a_entries: &Map<String, Value>,
    changed: &mut HashSet<String>,
) {
    // INVARIANT: On a mid-merge conflict pause or `--no-commit` (`b_merge_head == ""`, `a_merge_head == M`, `a_head == b_head`), cryptographically filter out ONLY untouched auto-merged upstream files matching `merge-tree(HEAD, M)` in both index and worktree (never conflicted, untracked, pre-existing dirty, or locally edited files); on a proven pure `git merge --abort`, drop only files touched by `merge-base(HEAD, M)..M` (plus conflict-aside renames like `config~HEAD` deleted on abort) that returned cleanly to `HEAD`.
    if b_merge_head.is_empty() && !a_merge_head.is_empty() {
        let (rc_m, mo) = run_git_bytes(
            root,
            &["merge-tree", "--write-tree", "--no-messages", head, a_merge_head],
            5.0,
        );
        let ms = String::from_utf8_lossy(&mo);
        let mt = ms.lines().next().unwrap_or("").trim();
        if !matches!(rc_m, 0 | 1) || mt.len() < 40 || !mt.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        let (rc_w, wb) = run_git_bytes(root, &["diff", "--name-only", "-z", "--no-renames", mt], 4.0);
        let (rc_i, ib) = run_git_bytes(root, &["diff", "--cached", "--name-only", "-z", "--no-renames", mt], 4.0);
        let (rc_u, ub) = run_git_bytes(root, &["diff", "--name-only", "--diff-filter=U", "-z"], 4.0);
        if rc_w != 0 || rc_i != 0 || rc_u != 0 {
            return;
        }
        let mut diverged_paths: Vec<String> = Vec::new();
        let mut diverged_fold: HashSet<String> = HashSet::new();
        for buf in [&wb, &ib, &ub] {
            for rel_b in buf.split(|&b| b == 0).filter(|b| !b.is_empty()) {
                let rel = String::from_utf8_lossy(rel_b);
                if cache_path_re().is_match(&rel.replace('\\', "/")) {
                    continue;
                }
                let norm_p = rio::normalize_path(&Path::new(root).join(rel.as_ref()).to_string_lossy());
                if !a_entries.contains_key(&norm_p)
                    && is_synthetic_mt_aside(&rel, head, a_merge_head)
                    && !Path::new(&norm_p).exists()
                {
                    continue;
                }
                if diverged_fold.insert(rio::fold_path(&norm_p)) {
                    diverged_paths.push(norm_p);
                }
            }
        }
        changed.retain(|p| {
            if b_entries.contains_key(p) || diverged_fold.contains(&rio::fold_path(p)) {
                return true;
            }
            !a_entries
                .get(p)
                .and_then(Value::as_str)
                .is_some_and(is_clean_merge_pause_entry)
        });
        for norm_p in diverged_paths {
            if !b_entries.contains_key(&norm_p) {
                changed.insert(norm_p);
            }
        }
    } else if !b_merge_head.is_empty()
        && a_merge_head.is_empty()
        && is_pure_git_merge_abort_cmd(core_cmd)
    {
        let (rc_m, mo) = run_git_bytes(
            root,
            &["merge-tree", "--write-tree", "--name-only", "--no-messages", "-z", head, b_merge_head],
            5.0,
        );
        let mut mt_recs = mo.split(|&b| b == 0);
        let mt = String::from_utf8_lossy(mt_recs.next().unwrap_or(&[])).trim().to_string();
        if !matches!(rc_m, 0 | 1) || mt.len() < 40 || !mt.bytes().all(|b| b.is_ascii_hexdigit()) {
            return;
        }
        let (rc_d, db) = run_git_bytes(
            root,
            &["diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--no-renames", head, &mt],
            4.0,
        );
        if rc_d != 0 {
            return;
        }
        let mut merge_fold: HashSet<String> = HashSet::new();
        let mut record_merge_rel = |rel: &str| {
            let full = Path::new(root).join(rel);
            merge_fold.insert(rio::fold_path(&full.to_string_lossy()));
            // INVARIANT: Include conflicted paths from `merge-tree --name-only` (e.g. binary conflicts whose tree blob stays equal to `HEAD`), stems of virtual `~<oid>` aside paths, and parent prefixes so all merge-touched paths clean up symmetrically on `git merge --abort`.
            if is_synthetic_mt_aside(rel, head, b_merge_head) {
                if let Some((stem, _)) = rel.rsplit_once('~') {
                    merge_fold.insert(rio::fold_path(&Path::new(root).join(stem).to_string_lossy()));
                }
            }
            let mut cur = Path::new(rel).parent();
            while let Some(par) = cur {
                if par.as_os_str().is_empty() {
                    break;
                }
                merge_fold.insert(rio::fold_path(&Path::new(root).join(par).to_string_lossy()));
                cur = par.parent();
            }
        };
        for rel_b in mt_recs.take_while(|r| !r.is_empty()) {
            record_merge_rel(&String::from_utf8_lossy(rel_b));
        }
        for rel_b in db.split(|&b| b == 0).filter(|b| !b.is_empty()) {
            record_merge_rel(&String::from_utf8_lossy(rel_b));
        }
        changed.retain(|p| {
            if a_entries.contains_key(p) {
                return true;
            }
            let fp = rio::fold_path(p);
            if merge_fold.contains(&fp) {
                return false;
            }
            if b_entries
                .get(p)
                .and_then(Value::as_str)
                .is_some_and(is_unmerged_or_untracked_entry)
                && !Path::new(p).exists()
            {
                if let Some((stem, _)) = p.rsplit_once('~') {
                    if merge_fold.contains(&rio::fold_path(stem)) {
                        return false;
                    }
                }
            }
            true
        });
    }
}

pub fn diff_git_snapshots_for_cmd(
    before: Option<&Value>,
    after: Option<&Value>,
    core_cmd: &str,
) -> (Vec<String>, bool) {
    let (Some(Value::Object(b_obj)), Some(Value::Object(a_obj))) = (before, after) else {
        return (Vec::new(), true);
    };
    if json_truthy(b_obj.get("unmeasured")) || json_truthy(a_obj.get("unmeasured")) {
        return (Vec::new(), true);
    }
    let b_in_git = json_truthy(b_obj.get("in_git"));
    let a_in_git = json_truthy(a_obj.get("in_git"));
    if b_in_git != a_in_git {
        return (Vec::new(), true);
    }
    if !b_in_git {
        let b_cwd = b_obj.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
        let a_cwd = a_obj.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
        if rio::fold_path(b_cwd) != rio::fold_path(a_cwd) {
            return (Vec::new(), true);
        }
    } else {
        let b_root = b_obj.get("root").and_then(|v| v.as_str()).unwrap_or("");
        let a_root = a_obj.get("root").and_then(|v| v.as_str()).unwrap_or("");
        if rio::fold_path(b_root) != rio::fold_path(a_root) {
            return (Vec::new(), true);
        }
    }

    let mut changed: HashSet<String> = HashSet::new();
    let empty_map = Map::new();
    let b_entries = b_obj
        .get("entries")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);
    let a_entries = a_obj
        .get("entries")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_map);

    if !a_in_git {
        for (path, tok_v) in a_entries {
            let tok = tok_v.as_str().unwrap_or("");
            let b_tok = b_entries.get(path).and_then(|v| v.as_str());
            if b_tok != Some(tok) {
                changed.insert(path.clone());
            }
        }
        for path in b_entries.keys() {
            if !a_entries.contains_key(path) {
                changed.insert(path.clone());
            }
        }
        let mut out: Vec<String> = changed.into_iter().collect();
        out.sort();
        return (out, false);
    }

    // INVARIANT: Pure `git add` / `git commit` of already-dirty working-tree files keeps on-disk SHA-256 identical rather than reopening a PERSISTENT candidate.
    let mut unchanged_clean: HashSet<String> = HashSet::new();
    for (path, tok_v) in a_entries {
        let tok = tok_v.as_str().unwrap_or("");
        let b_tok = b_entries.get(path).and_then(|v| v.as_str());
        if b_tok.is_none_or(|bt| !git_entry_unchanged_on_disk(path, bt, Some(tok))) {
            changed.insert(path.clone());
        }
    }
    for (path, b_tok_v) in b_entries {
        if !a_entries.contains_key(path) {
            let b_tok = b_tok_v.as_str().unwrap_or("");
            if git_entry_unchanged_on_disk(path, b_tok, None) {
                unchanged_clean.insert(path.clone());
            } else {
                changed.insert(path.clone());
            }
        }
    }

    // INVARIANT: Diff HEAD transitions explicitly, filtering out upstream files brought in cleanly via `git merge-tree` or pure integration/switch commands.
    let b_head = b_obj.get("head").and_then(|v| v.as_str()).unwrap_or("");
    let a_head = a_obj.get("head").and_then(|v| v.as_str()).unwrap_or("");
    let root = a_obj.get("root").and_then(|v| v.as_str()).unwrap_or("");
    if !a_head.is_empty() && a_head != b_head && !root.is_empty() {
        let mut diff_args: Vec<&str> = vec!["diff-tree", "--no-commit-id", "--name-only", "-r", "-z"];
        if !b_head.is_empty() {
            diff_args.push(b_head);
            diff_args.push(a_head);
        } else {
            diff_args.push("--root");
            diff_args.push(a_head);
        }
        let (rc, out_bytes) = run_git_bytes(root, &diff_args, 4.0);
        if rc != 0 {
            let mut out: Vec<String> = changed.into_iter().collect();
            out.sort();
            return (out, true);
        }
        let b_reflog_len = b_obj.get("reflog_len").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let a_reflog_len = a_obj.get("reflog_len").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let merge_filter = (!b_head.is_empty())
            .then(|| {
                clean_integration_rel_paths(
                    root,
                    b_head,
                    a_head,
                    b_reflog_len,
                    a_reflog_len,
                    core_cmd,
                    unchanged_clean.is_empty(),
                )
            })
            .flatten();
        for rel_b in out_bytes.split(|&b| b == 0) {
            if rel_b.is_empty() { continue; }
            let rel = String::from_utf8_lossy(rel_b).into_owned();
            if !cache_path_re().is_match(&rel.replace('\\', "/")) {
                let norm_p = rio::normalize_path(&Path::new(root).join(&rel).to_string_lossy());
                let is_clean_merged = merge_filter.as_ref().is_some_and(|cm| !cm.contains(&rel) && !a_entries.contains_key(&norm_p));
                if !is_clean_merged && !unchanged_clean.contains(&norm_p) {
                    changed.insert(norm_p);
                }
            }
        }
        // INVARIANT: Include confirmed local paths from `merge_filter` even when final `a_head` matches pre-command `b_head` (e.g. `--ours` conflict override or `rebase -x` reverting an upstream edit).
        if let Some(ref cm) = merge_filter {
            for rel in cm {
                if !cache_path_re().is_match(&rel.replace('\\', "/")) {
                    let norm_p = rio::normalize_path(&Path::new(root).join(rel).to_string_lossy());
                    if !unchanged_clean.contains(&norm_p) {
                        changed.insert(norm_p);
                    }
                }
            }
        }
    } else if !a_head.is_empty() && a_head == b_head && !root.is_empty() {
        let b_mh = b_obj.get("merge_head").and_then(|v| v.as_str()).unwrap_or("");
        let a_mh = a_obj.get("merge_head").and_then(|v| v.as_str()).unwrap_or("");
        if b_mh != a_mh {
            filter_merge_pause_or_abort_changed(root, a_head, (b_mh, a_mh), core_cmd, b_entries, a_entries, &mut changed);
        }
    }

    let mut out: Vec<String> = changed.into_iter().collect();
    out.sort();
    (out, false)
}

fn estimate_changed_lines(tool_name: &str, args: &Map<String, Value>) -> i64 {
    if tool_name == "edit_file" {
        let target = args.get("Target").and_then(|v| v.as_str()).unwrap_or("");
        let repl = args.get("Replacement").and_then(|v| v.as_str()).unwrap_or("");
        let t_lines: Vec<&str> = target.lines().collect();
        let r_lines: Vec<&str> = repl.lines().collect();
        let mut prefix = 0usize;
        while prefix < t_lines.len() && prefix < r_lines.len() && t_lines[prefix] == r_lines[prefix]
        {
            prefix += 1;
        }
        let mut suffix = 0usize;
        while suffix < (t_lines.len() - prefix)
            && suffix < (r_lines.len() - prefix)
            && t_lines[t_lines.len() - 1 - suffix] == r_lines[r_lines.len() - 1 - suffix]
        {
            suffix += 1;
        }
        let changed_t = t_lines.len().saturating_sub(prefix + suffix);
        let changed_r = r_lines.len().saturating_sub(prefix + suffix);
        return (changed_t.max(changed_r) as i64).max(1);
    }
    if tool_name == "write_file" {
        let content = args.get("Content").and_then(|v| v.as_str()).unwrap_or("");
        return (content.lines().count() as i64).max(1);
    }
    10
}

fn refresh_swarm_round_fields(marker: &mut Value, session: &str, repo_root: &str, fp: &str) {
    let paths_arr: Vec<Value> = marker
        .get("paths")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let changed_lines = marker
        .get("changed_lines")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let fresh_probe = json!({
        "paths": paths_arr,
        "changed_lines": changed_lines,
    });
    let head_seq = cwg_common::swarm_board_head_seq(session, repo_root, "", None);
    let diff_metrics = cwg_common::compute_diff_metrics(&fresh_probe, repo_root, None);
    if let Value::Object(obj) = marker {
        let round_id = obj.get("round_id").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
        obj.insert("round_id".to_string(), json!(round_id));
        obj.insert("round_start_msg_id".to_string(), json!(head_seq));
        obj.insert("current_diff_hash".to_string(), Value::String(fp.to_string()));
        obj.insert("diff_metrics".to_string(), diff_metrics);
    }
}

fn resolve_known_or_git_root(known_git_root: Option<&str>, eff_cwd: &str) -> String {
    match known_git_root {
        Some(kgr) if kgr.is_empty() || Path::new(kgr).join(".git").exists() => kgr.to_string(),
        _ => {
            if eff_cwd.is_empty() {
                String::new()
            } else {
                rio::git_toplevel(eff_cwd, false).unwrap_or_default()
            }
        }
    }
}

#[derive(Copy, Clone)]
struct CandidateMarkerUpdate<'a> {
    session: &'a str,
    cwd: &'a str,
    durable_new_paths: &'a [String],
    changed_lines_delta: i64,
    shell_durable_edit: bool,
    unknown_barrier: bool,
    cause_label: &'a str,
    known_git_root: Option<&'a str>,
    opening_head_override: Option<&'a str>,
}

fn update_candidate_marker(upd: CandidateMarkerUpdate<'_>) -> (Option<Value>, Value, bool) {
    rio::with_file_lock(&cwg_common::marker_lock_path(upd.session), 5.0, 30.0, |locked| {
        update_candidate_marker_unlocked(upd, locked)
    })
}

fn update_candidate_marker_unlocked(
    upd: CandidateMarkerUpdate<'_>,
    persist: bool,
) -> (Option<Value>, Value, bool) {
    let CandidateMarkerUpdate {
        session,
        cwd,
        durable_new_paths,
        changed_lines_delta,
        shell_durable_edit,
        unknown_barrier,
        cause_label,
        known_git_root,
        opening_head_override,
    } = upd;
    let now = now_sec();
    let mp = cwg_common::marker_path(session);
    let raw_before = rio::read_json(&mp);
    let (before, consumed_pending_ids) =
        cwg_common::apply_pending_marker_deltas(session, raw_before.as_ref());
    let eff_cwd: String = if !cwd.is_empty() {
        cwd.to_string()
    } else if let Some(first_p) = durable_new_paths.first() {
        Path::new(first_p)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let (before_open, mut marker): (Option<Value>, Value) = match before {
        Some(Value::Object(ref bmap)) if !json_truthy(bmap.get("closed")) => {
            let mut m = bmap.clone();
            let cur_cwd = m.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
            if cur_cwd.is_empty() && !eff_cwd.is_empty() {
                m.insert(
                    "cwd".to_string(),
                    Value::String(rio::normalize_path(&eff_cwd)),
                );
                let cur_gr = m.get("git_root").and_then(|v| v.as_str()).unwrap_or("");
                if cur_gr.is_empty() {
                    let git_top = resolve_known_or_git_root(known_git_root, &eff_cwd);
                    m.insert(
                        "git_root".to_string(),
                        Value::String(rio::normalize_path(&git_top)),
                    );
                }
            }
            (Some(Value::Object(bmap.clone())), Value::Object(m))
        }
        _ => {
            let git_top = resolve_known_or_git_root(known_git_root, &eff_cwd);
            let opening_head = match opening_head_override {
                Some(ov) => ov.to_string(),
                None => {
                    if !git_top.is_empty() {
                        rio::git_head_oid(&git_top)
                    } else {
                        String::new()
                    }
                }
            };
            let mut m = json!({
                "session": session,
                "first_ts": now,
                "last_ts": now,
                "last_durable_ts": if durable_new_paths.is_empty() { 0.0 } else { now },
                "cwd": rio::normalize_path(&eff_cwd),
                "git_root": rio::normalize_path(&git_top),
                "paths": [],
                "operational": false,
                "changed_lines": 0,
                "edits": 0,
                "shell_durable_edit": false,
                "content_marks": [],
                "gate_max_review_rounds": cwg_common::MAX_ORDINARY_REVIEW_ROUNDS,
                "closed": false,
            });
            if !opening_head.is_empty() {
                if let Value::Object(ref mut mobj) = m {
                    mobj.insert("opening_head".to_string(), Value::String(opening_head));
                }
            }
            (None, m)
        }
    };

    let cause_trunc: String = cause_label.chars().take(120).collect();
    if let Value::Object(ref mut m) = marker {
        m.insert("last_ts".to_string(), json!(now));
    }

    if !durable_new_paths.is_empty() {
        let mut combined = cwg_common::durable_paths_from_val(marker.get("paths"));
        let prev_len = combined.len();
        combined.extend(durable_new_paths.iter().cloned());
        let merged_paths = cwg_common::durable_paths(&combined);
        let added_new_path = merged_paths.len() != prev_len;
        let fp = cwg_common::content_fingerprint(&merged_paths, cwg_common::MAX_FINGERPRINT_FILE_BYTES);

        let mut marks = marker
            .get("content_marks")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let last_fp = marks
            .last()
            .and_then(|v| v.get("fp"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let last_unknown = marks
            .last()
            .is_some_and(|v| json_truthy(v.get("unknown")));
        let mark_unknown = fp.is_empty() && unknown_barrier;
        let changed_fp = marks.is_empty() || last_fp != fp || mark_unknown || last_unknown;
        if changed_fp {
            let mut mark_obj = Map::new();
            mark_obj.insert("ts".to_string(), json!(now));
            mark_obj.insert(
                "fp".to_string(),
                if fp.is_empty() {
                    Value::Null
                } else {
                    Value::String(fp.clone())
                },
            );
            mark_obj.insert("cause".to_string(), Value::String(cause_trunc));
            if mark_unknown {
                mark_obj.insert("unknown".to_string(), Value::Bool(true));
            }
            marks.push(Value::Object(mark_obj));
        }

        cwg_common::merge_known_git_roots_for_paths(&mut marker, durable_new_paths, &eff_cwd, &[]);

        if let Value::Object(ref mut m) = marker {
            m.insert(
                "paths".to_string(),
                Value::Array(merged_paths.into_iter().map(Value::String).collect()),
            );
            // INVARIANT: Do not bump `last_durable_ts` or set `shell_durable_edit` when an in-flight shell command's `before_snap` predates an interleaved `edit_file` whose post-edit `paths` and `fp` are already recorded on `marker`.
            if changed_fp || added_new_path || !shell_durable_edit {
                m.insert("last_durable_ts".to_string(), json!(now));
                let edits = m.get("edits").and_then(|v| v.as_i64()).unwrap_or(0) + 1;
                let cl = m.get("changed_lines").and_then(|v| v.as_i64()).unwrap_or(0)
                    + changed_lines_delta.max(1);
                m.insert("edits".to_string(), json!(edits));
                m.insert("changed_lines".to_string(), json!(cl));
                if shell_durable_edit {
                    m.insert("shell_durable_edit".to_string(), Value::Bool(true));
                }
                if unknown_barrier {
                    m.insert("unmeasured_shell_edit".to_string(), Value::Bool(true));
                }
            }
            if changed_fp || added_new_path {
                cwg_common::clear_clean_head_fields(m);
                cwg_common::clear_pending_clean_wt_removals(m);
            }
        }
        cwg_common::trim_content_marks(&mut marker, marks);
        let has_round_id = marker
            .get("round_id")
            .and_then(|v| v.as_i64())
            .is_some_and(|r| r != 0);
        if changed_fp || !has_round_id {
            let repo_root = marker_repo_root(&marker, &eff_cwd);
            refresh_swarm_round_fields(&mut marker, session, &repo_root, &fp);
        }
    }

    let mut persisted_ok = false;
    if persist && rio::write_json(&mp, &marker).is_ok() {
        persisted_ok = true;
        if !consumed_pending_ids.is_empty() {
            cwg_common::ack_pending_marker_deltas(session, &consumed_pending_ids);
        }
    }
    if !persisted_ok {
        let m_cwd = marker.get("cwd").and_then(|v| v.as_str()).unwrap_or(&eff_cwd);
        let m_gr = marker.get("git_root").and_then(|v| v.as_str()).unwrap_or("");
        let m_paths = cwg_common::durable_paths_from_val(marker.get("paths"));
        let m_fp_opt = if unknown_barrier {
            None
        } else {
            cwg_common::last_mark_fp(&marker)
        };
        let m_oh = marker
            .get("opening_head")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        persisted_ok = cwg_common::append_pending_marker_delta(cwg_common::PendingMarkerDelta {
            session,
            ts: now,
            cwd: m_cwd,
            git_root: m_gr,
            opening_head: m_oh,
            durable_new_paths,
            operational_mutation: false,
            changed_lines_delta,
            shell_durable_edit,
            unknown_barrier,
            cause_label,
            measured_fp: m_fp_opt,
            measured_paths: &m_paths,
        })
        .is_some();
    }
    (before_open, marker, persisted_ok)
}

fn marker_repo_root(marker: &Value, eff_cwd: &str) -> String {
    let gr = marker
        .get("git_root")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !gr.is_empty() {
        return gr.to_string();
    }
    let cwd = marker.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
    if !cwd.is_empty() {
        return cwd.to_string();
    }
    eff_cwd.to_string()
}

fn build_transition_note(
    before: Option<&Value>,
    after: &Value,
    ctx: Option<&Value>,
) -> Option<String> {
    let new_class = cwg_common::candidate_class(after);
    if new_class != cwg_common::WORK_PERSISTENT {
        return None;
    }
    let owned_ctx;
    let cctx = match ctx {
        Some(c) => c,
        None => {
            owned_ctx = cwg_common::resolve_candidate_context(after, false);
            &owned_ctx
        }
    };
    let needs_review = json_truthy(cctx.get("needs_review"));
    if !needs_review {
        return None;
    }
    let policy = cctx.get("policy");
    let dpaths = cwg_common::durable_paths_from_val(cctx.get("dpaths"));
    let new_floor = cctx
        .get("floor")
        .and_then(|v| v.as_str())
        .unwrap_or("STANDARD");

    if let Some(b) = before {
        if cwg_common::candidate_class(b) == new_class {
            let old_cctx = cwg_common::resolve_candidate_context(b, false);
            let old_floor = old_cctx.get("floor").and_then(|v| v.as_str()).unwrap_or("");
            if old_floor == new_floor
                && json_truthy(old_cctx.get("needs_review")) == needs_review
            {
                return None;
            }
        }
    }

    let req_tests = match cctx.get("require_tests") {
        Some(Value::Bool(b)) => *b,
        _ => {
            let cwd = cctx.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
            let git_root = cctx
                .get("git_root")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            cwg_common::requires_tests(new_floor, cwd, &dpaths, policy, git_root)
        }
    };

    let reqs = cwg_common::receipt_requirements_summary(new_floor, policy, req_tests);
    Some(format!(
        "[Code Work Gate] `{}` ({}ф: {}): {}. Финал: `[gate] verified: {}; <кандидат и проверки>`.",
        new_floor,
        dpaths.len(),
        cwg_common::format_last_basenames(&dpaths, 3),
        reqs,
        new_floor,
    ))
}

fn capture_direct_codex_packet(cmd: &str, cwd: &str, session: &str) {
    let low = cmd.to_lowercase();
    if !low.contains("codex")
        || !low.contains("exec")
        || low.contains("codex_lane.py")
        || low.contains("codex-lane")
        || low.contains("codex_lane")
    {
        return;
    }
    let Some(caps) = crate::codex_lane::review_id_re().captures(cmd) else {
        return;
    };
    let Some(rid) = caps.get(1).map(|m| m.as_str()) else {
        return;
    };
    let eff = if low.contains("xhigh") { "xhigh" } else { "high" };
    let _ = crate::codex_lane::record_packet_if_absent(rid, cmd, cwd, eff, "", session);
}

pub fn fold_ps_line_continuations(cmd_str: &str) -> String {
    // INVARIANT: Fold only PowerShell backtick line-continuations (`` ` `` + optional horizontal space + newline) outside quotes; bare newlines and arbitrary backticks remain untouched and rejected as multi-statement / escape hazards.
    if !cmd_str.contains('`') || (!cmd_str.contains('\n') && !cmd_str.contains('\r')) {
        return cmd_str.to_string();
    }
    let bytes = cmd_str.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < n {
        let ch = bytes[i];
        if let Some(q) = quote {
            let step = utf8_char_len(cmd_str, i);
            out.push_str(&cmd_str[i..i + step]);
            if ch == q {
                if i + 1 < n && bytes[i + 1] == q {
                    out.push(q as char);
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += step;
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            quote = Some(ch);
            out.push(ch as char);
            i += 1;
            continue;
        }
        if ch == b'`' {
            let mut k = i + 1;
            while k < n && (bytes[k] == b' ' || bytes[k] == b'\t') {
                k += 1;
            }
            if k < n && bytes[k] == b'\r' && k + 1 < n && bytes[k + 1] == b'\n' {
                out.push(' ');
                i = k + 2;
                continue;
            }
            if k < n && bytes[k] == b'\n' {
                out.push(' ');
                i = k + 1;
                continue;
            }
        }
        let step = utf8_char_len(cmd_str, i);
        out.push_str(&cmd_str[i..i + step]);
        i += step;
    }
    out
}

pub fn unquote_ps_literal(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let replaced = s[1..s.len() - 1].replace("\"\"", "\"");
        let mut out = String::with_capacity(replaced.len());
        let mut chars = replaced.chars();
        while let Some(c) = chars.next() {
            if c == '`' {
                if let Some(nc) = chars.next() {
                    out.push(nc);
                } else {
                    out.push('`');
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    s.to_string()
}

fn is_safe_var_value(val: &str) -> bool {
    val.len() <= MAX_VAR_VALUE_LEN && !val.chars().any(|c| matches!(c, '"' | '`' | '$' | '\r' | '\n'))
}

fn substitute_var_refs(chunk: &str, vars_map: &std::collections::HashMap<String, String>, unquoted_mode: bool, left_adj_quote: bool, right_adj_quote: bool) -> String {
    let re = ps_var_ref_re();
    let mut out = String::with_capacity(chunk.len());
    let mut last = 0usize;
    let mut pos = 0usize;
    while pos <= chunk.len() {
        let Some(caps) = re.captures_at(chunk, pos) else {
            break;
        };
        let whole = caps.get(0).expect("g0");
        let s_idx = whole.start();
        let e_idx = whole.end();
        // WORKAROUND: Emulates `(?<!`)\$` without lookbehind.
        let escaped_by_backtick = s_idx > 0 && chunk.as_bytes()[s_idx - 1] == b'`';
        if escaped_by_backtick {
            pos = e_idx.max(pos + 1);
            continue;
        }
        let key = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map_or("", |m| m.as_str())
            .to_lowercase();
        let Some(val) = vars_map.get(&key) else {
            pos = e_idx.max(pos + 1);
            continue;
        };
        if unquoted_mode {
            let adj_left = (s_idx == 0 && left_adj_quote)
                || (s_idx > 0 && matches!(chunk.as_bytes()[s_idx - 1], b'\'' | b'"'));
            let adj_right = (e_idx == chunk.len() && right_adj_quote)
                || (e_idx < chunk.len() && matches!(chunk.as_bytes()[e_idx], b'\'' | b'"'));
            if adj_left || adj_right {
                pos = e_idx.max(pos + 1);
                continue;
            }
            out.push_str(&chunk[last..s_idx]);
            if ps_safe_bare_re().is_match(val) {
                out.push_str(val);
            } else {
                out.push('\'');
                out.push_str(&val.replace('\'', "''"));
                out.push('\'');
            }
        } else {
            out.push_str(&chunk[last..s_idx]);
            out.push_str(val);
        }
        last = e_idx;
        pos = e_idx.max(pos + 1);
    }
    out.push_str(&chunk[last..]);
    out
}

fn expand_vars_outside_single_quotes(
    text: &str,
    vars_map: &std::collections::HashMap<String, String>,
) -> String {
    if vars_map.is_empty() || !text.contains('$') {
        return text.to_string();
    }
    let matches: Vec<(usize, usize, bool)> = ps_quoted_re()
        .captures_iter(text)
        .map(|c| {
            let g0 = c.get(0).expect("g0");
            (g0.start(), g0.end(), c.get(1).is_some())
        })
        .collect();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for (idx, &(ms, me, is_sq)) in matches.iter().enumerate() {
        out.push_str(&substitute_var_refs(
            &text[last..ms],
            vars_map,
            true,
            idx > 0,
            true,
        ));
        if is_sq {
            out.push_str(&text[ms..me]);
        } else {
            out.push_str(&substitute_var_refs(&text[ms..me], vars_map, false, false, false));
        }
        last = me;
    }
    out.push_str(&substitute_var_refs(
        &text[last..],
        vars_map,
        true,
        !matches.is_empty(),
        false,
    ));
    out
}

pub fn ps_tokens(seg: &str) -> Vec<String> {
    let bytes = seg.as_bytes();
    let n = bytes.len();
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < n {
        let ch = bytes[i];
        if let Some(q) = quote {
            if q == b'\'' && ch == b'\'' && i + 1 < n && bytes[i + 1] == b'\'' {
                cur.push('\'');
                i += 2;
                continue;
            }
            if q == b'"' && ch == b'"' && i + 1 < n && bytes[i + 1] == b'"' {
                cur.push('"');
                i += 2;
                continue;
            }
            if q == b'"' && ch == b'`' && i + 1 < n {
                let nc = seg[i + 1..].chars().next().unwrap_or('`');
                cur.push(nc);
                i += 1 + nc.len_utf8();
                continue;
            }
            if ch == q {
                quote = None;
                i += 1;
                continue;
            }
            let c = seg[i..].chars().next().unwrap_or('\0');
            cur.push(c);
            i += c.len_utf8();
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        let c = seg[i..].chars().next().unwrap_or('\0');
        if c.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            i += c.len_utf8();
            continue;
        }
        cur.push(c);
        i += c.len_utf8();
    }
    if quote.is_some() {
        return Vec::new();
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_ps_abs_path(s: &str) -> bool {
    if cfg!(windows) {
        win_drive_prefix_re().is_match(s) || s.starts_with(r"\\")
    } else {
        Path::new(s).is_absolute()
    }
}

fn resolve_ps_path(raw_path: &str, cur_cwd: &str) -> Option<String> {
    let cleaned = raw_path.trim();
    if cleaned.is_empty()
        || cleaned.contains('$')
        || cleaned.contains('`')
        || cleaned.contains(',')
    {
        return None;
    }
    if cleaned.contains(':') && !win_drive_prefix_re().is_match(cleaned) {
        return None;
    }
    if is_ps_abs_path(cleaned) {
        return Some(abs_path_str(Path::new(cleaned)));
    }
    if !cur_cwd.is_empty() {
        return Some(abs_path_str(&Path::new(cur_cwd).join(cleaned)));
    }
    None
}

fn posix_parent(norm_slashes: &str) -> String {
    let trimmed = norm_slashes.trim_end_matches('/');
    if trimmed.is_empty() {
        return if norm_slashes.starts_with('/') {
            "/".to_string()
        } else {
            ".".to_string()
        };
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
        None => ".".to_string(),
    }
}

fn resolve_ephemeral_target(
    raw_path: &str,
    cur_cwd: &str,
    artifact_dir: &str,
    workspace_paths: &[String],
) -> Option<String> {
    let mut cleaned = raw_path.trim().to_string();
    if cleaned.is_empty()
        || cleaned.contains('$')
        || cleaned.contains('`')
        || cleaned.contains(',')
    {
        return None;
    }
    if cleaned.contains(':') && !win_drive_prefix_re().is_match(&cleaned) {
        return None;
    }
    let norm_slashes = cleaned.replace('\\', "/");
    let parts: Vec<&str> = norm_slashes.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() > 1
        && parts[..parts.len() - 1]
            .iter()
            .any(|pt| pt.contains('*') || pt.contains('?'))
    {
        return None;
    }
    if parts
        .last()
        .is_some_and(|pt| pt.contains('*') || pt.contains('?'))
    {
        let parent_str = posix_parent(&norm_slashes);
        cleaned = if parent_str.is_empty() || parent_str == "." {
            cur_cwd.to_string()
        } else {
            parent_str
        };
    }
    let resolved = resolve_ps_path(&cleaned, cur_cwd)?;
    if !cwg_common::is_session_scratch_path(&resolved, artifact_dir, workspace_paths) {
        return None;
    }
    Some(resolved)
}

type ParsedCmdletArgs = (Vec<String>, Vec<String>, Vec<String>, String, bool);

fn parse_cmdlet_args(
    toks: &[String],
    allow_dest: bool,
    extra_flag: &str,
) -> Option<ParsedCmdletArgs> {
    let mut path_vals = Vec::new();
    let mut dest_vals = Vec::new();
    let mut positionals = Vec::new();
    let mut extra_val = String::new();
    let mut saw_value_flag = false;
    let mut idx = 1usize;
    while idx < toks.len() {
        let tk = &toks[idx];
        let low_tk = tk.to_lowercase();
        if PS_BOOL_SWITCHES.iter().any(|&f| f == low_tk) {
            idx += 1;
        } else if PS_NON_PATH_VALUE_FLAGS.iter().any(|&f| f == low_tk) {
            if idx + 1 >= toks.len() {
                return None;
            }
            if low_tk == "-value" {
                saw_value_flag = true;
            }
            idx += 2;
        } else if PS_PATH_FLAGS.iter().any(|&f| f == low_tk) {
            if idx + 1 >= toks.len() {
                return None;
            }
            path_vals.push(toks[idx + 1].clone());
            idx += 2;
        } else if allow_dest && PS_DEST_FLAGS.iter().any(|&f| f == low_tk) {
            if idx + 1 >= toks.len() {
                return None;
            }
            dest_vals.push(toks[idx + 1].clone());
            idx += 2;
        } else if !extra_flag.is_empty()
            && (low_tk == extra_flag || (extra_flag == "-name" && low_tk == "-n"))
        {
            if idx + 1 >= toks.len() {
                return None;
            }
            extra_val = toks[idx + 1].clone();
            idx += 2;
        } else if tk.starts_with('-') {
            return None;
        } else {
            positionals.push(tk.clone());
            idx += 1;
        }
    }
    Some((path_vals, dest_vals, positionals, extra_val, saw_value_flag))
}

pub fn extract_ps_redirections(seg: &str) -> (String, Vec<String>) {
    if !strip_quoted(seg).contains('>') {
        return (seg.to_string(), Vec::new());
    }
    let q_spans: Vec<(usize, usize)> = ps_quoted_re()
        .find_iter(seg)
        .map(|m| (m.start(), m.end()))
        .collect();
    let re = ps_redirect_inner_re();
    let mut redir_spans: Vec<(usize, usize)> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    let mut pos = 0usize;

    // WORKAROUND: Emulates `_PS_REDIRECT_TOKEN_RE` (`(?:(?<!\S)[1-6*])?(?<!>)>>?(?!>)...(?=$|[\s|;&])`) without lookaround.
    while pos <= seg.len() {
        let Some(caps) = re.captures_at(seg, pos) else {
            break;
        };
        let whole = caps.get(0).expect("g0");
        let gt = caps.get(1).expect("gt");
        if gt.as_str().len() > 2 {
            pos = gt.end().max(pos + 1);
            continue;
        }
        if !quoted_boundary_ok(&seg[whole.end()..]) {
            pos = gt.end().max(pos + 1);
            continue;
        }
        let mut rm_start = gt.start();
        if rm_start >= 1 {
            let prev_b = seg.as_bytes()[rm_start - 1];
            if matches!(prev_b, b'1'..=b'6' | b'*') {
                let before_digit = &seg[..rm_start - 1];
                if before_digit.is_empty()
                    || before_digit
                        .chars()
                        .next_back()
                        .is_some_and(char::is_whitespace)
                {
                    rm_start -= 1;
                }
            }
        }
        if q_spans.iter().any(|&(qs, qe)| qs <= rm_start && rm_start < qe) {
            pos = whole.end().max(pos + 1);
            continue;
        }
        let raw_tgt = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .map_or("", |m| m.as_str());
        let tgt = unquote_ps_literal(raw_tgt);
        redir_spans.push((rm_start, whole.end()));
        if !tgt.is_empty()
            && !matches!(tgt.to_lowercase().as_str(), "$null" | "nul" | "/dev/null")
            && !amp_digit_re().is_match(&tgt)
        {
            targets.push(tgt);
        }
        pos = whole.end().max(pos + 1);
    }

    if redir_spans.is_empty() {
        return (seg.to_string(), Vec::new());
    }
    let mut buf = String::with_capacity(seg.len());
    let mut prev_idx = 0usize;
    for (rs, re_end) in redir_spans {
        buf.push_str(&seg[prev_idx..rs]);
        prev_idx = re_end;
    }
    buf.push_str(&seg[prev_idx..]);
    (buf.trim().to_string(), targets)
}

pub fn is_ephemeral_only_shell_mutation(
    cmd: &str,
    artifact_dir: &str,
    workspace_paths: &[String],
    default_cwd: &str,
) -> bool {
    let core = rio::unwrap_tokenade_command(cmd);
    if core.is_empty() || core.len() > MAX_EXPANDED_SEG_LEN {
        return false;
    }
    let subexprs = extract_ps_subexprs(&core);
    if !subexprs.is_empty() || has_inline_py(&core) {
        return false;
    }
    let no_single = strip_single_quoted(&core);
    let unquoted = strip_quoted(&core);
    let (unquoted_surface, scan_surface, no_single_surface) =
        shell_scan_surfaces(&no_single, &unquoted, &subexprs);

    if has_non_cmdlet_mutation(
        &core,
        &unquoted_surface,
        &scan_surface,
        &no_single_surface,
        &subexprs,
    ) {
        return false;
    }

    let mut vars_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let raw_segments = split_shell_segments(&core, false);
    let mut cur_cwd = default_cwd.to_string();
    let mut cwd_stack: Vec<String> = Vec::new();
    let mut saw_ephemeral_mutation = false;

    for (op, raw_seg) in raw_segments {
        let mut seg = expand_vars_outside_single_quotes(&raw_seg, &vars_map)
            .trim()
            .to_string();
        if seg.is_empty() {
            continue;
        }
        if seg.len() > MAX_EXPANDED_SEG_LEN {
            return false;
        }

        if op != "|" {
            if let Some(caps) = ps_assign_re().captures(&seg) {
                let var_name = caps
                    .name("var")
                    .map_or("", |m| m.as_str())
                    .to_lowercase();
                vars_map.remove(&var_name);
                let rhs = caps.name("rhs").map_or("", |m| m.as_str()).trim();
                if ps_sq_full_re().is_match(rhs)
                    || (ps_dq_full_re().is_match(rhs) && !rhs.contains('$') && !rhs.contains('`'))
                {
                    let val = unquote_ps_literal(rhs);
                    if !is_safe_var_value(&val) {
                        return false;
                    }
                    vars_map.insert(var_name, val);
                    continue;
                }
                if let Some(m_jp) = ps_join_path_re().captures(rhs) {
                    let p1 = unquote_ps_literal(m_jp.name("p1").map_or("", |m| m.as_str()));
                    let p2 = unquote_ps_literal(m_jp.name("p2").map_or("", |m| m.as_str()));
                    let joined = Path::new(&p1).join(&p2).to_string_lossy().into_owned();
                    if is_safe_var_value(&p1)
                        && is_safe_var_value(&p2)
                        && is_safe_var_value(&joined)
                    {
                        vars_map.insert(var_name, joined);
                        continue;
                    }
                }
                if matches!(rhs.to_lowercase().as_str(), "$true" | "$false" | "$null")
                    || (!rhs.is_empty() && rhs.chars().all(|c| c.is_ascii_digit()))
                {
                    continue;
                }
                seg = rhs.to_string();
            }
        }

        if out_null_re().is_match(&seg) {
            continue;
        }
        if op == "|" && ps_safe_filter_re().is_match(&seg) {
            continue;
        }

        if nav_segment_re().is_match(&seg) {
            if strip_quoted(&seg).contains(',') {
                return false;
            }
            let toks = ps_tokens(&seg);
            if toks.is_empty() {
                return false;
            }
            let nav_cmd = toks[0].to_lowercase();
            if nav_cmd == "pop-location" || nav_cmd == "popd" {
                let Some(popped) = cwd_stack.pop() else {
                    return false;
                };
                cur_cwd = popped;
                continue;
            }
            let pos: Vec<&str> = toks[1..]
                .iter()
                .map(|s| s.as_str())
                .filter(|t| !t.starts_with('-') && !t.eq_ignore_ascii_case("/d"))
                .collect();
            if pos.len() != 1 {
                return false;
            }
            let Some(next_cwd) = resolve_ps_path(pos[0], &cur_cwd) else {
                return false;
            };
            if nav_cmd == "push-location" || nav_cmd == "pushd" {
                cwd_stack.push(cur_cwd.clone());
            }
            cur_cwd = next_cwd;
            continue;
        }

        let mut seg_unq = strip_quoted(&seg);
        if seg_unq.contains(',') || has_output_flag(&seg, &seg_unq) {
            return false;
        }

        if seg_unq.contains('>') {
            let (cleaned_seg, redir_targets) = extract_ps_redirections(&seg);
            if cleaned_seg != seg {
                for tgt in redir_targets {
                    if resolve_ephemeral_target(&tgt, &cur_cwd, artifact_dir, workspace_paths)
                        .is_none()
                    {
                        return false;
                    }
                    saw_ephemeral_mutation = true;
                }
                seg = cleaned_seg;
                if seg.is_empty() {
                    continue;
                }
                seg_unq = strip_quoted(&seg);
            }
        }

        if strip_single_quoted(&seg).contains("$(")
            || seg_unq
                .chars()
                .any(|c| matches!(c, '(' | ')' | '{' | '}' | '`' | '>' | ','))
        {
            return false;
        }

        if is_read_only_segment(&seg) {
            continue;
        }

        let toks = ps_tokens(&seg);
        if toks.is_empty() {
            return false;
        }
        let head = toks[0].to_lowercase();

        match head.as_str() {
            "new-item" | "ni" | "mkdir" | "md" | "set-content" | "sc" | "add-content" | "ac"
            | "out-file" | "export-csv" | "export-clixml" | "tee-object" | "clear-content"
            | "clc" => {
                let extra = if head == "new-item" || head == "ni" {
                    "-name"
                } else {
                    ""
                };
                let Some((mut path_vals, _, positionals, child_name, saw_value)) =
                    parse_cmdlet_args(&toks, false, extra)
                else {
                    return false;
                };
                let is_content_cmd = matches!(head.as_str(), "set-content" | "sc" | "add-content" | "ac");
                if !path_vals.is_empty() {
                    let max_extra_pos = if is_content_cmd && !saw_value { 1 } else { 0 };
                    if positionals.len() > max_extra_pos {
                        return false;
                    }
                } else {
                    if positionals.is_empty() {
                        return false;
                    }
                    if is_content_cmd {
                        let max_pos = if saw_value { 1 } else { 2 };
                        if positionals.len() > max_pos {
                            return false;
                        }
                        path_vals = vec![positionals[0].clone()];
                    } else {
                        path_vals = positionals;
                    }
                }
                if !child_name.is_empty() {
                    if is_ps_abs_path(&child_name)
                        || child_name.contains('$')
                        || child_name.contains(':')
                    {
                        return false;
                    }
                    path_vals = path_vals
                        .into_iter()
                        .map(|p| Path::new(&p).join(&child_name).to_string_lossy().into_owned())
                        .collect();
                }
                for pv in &path_vals {
                    if resolve_ephemeral_target(pv, &cur_cwd, artifact_dir, workspace_paths)
                        .is_none()
                    {
                        return false;
                    }
                }
                saw_ephemeral_mutation = true;
            }
            "copy-item" | "ci" | "cp" | "expand-archive" => {
                let Some((src_vals, mut dest_vals, positionals, _, _)) =
                    parse_cmdlet_args(&toks, true, "")
                else {
                    return false;
                };
                if !dest_vals.is_empty() {
                    let max_pos = if src_vals.is_empty() { 1 } else { 0 };
                    if positionals.len() > max_pos {
                        return false;
                    }
                } else if !src_vals.is_empty() && positionals.len() == 1 {
                    dest_vals = vec![positionals[0].clone()];
                } else if src_vals.is_empty() && positionals.len() == 2 {
                    dest_vals = vec![positionals[1].clone()];
                } else {
                    return false;
                }
                for dv in &dest_vals {
                    if resolve_ephemeral_target(dv, &cur_cwd, artifact_dir, workspace_paths)
                        .is_none()
                    {
                        return false;
                    }
                }
                saw_ephemeral_mutation = true;
            }
            "expand" | "expand.exe" => {
                let pos: Vec<&str> = toks[1..]
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|t| !t.starts_with('-') && !t.starts_with('/'))
                    .collect();
                if pos.len() != 2 {
                    return false;
                }
                if resolve_ephemeral_target(pos[1], &cur_cwd, artifact_dir, workspace_paths)
                    .is_none()
                {
                    return false;
                }
                saw_ephemeral_mutation = true;
            }
            "remove-item" | "ri" | "rm" | "del" | "erase" | "rmdir" | "rd" | "move-item"
            | "mi" | "mv" | "rename-item" | "rni" | "ren" => {
                let extra = if matches!(head.as_str(), "rename-item" | "rni" | "ren") {
                    "-newname"
                } else {
                    ""
                };
                let Some((p_vals, d_vals, positionals, mut new_name, _)) =
                    parse_cmdlet_args(&toks, true, extra)
                else {
                    return false;
                };
                let mut all_paths = Vec::with_capacity(p_vals.len() + d_vals.len() + positionals.len());
                all_paths.extend(p_vals);
                all_paths.extend(d_vals.iter().cloned());
                all_paths.extend(positionals);
                if matches!(head.as_str(), "rename-item" | "rni" | "ren") {
                    if new_name.is_empty() && all_paths.len() == 2 && d_vals.is_empty() {
                        new_name = all_paths.pop().unwrap_or_default();
                    }
                    if all_paths.len() != 1
                        || new_name.is_empty()
                        || new_name.contains('$')
                        || new_name.contains(',')
                    {
                        return false;
                    }
                    let Some(src_res) = resolve_ephemeral_target(
                        &all_paths[0],
                        &cur_cwd,
                        artifact_dir,
                        workspace_paths,
                    ) else {
                        return false;
                    };
                    let dst_cand = if is_ps_abs_path(&new_name) {
                        new_name
                    } else {
                        Path::new(&src_res)
                            .parent()
                            .map(|p| p.join(&new_name).to_string_lossy().into_owned())
                            .unwrap_or(new_name)
                    };
                    if resolve_ephemeral_target(&dst_cand, &cur_cwd, artifact_dir, workspace_paths)
                        .is_none()
                    {
                        return false;
                    }
                } else if matches!(head.as_str(), "move-item" | "mi" | "mv") {
                    if all_paths.len() != 2 {
                        return false;
                    }
                    for ap in &all_paths {
                        if resolve_ephemeral_target(ap, &cur_cwd, artifact_dir, workspace_paths)
                            .is_none()
                        {
                            return false;
                        }
                    }
                } else {
                    if all_paths.is_empty() || !d_vals.is_empty() {
                        return false;
                    }
                    for ap in &all_paths {
                        if resolve_ephemeral_target(ap, &cur_cwd, artifact_dir, workspace_paths)
                            .is_none()
                        {
                            return false;
                        }
                    }
                }
                saw_ephemeral_mutation = true;
            }
            _ => return false,
        }
    }

    saw_ephemeral_mutation
}

fn first_non_empty_str<'a>(map: Option<&'a Map<String, Value>>, keys: &[&str]) -> Option<&'a str> {
    let m = map?;
    keys.iter()
        .filter_map(|k| m.get(*k).and_then(Value::as_str).map(str::trim))
        .find(|s| !s.is_empty())
}

fn payload_step_idx(payload: &Value) -> Option<&Value> {
    ["stepIdx", "stepIndex", "step_index"]
        .iter()
        .filter_map(|k| payload.get(*k))
        .find(|v| v.is_i64() || v.is_u64())
}

pub fn canonical_cmd_sha(canonical_cmd: &str) -> String {
    sha256_hex(canonical_cmd.as_bytes())
}

fn tool_call_snap_key(
    payload: &Value,
    tc: Option<&Map<String, Value>>,
    cwd: &str,
    cmd: &str,
) -> (String, String, bool) {
    if let Some(id) = first_non_empty_str(tc, &["id", "callId", "toolCallId"]).or_else(|| {
        first_non_empty_str(payload.as_object(), &["toolCallId", "callId", "invocationId"])
    }) {
        return (format!("id_{}", id), String::new(), true);
    }
    if let Some(si) = payload_step_idx(payload) {
        return (format!("step_{}", si), String::new(), true);
    }
    // INVARIANT: Shell callers pass Tokenade-unwrapped `core_cmd` so PreToolUse (raw cmd) and PostToolUse (tokenade-wrapped cmd) hash to the same anonymous snapshot key without running unwrap on edit keys.
    let sig = format!("{}\0{}", rio::fold_path(cwd), cmd);
    let cmd_sha = sha256_hex(sig.as_bytes());
    (format!("anon_{}", &cmd_sha[..24]), cmd_sha, false)
}

fn extract_tool_response_text(payload: &Value) -> &str {
    // INVARIANT: Antigravity PostToolUse delivers `toolResponse` as either a raw string or an object (`{"output": "..."}`); inspect only host-envelope fields (`output`/`content`/`text`), never raw `stdout`/`stderr`, so child stdout cannot spoof the host exit header.
    fn extract_from_value(v: &Value, depth: u8) -> Option<&str> {
        match v {
            Value::String(s) if !s.trim().is_empty() => Some(s.as_str()),
            Value::Object(map) if depth < 2 => {
                for key in ["output", "content", "text"] {
                    if let Some(sub) = map.get(key) {
                        if let Some(found) = extract_from_value(sub, depth + 1) {
                            return Some(found);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
    for key in ["toolResponse", "response", "result", "output"] {
        if let Some(val) = payload.get(key) {
            if let Some(found) = extract_from_value(val, 0) {
                return found;
            }
        }
    }
    ""
}

fn with_locked_anon_queue<R, F: FnOnce() -> R>(session: &str, f: F) -> Option<R> {
    let lock_path = cwg_common::snapshot_lock_path(session);
    rio::with_file_lock(&lock_path, 2.0, 15.0, |locked| locked.then(f))
}

struct AnonBurstDoc {
    queue: Vec<Value>,
    in_flight: usize,
    burst_min_ts: f64,
    burst_max_ts: f64,
    tainted: bool,
}

fn take_live_anon_burst(snap_file: &Path, cmd_sha: &str, ref_ts: f64) -> Option<AnonBurstDoc> {
    let mut doc = rio::read_json(snap_file)?;
    if rio::val_to_str(doc.get("cmd_sha")) != cmd_sha {
        return None;
    }
    let mut queue = doc
        .get_mut("queue")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    let prev_len = queue.len();
    queue.retain(|entry| {
        let t = rio::val_to_f64(entry.get("ts"));
        t > 0.0 && ref_ts - t < ANON_SNAP_TTL_SECONDS
    });
    let stored_min = rio::val_to_f64(doc.get("burst_min_ts"));
    let stored_max = rio::val_to_f64(doc.get("burst_max_ts"));
    let stored_in_flight = (rio::val_to_i64(doc.get("in_flight")).max(0) as usize).max(queue.len());
    let burst_fresh = stored_max > 0.0 && ref_ts - stored_max < ANON_SNAP_TTL_SECONDS;
    if queue.is_empty() && !(stored_in_flight > 0 && burst_fresh) {
        return None;
    }
    let pruned_expired = queue.len() != prev_len;
    let in_flight = if pruned_expired {
        stored_in_flight.saturating_sub(prev_len - queue.len()).max(queue.len())
    } else {
        stored_in_flight
    };
    if in_flight == 0 && queue.is_empty() {
        return None;
    }
    let (live_min, live_max) = queue
        .iter()
        .fold((f64::INFINITY, 0.0_f64), |(mn, mx), entry| {
            let t = rio::val_to_f64(entry.get("ts"));
            (mn.min(t), mx.max(t))
        });
    let burst_min_ts = if !pruned_expired && stored_min > 0.0 {
        stored_min.min(live_min)
    } else if live_min.is_finite() {
        live_min
    } else {
        stored_min
    };
    let burst_max_ts = if !pruned_expired && stored_max > 0.0 {
        stored_max.max(live_max)
    } else {
        live_max.max(stored_max)
    };
    let tainted = json_truthy(doc.get("tainted")) || pruned_expired;
    Some(AnonBurstDoc {
        queue,
        in_flight,
        burst_min_ts,
        burst_max_ts,
        tainted,
    })
}

fn write_anon_burst(snap_file: &Path, cmd_sha: &str, burst: AnonBurstDoc) {
    if burst.in_flight == 0 && burst.queue.is_empty() {
        let _ = fs::remove_file(snap_file);
    } else {
        let _ = rio::write_json(
            snap_file,
            &json!({
                "cmd_sha": cmd_sha,
                "in_flight": burst.in_flight,
                "burst_min_ts": burst.burst_min_ts,
                "burst_max_ts": burst.burst_max_ts,
                "tainted": burst.tainted,
                "queue": burst.queue,
            }),
        );
    }
}

fn push_anon_snapshot(session: &str, snap_file: &Path, cmd_sha: &str, snap: Value) {
    // INVARIANT: Track conservative `in_flight`, `burst_min_ts`, `burst_max_ts`, and `tainted` across overlapping anonymous (`!has_unique_id`) calls under a per-session lock so un-ID'd completions cannot steal a post-edit `start_ts` even when `> MAX_ANON_SNAP_QUEUE` calls overlap.
    let pre_ts = rio::val_to_f64(snap.get("ts"));
    let _ = with_locked_anon_queue(session, || {
        let mut burst = match take_live_anon_burst(snap_file, cmd_sha, pre_ts) {
            Some(mut b) => {
                if pre_ts > 0.0 {
                    b.burst_min_ts = b.burst_min_ts.min(pre_ts);
                    b.burst_max_ts = b.burst_max_ts.max(pre_ts);
                }
                b
            }
            None => AnonBurstDoc {
                queue: Vec::new(),
                in_flight: 0,
                burst_min_ts: pre_ts,
                burst_max_ts: pre_ts,
                tainted: false,
            },
        };
        burst.in_flight = burst.in_flight.saturating_add(1);
        if burst.queue.len() >= MAX_ANON_SNAP_QUEUE {
            let drop_n = burst.queue.len() + 1 - MAX_ANON_SNAP_QUEUE;
            burst.queue.drain(0..drop_n);
            burst.tainted = true;
        }
        burst.queue.push(snap);
        burst
            .queue
            .sort_by(|a, b| rio::val_to_f64(a.get("ts")).total_cmp(&rio::val_to_f64(b.get("ts"))));
        write_anon_burst(snap_file, cmd_sha, burst);
    });
}

fn pop_anon_snapshot(
    session: &str,
    snap_file: &Path,
    cmd_sha: &str,
    confirmed_sync_zero: bool,
) -> (Option<Value>, f64) {
    // INVARIANT: Credit `burst_min_ts` whenever any sibling remains `in_flight` or any call in the burst backgrounded/failed/overflowed (`tainted`); credit `burst_max_ts` only when `in_flight == 0` with every call confirmed synchronous exit-0.
    let now_ts = now_sec();
    with_locked_anon_queue(session, || {
        let Some(mut burst) = take_live_anon_burst(snap_file, cmd_sha, now_ts) else {
            let _ = fs::remove_file(snap_file);
            return (None, 0.0);
        };
        burst.in_flight = burst.in_flight.saturating_sub(1);
        let head = if burst.queue.is_empty() {
            burst.tainted = true;
            None
        } else {
            Some(burst.queue.remove(0))
        };
        if burst.in_flight < burst.queue.len() {
            burst.in_flight = burst.queue.len();
        }
        burst.tainted = burst.tainted || !confirmed_sync_zero;
        let credited_ts = if burst.in_flight == 0 && burst.queue.is_empty() && !burst.tainted {
            burst.burst_max_ts
        } else if burst.burst_min_ts > 0.0 && burst.burst_min_ts.is_finite() {
            burst.burst_min_ts
        } else {
            0.0
        };
        write_anon_burst(snap_file, cmd_sha, burst);
        (head, credited_ts)
    })
    .unwrap_or((None, 0.0))
}

pub fn record_pre_tool_use(payload: &Value) {
    let tc = payload.get("toolCall").and_then(|v| v.as_object());
    let tool_name = tc
        .and_then(|m| m.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !SHELL_TOOLS.contains(&tool_name) {
        return;
    }
    let tp = payload
        .get("transcriptPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let args = tc.and_then(|m| m.get("args")).and_then(|v| v.as_object());
    let cmd = args
        .and_then(|a| a.get("CommandLine"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let core_cmd = rio::unwrap_tokenade_command(cmd);
    let policy = classify_shell_command_core(&core_cmd);
    let low_cmd = cmd.to_lowercase();
    let has_direct_codex = low_cmd.contains("codex")
        && low_cmd.contains("exec")
        && !low_cmd.contains("codex_lane.py")
        && !low_cmd.contains("codex-lane")
        && !low_cmd.contains("codex_lane");
    if (policy == "READ_ONLY" || policy == "BOOKKEEPING") && !has_direct_codex {
        return;
    }

    if rio::is_subagent_session(tp, None) {
        return;
    }

    let session = rio::session_key(payload);
    let cwd = rio::effective_cwd(payload);
    let canonical_snap_cmd = canonical_shell_snap_cmd(&core_cmd);
    let (call_key, cmd_sha, has_unique_id) =
        tool_call_snap_key(payload, tc, &cwd, &canonical_snap_cmd);

    if has_direct_codex {
        capture_direct_codex_packet(cmd, &cwd, &session);
    }
    if policy != "READ_ONLY" && policy != "BOOKKEEPING" {
        let cmd_cwd = resolve_command_cwd(cmd, &cwd, &session);
        let base_wt_cwd = if cmd_cwd.is_empty() { cwd.as_str() } else { cmd_cwd.as_str() };
        if let Some(wt_target) = parse_standalone_worktree_guard_remove_target(&core_cmd, base_wt_cwd) {
            let tp_opt = (!tp.trim().is_empty()).then_some(tp);
            record_pending_clean_wt_removal(&session, &call_key, &wt_target, tp_opt);
        }
        // INVARIANT: Stamp `pre_ts` before snapshot subprocesses run so `PostToolUse` records the true pre-spawn `start_ts` on the same wall clock as `last_durable_ts`.
        let pre_ts = now_sec();
        let snap_file = cwg_common::snapshot_path(&session, &call_key);
        let cmd_trunc: String = cmd.chars().take(240).collect();
        let wps = cwg_common::extract_workspace_paths(payload);
        let art_dir = payload
            .get("artifactDirectoryPath")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        cwg_common::publish_claim(&session, &[], true, &cmd_cwd);
        let mut snap = take_git_snapshot(&cmd_cwd, art_dir, &wps, None);
        if let Value::Object(ref mut m) = snap {
            m.insert("cmd_cwd".to_string(), Value::String(cmd_cwd));
            m.insert("policy".to_string(), Value::String(policy.to_string()));
            m.insert("cmd".to_string(), Value::String(cmd_trunc));
            m.insert("ts".to_string(), json!(pre_ts));
        }
        if has_unique_id {
            let _ = rio::write_json(&snap_file, &snap);
        } else {
            push_anon_snapshot(&session, &snap_file, &cmd_sha, snap);
        }
    }
}

pub fn evaluate_pre_tool_use(payload: &Value) {
    record_pre_tool_use(payload);
    rio::emit_pre_tool("allow", None, None);
}

fn anchor_marker_cwd<'a>(cwd: &'a str, git_root: Option<&'a str>, fallback: &'a str) -> &'a str {
    // INVARIANT: Keep `marker["cwd"]` anchored to the shell's initial workspace/repo root when inside the edited git root, but re-anchor to the edited worktree root when editing a nested/external worktree outside the parent workspace.
    match (cwd.is_empty(), git_root.filter(|s| !s.is_empty())) {
        (false, Some(gr)) => {
            let f_cwd = rio::fold_path(cwd);
            let f_gr = rio::fold_path(gr);
            if f_cwd == f_gr || f_cwd.starts_with(&format!("{}/", f_gr.trim_end_matches('/'))) {
                cwd
            } else {
                gr
            }
        }
        (false, None) => cwd,
        (true, Some(gr)) => gr,
        (true, None) => fallback,
    }
}

pub fn record_post_tool_use(payload: &Value) -> Result<(), String> {
    let tc = payload.get("toolCall").and_then(|v| v.as_object());
    let tool_name = tc
        .and_then(|m| m.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let is_edit = EDIT_TOOLS.contains(&tool_name);
    let is_shell = SHELL_TOOLS.contains(&tool_name);
    if !is_edit && !is_shell {
        return Ok(());
    }

    let empty_args = Map::new();
    let args = tc
        .and_then(|m| m.get("args"))
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_args);
    let error_text = payload
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let failed = !error_text.is_empty();
    let wps = cwg_common::extract_workspace_paths(payload);
    let art_dir = payload
        .get("artifactDirectoryPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let tp = payload
        .get("transcriptPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let session = rio::session_key(payload);

    if is_edit {
        let is_sub = rio::is_subagent_session(tp, None);
        let target_path = args
            .get("Path")
            .or_else(|| args.get("path"))
            .or_else(|| args.get("TargetFile"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let cwd = rio::effective_cwd(payload);
        if failed || target_path.is_empty() {
            return Ok(());
        }
        // INVARIANT: Advance Loop Guard mutation stamp for subagent and scratch edits too without spawning continuity PostToolUse.
        rio::bump_mutation_stamp(&session);
        if json_truthy(args.get("ArtifactMetadata"))
            || cwg_common::is_scratch_or_ephemeral(target_path, art_dir, &wps, &cwd)
            || is_sub
        {
            return Ok(());
        }
        let target_vec = vec![target_path.to_string()];
        let resolved_target = cwg_common::resolve_against_cwd(target_path, &cwd);
        let target_git_root = cwg_common::find_enclosing_git_root(&resolved_target);
        let edit_cwd = anchor_marker_cwd(&cwd, target_git_root.as_deref(), &cwd);
        cwg_common::publish_claim(&session, &target_vec, false, edit_cwd);
        let base_name = Path::new(target_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(target_path);
        let cause_lbl = format!("{}:{}", tool_name, base_name);
        let (before, after, persisted) = update_candidate_marker(CandidateMarkerUpdate {
            session: &session,
            cwd: edit_cwd,
            durable_new_paths: &target_vec,
            changed_lines_delta: estimate_changed_lines(tool_name, args),
            shell_durable_edit: false,
            unknown_barrier: false,
            cause_label: &cause_lbl,
            known_git_root: target_git_root.as_deref(),
            opening_head_override: None,
        });
        let cctx = cwg_common::resolve_candidate_context(&after, false);
        if let Some(note) = build_transition_note(before.as_ref(), &after, Some(&cctx)) {
            cwg_common::queue_pending_note(&session, &note);
        }
        let floor = cctx
            .get("floor")
            .and_then(|v| v.as_str())
            .unwrap_or("STANDARD");
        rio::log_hook_event(
            "gate-events",
            "mark_edit",
            json!({
                "session": session,
                "tool": tool_name,
                "path": rio::normalize_path(target_path),
                "floor": floor,
            }),
        );
        if !persisted {
            return Err(format!("Failed to persist candidate marker delta for session {}", session));
        }
        return Ok(());
    }

    let cmd = args
        .get("CommandLine")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let core_cmd = rio::unwrap_tokenade_command(cmd);
    let strict_class = classify_shell_command_strict(&core_cmd);
    let policy = strict_class.policy();
    if !failed && policy == "MUTATING" {
        rio::bump_mutation_stamp(&session);
    }
    if !failed && (policy == "READ_ONLY" || policy == "BOOKKEEPING") {
        return Ok(());
    }

    if rio::is_subagent_session(tp, None) {
        return Ok(());
    }

    if failed {
        crate::codex_lane::record_from_command(cmd, error_text, 1);
    }
    if policy == "READ_ONLY" || policy == "BOOKKEEPING" {
        return Ok(());
    }

    let cwd = rio::effective_cwd(payload);
    // INVARIANT: Pass the shell's initial `cwd` (never `resolve_command_cwd`, which follows `git -C`) so per-segment navigation tracks the exact executing package directory for `package.json` checks.
    let shell_cwd_opt = (!cwd.is_empty()).then_some(cwd.as_str());
    let canonical_snap_cmd = canonical_shell_snap_cmd(&core_cmd);
    let (call_key, cmd_sha, has_unique_id) =
        tool_call_snap_key(payload, tc, &cwd, &canonical_snap_cmd);
    let snap_file = cwg_common::snapshot_path(&session, &call_key);
    // INVARIANT: Reuse the single strict parse (`strict_class`) to evaluate gate-check extensions (repo validation scripts and standalone remote `ssh` validators) without re-running `has_mutating_shell_pattern` or weakening `classify_shell_command` (File Ownership Guard).
    let (check_policy, is_validation_like) = strict_class.into_gate_check(shell_cwd_opt);
    let out_txt = if is_validation_like {
        extract_tool_response_text(payload)
    } else {
        ""
    };
    let bg_tid = if is_validation_like {
        rio::extract_bg_task_id(out_txt)
    } else {
        None
    };
    let exit_code = if is_validation_like && bg_tid.is_none() {
        cwg_common::parse_host_command_exit_code(out_txt)
    } else {
        None
    };
    let host_nonzero = matches!(exit_code, Some(code) if code != 0);
    let check_failed = failed || host_nonzero;
    let confirmed_sync_zero = check_policy == "VALIDATION" && !check_failed && exit_code == Some(0);

    let (before_snap, pre_start_ts) = if has_unique_id {
        let snap = rio::read_json(&snap_file);
        let _ = fs::remove_file(&snap_file);
        let ts = snap
            .as_ref()
            .map(|s| rio::val_to_f64(s.get("ts")))
            .unwrap_or(0.0);
        (snap, ts)
    } else {
        pop_anon_snapshot(&session, &snap_file, &cmd_sha, confirmed_sync_zero)
    };

    let norm_shell_cwd = rio::normalize_path(&cwd);
    let step_idx = payload_step_idx(payload).cloned().unwrap_or(Value::Null);
    let call_id_str = first_non_empty_str(tc, &["id", "callId", "toolCallId"])
        .or_else(|| {
            first_non_empty_str(
                payload.as_object(),
                &["toolCallId", "callId", "invocationId"],
            )
        })
        .unwrap_or_default();
    let ledger_cmd_sha = canonical_cmd_sha(&canonical_snap_cmd);
    if is_validation_like {
        let start_ts_val = if pre_start_ts > 0.0 {
            json!(pre_start_ts)
        } else {
            Value::Null
        };
        let ledger_rec = if let Some(bg_tid) = bg_tid {
            Some(json!({
                "kind": CHECK_KIND_BG_LAUNCH,
                "task_id": bg_tid,
                "policy": check_policy,
                "cmd": rio::truncate_chars(&canonical_snap_cmd, 240),
                "cmd_sha": ledger_cmd_sha,
                "call_id": call_id_str,
                "cwd": norm_shell_cwd,
                "start_ts": start_ts_val,
                "ts": now_sec(),
                "step_idx": step_idx,
            }))
        } else if check_policy == "VALIDATION" || check_failed {
            let err_trunc = if failed {
                rio::truncate_chars(error_text, 200)
            } else if host_nonzero {
                "nonzero_exit_code"
            } else {
                ""
            };
            Some(json!({
                "kind": CHECK_KIND_CHECK,
                "passed": !check_failed,
                "cmd": rio::truncate_chars(cmd, 240),
                "cmd_sha": ledger_cmd_sha,
                "call_id": call_id_str,
                "cwd": norm_shell_cwd,
                "error": err_trunc,
                "ts": now_sec(),
                "start_ts": start_ts_val,
                "step_idx": step_idx,
            }))
        } else if exit_code == Some(0) {
            // INVARIANT: Record ignored exit-0 chained/non-standalone validation runs separately from `"check"` so `cwg_stop` can emit actionable standalone-command guidance without crediting chained runs.
            Some(json!({
                "kind": CHECK_KIND_UNCERTAIN,
                "passed": true,
                "cmd": rio::truncate_chars(&canonical_snap_cmd, 240),
                "cmd_sha": ledger_cmd_sha,
                "call_id": call_id_str,
                "cwd": norm_shell_cwd,
                "ts": now_sec(),
                "start_ts": start_ts_val,
                "step_idx": step_idx,
            }))
        } else {
            None
        };
        if let Some(rec) = ledger_rec {
            let _ = rio::append_jsonl(
                &cwg_common::checks_ledger_path(&session),
                &rec,
                CHECKS_LEDGER_MAX_BYTES,
            );
        }
    } else if !check_failed && bg_tid.is_none() && has_extended_pkg_script_segment(&core_cmd) {
        let start_ts_val = if pre_start_ts > 0.0 {
            json!(pre_start_ts)
        } else {
            Value::Null
        };
        // INVARIANT: Use the exact same `extended_pkg_script_re` segment parser as `classify_gate_check_with_val` (covering `npm.cmd`, `pnpm.cmd`, `yarn.cmd`, `bun.exe`, quoted names) and persist full `cmd_sha` + `call_id` + `cwd` + `start_ts` + `ts` so `Stop` binds skipped runs regardless of command length or duration.
        let _ = rio::append_jsonl(
            &cwg_common::checks_ledger_path(&session),
            &json!({
                "kind": CHECK_KIND_SKIPPED,
                "cmd": rio::truncate_chars(&canonical_snap_cmd, 240),
                "cmd_sha": ledger_cmd_sha,
                "call_id": call_id_str,
                "cwd": norm_shell_cwd,
                "start_ts": start_ts_val,
                "ts": now_sec(),
                "step_idx": step_idx,
            }),
            CHECKS_LEDGER_MAX_BYTES,
        );
    }

    let (cmd_cwd, prev_git_root): (String, Option<String>) = match before_snap {
        Some(Value::Object(ref bmap)) if bmap.contains_key("cmd_cwd") => {
            let cc = bmap
                .get("cmd_cwd")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pgr = if json_truthy(bmap.get("in_git")) {
                Some(
                    bmap.get("root")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                )
            } else {
                None
            };
            (cc, pgr)
        }
        _ => (resolve_command_cwd(cmd, &cwd, &session), None),
    };

    let after_snap = take_git_snapshot(&cmd_cwd, art_dir, &wps, prev_git_root.as_deref());
    let snap_git_root: Option<String> = if json_truthy(after_snap.get("in_git")) {
        Some(
            after_snap
                .get("root")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        )
    } else if cmd_cwd.is_empty() {
        Some(String::new())
    } else {
        None
    };

    let (mut changed_paths, unmeasured) =
        diff_git_snapshots_for_cmd(before_snap.as_ref(), Some(&after_snap), &core_cmd);
    if !changed_paths.is_empty() {
        let others: HashSet<String> = cwg_common::claimed_by_other_sessions(
            &session,
            &changed_paths,
            CLAIM_TTL_SECONDS,
        )
        .into_iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
        changed_paths.retain(|p| {
            !others.contains(&rio::fold_path(p))
                && !cwg_common::is_scratch_or_ephemeral(p, art_dir, &wps, &cmd_cwd)
        });
    }

    cwg_common::publish_claim(&session, &changed_paths, false, &cmd_cwd);

    let marker_cwd: &str = anchor_marker_cwd(&cwd, snap_git_root.as_deref(), &cmd_cwd);

    let before_opening_head: String = match before_snap.as_ref().and_then(|v| v.as_object()) {
        Some(bmap) if json_truthy(bmap.get("in_git")) => {
            let bh = bmap
                .get("head")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if bh.is_empty() {
                "<unborn>".to_string()
            } else {
                bh.to_string()
            }
        }
        // SAFETY: If pre-command `before_snap` is missing or not in Git, inhibit post-command `HEAD` capture (`Some("")`) so a single shell command that runs `git init && git commit` fails closed instead of auto-retiring as `undo-clean`.
        _ => String::new(),
    };

    let base_wt_cwd = if cmd_cwd.is_empty() { cwd.as_str() } else { cmd_cwd.as_str() };
    let wt_remove_target = parse_standalone_worktree_guard_remove_target(&core_cmd, base_wt_cwd);
    let wt_only_changed = wt_remove_target.as_ref().is_some_and(|wt| {
        let wt_fold = rio::fold_path(wt);
        !changed_paths.is_empty()
            && !Path::new(wt).exists()
            && changed_paths.iter().all(|p| {
                let norm_p = rio::normalize_path(p);
                rio::fold_path(&norm_p) == wt_fold || cwg_common::is_under_root(&norm_p, wt).0
            })
    });
    let mut reconciled_clean_wt = false;
    if let Some(ref wt_target) = wt_remove_target {
        if !unmeasured && (changed_paths.is_empty() || wt_only_changed) {
            let wt_out_txt = extract_tool_response_text(payload);
            let wt_bg_tid = rio::extract_bg_task_id(wt_out_txt);
            let tp_opt = (!tp.trim().is_empty()).then_some(tp);
            reconciled_clean_wt = finalize_pending_clean_wt_removal(
                &session,
                &call_key,
                wt_target,
                wt_out_txt,
                wt_bg_tid.as_deref(),
                tp_opt,
            );
        }
    }

    let cmd60: String = cmd.chars().take(60).collect();
    let worktree_removal_only = wt_only_changed && reconciled_clean_wt;
    if !(changed_paths.is_empty() || worktree_removal_only) {
        rio::bump_mutation_stamp(&session);
        let cause_lbl = format!("run_command:{}", cmd60);
        let (before, after, persisted) = update_candidate_marker(CandidateMarkerUpdate {
            session: &session,
            cwd: marker_cwd,
            durable_new_paths: &changed_paths,
            changed_lines_delta: 10,
            shell_durable_edit: true,
            unknown_barrier: unmeasured,
            cause_label: &cause_lbl,
            known_git_root: snap_git_root.as_deref(),
            opening_head_override: Some(before_opening_head.as_str()),
        });
        let cctx = cwg_common::resolve_candidate_context(&after, false);
        if let Some(note) = build_transition_note(before.as_ref(), &after, Some(&cctx)) {
            cwg_common::queue_pending_note(&session, &note);
        }
        let floor = cctx
            .get("floor")
            .and_then(|v| v.as_str())
            .unwrap_or("STANDARD");
        rio::log_hook_event(
            "gate-events",
            "mark_shell_durable",
            json!({
                "session": session,
                "files": changed_paths.len(),
                "floor": floor,
            }),
        );
        if !persisted {
            return Err(format!("Failed to persist shell candidate marker delta for session {}", session));
        }
    }
    if !unmeasured && json_truthy(after_snap.get("in_git")) {
        maybe_record_clean_head_from_snap(&session, before_snap.as_ref(), &after_snap);
    }
    Ok(())
}

fn with_open_marker_locked(
    session: &str,
    mutate: impl FnOnce(&mut Value) -> Option<bool>,
) -> bool {
    let mp = cwg_common::marker_path(session);
    if !mp.is_file() && !cwg_common::has_pending_marker_deltas(session) {
        return false;
    }
    rio::with_file_lock(&cwg_common::marker_lock_path(session), 5.0, 30.0, |locked| {
        if !locked {
            return false;
        }
        let raw = rio::read_json(&mp);
        let (merged_opt, consumed_ids) =
            cwg_common::apply_pending_marker_deltas(session, raw.as_ref());
        let Some(mut marker) = merged_opt else {
            return false;
        };
        if !marker.is_object() || json_truthy(marker.get("closed")) {
            return false;
        }
        let Some(ret) = mutate(&mut marker) else {
            return false;
        };
        if rio::write_json(&mp, &marker).is_ok() {
            if !consumed_ids.is_empty() {
                cwg_common::ack_pending_marker_deltas(session, &consumed_ids);
            }
            ret
        } else {
            false
        }
    })
}

fn maybe_record_clean_head_from_snap(session: &str, before_snap: Option<&Value>, after_snap: &Value) {
    let a_head = after_snap
        .get("head")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let a_root = after_snap
        .get("root")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if !cwg_common::is_git_oid(a_head) || a_root.is_empty() {
        return;
    }
    let empty_entries = Map::new();
    let a_entries = after_snap
        .get("entries")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_entries);
    if !a_entries.is_empty() {
        return;
    }
    let b_head = before_snap
        .filter(|b| json_truthy(b.get("in_git")))
        .and_then(|b| b.get("head"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fold_a_root = rio::fold_path(a_root);
    let _ = with_open_marker_locked(session, |marker| {
        let m_root = marker.get("git_root").and_then(|v| v.as_str()).unwrap_or("");
        if m_root.is_empty() || rio::fold_path(m_root) != fold_a_root {
            return None;
        }
        let last_fp = cwg_common::last_mark_fp(marker)?.to_string();
        let last_cause = cwg_common::last_mark_cause(marker);
        if last_cause == Some(cwg_common::CAUSE_STOP_CATCHUP_UNMEASURED_EDIT) {
            return None;
        }
        let cur_ch = marker.get("clean_head").and_then(|v| v.as_str()).unwrap_or("");
        let cur_fp = marker.get("clean_head_fp").and_then(|v| v.as_str()).unwrap_or("");
        if (cur_ch == a_head && cur_fp == last_fp)
            || (cwg_common::is_clean_reconcile_cause(last_cause)
                && cwg_common::is_git_oid(cur_ch)
                && cur_fp == last_fp)
        {
            return None;
        }
        let dpaths = cwg_common::durable_paths_from_val(marker.get("paths"));
        if dpaths.is_empty() {
            return None;
        }
        cwg_common::maybe_stamp_clean_head_with_paths(marker, &dpaths, &last_fp, false, b_head)
            .then_some(true)
    });
}

pub(crate) fn parse_standalone_worktree_guard_remove_target(
    core_cmd: &str,
    base_cwd: &str,
) -> Option<String> {
    // SAFETY: Accept strictly a standalone `carbon-stack worktree-guard remove --worktree <path>` command (optional leading `$null |` and PowerShell `&` call operator, optional `--repo` / `--no-snapshot`), rejecting chained commands, trailing separators, redirections, variable expansion, or unknown flags.
    let (_, tokens) =
        tokenize_standalone_ps_cmd(core_cmd, Some(&["carbon-stack", "carbon-stack.exe"]))?;
    let sub1 = tokens.get(1)?.to_ascii_lowercase();
    if sub1 != "worktree-guard" && sub1 != "worktree_guard" {
        return None;
    }
    if !tokens.get(2)?.eq_ignore_ascii_case("remove") {
        return None;
    }
    let mut i = 3usize;
    let mut wt_raw = String::new();
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--no-snapshot" {
            i += 1;
        } else if tok == "--worktree" {
            wt_raw = tokens.get(i + 1)?.trim().to_string();
            i += 2;
        } else if let Some(val) = tok.strip_prefix("--worktree=") {
            wt_raw = val.trim().to_string();
            i += 1;
        } else if tok == "--repo" {
            let _ = tokens.get(i + 1)?;
            i += 2;
        } else if tok.starts_with("--repo=") {
            i += 1;
        } else {
            return None;
        }
    }
    if wt_raw.is_empty() {
        return None;
    }
    let resolved = cwg_common::resolve_against_cwd(&wt_raw, base_cwd);
    Some(rio::normalize_path(&resolved))
}

fn record_pending_clean_wt_removal(
    session: &str,
    call_key: &str,
    wt_target: &str,
    transcript_path: Option<&str>,
) {
    if session.trim().is_empty() || call_key.trim().is_empty() || wt_target.trim().is_empty() {
        return;
    }
    let mp = cwg_common::marker_path(session);
    if !mp.is_file() && !cwg_common::has_pending_marker_deltas(session) {
        return;
    }
    if !cwg_common::is_linked_git_worktree(wt_target) {
        return;
    }
    let wt_norm = rio::normalize_path(wt_target);
    let wt_fold = rio::fold_path(&wt_norm);
    let _ = with_open_marker_locked(session, |marker| {
        if cwg_common::candidate_class(marker) != cwg_common::WORK_PERSISTENT {
            return None;
        }
        let now = now_sec();
        let mut persisted_meta = false;
        if let Some(reconciled) = cwg_common::reconcile_clean_worktree_removals_with_ctx(
            marker,
            now,
            None,
            transcript_path,
        ) {
            *marker = reconciled;
            persisted_meta = true;
        }
        let dpaths = cwg_common::durable_paths_from_val(marker.get("paths"));
        if dpaths.is_empty() {
            return persisted_meta.then_some(false);
        }
        let cwd = marker.get("cwd").and_then(|v| v.as_str()).unwrap_or("").to_string();
        // INVARIANT: Persist `known_git_roots` and `known_root_policies` BEFORE clean-removal eligibility guards so even pre-upgrade markers removing a dirty worktree retain their original worktree attribution and policy snapshots after deletion.
        if cwg_common::merge_known_git_roots_for_paths(marker, &dpaths, &cwd, &[&wt_norm]) {
            persisted_meta = true;
        }
        if cwg_common::last_mark_cause(marker) == Some(cwg_common::CAUSE_STOP_CATCHUP_UNMEASURED_EDIT)
        {
            return persisted_meta.then_some(false);
        }
        let Some(last_fp) = cwg_common::last_mark_fp(marker).map(str::to_string) else {
            return persisted_meta.then_some(false);
        };
        let base_mark_ts = marker
            .get("content_marks")
            .and_then(|v| v.as_array())
            .and_then(|a| a.last())
            .map(|m| rio::val_to_f64(m.get("ts")))
            .unwrap_or(0.0);
        let anchor_ts = base_mark_ts.max(rio::val_to_f64(marker.get("last_durable_ts")));
        if anchor_ts <= 0.0 {
            return persisted_meta.then_some(false);
        }
        let known_roots = cwg_common::known_git_roots_from_marker(marker);
        let groups = cwg_common::group_paths_by_git_root(&dpaths, &cwd, &known_roots);
        if !groups.contains_key(&wt_fold) {
            return persisted_meta.then_some(false);
        }
        let wt_head = rio::git_head_oid(&wt_norm);
        if !cwg_common::is_git_oid(&wt_head) || cwg_common::verify_worktree_clean(&wt_norm).is_err()
        {
            return persisted_meta.then_some(false);
        }
        let (disk_fp, per_root_fps) = cwg_common::compute_fingerprint_and_per_root(&dpaths, &groups);
        if disk_fp != last_fp || per_root_fps.values().any(String::is_empty) {
            return persisted_meta.then_some(false);
        }
        let root_fps_obj: Map<String, Value> = per_root_fps
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        let mut entries: Vec<Value> = marker
            .get("pending_clean_wt_removals")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| {
                let ecid = e.get("call_id").and_then(|v| v.as_str()).unwrap_or("");
                let ewt = e.get("worktree").and_then(|v| v.as_str()).unwrap_or("");
                let est = e.get("state").and_then(|v| v.as_str()).unwrap_or("");
                let ets = rio::val_to_f64(e.get("ts"));
                ecid != call_key
                    && rio::fold_path(ewt) != wt_fold
                    && (est == cwg_common::PENDING_WT_STATE_CONFIRMED
                        || est == cwg_common::PENDING_WT_STATE_BG_LAUNCHED
                        || (now - ets) <= cwg_common::CLEAN_WT_REMOVE_TTL_SECS)
            })
            .collect();
        entries.push(json!({
            "call_id": call_key,
            "worktree": wt_norm,
            "wt_head": wt_head,
            "pre_fp": last_fp,
            "anchor_ts": anchor_ts,
            "root_fps": Value::Object(root_fps_obj),
            "state": cwg_common::PENDING_WT_STATE_PRE,
            "ts": now,
        }));
        if let Some(obj) = marker.as_object_mut() {
            obj.insert("pending_clean_wt_removals".to_string(), Value::Array(entries));
        }
        Some(true)
    });
}

fn finalize_pending_clean_wt_removal(
    session: &str,
    call_key: &str,
    wt_target: &str,
    out_txt: &str,
    bg_tid: Option<&str>,
    transcript_path: Option<&str>,
) -> bool {
    if session.trim().is_empty() || call_key.trim().is_empty() || wt_target.trim().is_empty() {
        return false;
    }
    with_open_marker_locked(session, |marker| {
        let now = now_sec();
        let wt_absent = !Path::new(wt_target).exists();
        if let Some(tid) = bg_tid {
            let mut promoted = false;
            if let Some(arr) = marker
                .get_mut("pending_clean_wt_removals")
                .and_then(|v| v.as_array_mut())
            {
                for item in arr.iter_mut() {
                    if let Some(obj) = item.as_object_mut() {
                        if obj.get("call_id").and_then(|v| v.as_str()) == Some(call_key)
                            && obj.get("state").and_then(|v| v.as_str())
                                == Some(cwg_common::PENDING_WT_STATE_PRE)
                        {
                            obj.insert(
                                "state".to_string(),
                                Value::String(cwg_common::PENDING_WT_STATE_BG_LAUNCHED.to_string()),
                            );
                            obj.insert("task_id".to_string(), Value::String(tid.to_string()));
                            obj.insert("ts".to_string(), json!(now));
                            promoted = true;
                        }
                    }
                }
            }
            if wt_absent {
                if let Some(reconciled) = cwg_common::reconcile_clean_worktree_removals_with_ctx(
                    marker,
                    now,
                    None,
                    transcript_path,
                ) {
                    *marker = reconciled;
                    return Some(true);
                }
            }
            return promoted.then_some(wt_absent);
        }

        // Synchronous `worktree-guard remove` completed: verify its CLI JSON proof (`clean_worktree: true` + `head == wt_head`) before promoting `"pre"` -> `"confirmed"`, otherwise drop the `"pre"` entry immediately.
        let mut confirmed_here = false;
        let mut removed_pre = false;
        if let Some(arr) = marker
            .get_mut("pending_clean_wt_removals")
            .and_then(|v| v.as_array_mut())
        {
            let mut idx_match = None;
            for (idx, item) in arr.iter().enumerate() {
                if item.get("call_id").and_then(|v| v.as_str()) == Some(call_key)
                    && item.get("state").and_then(|v| v.as_str())
                        == Some(cwg_common::PENDING_WT_STATE_PRE)
                {
                    idx_match = Some(idx);
                    break;
                }
            }
            if let Some(idx) = idx_match {
                let exp_head = arr[idx]
                    .get("wt_head")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if wt_absent
                    && cwg_common::cli_output_proves_clean_wt_removal(out_txt, wt_target, &exp_head)
                {
                    if let Some(obj) = arr[idx].as_object_mut() {
                        obj.insert(
                            "state".to_string(),
                            Value::String(cwg_common::PENDING_WT_STATE_CONFIRMED.to_string()),
                        );
                        obj.insert("ts".to_string(), json!(now));
                        confirmed_here = true;
                    }
                } else {
                    arr.remove(idx);
                    removed_pre = true;
                    if arr.is_empty() {
                        if let Some(obj) = marker.as_object_mut() {
                            obj.remove("pending_clean_wt_removals");
                        }
                    }
                }
            }
        }
        if wt_absent {
            if let Some(reconciled) = cwg_common::reconcile_clean_worktree_removals_with_ctx(
                marker,
                now,
                None,
                transcript_path,
            ) {
                *marker = reconciled;
                return Some(true);
            }
        }
        if confirmed_here {
            // INVARIANT: Keep `"confirmed"` persisted even if a parallel sibling `PostToolUse` has not yet run so the sibling's `PostToolUse` reconciles both together.
            return Some(true);
        }
        removed_pre.then_some(false)
    })
}

pub fn evaluate_post_tool_use(payload: &Value) -> i32 {
    // INVARIANT: PostToolUse marking is strictly fail-open so a state-persistence error never blocks editing or shell work.
    if let Err(err) = record_post_tool_use(payload) {
        rio::log_hook_event(
            "hook-errors",
            "post_tool_persist_failed",
            json!({ "error": err }),
        );
    }
    rio::emit_json(&json!({}));
    0
}

pub fn run_cli(args: &[String]) -> i32 {
    let event = rio::parse_event_arg(args, "");
    let payload = match rio::read_hook_stdin() {
        Ok(val) => val,
        Err(err) => {
            rio::log_hook_event(
                "hook-errors",
                "stdin_error",
                json!({
                    "hook": "cwg_mark",
                    "event": event,
                    "error": err,
                }),
            );
            rio::emit_default_for_event(&event);
            return 0;
        }
    };

    let actual_event = if !event.is_empty() {
        event
    } else {
        payload
            .get("hookEventName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };

    if actual_event == "PreToolUse" {
        evaluate_pre_tool_use(&payload);
    } else if actual_event == "PostToolUse" {
        return evaluate_post_tool_use(&payload);
    } else {
        rio::emit_default_for_event(&actual_event);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_regexes_compile() {
        let _ = cache_path_re();
        let _ = bookkeeping_cmd_re();
        let _ = nav_segment_re();
        let _ = ps_safe_filter_re();
        let _ = read_only_cmd_re();
        let _ = validation_non_runner_re();
        let _ = validation_runner_re();
        let _ = mutating_cmdlet_re();
        let _ = mutating_git_re();
        let _ = mutating_pkg_re();
        let _ = mutating_stack_re();
        let _ = py_mut_clause_head_re();
        let _ = py_flag_x_re();
        let _ = py_flag_w_re();
        let _ = py_short_flag_re();
        let _ = wt_guard_mut_tok_re();
        let _ = wt_mut_tail_re();
        let _ = chip_mut_tok_re();
        let _ = chip_mut_tail_re();
        let _ = install_mut_tok_re();
        let _ = install_diag_tail_re();
        let _ = cs_mut_clause_re();
        let _ = system_or_net_mutating_re();
        let _ = http_cmd_re();
        let _ = http_method_flag_re();
        let _ = http_mutating_other_re();
        let _ = inline_py_search_re();
        let _ = inline_py_c_re();
        let _ = inline_py_write_re();
        let _ = ps_quoted_re();
        let _ = output_flag_re();
        let _ = file_redirect_scan_re();
        let _ = null_redirect_target_re();
        let _ = pre_flag_re();
        let _ = ps_safe_bare_re();
        let _ = ps_var_ref_re();
        let _ = ps_sq_full_re();
        let _ = ps_dq_full_re();
        let _ = ps_assign_re();
        let _ = ps_join_path_re();
        let _ = ps_redirect_inner_re();
        let _ = amp_digit_re();
        let _ = win_drive_prefix_re();
        let _ = out_null_re();
        let _ = extended_gate_validation_re();
        let _ = extended_pkg_script_re();
        let _ = double_dash_sep_re();
        let _ = nav_target_re();
        let _ = if_present_flag_re();
    }

    #[test]
    fn test_classify_shell_command_matrix() {
        let py_abs = r"C:\Users\in\AppData\Local\Programs\Python\Python312\python.exe";
        let py_x86 = r"C:\Program Files (x86)\Python312\python.exe";
        let rg_abs = r"C:\tools\ripgrep-15.1.0-x86_64-pc-windows-msvc\ripgrep-15.1.0-x86_64-pc-windows-msvc\rg.exe";

        let cmd_rg = format!("$null | & '{}' -n extract_review_decision plugin", rg_abs);
        let cmd_unittest = format!(
            "Set-Location 'C:\\repo'; $null | & '{}' -X utf8 -m unittest discover -s tests -q",
            py_abs
        );
        let cmd_pytest = format!(r#"$null | & "{}" -X utf8 -m pytest -q"#, py_x86);
        let cmd_diag = format!(
            "$null | & '{}' -X utf8 'C:\\Users\\in\\repo\\install.py' --diagnose --pretty",
            py_abs
        );
        let cmd_codex_lane = format!(
            "$null | & '{}' -X utf8 'C:\\Users\\in\\.gemini\\config\\plugins\\gemini-carbon-stack\\hooks\\codex_lane.py' review --closure",
            py_abs
        );
        let cmd_install_force = format!("$null | & '{}' -X utf8 'C:\\repo\\install.py' --force", py_abs);
        let cmd_install_fake = format!("& '{}' 'C:\\repo\\install.py' --diagnose-fake", py_abs);
        let cmd_wt_rm = format!("& '{}' 'C:\\repo\\worktree_guard.py' remove C:\\wt", py_abs);
        let cmd_chip_merge = format!("& '{}' 'C:\\repo\\chip_handoff.py' --merge chip-1", py_abs);
        let cmd_py_write = format!(r#"& '{}' -X utf8 -c "open('x','w').write('1')""#, py_abs);

        let cases = [
            ("Get-ChildItem | Select-Object -First 5", "READ_ONLY"),
            ("cd tests; git status --short", "READ_ONLY"),
            ("git status --short", "READ_ONLY"),
            ("git diff --stat", "READ_ONLY"),
            ("git log -n 5 --oneline", "READ_ONLY"),
            (cmd_rg.as_str(), "READ_ONLY"),
            ("tokenade map", "READ_ONLY"),
            ("tokenade skeleton app.py", "READ_ONLY"),
            (r#""C:\tools\tokenade.exe" wrap --shell powershell 'git status --short'"#, "READ_ONLY"),
            (r#"Write-Output "python install.py --force""#, "READ_ONLY"),
            (cmd_unittest.as_str(), "VALIDATION"),
            (cmd_pytest.as_str(), "VALIDATION"),
            (cmd_diag.as_str(), "VALIDATION"),
            (r#""C:\tools\tokenade.exe" wrap --shell powershell 'python -X utf8 -m unittest discover -s tests -v'"#, "VALIDATION"),
            ("npm test", "VALIDATION"),
            ("cargo test", "VALIDATION"),
            ("cargo check", "VALIDATION"),
            ("cargo clippy", "VALIDATION"),
            ("npx tsc --noEmit", "VALIDATION"),
            (r"& 'C:\repo\.venv\Scripts\ruff.exe' check src", "VALIDATION"),
            (r#"python -X utf8 continuity.py handoff --cwd ".""#, "BOOKKEEPING"),
            ("python -X utf8 swarm_cache.py prepare", "BOOKKEEPING"),
            ("python -X utf8 swarm_ctl.py status", "BOOKKEEPING"),
            ("python -X utf8 gate_inbox.py list", "BOOKKEEPING"),
            (cmd_codex_lane.as_str(), "BOOKKEEPING"),
            (r#"git commit -m "feat: x""#, "MUTATING"),
            ("git push origin main", "MUTATING"),
            ("npm install", "MUTATING"),
            ("Get-Content a.txt > b.txt", "MUTATING"),
            ("Get-Content a.py | Out-File b.txt", "MUTATING"),
            ("Get-Content a.py | Set-Content b.py", "MUTATING"),
            ("git diff --output=out.diff", "MUTATING"),
            ("tokenade wrap 'Remove-Item C:\\outside.txt -Force'; git status", "MUTATING"),
            (cmd_install_force.as_str(), "MUTATING"),
            (cmd_install_fake.as_str(), "MUTATING"),
            (cmd_wt_rm.as_str(), "MUTATING"),
            (cmd_chip_merge.as_str(), "MUTATING"),
            (cmd_py_write.as_str(), "MUTATING"),
            (r#"python -X utf8 -c "print(42)""#, "UNCERTAIN"),
            ("Get-Content $(Get-Date)", "UNCERTAIN"),
            ("echo pytest", "UNCERTAIN"),
            ("rg --pre x.bat foo", "UNCERTAIN"),
            ("pytest.bat -q", "UNCERTAIN"),
            ("pytest -q | Select-Object -First 5", "UNCERTAIN"),
            ("git status || pytest -q", "UNCERTAIN"),
            (r"& 'C:\tmp\evil_python.exe' -m unittest", "UNCERTAIN"),
            ("python -x -u -x -u -x -u -m unittest", "UNCERTAIN"),
            (
                r"$null | C:\Users\in\.gemini\config\plugins\chat-bus\bin\chat-bus.exe wait --chat a508fe71-2b38-458a-b726-7529ddc212ac",
                "BOOKKEEPING",
            ),
            (
                r#"C:\Python312\python.exe -X utf8 "C:\Users\in\.gemini\config\plugins\chat-bus\tools\chat_bus_cli.py" reply --from-chat a508 --message-id msg-1 --message ok"#,
                "BOOKKEEPING",
            ),
            (
                r"$null | C:\Users\in\.gemini\config\plugins\gemini-carbon-stack\bin\carbon-stack.exe continuity handoff --session s1 --goal g",
                "BOOKKEEPING",
            ),
            (
                r#"$null | & "C:\Users\in\.gemini\config\plugins\gemini-carbon-stack\bin\carbon-stack.exe" codex-lane review --cwd "C:\Users\in\.gemini" --session "s1" --summary "fix A; fix B | verify C & D""#,
                "BOOKKEEPING",
            ),
            (
                r#"C:\Users\in\.gemini\config\plugins\gemini-carbon-stack\bin\carbon-stack.exe codex-lane review --summary "ok"; rm -rf ."#,
                "MUTATING",
            ),
            (
                r#"C:\Users\in\.gemini\config\plugins\gemini-carbon-stack\bin\carbon-stack.exe codex-lane review --summary "$(echo hi)""#,
                "UNCERTAIN",
            ),
            (
                r#"C:\Users\in\.gemini\config\plugins\gemini-carbon-stack\bin\carbon-stack.exe codex-lane review --summary "$(rm -rf .)""#,
                "MUTATING",
            ),
            (
                r"C:\Users\in\.gemini\config\plugins\gemini-carbon-stack\bin\carbon-stack.exe code-search foo",
                "READ_ONLY",
            ),
            (
                "cargo +stable-x86_64-pc-windows-gnu test --offline",
                "VALIDATION",
            ),
            (
                "$null | node scripts/ci/test-backend-jest-modes.js",
                "VALIDATION",
            ),
            (
                r"& 'C:/Users/in/AppData/Roaming/npm/node_modules/@tokenade/cli/node_modules/@tokenade/cli-win32-x64/tokenade.exe' wrap --shell powershell '$null | node scripts/ci/test-backend-jest-modes.js'",
                "VALIDATION",
            ),
            ("$null | node scripts/ux/validate-system.js", "UNCERTAIN"),
            ("$null | npm run ux:validate", "UNCERTAIN"),
            ("pnpm run schema:verify", "UNCERTAIN"),
            ("npm run test --if-present", "UNCERTAIN"),
            ("npm run validate --if-present", "UNCERTAIN"),
            (r#"$env:NPM_CONFIG_IF_PRESENT="true"; npm run test"#, "UNCERTAIN"),
            (
                "$null | node scripts/ux/validate-system.js ; $null | node scripts/ci/test-mr-routing.js",
                "UNCERTAIN",
            ),
            (
                r"& 'C:/Users/in/AppData/Roaming/npm/node_modules/@tokenade/cli/node_modules/@tokenade/cli-win32-x64/tokenade.exe' wrap --shell powershell '$null | node scripts/ux/validate-system.js ; $null | node scripts/ci/test-mr-routing.js'",
                "UNCERTAIN",
            ),
            ("node --test backend/src/foo.mjs", "VALIDATION"),
            (
                r#"$env:NODE_PATH="C:\repo\node_modules"; $null | node --test landing-legacy/explore.test.js landing-legacy/pricing.test.js"#,
                "VALIDATION",
            ),
            ("$null | npm run ux:check", "VALIDATION"),
            ("pnpm run a11y:check", "VALIDATION"),
            ("yarn test:unit", "VALIDATION"),
            (
                r"$null | C:/Python312/python.exe C:/Users/in/.gemini/config/mcp-launchers/mcp_env_exec.py --semgrep-scan --pro-intrafile --config code --quiet src/app.js",
                "VALIDATION",
            ),
            ("semgrep scan --autofix src/app.js", "UNCERTAIN"),
            (r#"$env:PATH="C:\fake"; cargo test"#, "UNCERTAIN"),
            (r#"$env:CARBON_STACK_HOME="C:\fake"; cargo test"#, "UNCERTAIN"),
            ("npm test; $env:CI='1'", "UNCERTAIN"),
            ("node --check backend/src/index.js", "VALIDATION"),
            ("node backend/src/maxClient.spec.mjs", "VALIDATION"),
            ("node --test-reporter=spec app.js", "UNCERTAIN"),
            ("node -e 'process.exit(0)' test-foo.js", "UNCERTAIN"),
            ("node scripts/migrate.js", "UNCERTAIN"),
            (
                "$null | npm.cmd test -w backend -- --runInBand; $null | git status --short",
                "UNCERTAIN",
            ),
            (
                r#"npm --prefix "C:\wt\verify-2458dd8bf" test -w license-admin"#,
                "VALIDATION",
            ),
            (
                r#"npm --prefix "C:\wt\verify-2458dd8bf" run build -w license-admin"#,
                "VALIDATION",
            ),
            (
                r#"npm.cmd --prefix="C:\wt\verify-2458dd8bf" -w license-admin run typecheck"#,
                "VALIDATION",
            ),
            ("npm -s -w license-admin test", "VALIDATION"),
            ("npm --workspace=license-admin run lint", "VALIDATION"),
            (r#"pnpm --dir "C:\wt\app" test"#, "VALIDATION"),
            ("pnpm -C apps/web run build", "VALIDATION"),
            ("pnpm.cmd --filter @app/web test", "UNCERTAIN"),
            ("pnpm -F @app/web typecheck", "UNCERTAIN"),
            (r#"yarn --cwd "C:\wt\app" test"#, "VALIDATION"),
            ("yarn --cwd=apps/web workspace @app/web run build", "VALIDATION"),
            ("yarn workspace @app/web test", "VALIDATION"),
            (r#"bun --cwd "C:\wt\app" test"#, "VALIDATION"),
            (r#"bun.exe --cwd "C:\wt\app" run typecheck"#, "VALIDATION"),
            ("bun.exe --filter web run typecheck", "UNCERTAIN"),
            ("bun --filter web typecheck", "UNCERTAIN"),
            ("npm --prefix ./apps/web run build --if-pre", "UNCERTAIN"),
            ("npm run build --if-p", "UNCERTAIN"),
            ("npm test --ignore-scr", "UNCERTAIN"),
            ("npm test --userconfig evil.npmrc", "UNCERTAIN"),
            ("npm test -w", "UNCERTAIN"),
            ("npm test -w -- --runInBand", "UNCERTAIN"),
            ("npm test src/foo.test.ts", "VALIDATION"),
            (r#"npm --prefix "C:\wt\app" test --ignore-scripts"#, "UNCERTAIN"),
            ("npm --ignore-scripts test", "UNCERTAIN"),
            ("npm run build --ignore-scripts", "UNCERTAIN"),
            ("pnpm --dir apps/web --ignore-scripts test", "UNCERTAIN"),
            (r#"npm --prefix "C:\wt\app" test --if-present"#, "UNCERTAIN"),
            (r#"npm --prefix "C:\wt\app" test --dry-run"#, "UNCERTAIN"),
            (r#"npm --prefix "C:\wt\app" test -- --listTests"#, "UNCERTAIN"),
            (r#"npm --prefix "C:\wt\app" test -v"#, "UNCERTAIN"),
            (r#"npm --prefix "C:\wt\app" run deploy"#, "UNCERTAIN"),
            (r#"npm --prefix "" test"#, "UNCERTAIN"),
            ("npm --prefix -w test", "UNCERTAIN"),
            ("npm --prefix= test", "UNCERTAIN"),
            ("npm --prefi apps/web test", "UNCERTAIN"),
            ("npm --userconfig evil.npmrc test", "UNCERTAIN"),
            ("npm --workspaces test", "UNCERTAIN"),
            ("npm -- test", "UNCERTAIN"),
            ("npm run --prefix test", "UNCERTAIN"),
            ("npm test-foo", "UNCERTAIN"),
            ("pnpm -r test", "UNCERTAIN"),
            ("pnpm -f apps/web test", "UNCERTAIN"),
            ("pnpm -c apps/web test", "UNCERTAIN"),
            ("yarn workspace -v test", "UNCERTAIN"),
            ("bun --cwd apps/web test-extra", "UNCERTAIN"),
            (
                "$null | npx --workspace backend jest src/__tests__/foo.test.ts --runInBand",
                "VALIDATION",
            ),
            ("npx -w backend vitest run", "VALIDATION"),
            ("npx --workspace=backend tsc --noEmit", "VALIDATION"),
            (r#"npx --no-install --workspace "@scope/backend" eslint src/"#, "VALIDATION"),
            ("npx --workspace backend -- playwright test", "VALIDATION"),
            ("npx.cmd --no jest", "VALIDATION"),
            ("npx --workspaces jest", "UNCERTAIN"),
            ("npx -p fake-jest jest", "UNCERTAIN"),
            (r#"npx --workspace backend -c "echo ok" jest"#, "UNCERTAIN"),
            ("npx --workspace backend --if-present jest", "UNCERTAIN"),
            ("npx --workspace backend jest --listTests", "UNCERTAIN"),
            ("npx --workspace \u{201C}backend\u{201D} jest \u{201C}--listTests\u{201D}", "UNCERTAIN"),
            ("npx --workspace backend jest \u{2018}--listTests\u{2019}", "UNCERTAIN"),
            ("npx --workspace backend tsc \u{2014}build \u{2014}dry", "UNCERTAIN"),
            ("$env:F='--listTests'; npx --workspace backend jest $env:F", "UNCERTAIN"),
            (r#"$env:F='--listTests'; npx --workspace backend jest "$env:F""#, "UNCERTAIN"),
            // anom-641ce6cf: standalone npm/pnpm/yarn/bun exec (and bunx) validation runners
            (
                "npm --workspace backend exec -- jest src/__tests__/bitrixUserSync.test.ts src/__tests__/agentAssignmentService.test.ts",
                "VALIDATION",
            ),
            (
                "npm --workspace backend exec --no-install -- jest src/__tests__/install.test.ts --runInBand",
                "VALIDATION",
            ),
            (
                "npm exec -w backend --no -- vitest run src/foo.test.ts",
                "VALIDATION",
            ),
            (
                r#"npm.cmd -w backend exec -- tsc --noEmit"#,
                "VALIDATION",
            ),
            ("npm --workspace=backend exec -- eslint src/", "VALIDATION"),
            ("npm -w backend exec -- playwright test e2e/a.spec.ts", "VALIDATION"),
            ("npm --workspace backend exec jest src/a.test.ts", "VALIDATION"),
            ("npm --workspace backend exec jest -- --runInBand", "VALIDATION"),
            ("pnpm --dir backend exec jest --runInBand", "VALIDATION"),
            ("pnpm -C backend exec -- vitest run", "VALIDATION"),
            ("yarn workspace backend exec jest --runInBand", "VALIDATION"),
            ("yarn --cwd backend exec -- eslint src/", "VALIDATION"),
            ("bun --cwd backend x jest --runInBand", "VALIDATION"),
            ("bunx vitest run", "VALIDATION"),
            ("bunx -- jest --runInBand", "VALIDATION"),
            // R1 #1 & #2: reject --prefix on npm exec without single workspace selector (does not switch child CWD) and reject multiple workspace/prefix selectors across all positions
            (
                r#"npm.cmd --prefix "C:\wt\app" exec -- tsc --noEmit"#,
                "UNCERTAIN",
            ),
            ("npm --prefix backend exec -- tsc --noEmit", "UNCERTAIN"),
            ("npm --prefix=backend exec -- tsc --noEmit", "UNCERTAIN"),
            ("npm exec --prefix backend -- jest", "UNCERTAIN"),
            ("npm exec jest --prefix backend", "UNCERTAIN"),
            // anom-96b610fc: npm --prefix <worktree> exec with single -w/--workspace switches child CWD to <worktree>/<ws>
            (
                r#"npm --prefix C:\Users\in\Desktop\Projects\wa-tg-tun-new\codex-worktrees\daily-gitlab-497 exec --workspace=backend -- jest --runInBand src/__tests__/scheduledMessageService.test.ts"#,
                "VALIDATION",
            ),
            (
                r#"npm.cmd --prefix "C:\wt\app" exec --workspace=backend -- jest --runInBand src/__tests__/a.test.ts src/__tests__/b.test.ts"#,
                "VALIDATION",
            ),
            (
                r#"npm --prefix "C:\wt\app" -w backend exec -- vitest run"#,
                "VALIDATION",
            ),
            (
                r#"npm --prefix="C:\wt\app" exec -w backend --no-install -- eslint src/"#,
                "VALIDATION",
            ),
            (
                r#"npm --prefix "C:\wt\app" exec jest -w backend"#,
                "VALIDATION",
            ),
            (
                r#"npm --prefix "C:\wt\app" exec -- jest --workspace=backend"#,
                "UNCERTAIN",
            ),
            (
                r#"npm --prefix "C:\wt\a" --prefix "C:\wt\b" -w backend exec -- jest"#,
                "UNCERTAIN",
            ),
            (
                r#"npm --prefix "C:\wt\a" -w backend exec --workspace=frontend -- jest"#,
                "UNCERTAIN",
            ),
            (
                r#"npm --prefix "C:\wt\app" exec --workspace=backend -- jest --listTests"#,
                "UNCERTAIN",
            ),
            (
                r#"npm --prefix "C:\wt\app" exec --workspace=backend -- jest -o"#,
                "MUTATING",
            ),
            (
                r#"npm --prefix "C:\wt\a" --prefix "C:\wt\b" test -w backend"#,
                "UNCERTAIN",
            ),
            ("npm -w backend exec --workspace frontend -- jest", "UNCERTAIN"),
            ("npm -w backend -w frontend exec -- jest", "UNCERTAIN"),
            ("npm -w backend exec jest --workspace frontend", "UNCERTAIN"),
            ("npm -w backend test -w frontend", "UNCERTAIN"),
            ("npx -w backend --workspace frontend jest", "UNCERTAIN"),
            // Negative / fail-closed cases for pkg-mgr exec
            ("npm --workspace backend exec -- jest --listTests", "UNCERTAIN"),
            ("npm --workspace backend exec -- jest -o", "MUTATING"),
            ("npm --workspace backend exec -- jest -v", "UNCERTAIN"),
            ("npm --workspace backend exec -- jest --passWithNoTests", "UNCERTAIN"),
            ("npm --workspace backend exec -- vitest list", "UNCERTAIN"),
            ("npm --workspace backend exec -- tsc -b -dry", "UNCERTAIN"),
            ("npm --workspace backend exec -- playwright test --list", "UNCERTAIN"),
            ("npm --workspace backend exec -- node -e 'process.exit(0)'", "UNCERTAIN"),
            ("npm --workspace backend exec --", "UNCERTAIN"),
            (r#"npm --workspace backend exec -c "echo ok" -- jest"#, "UNCERTAIN"),
            ("npm --workspace backend exec -p fake-jest -- jest", "UNCERTAIN"),
            ("npm --workspace backend exec --yes -- jest", "UNCERTAIN"),
            ("npm --workspace backend exec jest --ignore-scripts", "UNCERTAIN"),
            ("npm --workspace backend exec jest --if-pre", "UNCERTAIN"),
            ("npm --workspaces exec -- jest", "UNCERTAIN"),
            ("pnpm --filter backend exec jest", "UNCERTAIN"),
            ("pnpm exec --shell-mode jest", "UNCERTAIN"),
            ("yarn workspace backend exec jest -o", "MUTATING"),
            ("bun --cwd backend x vitest list", "UNCERTAIN"),
            (
                "npm --workspace backend exec --no-install -- jest $(npm install evil)",
                "MUTATING",
            ),
            (
                "npm --workspace backend exec --no-install -- jest (npm install evil)",
                "MUTATING",
            ),
            ("pytest -k 'price $100'", "VALIDATION"),
            ("npx --workspace backend jest '--listTests'", "UNCERTAIN"),
            ("npx --workspace backend jest --listTests=true", "UNCERTAIN"),
            ("npx --workspace backend jest --showConfig", "UNCERTAIN"),
            ("npx --workspace backend jest -v", "UNCERTAIN"),
            ("npx --workspace backend jest@29.7.0 -v", "UNCERTAIN"),
            (r#"npx --workspace backend "jest" -v"#, "UNCERTAIN"),
            ("npx --workspace backend jest@29.7.0 src/__tests__/foo.test.ts", "UNCERTAIN"),
            ("npx -- --workspace backend jest", "UNCERTAIN"),
            ("npm test -v", "UNCERTAIN"),
            ("node --test -v", "UNCERTAIN"),
            ("node --check -v", "UNCERTAIN"),
            ("npx --workspace backend jest --passWithNoTests", "UNCERTAIN"),
            ("npm test -w backend -- --listTests", "UNCERTAIN"),
            ("npx --workspace backend vitest list", "UNCERTAIN"),
            ("npx --workspace backend playwright test --list", "UNCERTAIN"),
            ("npx --workspace backend tsc --showConfig", "UNCERTAIN"),
            ("npx --workspace backend tsc -v", "UNCERTAIN"),
            ("npx --workspace backend tsc --build --dry", "UNCERTAIN"),
            ("npx --workspace backend tsc -b -dry", "UNCERTAIN"),
            ("npx --workspace backend tsc --build --clean", "UNCERTAIN"),
            ("npx --workspace backend tsc --noCheck", "UNCERTAIN"),
            ("npx --workspace backend tsc -noCheck", "UNCERTAIN"),
            ("npx --workspace backend tsc --build", "VALIDATION"),
            ("npm run typecheck -w backend -- --build --dry", "UNCERTAIN"),
            ("npx --workspace backend jest --onlyChanged", "UNCERTAIN"),
            ("npx --workspace backend jest -o", "MUTATING"),
            ("npx --workspace backend eslint --env-info", "UNCERTAIN"),
            ("go test -c ./...", "UNCERTAIN"),
            ("go test -n ./...", "UNCERTAIN"),
            ("ruff check --exit-zero src", "UNCERTAIN"),
            ("cargo test --no-run", "UNCERTAIN"),
            ("cargo test -- --list", "UNCERTAIN"),
            ("pytest --collect-only", "UNCERTAIN"),
            ("pytest --co", "UNCERTAIN"),
            ("go test -list .", "UNCERTAIN"),
            ("dotnet test -t", "UNCERTAIN"),
            ("npx --workspace backend jest -t \"specific case\" --runInBand", "VALIDATION"),
            ("pytest -v tests/test_ok.py", "VALIDATION"),
            ("go test -v ./...", "VALIDATION"),
            ("carbon-stack install --dry-run", "VALIDATION"),
            ("npx -w -c jest", "UNCERTAIN"),
            (r#"npx --workspace backend node -e "process.exit(0)""#, "UNCERTAIN"),
            (
                "$null | npm run typecheck -w backend; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; $null | npx --workspace backend jest src/__tests__/foo.test.ts --runInBand",
                "UNCERTAIN",
            ),
            (
                r"& 'C:\bin\carbon-stack.exe' worktree-guard remove C:\wt",
                "MUTATING",
            ),
            (
                r"C:\bin\carbon-stack.exe chip-handoff close --merge --chip c1",
                "MUTATING",
            ),
        ];

        for (cmd, expected) in cases {
            assert_eq!(classify_shell_command(cmd), expected, "cmd: {}", cmd);
        }

        // INVARIANT: Gate-check classification recognizes additional standalone repo validation scripts without widening strict `classify_shell_command` (used by File Ownership Guard), while still rejecting `--if-present` and `;`-chained runners.
        let gate_check_cases = [
            ("$null | node scripts/ux/validate-system.js", "VALIDATION"),
            (
                r"& 'C:/Users/in/AppData/Roaming/npm/node_modules/@tokenade/cli/node_modules/@tokenade/cli-win32-x64/tokenade.exe' wrap --shell powershell '$null | node scripts/ux/validate-system.js'",
                "VALIDATION",
            ),
            ("$null | node scripts/validate.js", "VALIDATION"),
            ("$null | node scripts/verify.mjs", "VALIDATION"),
            ("node scripts/check.cjs", "VALIDATION"),
            ("node scripts/lint.js", "VALIDATION"),
            ("node scripts/schema-check.cjs", "VALIDATION"),
            ("$null | npm run ux:validate", "UNCERTAIN"),
            ("npm run validate", "UNCERTAIN"),
            ("pnpm run schema:verify", "UNCERTAIN"),
            ("npm run validate --if-present", "UNCERTAIN"),
            ("npm run test --if-present", "UNCERTAIN"),
            ("npm run test '--if-present'", "UNCERTAIN"),
            ("pnpm run check --if-present=true", "UNCERTAIN"),
            (r#"$env:NPM_CONFIG_IF_PRESENT="true"; npm run test"#, "UNCERTAIN"),
            ("node scripts/migrate.js", "UNCERTAIN"),
            (
                "$null | node scripts/ux/validate-system.js ; $null | node scripts/ci/test-mr-routing.js",
                "UNCERTAIN",
            ),
        ];
        for (cmd, expected) in gate_check_cases {
            let core = rio::unwrap_tokenade_command(cmd);
            assert_eq!(
                classify_gate_check_with_val(&core, None).0,
                expected,
                "gate_check cmd: {}",
                cmd
            );
        }

        // INVARIANT: Extended package-manager `validate`/`verify` scripts are credited ONLY when the resolved nearest `package.json` explicitly defines a non-empty script and no workspace/dir/if-present redirection flag is present before `--`.
        let pkg_tmp = std::env::temp_dir().join(format!(
            "cwg-mark-pkg-scripts-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&pkg_tmp);
        let pkg_nested = pkg_tmp.join("src").join("nested");
        let pkg_sub_missing = pkg_tmp.join("sub_missing");
        let pkg_sub_only = pkg_tmp.join("sub_only");
        let pkg_ws_mono = pkg_tmp.join("mono_ws");
        let pkg_ws_quoted = pkg_tmp.join("mono_ws_quoted");
        let pkg_ws_escaped = pkg_tmp.join("mono_ws_escaped");
        let pkg_ws_env = pkg_tmp.join("mono_ws_env");
        let pkg_ws_env_esc = pkg_tmp.join("mono_ws_env_esc");
        let pkg_ignore_scripts = pkg_tmp.join("ignore_scripts_pkg");
        let pkg_nm_barrier = pkg_tmp.join("nm_barrier").join("child");
        fs::create_dir_all(&pkg_nested).unwrap();
        fs::create_dir_all(&pkg_sub_missing).unwrap();
        fs::create_dir_all(&pkg_sub_only).unwrap();
        fs::create_dir_all(pkg_ws_mono.join("packages").join("app")).unwrap();
        fs::create_dir_all(pkg_ws_quoted.join("packages").join("app")).unwrap();
        fs::create_dir_all(pkg_ws_escaped.join("packages").join("app")).unwrap();
        fs::create_dir_all(pkg_ws_env.join("packages").join("app")).unwrap();
        fs::create_dir_all(pkg_ws_env_esc.join("packages").join("app")).unwrap();
        fs::create_dir_all(&pkg_ignore_scripts).unwrap();
        fs::create_dir_all(pkg_tmp.join("nm_barrier").join("node_modules")).unwrap();
        fs::create_dir_all(&pkg_nm_barrier).unwrap();
        fs::write(
            pkg_tmp.join("package.json"),
            r#"{"name":"root","scripts":{"ux:validate":"node scripts/ux/validate-system.js","schema:verify":"node scripts/verify.mjs","validate":"node scripts/validate.js","verify":"node scripts/verify.mjs","empty:validate":"   "}}"#,
        )
        .unwrap();
        fs::write(pkg_tmp.join(".npmrc"), "if-present=true\n").unwrap();
        fs::write(
            pkg_sub_missing.join("package.json"),
            r#"{"name":"sub","scripts":{"test":"node test.js"}}"#,
        )
        .unwrap();
        fs::write(
            pkg_sub_only.join("package.json"),
            r#"{"name":"sub-only","scripts":{"sub:validate":"node sub.js"}}"#,
        )
        .unwrap();
        for (ws_root, npmrc_body) in [
            (&pkg_ws_mono, "workspaces=true\nif-present=true\n"),
            (&pkg_ws_quoted, "\"workspaces\"=true\nif-present=true\n"),
            (&pkg_ws_escaped, "\"\\u0077orkspaces\"=true\nif-present=true\n"),
            (&pkg_ws_env, "${CI_WORKSPACE_OPTION}=true\nif-present=true\n"),
            (&pkg_ws_env_esc, "\"\\u0024{CI_WORKSPACE_OPTION}\"=true\nif-present=true\n"),
            (&pkg_ignore_scripts, "ignore-scripts=true\n"),
        ] {
            fs::write(
                ws_root.join("package.json"),
                r#"{"name":"mono","workspaces":["packages/*"],"scripts":{"validate":"node validate.js"}}"#,
            )
            .unwrap();
            fs::write(ws_root.join(".npmrc"), npmrc_body).unwrap();
            if ws_root.join("packages").join("app").is_dir() {
                fs::write(
                    ws_root.join("packages").join("app").join("package.json"),
                    r#"{"name":"app","scripts":{"test":"node t.js"}}"#,
                )
                .unwrap();
            }
        }
        let root_cwd = pkg_tmp.to_string_lossy().into_owned();
        let nested_cwd = pkg_nested.to_string_lossy().into_owned();
        let sub_cwd = pkg_sub_missing.to_string_lossy().into_owned();
        let mono_cwd = pkg_ws_mono.to_string_lossy().into_owned();
        let mono_quoted_cwd = pkg_ws_quoted.to_string_lossy().into_owned();
        let mono_escaped_cwd = pkg_ws_escaped.to_string_lossy().into_owned();
        let mono_env_cwd = pkg_ws_env.to_string_lossy().into_owned();
        let mono_env_esc_cwd = pkg_ws_env_esc.to_string_lossy().into_owned();
        let ignore_scripts_cwd = pkg_ignore_scripts.to_string_lossy().into_owned();
        let nm_barrier_cwd = pkg_nm_barrier.to_string_lossy().into_owned();
        let pkg_confirmed_cases = [
            ("$null | npm run ux:validate", root_cwd.as_str(), "VALIDATION"),
            ("npm run 'ux:validate' -- --strict -w ignored", root_cwd.as_str(), "VALIDATION"),
            ("pnpm run schema:verify", root_cwd.as_str(), "VALIDATION"),
            ("pnpm schema:verify", root_cwd.as_str(), "VALIDATION"),
            ("yarn ux:validate", root_cwd.as_str(), "VALIDATION"),
            ("bun run verify", root_cwd.as_str(), "VALIDATION"),
            ("$null | npm run ux:validate", nested_cwd.as_str(), "VALIDATION"),
            ("git -C 'sub_missing' status; npm run ux:validate", root_cwd.as_str(), "VALIDATION"),
            ("git -C 'sub_only' status; npm run sub:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("Set-Location 'sub_only'; npm run sub:validate", root_cwd.as_str(), "VALIDATION"),
            ("cd /d sub_only; npm run sub:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("cd C:sub_only; npm run sub:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("cd -Path -Path sub_only; npm run sub:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("Set-Location 'sub_missing'; npm run ux:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate", sub_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate", nm_barrier_cwd.as_str(), "UNCERTAIN"),
            ("npm run validate", mono_cwd.as_str(), "UNCERTAIN"),
            ("npm run validate", mono_quoted_cwd.as_str(), "UNCERTAIN"),
            ("npm run validate", mono_escaped_cwd.as_str(), "UNCERTAIN"),
            ("npm run validate", mono_env_cwd.as_str(), "UNCERTAIN"),
            ("npm run validate", mono_env_esc_cwd.as_str(), "UNCERTAIN"),
            ("npm run validate", ignore_scripts_cwd.as_str(), "UNCERTAIN"),
            ("npm run missing:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run empty:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --if-present", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --ws", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate -ws", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate -w sub_missing", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --workspaces", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --iwr", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate -g", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --prefix sub_missing", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --prefi sub_missing", root_cwd.as_str(), "UNCERTAIN"),
            ("npm run ux:validate --userconfig custom.npmrc", root_cwd.as_str(), "UNCERTAIN"),
            ("pnpm run schema:verify -r", root_cwd.as_str(), "UNCERTAIN"),
            ("pnpm run schema:verify --filter sub", root_cwd.as_str(), "UNCERTAIN"),
            ("yarn run validate --cwd sub_missing", root_cwd.as_str(), "UNCERTAIN"),
            ("Set-Location nonexistent_dir; npm run ux:validate", root_cwd.as_str(), "UNCERTAIN"),
            ("Pop-Location; npm run ux:validate", root_cwd.as_str(), "UNCERTAIN"),
        ];
        for (cmd, cwd_s, expected) in pkg_confirmed_cases {
            let core = rio::unwrap_tokenade_command(cmd);
            assert_eq!(
                classify_gate_check_with_val(&core, Some(cwd_s)).0,
                expected,
                "pkg gate_check cmd: {} (cwd={})",
                cmd,
                cwd_s
            );
        }
        let _ = fs::remove_dir_all(&pkg_tmp);
    }

    #[test]
    fn test_redirections_ephemeral_and_snapshots() {
        let (cleaned, tgts) = extract_ps_redirections("Get-Content a.txt 2>$null > out.txt");
        assert_eq!(cleaned, "Get-Content a.txt");
        assert_eq!(tgts, vec!["out.txt".to_string()]);

        let scratch_file = r"C:\Users\in\.gemini\antigravity\brain\conv-123\scratch\probe.txt";
        assert!(is_ephemeral_only_shell_mutation(
            &format!("Set-Content -Path '{}' -Value 'ok'", scratch_file),
            "",
            &[],
            r"C:\repo",
        ));
        assert!(!is_ephemeral_only_shell_mutation(
            "Set-Content -Path 'src\\app.rs' -Value 'bad'",
            "",
            &[],
            r"C:\repo",
        ));

        let b_snap = json!({
            "in_git": true,
            "root": "c:/repo",
            "head": "abc",
            "unmeasured": false,
            "entries": {
                "c:/repo/a.rs": " M:10:1234567890abcdef1234"
            }
        });
        let a_snap = json!({
            "in_git": true,
            "root": "c:/repo",
            "head": "abc",
            "unmeasured": false,
            "entries": {
                "c:/repo/a.rs": "M :10:1234567890abcdef1234"
            }
        });
        let (chg, unm) = diff_git_snapshots_for_cmd(Some(&b_snap), Some(&a_snap), "");
        assert!(chg.is_empty());
        assert!(!unm);

        // anom-e3ff4588: verified gitdir/link/large git-status entries with identical `xy` + token
        // stay unattributed across snapshots, while bare `dir:`, mutated digest/target/mtime,
        // changed `xy`, `stat_err`, or disappearance (`a_tok == None`) stay fail-closed.
        let b_nonfile = json!({
            "in_git": true,
            "root": "c:/repo",
            "head": "abc",
            "unmeasured": false,
            "entries": {
                "c:/repo/nested-repo": "??:gitdir:0123456789abcdef0123",
                "c:/repo/submod": " M:gitdir:fedcba9876543210fedc",
                "c:/repo/some-link": "??:link:0123456789abcdef:0:1795187872771632600",
                "c:/repo/big.bin": " M:large:41943040:1795187872771632600",
                "c:/repo/bare-dir": "??:dir:1795187872771632600",
                "c:/repo/changed-nested": "??:gitdir:11111111111111111111",
                "c:/repo/retargeted-link": "??:link:aaaaaaaaaaaaaaaa:0:100",
                "c:/repo/staged-large": " M:large:41943040:100",
                "c:/repo/unreadable": "??:stat_err",
                "c:/repo/vanished-nested": "??:gitdir:22222222222222222222"
            }
        });
        let a_nonfile = json!({
            "in_git": true,
            "root": "c:/repo",
            "head": "abc",
            "unmeasured": false,
            "entries": {
                "c:/repo/nested-repo": "??:gitdir:0123456789abcdef0123",
                "c:/repo/submod": " M:gitdir:fedcba9876543210fedc",
                "c:/repo/some-link": "??:link:0123456789abcdef:0:1795187872771632600",
                "c:/repo/big.bin": " M:large:41943040:1795187872771632600",
                "c:/repo/bare-dir": "??:dir:1795187872771632600",
                "c:/repo/changed-nested": "??:gitdir:99999999999999999999",
                "c:/repo/retargeted-link": "??:link:bbbbbbbbbbbbbbbb:0:100",
                "c:/repo/staged-large": "M :large:41943040:100",
                "c:/repo/unreadable": "??:stat_err"
            }
        });
        let (chg_nf, unm_nf) = diff_git_snapshots_for_cmd(Some(&b_nonfile), Some(&a_nonfile), "");
        assert!(!unm_nf);
        assert_eq!(
            chg_nf,
            vec![
                "c:/repo/bare-dir".to_string(),
                "c:/repo/changed-nested".to_string(),
                "c:/repo/retargeted-link".to_string(),
                "c:/repo/staged-large".to_string(),
                "c:/repo/unreadable".to_string(),
                "c:/repo/vanished-nested".to_string(),
            ],
            "identical gitdir/link/large entries must stay unattributed while bare dir, digest/target/xy change, stat_err, and removal stay fail-closed"
        );

        let tmp_bin = std::env::temp_dir().join(format!("cwg-mark-3mb-{}.bin", std::process::id()));
        fs::write(&tmp_bin, vec![0xABu8; 2_600_000]).unwrap();
        let tok_3mb = file_entry_token(&tmp_bin, "??:", None);
        assert!(tok_3mb.starts_with("??:2600000:"), "tok_3mb: {}", tok_3mb);
        assert!(git_entry_unchanged_on_disk(&tmp_bin.to_string_lossy(), &tok_3mb, None));
        let _ = fs::remove_file(&tmp_bin);

        // INVARIANT: `carbon-stack install --dry-run/--diagnose` is VALIDATION while `carbon-stack install` without dry-run/diagnose is MUTATING; contended `persist=false` updates never overwrite `marker_path` and journal out-of-band.
        assert_eq!(
            classify_shell_command("carbon-stack install --dry-run"),
            "VALIDATION"
        );
        assert_eq!(
            classify_shell_command("carbon-stack.exe install --diagnose --pretty"),
            "VALIDATION"
        );
        assert_eq!(
            classify_shell_command("carbon-stack install --force"),
            "MUTATING"
        );

        let _lock = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp_home = std::env::temp_dir().join(format!("cwg-mark-pend-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_home);
        let prev_sh = std::env::var_os("CARBON_STACK_HOME");
        std::env::set_var("CARBON_STACK_HOME", &tmp_home);
        let sess_p = "sess-contended-rust";
        let f_edit = tmp_home.join("mod.rs");
        fs::write(&f_edit, "pub fn a() {}\n").unwrap();
        let f_vec = vec![f_edit.to_string_lossy().into_owned()];
        let tmp_home_str = tmp_home.to_string_lossy().into_owned();
        let (_, _, ok1) = update_candidate_marker_unlocked(
            CandidateMarkerUpdate {
                session: sess_p,
                cwd: &tmp_home_str,
                durable_new_paths: &f_vec,
                changed_lines_delta: 1,
                shell_durable_edit: false,
                unknown_barrier: false,
                cause_label: "edit:mod.rs",
                known_git_root: None,
                opening_head_override: None,
            },
            false,
        );
        assert!(ok1);
        assert!(!cwg_common::marker_path(sess_p).exists());
        assert!(cwg_common::has_pending_marker_deltas(sess_p));
        assert!(cwg_common::pending_marker_mtime_ns(sess_p) > 0);
        let (_, flushed, ok2) = update_candidate_marker_unlocked(
            CandidateMarkerUpdate {
                session: sess_p,
                cwd: &tmp_home_str,
                durable_new_paths: &f_vec,
                changed_lines_delta: 1,
                shell_durable_edit: false,
                unknown_barrier: false,
                cause_label: "edit2:mod.rs",
                known_git_root: None,
                opening_head_override: None,
            },
            true,
        );
        assert!(ok2);
        assert!(cwg_common::marker_path(sess_p).is_file());
        assert!(!cwg_common::has_pending_marker_deltas(sess_p));
        assert!(cwg_common::marker_pending_dir(sess_p).is_dir());
        assert_eq!(cwg_common::pending_marker_mtime_ns(sess_p), 0);
        assert_eq!(flushed.get("edits").and_then(|v| v.as_i64()), Some(2));

        // INVARIANT: Contended journal preserves edit-time SHA-256 (never backdating later version B to earlier edit timestamp) and `ack_pending_marker_deltas` preserves concurrently appended unacknowledged deltas.
        let sess_race = "sess-journal-race";
        let f_race = tmp_home.join("race.rs");
        fs::write(&f_race, "pub fn v1() {}\n").unwrap();
        let f_race_str = f_race.to_string_lossy().into_owned();
        let race_paths = vec![f_race_str.clone()];
        let fp_v1 = cwg_common::content_fingerprint(&race_paths, cwg_common::MAX_FINGERPRINT_FILE_BYTES);
        let id1 = cwg_common::append_pending_marker_delta(cwg_common::PendingMarkerDelta {
            session: sess_race,
            ts: 10.0,
            cwd: &tmp_home_str,
            git_root: "",
            opening_head: Some("h0-deadbeef"),
            durable_new_paths: &race_paths,
            operational_mutation: false,
            changed_lines_delta: 1,
            shell_durable_edit: false,
            unknown_barrier: false,
            cause_label: "edit:v1",
            measured_fp: Some(&fp_v1),
            measured_paths: &race_paths,
        })
        .unwrap();
        fs::write(&f_race, "pub fn v2_after_review() {}\n").unwrap();
        let fp_v2 = cwg_common::content_fingerprint(&race_paths, cwg_common::MAX_FINGERPRINT_FILE_BYTES);
        assert_ne!(fp_v1, fp_v2);
        let id2 = cwg_common::append_pending_marker_delta(cwg_common::PendingMarkerDelta {
            session: sess_race,
            ts: 20.0,
            cwd: &tmp_home_str,
            git_root: "",
            opening_head: None,
            durable_new_paths: &race_paths,
            operational_mutation: false,
            changed_lines_delta: 1,
            shell_durable_edit: false,
            unknown_barrier: false,
            cause_label: "edit:v2",
            measured_fp: Some(&fp_v2),
            measured_paths: &race_paths,
        })
        .unwrap();
        let (folded_opt, cids) = cwg_common::apply_pending_marker_deltas(sess_race, None);
        assert_eq!(cids, vec![id1.clone(), id2.clone()]);
        let folded_m = folded_opt.unwrap();
        assert_eq!(
            folded_m.get("opening_head").and_then(|v| v.as_str()),
            Some("h0-deadbeef")
        );
        let rev_at_15 = json!({"launch_ts": 15.0});
        assert!(!crate::cwg_stop::is_review_fresh(&rev_at_15, &folded_m));
        let rev_at_25 = json!({"launch_ts": 25.0});
        assert!(crate::cwg_stop::is_review_fresh(&rev_at_25, &folded_m));

        let id3_concurrent = cwg_common::append_pending_marker_delta(cwg_common::PendingMarkerDelta {
            session: sess_race,
            ts: 30.0,
            cwd: &tmp_home_str,
            git_root: "",
            opening_head: None,
            durable_new_paths: &race_paths,
            operational_mutation: false,
            changed_lines_delta: 1,
            shell_durable_edit: false,
            unknown_barrier: false,
            cause_label: "edit:v3-concurrent",
            measured_fp: Some(&fp_v2),
            measured_paths: &race_paths,
        })
        .unwrap();
        cwg_common::ack_pending_marker_deltas(sess_race, &cids);
        assert!(cwg_common::has_pending_marker_deltas(sess_race));
        assert!(cwg_common::has_unconsumed_pending_deltas(sess_race, &cids));
        let (folded_after_ack, rem_ids) =
            cwg_common::apply_pending_marker_deltas(sess_race, Some(&folded_m));
        assert_eq!(rem_ids, vec![id3_concurrent]);
        assert_eq!(
            folded_after_ack.unwrap().get("edits").and_then(|v| v.as_i64()),
            Some(3)
        );

        // INVARIANT: More than `MAX_ANON_SNAP_QUEUE` (16) concurrent un-ID'd PreToolUse calls track `in_flight` accurately so the 16th drain never unlinks a shared `snap_file` while the 17th call is still running.
        let sess_burst = "sess-anon-burst-17";
        let shared_snap = tmp_home.join("shared-anon-17.json");
        let cmd_sha = "sha-burst-17";
        let shared_snap_str = shared_snap.to_string_lossy().into_owned();
        for _ in 0..17 {
            push_anon_snapshot(
                sess_burst,
                &shared_snap,
                cmd_sha,
                json!({
                    "ts": crate::win32_sqlite::now_sec(),
                    "snap_file": shared_snap_str,
                }),
            );
        }
        for i in 0..16 {
            let _ = pop_anon_snapshot(sess_burst, &shared_snap, cmd_sha, true);
            assert!(
                shared_snap.is_file(),
                "shared_snap unlinked prematurely after drain #{}",
                i + 1
            );
        }
        let last_pop = pop_anon_snapshot(sess_burst, &shared_snap, cmd_sha, true);
        assert!(last_pop.0.is_none());
        assert!(!shared_snap.exists());

        match prev_sh {
            Some(v) => std::env::set_var("CARBON_STACK_HOME", v),
            None => std::env::remove_var("CARBON_STACK_HOME"),
        }
        let _ = fs::remove_dir_all(&tmp_home);
    }

    #[test]
    fn test_stage2_no_operational_marker_fail_open_and_merge_tree_filter() {
        let _lock = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp_home = std::env::temp_dir().join(format!("cwg-mark-s2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_home);
        fs::create_dir_all(&tmp_home).unwrap();
        let prev_sh = std::env::var_os("CARBON_STACK_HOME");
        std::env::set_var("CARBON_STACK_HOME", &tmp_home);

        let repo = tmp_home.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let run_g = |args: &[&str]| {
            let (rc, out, err) = rio::run_git(&repo_s, args, 10.0);
            assert_eq!(rc, 0, "git {:?} failed: {} {}", args, out, err);
            out
        };
        run_g(&["init"]);
        run_g(&["config", "user.email", "t@example.com"]);
        run_g(&["config", "user.name", "Test"]);
        fs::write(repo.join("base.txt"), "base\n").unwrap();
        run_g(&["add", "-A"]);
        run_g(&["commit", "-m", "base"]);
        let base_branch = run_g(&["rev-parse", "--abbrev-ref", "HEAD"]).trim().to_string();

        run_g(&["checkout", "-b", "partner"]);
        fs::write(repo.join("partner_a.txt"), "upstream a\n").unwrap();
        fs::write(repo.join("partner_b.txt"), "upstream b\n").unwrap();
        run_g(&["add", "-A"]);
        run_g(&["commit", "-m", "partner changes"]);

        run_g(&["checkout", &base_branch]);
        fs::write(repo.join("local.txt"), "local\n").unwrap();
        run_g(&["add", "-A"]);
        run_g(&["commit", "-m", "local branch commit"]);

        let sess = "sess-s2-noop";
        for cmd in [
            "rg --files",
            r#"python -c "print(1)""#,
            "git commit --allow-empty -m noop",
        ] {
            let payload = json!({
                "conversationId": sess,
                "cwd": repo_s,
                "toolCall": { "name": "run_command", "args": { "CommandLine": cmd }, "id": format!("c-{}", cmd.len()) },
                "response": "Exit code: 0\n"
            });
            evaluate_pre_tool_use(&payload);
            assert_eq!(evaluate_post_tool_use(&payload), 0);
        }
        assert!(
            !cwg_common::marker_path(sess).exists(),
            "no-file commands must not create operational marker"
        );

        let before_merge = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&["merge", "--no-edit", "partner"]);
        let after_clean_merge = take_git_snapshot(&repo_s, "", &[], None);
        let (clean_chg, clean_unm) =
            diff_git_snapshots_for_cmd(Some(&before_merge), Some(&after_clean_merge), "git merge partner");
        assert!(!clean_unm);
        assert!(
            clean_chg.is_empty(),
            "clean git merge must not attribute partner files: {:?}",
            clean_chg
        );

        fs::write(repo.join("manual_after_merge.txt"), "edited\n").unwrap();
        let after_edit = take_git_snapshot(&repo_s, "", &[], None);
        let (edit_chg, _) =
            diff_git_snapshots_for_cmd(Some(&before_merge), Some(&after_edit), "git merge partner");
        assert_eq!(edit_chg.len(), 1, "manual edit after merge must still be tracked: {:?}", edit_chg);
        assert!(edit_chg[0].ends_with("/manual_after_merge.txt"));

        match prev_sh {
            Some(v) => std::env::set_var("CARBON_STACK_HOME", v),
            None => std::env::remove_var("CARBON_STACK_HOME"),
        }
        let _ = fs::remove_dir_all(&tmp_home);
    }

    #[test]
    fn test_anom_bb48796c_clean_upstream_ff_with_sibling_commands_and_preexisting_untracked() {
        let _lock = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("carbon-cwg-ff-anom-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let bare = root.join("origin.git");
        let repo = root.join("repo");
        let upstream = root.join("upstream");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let run_g = |dir: &Path, args: &[&str]| -> String {
            let (rc, out, err) = rio::run_git(&dir.to_string_lossy(), args, 5.0);
            assert_eq!(rc, 0, "git {:?} in {:?} failed: {} {}", args, dir, out, err);
            out
        };
        run_g(&bare, &["init", "--bare"]);
        run_g(&repo, &["init"]);
        run_g(&repo, &["config", "user.email", "t@example.com"]);
        run_g(&repo, &["config", "user.name", "Test"]);
        fs::write(repo.join("base.txt"), "base\n").unwrap();
        run_g(&repo, &["add", "-A"]);
        run_g(&repo, &["commit", "-m", "base"]);
        let branch = run_g(&repo, &["rev-parse", "--abbrev-ref", "HEAD"]).trim().to_string();
        run_g(&repo, &["remote", "add", "origin", &bare.to_string_lossy()]);
        run_g(&repo, &["push", "-u", "origin", &branch]);

        // Advance upstream in a separate clone and fetch into repo.
        run_g(&root, &["clone", &bare.to_string_lossy(), &upstream.to_string_lossy()]);
        run_g(&upstream, &["config", "user.email", "u@example.com"]);
        run_g(&upstream, &["config", "user.name", "Upstream"]);
        fs::write(upstream.join("up_a.txt"), "upstream a\n").unwrap();
        fs::write(upstream.join("up_b.txt"), "upstream b\n").unwrap();
        run_g(&upstream, &["add", "-A"]);
        run_g(&upstream, &["commit", "-m", "upstream commits"]);
        run_g(&upstream, &["push", "origin", &branch]);
        run_g(&repo, &["fetch", "--all", "--prune"]);

        // Pre-existing untracked file (mirrors `.mcp.json.tokenade-original` from anom-bb48796c).
        fs::write(repo.join(".mcp.json.tokenade-original"), "{}\n").unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let before_ff = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--ff-only", &format!("origin/{}", branch)]);
        let after_ff = take_git_snapshot(&repo_s, "", &[], None);
        let cmd = format!(
            "git symbolic-ref refs/remotes/origin/HEAD; git merge --ff-only origin/{}; git log --oneline -n 5 HEAD; git status --short; echo done",
            branch
        );
        let (ff_chg, ff_unm) = diff_git_snapshots_for_cmd(Some(&before_ff), Some(&after_ff), &cmd);
        assert!(!ff_unm);
        assert!(
            ff_chg.is_empty(),
            "clean upstream fast-forward must not attribute upstream files: {:?}",
            ff_chg
        );

        // Local working-tree edit alongside the same fast-forward MUST still be detected.
        fs::write(repo.join("local_edit.txt"), "edited\n").unwrap();
        let after_ff_dirty = take_git_snapshot(&repo_s, "", &[], None);
        let (dirty_chg, _) = diff_git_snapshots_for_cmd(Some(&before_ff), Some(&after_ff_dirty), &cmd);
        assert_eq!(dirty_chg.len(), 1, "expected only local_edit.txt, got: {:?}", dirty_chg);
        assert!(dirty_chg[0].ends_with("/local_edit.txt"));
        fs::remove_file(repo.join("local_edit.txt")).unwrap();

        // Negative 1: local-only unpushed fast-forward under a non-git sibling command must NOT be exempted.
        run_g(&repo, &["checkout", "-b", "local-only"]);
        fs::write(repo.join("local_only.txt"), "local\n").unwrap();
        run_g(&repo, &["add", "local_only.txt"]);
        run_g(&repo, &["commit", "-m", "local only"]);
        run_g(&repo, &["checkout", &branch]);
        let before_local_ff = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--ff-only", "local-only"]);
        let after_local_ff = take_git_snapshot(&repo_s, "", &[], None);
        let (local_chg, _) = diff_git_snapshots_for_cmd(
            Some(&before_local_ff),
            Some(&after_local_ff),
            "echo prep; git merge --ff-only local-only",
        );
        assert!(
            local_chg.iter().any(|p| p.ends_with("/local_only.txt")),
            "local unpushed ff must not bypass remote-ref structural check: {:?}",
            local_chg
        );

        // Negative 2: local commit + push puts HEAD in refs/remotes/ but reflog is `commit:`, so it must NOT be exempted.
        let before_cp = take_git_snapshot(&repo_s, "", &[], None);
        fs::write(repo.join("committed_pushed.txt"), "x\n").unwrap();
        run_g(&repo, &["add", "committed_pushed.txt"]);
        run_g(&repo, &["commit", "-m", "local commit"]);
        run_g(&repo, &["push", "origin", &branch]);
        let after_cp = take_git_snapshot(&repo_s, "", &[], None);
        let (cp_chg, _) = diff_git_snapshots_for_cmd(
            Some(&before_cp),
            Some(&after_cp),
            "git add committed_pushed.txt; git commit -m x; git push",
        );
        assert!(
            cp_chg.iter().any(|p| p.ends_with("/committed_pushed.txt")),
            "local commit+push must never look like an upstream fast-forward: {:?}",
            cp_chg
        );

        // Negative 3 (Codex C3 #1): single command creates local commit on topic, pushes origin/topic, checks out main, and fast-forwards to origin/topic -> MUST detect changed file via full reflog delta!
        let before_topic_bypass = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-b", "topic-bypass"]);
        fs::write(repo.join("sneaky_topic.txt"), "bypass\n").unwrap();
        run_g(&repo, &["add", "sneaky_topic.txt"]);
        run_g(&repo, &["commit", "-m", "sneaky local commit"]);
        run_g(&repo, &["push", "origin", "topic-bypass"]);
        run_g(&repo, &["checkout", &branch]);
        run_g(&repo, &["merge", "--ff-only", "origin/topic-bypass"]);
        let after_topic_bypass = take_git_snapshot(&repo_s, "", &[], None);
        let (bypass_chg, _) = diff_git_snapshots_for_cmd(
            Some(&before_topic_bypass),
            Some(&after_topic_bypass),
            "git checkout -b topic-bypass; git commit -m x; git push origin topic-bypass; git checkout main; git merge --ff-only origin/topic-bypass",
        );
        assert!(
            bypass_chg.iter().any(|p| p.ends_with("/sneaky_topic.txt")),
            "topic commit+push+checkout+ff-only in one span must NOT bypass gate: {:?}",
            bypass_chg
        );

        // Positive 2 (Codex C3 #2): clean upstream fast-forward onto an upstream merge commit whose first parent is local HEAD and which resolved a conflict upstream -> MUST NOT attribute upstream resolution to local session!
        run_g(&repo, &["reset", "--hard", &format!("origin/{}", branch)]);
        run_g(&upstream, &["fetch", "origin"]);
        run_g(&upstream, &["reset", "--hard", &format!("origin/{}", branch)]);
        run_g(&upstream, &["checkout", "-b", "side-conflict"]);
        fs::write(upstream.join("base.txt"), "side version\n").unwrap();
        run_g(&upstream, &["commit", "-am", "side conflict"]);
        run_g(&upstream, &["checkout", &branch]);
        fs::write(upstream.join("base.txt"), "main version\n").unwrap();
        run_g(&upstream, &["commit", "-am", "main version"]);
        run_g(&upstream, &["push", "origin", &branch]);
        // Sync local repo to the exact first parent of the upcoming upstream conflict-resolved merge commit.
        run_g(&repo, &["fetch", "origin"]);
        run_g(&repo, &["merge", "--ff-only", &format!("origin/{}", branch)]);
        // Resolve the conflict upstream and push the merge commit (first parent == repo HEAD).
        let (m_rc, _, _) = rio::run_git(&upstream.to_string_lossy(), &["merge", "--no-commit", "side-conflict"], 5.0);
        assert_ne!(m_rc, 0, "expected real conflict in upstream");
        fs::write(upstream.join("base.txt"), "resolved upstream both\n").unwrap();
        run_g(&upstream, &["add", "base.txt"]);
        run_g(&upstream, &["commit", "-m", "upstream resolved merge"]);
        run_g(&upstream, &["push", "origin", &branch]);
        run_g(&repo, &["fetch", "origin"]);
        let before_up_merge_ff = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--ff-only", &format!("origin/{}", branch)]);
        let after_up_merge_ff = take_git_snapshot(&repo_s, "", &[], None);
        let (up_merge_chg, up_merge_unm) = diff_git_snapshots_for_cmd(
            Some(&before_up_merge_ff),
            Some(&after_up_merge_ff),
            &format!("git merge --ff-only origin/{}", branch),
        );
        assert!(!up_merge_unm);
        assert!(
            up_merge_chg.is_empty(),
            "clean upstream ff onto conflict-resolved merge commit must not open local candidate: {:?}",
            up_merge_chg
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_commit_plus_rebase_excludes_upstream_files_and_keeps_local_edits() {
        let root = std::env::temp_dir().join(format!(
            "cwg-mark-rebase-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let repo = root.join("repo");
        fs::create_dir_all(repo.join("backend/migrations")).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        let run_g = |args: &[&str]| {
            let (rc, out, err) = rio::run_git(&repo_s, args, 10.0);
            assert_eq!(rc, 0, "git {:?} failed: {} {}", args, out, err);
        };
        run_g(&["init"]);
        run_g(&["config", "user.email", "t@example.com"]);
        run_g(&["config", "user.name", "Tester"]);
        run_g(&["config", "core.autocrlf", "false"]);
        fs::write(repo.join("app.ts"), "export const v = 1;\n").unwrap();
        run_g(&["add", "."]);
        run_g(&["commit", "-m", "base"]);
        let (_, br_out, _) = rio::run_git(&repo_s, &["branch", "--show-current"], 5.0);
        let main_br = br_out.trim().to_string();

        // Create feature branch with an already-dirty approved file, while upstream adds HIGH-risk migrations/auth files.
        run_g(&["checkout", "-b", "feat"]);
        run_g(&["checkout", &main_br]);
        fs::write(repo.join("backend/migrations/350_up.sql"), "SELECT 1;\n").unwrap();
        fs::write(repo.join("auth.ts"), "export const upAuth = true;\n").unwrap();
        run_g(&["add", "."]);
        run_g(&["commit", "-m", "upstream high-risk"]);
        run_g(&["checkout", "feat"]);
        fs::write(repo.join("app.ts"), "export const v = 2;\n").unwrap();

        // Case 1 (anom-c89e0265): committing already-dirty app.ts + rebasing onto main must NOT attribute upstream migrations/auth.ts.
        let before1 = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&["add", "app.ts"]);
        run_g(&["commit", "-m", "feat change"]);
        run_g(&["rebase", &main_br]);
        let after1 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg1, unm1) = diff_git_snapshots_for_cmd(
            Some(&before1),
            Some(&after1),
            &format!("git add app.ts; git commit -m 'feat change'; git rebase {}", main_br),
        );
        assert!(!unm1);
        assert!(chg1.is_empty(), "clean commit+rebase must not attribute upstream files: {:?}", chg1);

        // Case 2 (security): a new file written + committed + rebased in one shell command MUST still be attributed while upstream files stay excluded.
        run_g(&["checkout", &main_br]);
        fs::write(repo.join("backend/migrations/351_up.sql"), "SELECT 2;\n").unwrap();
        run_g(&["add", "."]);
        run_g(&["commit", "-m", "upstream 351"]);
        run_g(&["checkout", "feat"]);
        let before2 = take_git_snapshot(&repo_s, "", &[], None);
        fs::write(repo.join("secret.ts"), "export const secret = 1;\n").unwrap();
        run_g(&["add", "secret.ts"]);
        run_g(&["commit", "-m", "add secret"]);
        run_g(&["rebase", &main_br]);
        let after2 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg2, unm2) = diff_git_snapshots_for_cmd(
            Some(&before2),
            Some(&after2),
            &format!("echo x > secret.ts; git add secret.ts; git commit -m 'add secret'; git rebase {}", main_br),
        );
        assert!(!unm2);
        assert!(chg2.iter().any(|p| p.ends_with("/secret.ts")), "new local file committed before rebase must be tracked: {:?}", chg2);
        assert!(!chg2.iter().any(|p| p.ends_with("351_up.sql")), "upstream 351_up.sql must stay excluded: {:?}", chg2);

        // Case 3a (security / R1 #3): rebase `-x` reverting an upstream edit to exact pre-rebase `b_head` content MUST still attribute auth.ts even when `diff(b_head, a_head)` omits auth.ts.
        run_g(&["checkout", &main_br]);
        fs::write(repo.join("auth.ts"), "export const upAuth = 'upstream-v2';\n").unwrap();
        fs::write(repo.join("backend/migrations/352_up.sql"), "SELECT 3;\n").unwrap();
        run_g(&["add", "."]);
        run_g(&["commit", "-m", "upstream auth v2 + 352"]);
        run_g(&["checkout", "feat"]);
        let bh3 = rio::git_head_oid(&repo_s);
        let before3 = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&["rebase", "-x", &format!("git checkout {} -- auth.ts && git add auth.ts && git commit --amend --no-edit", bh3), &main_br]);
        let after3 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg3, unm3) = diff_git_snapshots_for_cmd(
            Some(&before3),
            Some(&after3),
            &format!("git rebase -x ... {}", main_br),
        );
        assert!(!unm3);
        assert!(chg3.iter().any(|p| p.ends_with("/auth.ts")), "rebase -x reverting auth.ts back to b_head must still be attributed: {:?}", chg3);

        // Case 3b (R1 #1): two separate shell calls across a rebase conflict pause (call 1 pauses on app.ts conflict; call 2 resolves + continues) MUST exclude unrelated upstream 353_up.sql in BOTH calls while attributing app.ts.
        run_g(&["checkout", &main_br]);
        fs::write(repo.join("app.ts"), "export const v = 99;\n").unwrap();
        fs::write(repo.join("backend/migrations/353_up.sql"), "SELECT 4;\n").unwrap();
        run_g(&["add", "."]);
        run_g(&["commit", "-m", "upstream conflict + 353"]);
        run_g(&["checkout", "feat"]);
        let before4_start = take_git_snapshot(&repo_s, "", &[], None);
        let (rc_rb, _, _) = rio::run_git(&repo_s, &["rebase", &main_br], 10.0);
        assert_ne!(rc_rb, 0, "expected real conflict on app.ts");
        let after4_pause = take_git_snapshot(&repo_s, "", &[], None);
        let (chg4_pause, unm4_pause) = diff_git_snapshots_for_cmd(
            Some(&before4_start),
            Some(&after4_pause),
            &format!("git rebase {}", main_br),
        );
        assert!(!unm4_pause);
        assert!(chg4_pause.iter().any(|p| p.ends_with("/app.ts")), "paused conflict on app.ts must be attributed: {:?}", chg4_pause);
        assert!(!chg4_pause.iter().any(|p| p.ends_with("353_up.sql")), "paused rebase must NOT attribute unrelated upstream 353_up.sql: {:?}", chg4_pause);

        let before4_cont = take_git_snapshot(&repo_s, "", &[], None);
        fs::write(repo.join("app.ts"), "export const v = 100;\n").unwrap();
        run_g(&["add", "app.ts"]);
        let st_cont = std::process::Command::new("git")
            .args(["-C", &repo_s, "rebase", "--continue"])
            .env("GIT_EDITOR", "true")
            .status()
            .unwrap();
        assert!(st_cont.success(), "rebase --continue failed: {:?}", st_cont);
        let after4_cont = take_git_snapshot(&repo_s, "", &[], None);
        let (chg4_cont, unm4_cont) = diff_git_snapshots_for_cmd(
            Some(&before4_cont),
            Some(&after4_cont),
            "resolve; git rebase --continue",
        );
        assert!(!unm4_cont);
        assert!(chg4_cont.iter().any(|p| p.ends_with("/app.ts")), "conflict-resolved app.ts must be attributed on continue: {:?}", chg4_cont);
        assert!(!chg4_cont.iter().any(|p| p.ends_with("353_up.sql")), "unrelated upstream 353_up.sql must stay excluded on continue: {:?}", chg4_cont);

        // Case 3c (R2 #3): fresh branch without local auth.ts edits -> rebase `-x` cleanly picks unrelated commit, amends auth.ts back to exact `b_head` content, and exits 1 before `rebase (finish)` -> MUST still attribute auth.ts even when `diff(b_head, a_head)` omits auth.ts.
        run_g(&["checkout", "-b", "feat-exec-pause", &main_br]);
        fs::write(repo.join("note.txt"), "unrelated local commit\n").unwrap();
        run_g(&["add", "note.txt"]);
        run_g(&["commit", "-m", "add note"]);
        run_g(&["checkout", &main_br]);
        fs::write(repo.join("auth.ts"), "export const upAuth = 'upstream-v3';\n").unwrap();
        run_g(&["add", "auth.ts"]);
        run_g(&["commit", "-m", "upstream auth v3"]);
        run_g(&["checkout", "feat-exec-pause"]);
        let bh5 = rio::git_head_oid(&repo_s);
        let before5 = take_git_snapshot(&repo_s, "", &[], None);
        let (rc_rb5, _, _) = rio::run_git(
            &repo_s,
            &["rebase", "-x", &format!("git checkout {} -- auth.ts && git add auth.ts && git commit --amend --no-edit && exit 1", bh5), &main_br],
            10.0,
        );
        assert_ne!(rc_rb5, 0, "expected rebase -x to pause on exit 1 after amend");
        let ah5 = rio::git_head_oid(&repo_s);
        let (_, st5, _) = rio::run_git(&repo_s, &["status", "--short"], 5.0);
        assert!(st5.trim().is_empty(), "expected clean tree after exec amend + exit 1 (no conflict): {}", st5);
        let (_, diff5, _) = rio::run_git(&repo_s, &["diff", "--name-only", &bh5, &ah5], 5.0);
        assert!(!diff5.lines().any(|l| l.trim() == "auth.ts"), "precondition: diff(bh5, ah5) must omit auth.ts after reverting it to bh5: {}", diff5);
        let after5 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg5, unm5) = diff_git_snapshots_for_cmd(
            Some(&before5),
            Some(&after5),
            &format!("git rebase -x ... {}", main_br),
        );
        assert!(!unm5);
        assert!(chg5.iter().any(|p| p.ends_with("/auth.ts")), "paused rebase -x after amending auth.ts back to b_head must attribute auth.ts: {:?}", chg5);
        run_g(&["rebase", "--abort"]);

        // Case 3d (R3 #1): local commit + conflicting rebase + `rebase --abort` in one span MUST attribute the local commit while excluding upstream files from `onto`.
        run_g(&["checkout", &main_br]);
        fs::write(repo.join("note.txt"), "upstream note conflict\n").unwrap();
        fs::write(repo.join("backend/migrations/354_up.sql"), "SELECT 5;\n").unwrap();
        run_g(&["add", "."]);
        run_g(&["commit", "-m", "upstream note conflict + 354"]);
        run_g(&["checkout", "feat-exec-pause"]);
        let before6 = take_git_snapshot(&repo_s, "", &[], None);
        fs::write(repo.join("local_only.txt"), "local commit before abort\n").unwrap();
        run_g(&["add", "local_only.txt"]);
        run_g(&["commit", "-m", "local before aborted rebase"]);
        let (rc_rb6, _, _) = rio::run_git(&repo_s, &["rebase", &main_br], 10.0);
        assert_ne!(rc_rb6, 0, "expected conflict on note.txt before abort");
        run_g(&["rebase", "--abort"]);
        let after6 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg6, unm6) = diff_git_snapshots_for_cmd(
            Some(&before6),
            Some(&after6),
            &format!("git commit; git rebase {}; git rebase --abort", main_br),
        );
        assert!(!unm6);
        assert!(chg6.iter().any(|p| p.ends_with("/local_only.txt")), "local commit before rebase --abort must stay attributed: {:?}", chg6);
        assert!(!chg6.iter().any(|p| p.ends_with("354_up.sql")), "aborted rebase must NOT attribute upstream 354_up.sql: {:?}", chg6);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_node_absolute_and_dotdir_validation_scripts_and_traversal_reject() {
        let exact_task_1348 = r"node C:\Users\in\.gemini\antigravity\worktrees\wa-tg-tun-new\fix-dialogs-loading\scripts\ci\test-nomad-var-consistency.js";
        assert_eq!(classify_shell_command(exact_task_1348), "VALIDATION");
        assert_eq!(classify_gate_check_with_val(exact_task_1348, None).0, "VALIDATION");
        assert_eq!(
            classify_shell_command(r#"node "C:\Users\O'Connor\.gemini\My Repo\scripts\ci\test-nomad-var-consistency.js""#),
            "VALIDATION"
        );
        assert_eq!(
            classify_shell_command(r"node 'C:\Users\O''Connor\.gemini\My Repo\scripts\ci\nomad.spec.mjs'"),
            "VALIDATION"
        );
        assert_eq!(
            classify_shell_command("node /home/in/.gemini/worktrees/app/scripts/foo_test.cjs"),
            "VALIDATION"
        );
        let abs_validate = r"node C:\Users\in\.gemini\worktrees\app\scripts\ux\validate-system.js";
        assert_eq!(classify_shell_command(abs_validate), "UNCERTAIN");
        assert_eq!(classify_gate_check_with_val(abs_validate, None).0, "VALIDATION");
        assert_eq!(
            classify_gate_check_with_val(r"node 'C:\Users\O''Connor\.gemini\scripts\schema-check.mjs'", None).0,
            "VALIDATION"
        );
        for rejected in [
            r"node ..\outside\test-foo.js",
            r"node C:\Users\in\..\evil\test-foo.js",
            r#"node "C:\Users\in\$env\test-foo.js""#,
            r#"node "C:\Users\in\test-foo.js"#,
            r"node -e 'process.exit(0)' C:\Users\in\.gemini\test-foo.js",
            r"node C:\Users\in\.gemini\scripts\migrate.js",
        ] {
            assert_eq!(classify_shell_command(rejected), "UNCERTAIN", "must reject: {}", rejected);
            assert_eq!(classify_gate_check_with_val(rejected, None).0, "UNCERTAIN", "gate check must reject: {}", rejected);
        }
    }

    #[test]
    fn test_merge_conflict_pause_abort_and_remote_checkout_with_local_edit() {
        let root = std::env::temp_dir().join(format!(
            "cwg-mark-merge-pause-{}-{}",
            std::process::id(),
            (now_sec() * 1000.0) as u64
        ));
        let upstream = root.join("upstream.git");
        let repo = root.join("repo");
        fs::create_dir_all(&upstream).unwrap();
        fs::create_dir_all(&repo).unwrap();
        let run_g = |dir: &Path, args: &[&str]| {
            let (rc, out, err) = rio::run_git(&dir.to_string_lossy(), args, 10.0);
            assert_eq!(rc, 0, "git {:?} failed in {:?}: {} {}", args, dir, out, err);
        };
        run_g(&upstream, &["init", "--bare"]);
        run_g(&repo, &["init", "-b", "wa-tg-tun"]);
        run_g(&repo, &["config", "user.email", "test@example.com"]);
        run_g(&repo, &["config", "user.name", "Test"]);
        run_g(&repo, &["remote", "add", "origin", &upstream.to_string_lossy()]);

        fs::create_dir_all(repo.join(".gitlab/ci")).unwrap();
        fs::create_dir_all(repo.join("mobile-flutter")).unwrap();
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [test]\n").unwrap();
        fs::write(repo.join("legacy_ci.yml"), "old: true\n").unwrap();
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 0;\n").unwrap();
        fs::write(repo.join("mobile-flutter/foo_test.dart"), "void main() {}\n").unwrap();
        run_g(&repo, &["add", "."]);
        run_g(&repo, &["commit", "-m", "base"]);
        run_g(&repo, &["push", "-u", "origin", "wa-tg-tun"]);

        run_g(&repo, &["checkout", "-b", "fix-dialogs"]);
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 1; // local\n").unwrap();
        run_g(&repo, &["add", "mobile-flutter/connection_bloc.dart"]);
        run_g(&repo, &["commit", "-m", "local dart fix"]);

        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [test, deploy]\n").unwrap();
        fs::write(repo.join(".gitlab/ci/new.yml"), "job: {}\n").unwrap();
        fs::remove_file(repo.join("legacy_ci.yml")).unwrap();
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 2; // upstream\n").unwrap();
        run_g(&repo, &["add", "-A"]);
        run_g(&repo, &["commit", "-m", "upstream ci + dart"]);
        run_g(&repo, &["push", "origin", "wa-tg-tun"]);

        let repo_s = repo.to_string_lossy().into_owned();
        // Case 1 (anom-29ca1e77 Step 1227): conflicted `git merge origin/wa-tg-tun` must attribute ONLY the conflicted dart file, NEVER clean auto-merged CI files.
        run_g(&repo, &["checkout", "fix-dialogs"]);
        let b_pause = take_git_snapshot(&repo_s, "", &[], None);
        let (rc_m, _, _) = rio::run_git(&repo_s, &["merge", "origin/wa-tg-tun", "--no-edit"], 10.0);
        assert_ne!(rc_m, 0, "expected merge conflict on connection_bloc.dart");
        let a_pause = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_p, unm_p) = diff_git_snapshots_for_cmd(Some(&b_pause), Some(&a_pause), "git merge origin/wa-tg-tun --no-edit");
        assert!(!unm_p);
        assert!(chg_p.iter().any(|p| p.ends_with("/mobile-flutter/connection_bloc.dart")), "conflicted file must be attributed: {:?}", chg_p);
        assert!(!chg_p.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "clean auto-merged .gitlab-ci.yml must NOT leak: {:?}", chg_p);
        assert!(!chg_p.iter().any(|p| p.ends_with("/.gitlab/ci/new.yml")), "clean auto-merged new.yml must NOT leak: {:?}", chg_p);
        assert!(!chg_p.iter().any(|p| p.ends_with("/legacy_ci.yml")), "clean upstream deletion must NOT leak: {:?}", chg_p);

        // Case 1b (Adversarial): staged edit to auto-merged .gitlab-ci.yml + recreated deleted file + untracked file during conflict pause MUST be attributed.
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [hacked]\n").unwrap();
        run_g(&repo, &["add", ".gitlab-ci.yml"]);
        fs::write(repo.join("legacy_ci.yml"), "recreated\n").unwrap();
        fs::write(repo.join("rogue.yml"), "untracked\n").unwrap();
        let a_sneaky = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_s, unm_s) = diff_git_snapshots_for_cmd(Some(&b_pause), Some(&a_sneaky), "git merge origin/wa-tg-tun");
        assert!(!unm_s);
        assert!(chg_s.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "staged edit to auto-merged .gitlab-ci.yml must be attributed: {:?}", chg_s);
        assert!(chg_s.iter().any(|p| p.ends_with("/legacy_ci.yml")), "recreated deleted file must be attributed: {:?}", chg_s);
        assert!(chg_s.iter().any(|p| p.ends_with("/rogue.yml")), "new untracked file must be attributed: {:?}", chg_s);
        fs::remove_file(repo.join("legacy_ci.yml")).unwrap();
        fs::remove_file(repo.join("rogue.yml")).unwrap();

        // Case 2 (`git merge --abort`): clean abort attributes 0 files; abort + trailing edit attributes edited file.
        let b_abort = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--abort"]);
        let a_abort = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_ab, unm_ab) = diff_git_snapshots_for_cmd(Some(&b_abort), Some(&a_abort), "git merge --abort");
        assert!(!unm_ab);
        assert!(chg_ab.is_empty(), "clean git merge --abort must attribute 0 files: {:?}", chg_ab);

        let (rc_m2, _, _) = rio::run_git(&repo_s, &["merge", "origin/wa-tg-tun", "--no-edit"], 10.0);
        assert_ne!(rc_m2, 0);
        let b_abort2 = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--abort"]);
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [post-abort-edit]\n").unwrap();
        let a_abort2 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_ab2, unm_ab2) = diff_git_snapshots_for_cmd(Some(&b_abort2), Some(&a_abort2), "git merge --abort; edit");
        assert!(!unm_ab2);
        assert!(chg_ab2.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "edit after merge --abort must be attributed: {:?}", chg_ab2);
        run_g(&repo, &["checkout", "--", ".gitlab-ci.yml"]);

        // Case 1c (Adversarial `--no-commit` override): `git checkout HEAD -- .gitlab-ci.yml` and `git rm -f .gitlab/ci/new.yml` during paused merge MUST be attributed.
        run_g(&repo, &["checkout", "-b", "clean-base", "HEAD~1"]);
        let b_nc = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--no-commit", "--no-ff", "origin/wa-tg-tun"]);
        run_g(&repo, &["checkout", "HEAD", "--", ".gitlab-ci.yml"]);
        run_g(&repo, &["rm", "-f", ".gitlab/ci/new.yml"]);
        let a_nc = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_nc, unm_nc) = diff_git_snapshots_for_cmd(Some(&b_nc), Some(&a_nc), "git merge --no-commit --no-ff origin/wa-tg-tun");
        assert!(!unm_nc);
        assert!(chg_nc.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "--ours override on auto-merged .gitlab-ci.yml must be attributed: {:?}", chg_nc);
        assert!(chg_nc.iter().any(|p| p.ends_with("/.gitlab/ci/new.yml")), "git rm of upstream-added file must be attributed: {:?}", chg_nc);
        run_g(&repo, &["merge", "--abort"]);

        // Case 3 (anom-29ca1e77 Step 1324): `git checkout -B <branch> origin/wa-tg-tun; <local edit>` must attribute ONLY the local edit, NEVER upstream diff.
        run_g(&repo, &["checkout", "fix-dialogs"]);
        let b_co = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "in/fix-mobile-dart-format", "origin/wa-tg-tun"]);
        fs::write(repo.join("mobile-flutter/foo_test.dart"), "void main() { /* formatted */ }\n").unwrap();
        let a_co = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_co, unm_co) = diff_git_snapshots_for_cmd(Some(&b_co), Some(&a_co), "git checkout -B in/fix-mobile-dart-format origin/wa-tg-tun; dart format mobile-flutter/foo_test.dart");
        assert!(!unm_co);
        assert_eq!(chg_co.len(), 1, "remote checkout + local edit must attribute ONLY local edit: {:?}", chg_co);
        assert!(chg_co[0].ends_with("/mobile-flutter/foo_test.dart"), "expected foo_test.dart: {:?}", chg_co);

        // Case 3b (Adversarial): checkout + local edit + commit in one span fails closed (reflog has `commit:`).
        run_g(&repo, &["checkout", "--", "mobile-flutter/foo_test.dart"]);
        run_g(&repo, &["checkout", "fix-dialogs"]);
        let b_co_sneak = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "sneaky-branch", "origin/wa-tg-tun"]);
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [sneaky]\n").unwrap();
        run_g(&repo, &["add", ".gitlab-ci.yml"]);
        run_g(&repo, &["commit", "-m", "sneaky commit"]);
        let a_co_sneak = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_co_s, unm_co_s) = diff_git_snapshots_for_cmd(Some(&b_co_sneak), Some(&a_co_sneak), "git checkout -B sneaky-branch origin/wa-tg-tun; edit; git commit");
        assert!(!unm_co_s);
        assert!(chg_co_s.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "checkout + commit in one span must NOT bypass attribution: {:?}", chg_co_s);

        // Case 3c (Adversarial): checkout onto unpushed local branch + edit fails closed (target not in refs/remotes/).
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        let b_loc = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "from-unpushed", "fix-dialogs"]);
        fs::write(repo.join("mobile-flutter/foo_test.dart"), "void main() { /* local */ }\n").unwrap();
        let a_loc = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_loc, unm_loc) = diff_git_snapshots_for_cmd(Some(&b_loc), Some(&a_loc), "git checkout -B from-unpushed fix-dialogs; edit");
        assert!(!unm_loc);
        assert!(chg_loc.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "checkout onto unpushed local branch mixed with non-git edit must fail closed: {:?}", chg_loc);
        run_g(&repo, &["checkout", "--", "mobile-flutter/foo_test.dart"]);

        // Case 4 (R1 #1): `git reset --hard HEAD` during paused merge wiping an uncommitted edit on a current-branch-only file (`config.yml`) MUST be attributed (never mistaken for `git merge --abort`).
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join("config.yml"), "v1\n").unwrap();
        run_g(&repo, &["add", "config.yml"]);
        run_g(&repo, &["commit", "-m", "add config.yml base"]);
        run_g(&repo, &["checkout", "-b", "branch-f1"]);
        fs::write(repo.join("config.yml"), "v2-local-branch\n").unwrap();
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 10;\n").unwrap();
        run_g(&repo, &["add", "."]);
        run_g(&repo, &["commit", "-m", "branch-f1 config + dart"]);
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 20;\n").unwrap();
        run_g(&repo, &["add", "mobile-flutter/connection_bloc.dart"]);
        run_g(&repo, &["commit", "-m", "wa-tg-tun dart conflict only"]);
        run_g(&repo, &["checkout", "branch-f1"]);
        fs::write(repo.join("config.yml"), "v3-uncommitted-dirty\n").unwrap();
        let (rc_f1, _, _) = rio::run_git(&repo_s, &["merge", "wa-tg-tun", "--no-edit"], 10.0);
        assert_ne!(rc_f1, 0, "expected conflict on dart while keeping dirty config.yml");
        let b_rst = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["reset", "--hard", "HEAD"]);
        let a_rst = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_rst, unm_rst) = diff_git_snapshots_for_cmd(Some(&b_rst), Some(&a_rst), "git reset --hard HEAD");
        assert!(!unm_rst);
        assert!(chg_rst.iter().any(|p| p.ends_with("/config.yml")), "git reset --hard HEAD wiping dirty config.yml during merge pause MUST be attributed: {:?}", chg_rst);

        // Case 5 (R1 #2 & #3): file-vs-directory conflict (`config` vs `config/settings.yml` -> `AU config~HEAD`) + clean symlink typechange (`T  linktarget.txt`).
        run_g(&repo, &["config", "core.symlinks", "false"]);
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join("linktarget.txt"), "regular-file\n").unwrap();
        run_g(&repo, &["add", "linktarget.txt"]);
        run_g(&repo, &["commit", "-m", "add linktarget base"]);
        run_g(&repo, &["checkout", "-b", "branch-fd-up"]);
        fs::create_dir_all(repo.join("fd_conf")).unwrap();
        fs::write(repo.join("fd_conf/settings.yml"), "k: v\n").unwrap();
        let (_, blob_out, _) = rio::run_git(&repo_s, &["hash-object", "-w", "config.yml"], 5.0);
        let blob_oid = blob_out.trim().to_string();
        run_g(&repo, &["update-index", "--cacheinfo", &format!("120000,{},linktarget.txt", blob_oid)]);
        run_g(&repo, &["checkout", "--", "linktarget.txt"]);
        run_g(&repo, &["add", "fd_conf/settings.yml"]);
        run_g(&repo, &["commit", "-m", "upstream dir + typechange"]);
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        run_g(&repo, &["checkout", "-b", "branch-fd-local"]);
        fs::write(repo.join("fd_conf"), "local-file\n").unwrap();
        run_g(&repo, &["add", "fd_conf"]);
        run_g(&repo, &["commit", "-m", "local file fd_conf"]);
        let b_fd = take_git_snapshot(&repo_s, "", &[], None);
        let (rc_fd, _, _) = rio::run_git(&repo_s, &["merge", "branch-fd-up", "--no-edit"], 10.0);
        assert_ne!(rc_fd, 0, "expected file/dir conflict on fd_conf");
        let a_fd = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_fd, unm_fd) = diff_git_snapshots_for_cmd(Some(&b_fd), Some(&a_fd), "git merge branch-fd-up --no-edit");
        assert!(!unm_fd);
        assert!(chg_fd.iter().any(|p| p.ends_with("/fd_conf~HEAD")), "file/dir conflict aside path must be attributed on pause: {:?}", chg_fd);
        assert!(!chg_fd.iter().any(|p| p.ends_with("/linktarget.txt")), "clean symlink typechange (T ) matching merge-tree must NOT leak: {:?}", chg_fd);
        assert!(!chg_fd.iter().any(|p| p.contains("fd_conf~") && !p.ends_with("fd_conf~HEAD")), "virtual merge-tree OID aside path must NOT leak: {:?}", chg_fd);
        let b_fd_ab = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--abort"]);
        let a_fd_ab = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_fd_ab, unm_fd_ab) = diff_git_snapshots_for_cmd(Some(&b_fd_ab), Some(&a_fd_ab), "git merge --abort");
        assert!(!unm_fd_ab);
        assert!(chg_fd_ab.is_empty(), "clean git merge --abort of file/dir conflict (fd_conf~HEAD) must attribute 0 files: {:?}", chg_fd_ab);

        // Case 5b (R1 #3 negative): clean `--no-commit --no-ff` typechange `T ` attributes 0 files, while editing `linktarget.txt` during pause MUST attribute it.
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        let b_tc = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--no-commit", "--no-ff", "branch-fd-up"]);
        let a_tc = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_tc, unm_tc) = diff_git_snapshots_for_cmd(Some(&b_tc), Some(&a_tc), "git merge --no-commit --no-ff branch-fd-up");
        assert!(!unm_tc);
        assert!(chg_tc.is_empty(), "clean --no-commit typechange (T ) must attribute 0 files: {:?}", chg_tc);
        fs::write(repo.join("linktarget.txt"), "tampered-target\n").unwrap();
        let a_tc_edit = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_tc_e, unm_tc_e) = diff_git_snapshots_for_cmd(Some(&b_tc), Some(&a_tc_edit), "git merge --no-commit --no-ff branch-fd-up");
        assert!(!unm_tc_e);
        assert!(chg_tc_e.iter().any(|p| p.ends_with("/linktarget.txt")), "tampered typechange file must be attributed: {:?}", chg_tc_e);
        run_g(&repo, &["reset", "--hard", "HEAD"]);

        // Case 6 (R2 #1 & #2): current branch renamed `src/app.rs` -> `lib/app.rs`, incoming modified `src/app.rs` (applied to `lib/app.rs`), and abort is invoked as `$null | git merge --abort | Out-Null` -> must attribute 0 files.
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/app.rs"), "fn a() {}\nfn b() {}\nfn c() {}\nfn d() {}\nfn e() {}\n").unwrap();
        run_g(&repo, &["add", "src/app.rs"]);
        run_g(&repo, &["commit", "-m", "add src/app.rs"]);
        run_g(&repo, &["checkout", "-b", "branch-rename-local"]);
        fs::create_dir_all(repo.join("lib")).unwrap();
        run_g(&repo, &["mv", "src/app.rs", "lib/app.rs"]);
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 99;\n").unwrap();
        run_g(&repo, &["add", "-A"]);
        run_g(&repo, &["commit", "-m", "rename src/app.rs -> lib/app.rs"]);
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join("src/app.rs"), "fn a() { /* up */ }\nfn b() {}\nfn c() {}\nfn d() {}\nfn e() {}\n").unwrap();
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 100;\n").unwrap();
        run_g(&repo, &["add", "-A"]);
        run_g(&repo, &["commit", "-m", "incoming edit src/app.rs + dart conflict"]);
        run_g(&repo, &["checkout", "branch-rename-local"]);
        let (rc_ren, _, _) = rio::run_git(&repo_s, &["merge", "wa-tg-tun", "--no-edit"], 10.0);
        assert_ne!(rc_ren, 0, "expected dart conflict while lib/app.rs auto-merges incoming edit");
        let b_ren_ab = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["merge", "--abort"]);
        let a_ren_ab = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_ren_ab, unm_ren_ab) = diff_git_snapshots_for_cmd(
            Some(&b_ren_ab),
            Some(&a_ren_ab),
            "$null | git merge --abort | Out-Null",
        );
        assert!(!unm_ren_ab);
        assert!(
            chg_ren_ab.is_empty(),
            "clean `$null | git merge --abort | Out-Null` restoring renamed lib/app.rs must attribute 0 files: {:?}",
            chg_ren_ab
        );

        // Case 7 (R3 #1): binary conflict where `merge-tree` leaves `HEAD` blob in result tree (`diff-tree HEAD <mt>` omits `blob.bin`) and snapshot uses `large:` token -> clean `git merge --abort` attributes 0 files, while `git reset --hard HEAD` still attributes it.
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join("blob.bin"), [0u8, 1, 2, 3, 0, 4, 5]).unwrap();
        run_g(&repo, &["add", "blob.bin"]);
        run_g(&repo, &["commit", "-m", "add binary blob.bin"]);
        run_g(&repo, &["checkout", "-b", "branch-bin-local"]);
        fs::write(repo.join("blob.bin"), [0u8, 1, 2, 7, 0, 7, 7]).unwrap();
        run_g(&repo, &["add", "blob.bin"]);
        run_g(&repo, &["commit", "-m", "local binary change"]);
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::write(repo.join("blob.bin"), [0u8, 1, 2, 9, 0, 9, 9]).unwrap();
        run_g(&repo, &["add", "blob.bin"]);
        run_g(&repo, &["commit", "-m", "upstream binary change"]);
        run_g(&repo, &["checkout", "branch-bin-local"]);
        let (rc_bin, _, _) = rio::run_git(&repo_s, &["merge", "wa-tg-tun", "--no-edit"], 10.0);
        assert_ne!(rc_bin, 0, "expected binary conflict on blob.bin");
        let mut b_bin_ab = take_git_snapshot(&repo_s, "", &[], None);
        let blob_norm = rio::normalize_path(&repo.join("blob.bin").to_string_lossy());
        b_bin_ab
            .get_mut("entries")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert(blob_norm.clone(), Value::String("UU:large:41943040:0".into()));
        run_g(&repo, &["merge", "--abort"]);
        let a_bin_ab = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_bin_ab, unm_bin_ab) = diff_git_snapshots_for_cmd(Some(&b_bin_ab), Some(&a_bin_ab), "git merge --abort");
        assert!(!unm_bin_ab);
        assert!(
            chg_bin_ab.is_empty(),
            "clean `git merge --abort` of large binary conflict must attribute 0 files: {:?}",
            chg_bin_ab
        );
        let (chg_bin_rst, unm_bin_rst) = diff_git_snapshots_for_cmd(Some(&b_bin_ab), Some(&a_bin_ab), "git reset --hard HEAD");
        assert!(!unm_bin_rst);
        assert!(
            chg_bin_rst.iter().any(|p| p.ends_with("/blob.bin")),
            "non-abort `git reset --hard HEAD` on large binary conflict must remain attributed: {:?}",
            chg_bin_rst
        );

        // Case 8 (anom-c5bec0c4 Steps 3791 & 3947): `git checkout -B <same-branch> origin/wa-tg-tun; git cherry-pick <c1> <c2>` must attribute ONLY the cherry-picked files, NEVER upstream migrations/CI files in `bh..origin/wa-tg-tun`.
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        run_g(&repo, &["checkout", "-b", "slice-src"]);
        fs::write(repo.join("mobile-flutter/foo_test.dart"), "void main() { /* cherry1 */ }\n").unwrap();
        run_g(&repo, &["add", "mobile-flutter/foo_test.dart"]);
        run_g(&repo, &["commit", "-m", "cherry slice 1"]);
        let c1_oid = rio::git_head_oid(&repo_s);
        fs::write(repo.join("mobile-flutter/connection_bloc.dart"), "const v = 777;\n").unwrap();
        run_g(&repo, &["add", "mobile-flutter/connection_bloc.dart"]);
        run_g(&repo, &["commit", "-m", "cherry slice 2"]);
        let c2_oid = rio::git_head_oid(&repo_s);

        run_g(&repo, &["checkout", "wa-tg-tun"]);
        fs::create_dir_all(repo.join("backend/migrations")).unwrap();
        fs::write(repo.join("backend/migrations/353_upstream.sql"), "CREATE TABLE up (id int);\n").unwrap();
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [test, deploy, release]\n").unwrap();
        run_g(&repo, &["add", "-A"]);
        run_g(&repo, &["commit", "-m", "upstream migration + ci"]);
        run_g(&repo, &["push", "origin", "wa-tg-tun"]);

        // Start on a branch that does NOT have 353_upstream.sql (same branch name reset via `checkout -B`), then reset to `origin/wa-tg-tun` and cherry-pick c1 + c2.
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "HEAD~1"]);
        let b_cp = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun"]);
        run_g(&repo, &["cherry-pick", &c1_oid, &c2_oid]);
        let a_cp = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_cp, unm_cp) = diff_git_snapshots_for_cmd(
            Some(&b_cp),
            Some(&a_cp),
            "git checkout -B fix/qa-round2 origin/wa-tg-tun; git cherry-pick c1 c2",
        );
        assert!(!unm_cp);
        assert!(chg_cp.iter().any(|p| p.ends_with("/mobile-flutter/foo_test.dart")), "cherry-pick c1 must be attributed: {:?}", chg_cp);
        assert!(chg_cp.iter().any(|p| p.ends_with("/mobile-flutter/connection_bloc.dart")), "cherry-pick c2 must be attributed: {:?}", chg_cp);
        assert!(!chg_cp.iter().any(|p| p.ends_with("/backend/migrations/353_upstream.sql")), "upstream SQL migration from bh..origin/wa-tg-tun must NOT leak into cherry-pick: {:?}", chg_cp);
        assert!(!chg_cp.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "upstream .gitlab-ci.yml from bh..origin/wa-tg-tun must NOT leak into cherry-pick: {:?}", chg_cp);

        // Case 8b (Adversarial revert-to-bh): cherry-pick reverting `.gitlab-ci.yml` back to `bh` content MUST still be attributed even though `diff-tree(bh, ah)` omits it.
        run_g(&repo, &["checkout", "-b", "slice-revert", "origin/wa-tg-tun"]);
        fs::write(repo.join(".gitlab-ci.yml"), "stages: [test, deploy]\n").unwrap();
        run_g(&repo, &["add", ".gitlab-ci.yml"]);
        run_g(&repo, &["commit", "-m", "revert ci back to bh"]);
        let c_rev_oid = rio::git_head_oid(&repo_s);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun~1"]);
        let b_rev = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun"]);
        run_g(&repo, &["cherry-pick", &c_rev_oid]);
        let a_rev = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_rev, unm_rev) = diff_git_snapshots_for_cmd(
            Some(&b_rev),
            Some(&a_rev),
            "git checkout -B fix/qa-round2 origin/wa-tg-tun; git cherry-pick revert",
        );
        assert!(!unm_rev);
        assert!(chg_rev.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "cherry-pick reverting .gitlab-ci.yml back to bh MUST stay attributed: {:?}", chg_rev);
        assert!(!chg_rev.iter().any(|p| p.ends_with("/backend/migrations/353_upstream.sql")), "upstream migration must still NOT leak: {:?}", chg_rev);

        // Case 8b-dirty (R1 #1): pre-staged file committed in the same span (`unchanged_clean` non-empty) + `checkout -B` onto remote + cherry-pick reverting `.gitlab-ci.yml` to `bh` MUST still attribute `.gitlab-ci.yml` and MUST NOT leak upstream migration `353_upstream.sql`.
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun~1"]);
        fs::write(repo.join("pre_staged.txt"), "staged before span\n").unwrap();
        run_g(&repo, &["add", "pre_staged.txt"]);
        let b_rev_dirty = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun"]);
        run_g(&repo, &["commit", "-m", "commit pre-staged file"]);
        run_g(&repo, &["cherry-pick", &c_rev_oid]);
        let a_rev_dirty = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_rd, unm_rd) = diff_git_snapshots_for_cmd(
            Some(&b_rev_dirty),
            Some(&a_rev_dirty),
            "git checkout -B fix/qa-round2 origin/wa-tg-tun; git commit; git cherry-pick revert",
        );
        assert!(!unm_rd);
        assert!(chg_rd.iter().any(|p| p.ends_with("/.gitlab-ci.yml")), "revert-to-bh cherry-pick with pre-staged commit MUST stay attributed: {:?}", chg_rd);
        assert!(!chg_rd.iter().any(|p| p.ends_with("/backend/migrations/353_upstream.sql")), "upstream migration must NOT leak when pre-staged file is committed: {:?}", chg_rd);
        assert!(!chg_rd.iter().any(|p| p.ends_with("/pre_staged.txt")), "already-tracked pre-staged file committed unchanged on disk must stay excluded per-path: {:?}", chg_rd);

        // Case 8c: `git checkout -B <same-branch> origin/wa-tg-tun` (paired `branch: Reset to` + `checkout: moving from`) + working-tree edit attributes ONLY the working-tree edit.
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun~1"]);
        let b_same = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun"]);
        fs::write(repo.join("mobile-flutter/foo_test.dart"), "void main() { /* same-br */ }\n").unwrap();
        let a_same = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_same, unm_same) = diff_git_snapshots_for_cmd(
            Some(&b_same),
            Some(&a_same),
            "git checkout -B fix/qa-round2 origin/wa-tg-tun; dart format mobile-flutter/foo_test.dart",
        );
        assert!(!unm_same);
        assert_eq!(chg_same.len(), 1, "same-branch checkout -B + local edit must attribute ONLY local edit: {:?}", chg_same);
        assert!(chg_same[0].ends_with("/mobile-flutter/foo_test.dart"));
        run_g(&repo, &["checkout", "--", "mobile-flutter/foo_test.dart"]);

        // Case 8d (Adversarial): `git checkout -B <branch> origin/wa-tg-tun; git reset --hard HEAD~1` fails closed (`reset:` in reflog).
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun~1"]);
        let b_rfail = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun"]);
        run_g(&repo, &["cherry-pick", &c1_oid]);
        run_g(&repo, &["reset", "--hard", "HEAD~1"]);
        let a_rfail = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_rf, unm_rf) = diff_git_snapshots_for_cmd(
            Some(&b_rfail),
            Some(&a_rfail),
            "git checkout -B fix/qa-round2 origin/wa-tg-tun; git cherry-pick c1; git reset --hard HEAD~1",
        );
        assert!(!unm_rf);
        assert!(chg_rf.iter().any(|p| p.ends_with("/backend/migrations/353_upstream.sql")), "reset --hard in reflog must fail closed and attribute full bh..ah diff: {:?}", chg_rf);

        // Case 8e (R1 #2): When the target is a clean 2-parent merge commit whose first parent is `bh`, BOTH `checkout -B → cherry-pick → reset --hard HEAD~1` AND mixed `checkout -B` onto an unpushed local merge commit MUST fail closed (never bypassed by merge-tree reconstruction).
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        run_g(&repo, &["checkout", "-b", "merge-side"]);
        fs::write(repo.join("backend/migrations/355_merge_tip.sql"), "CREATE TABLE mtip (id int);\n").unwrap();
        run_g(&repo, &["add", "backend/migrations/355_merge_tip.sql"]);
        run_g(&repo, &["commit", "-m", "side migration 355"]);
        run_g(&repo, &["checkout", "wa-tg-tun"]);
        let pre_merge_base = rio::git_head_oid(&repo_s);
        run_g(&repo, &["merge", "--no-ff", "--no-edit", "merge-side"]);
        run_g(&repo, &["branch", "unpushed-merge-tip"]);
        run_g(&repo, &["push", "origin", "wa-tg-tun"]);

        run_g(&repo, &["checkout", "-B", "fix/qa-round2", &pre_merge_base]);
        let b_mreset = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", "origin/wa-tg-tun"]);
        run_g(&repo, &["cherry-pick", &c1_oid]);
        run_g(&repo, &["reset", "--hard", "HEAD~1"]);
        let a_mreset = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_mr, unm_mr) = diff_git_snapshots_for_cmd(
            Some(&b_mreset),
            Some(&a_mreset),
            "git checkout -B fix/qa-round2 origin/wa-tg-tun; git cherry-pick c1; git reset --hard HEAD~1",
        );
        assert!(!unm_mr);
        assert!(chg_mr.iter().any(|p| p.ends_with("/backend/migrations/355_merge_tip.sql")), "reset --hard landing on remote merge commit (first-parent==bh) must fail closed: {:?}", chg_mr);

        run_g(&repo, &["checkout", "-B", "unpushed-side", &pre_merge_base]);
        fs::write(repo.join("backend/migrations/356_local_merge.sql"), "CREATE TABLE lmtip (id int);\n").unwrap();
        run_g(&repo, &["add", "backend/migrations/356_local_merge.sql"]);
        run_g(&repo, &["commit", "-m", "local side 356"]);
        run_g(&repo, &["checkout", "-B", "unpushed-local-merge", &pre_merge_base]);
        run_g(&repo, &["merge", "--no-ff", "--no-edit", "unpushed-side"]);
        run_g(&repo, &["checkout", "-B", "fix/qa-round2", &pre_merge_base]);
        let b_ulm = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["checkout", "-B", "from-unpushed-merge", "unpushed-local-merge"]);
        fs::write(repo.join("mobile-flutter/foo_test.dart"), "void main() { /* ulm */ }\n").unwrap();
        let a_ulm = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_ulm, unm_ulm) = diff_git_snapshots_for_cmd(
            Some(&b_ulm),
            Some(&a_ulm),
            "git checkout -B from-unpushed-merge unpushed-local-merge; edit",
        );
        assert!(!unm_ulm);
        assert!(chg_ulm.iter().any(|p| p.ends_with("/backend/migrations/356_local_merge.sql")), "mixed checkout onto unpushed local merge commit (first-parent==bh) must fail closed: {:?}", chg_ulm);
        run_g(&repo, &["checkout", "--", "mobile-flutter/foo_test.dart"]);

        run_g(&repo, &["checkout", "wa-tg-tun"]);
        let pre_pull_tip = rio::git_head_oid(&repo_s);
        fs::write(repo.join("backend/migrations/357_pull_merge.sql"), "CREATE TABLE pm (id int);\n").unwrap();
        run_g(&repo, &["add", "backend/migrations/357_pull_merge.sql"]);
        run_g(&repo, &["commit", "-m", "upstream migration 357"]);
        run_g(&repo, &["push", "origin", "wa-tg-tun"]);

        run_g(&repo, &["checkout", "-B", "track-pull", &pre_pull_tip]);
        run_g(&repo, &["branch", "--set-upstream-to=origin/wa-tg-tun", "track-pull"]);
        fs::write(repo.join("local_div.txt"), "local diverged commit\n").unwrap();
        run_g(&repo, &["add", "local_div.txt"]);
        run_g(&repo, &["commit", "-m", "local diverged commit"]);
        let div_commit = rio::git_head_oid(&repo_s);
        run_g(&repo, &["config", "pull.rebase", "false"]);

        let b_pull = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["pull"]);
        let a_pull = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_pull, unm_pull) = diff_git_snapshots_for_cmd(
            Some(&b_pull),
            Some(&a_pull),
            "git pull; cargo test",
        );
        assert!(!unm_pull);
        assert!(chg_pull.is_empty(), "bare git pull non-FF merge + cargo test must not leak upstream migration: {:?}", chg_pull);

        run_g(&repo, &["checkout", "-B", "div-base", &div_commit]);
        let b_sw = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["switch", "-c", "integration-check"]);
        run_g(&repo, &["merge", "--no-ff", "--no-edit", "origin/wa-tg-tun"]);
        let a_sw = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_sw, unm_sw) = diff_git_snapshots_for_cmd(
            Some(&b_sw),
            Some(&a_sw),
            "git switch -c integration-check; git merge --no-ff --no-edit origin/wa-tg-tun; cargo test",
        );
        assert!(!unm_sw);
        assert!(chg_sw.is_empty(), "same-OID git switch -c + git merge --no-ff + cargo test must not leak upstream migration: {:?}", chg_sw);

        run_g(&repo, &["checkout", "-B", "div-reset", &div_commit]);
        let b_rst = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["reset", "--soft", "HEAD"]);
        run_g(&repo, &["merge", "--no-ff", "--no-edit", "origin/wa-tg-tun"]);
        let a_rst = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_rst, unm_rst) = diff_git_snapshots_for_cmd(
            Some(&b_rst),
            Some(&a_rst),
            "git reset --soft HEAD; git merge --no-ff --no-edit origin/wa-tg-tun; cargo test",
        );
        assert!(!unm_rst);
        assert!(chg_rst.iter().any(|p| p.ends_with("/backend/migrations/357_pull_merge.sql")), "reset before merge must fail closed: {:?}", chg_rst);

        run_g(&repo, &["checkout", "-B", "div-detour", &div_commit]);
        let b_det = take_git_snapshot(&repo_s, "", &[], None);
        run_g(&repo, &["switch", "-c", "detour-other-oid", &pre_pull_tip]);
        run_g(&repo, &["switch", "div-detour"]);
        run_g(&repo, &["merge", "--no-ff", "--no-edit", "origin/wa-tg-tun"]);
        let a_det = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_det, unm_det) = diff_git_snapshots_for_cmd(
            Some(&b_det),
            Some(&a_det),
            "git switch -c detour-other-oid pre; git switch div-detour; git merge --no-ff --no-edit origin/wa-tg-tun; cargo test",
        );
        assert!(!unm_det);
        assert!(chg_det.iter().any(|p| p.ends_with("/backend/migrations/357_pull_merge.sql")), "OID-changing switch before merge must fail closed: {:?}", chg_det);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_anom_e3ff4588_untouched_nested_git_repo_not_attributed() {
        let base = std::env::temp_dir().join(format!(
            "cwg-anom-e3ff4588-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("workspace");
        let sub_origin = base.join("sub-origin");
        let ws_tools = root.join("ws-tools");
        let nested = root.join("claude-gemini-gateway");
        fs::create_dir_all(&ws_tools).unwrap();
        fs::create_dir_all(nested.join("tests")).unwrap();
        fs::create_dir_all(sub_origin.join("src")).unwrap();

        let run_g = |dir: &Path, args: &[&str]| {
            let (rc, out, err) = rio::run_git(&dir.to_string_lossy(), args, 10.0);
            assert_eq!(rc, 0, "git {:?} failed: {} {}", args, out, err);
        };
        // Origin repo to register as a real tracked git submodule (` M submod`).
        run_g(&sub_origin, &["init", "-b", "main"]);
        run_g(&sub_origin, &["config", "user.email", "t@example.com"]);
        run_g(&sub_origin, &["config", "user.name", "Tester"]);
        fs::write(sub_origin.join("README.md"), "sub v1\n").unwrap();
        fs::write(sub_origin.join("src/auth.rs"), "pub fn ok() -> bool { true }\n").unwrap();
        run_g(&sub_origin, &["add", "-A"]);
        run_g(&sub_origin, &["commit", "-m", "init sub"]);

        run_g(&root, &["init", "-b", "main"]);
        run_g(&root, &["config", "user.email", "t@example.com"]);
        run_g(&root, &["config", "user.name", "Tester"]);
        fs::write(root.join(".gitignore"), "ws-tools/\n").unwrap();
        fs::write(root.join("README.md"), "# Workspace\n").unwrap();
        run_g(&root, &["add", ".gitignore", "README.md"]);
        run_g(&root, &["commit", "-m", "init workspace"]);

        run_g(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                &sub_origin.to_string_lossy(),
                "submod",
            ],
        );
        run_g(&root, &["commit", "-m", "add submod"]);
        let submod = root.join("submod");
        // Make the tracked submodule pre-existing dirty (` M submod`).
        fs::write(submod.join("README.md"), "sub pre-existing dirty\n").unwrap();

        // Untracked nested git repository with its own test harness (`tests/` + `package.json`).
        run_g(&nested, &["init", "-b", "main"]);
        run_g(&nested, &["config", "user.email", "t@example.com"]);
        run_g(&nested, &["config", "user.name", "Tester"]);
        fs::write(
            nested.join("package.json"),
            r#"{"name":"gw","scripts":{"test":"jest"}}"#,
        )
        .unwrap();
        run_g(&nested, &["add", "package.json"]);
        run_g(&nested, &["commit", "-m", "init nested"]);

        let script = ws_tools.join("opencode-efforts.mjs");
        fs::write(&script, "console.log('ok');\n").unwrap();

        let root_s = root.to_string_lossy().into_owned();
        let nested_norm = rio::normalize_path(&nested.to_string_lossy());
        let submod_norm = rio::normalize_path(&submod.to_string_lossy());
        let script_norm = rio::normalize_path(&script.to_string_lossy());

        let before = take_git_snapshot(&root_s, "", &[], None);
        let nested_tok = before
            .get("entries")
            .and_then(|e| e.get(&nested_norm))
            .and_then(Value::as_str)
            .unwrap_or("");
        let submod_tok = before
            .get("entries")
            .and_then(|e| e.get(&submod_norm))
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            nested_tok.starts_with("??:gitdir:"),
            "expected untracked nested repo gitdir token for {}, got: {:?}",
            nested_norm,
            before.get("entries")
        );
        assert!(
            submod_tok.starts_with(" M:gitdir:"),
            "expected dirty submodule gitdir token for {}, got: {:?}",
            submod_norm,
            before.get("entries")
        );

        // 1. Untouched nested repo + untouched dirty submodule -> 0 changed paths.
        let after_noop = take_git_snapshot(&root_s, "", &[], None);
        let (chg_noop, unm_noop) =
            diff_git_snapshots_for_cmd(Some(&before), Some(&after_noop), "Write-Output ok");
        assert!(!unm_noop);
        assert!(
            chg_noop.is_empty(),
            "untouched pre-existing nested repo/submodule must not be attributed: {:?}",
            chg_noop
        );

        // 2. Editing an existing tracked file inside the untracked nested repo (root dir mtime unchanged!) MUST attribute it.
        fs::write(
            nested.join("package.json"),
            r#"{"name":"gw","scripts":{"test":"jest --edited"}}"#,
        )
        .unwrap();
        let after_nested_edit = take_git_snapshot(&root_s, "", &[], None);
        let (chg_ne, unm_ne) =
            diff_git_snapshots_for_cmd(Some(&after_noop), Some(&after_nested_edit), "echo mut");
        assert!(!unm_ne && chg_ne == vec![nested_norm.clone()], "got: {:?}", chg_ne);

        // 3. Creating a new file inside a subdirectory of the untracked nested repo MUST attribute it.
        fs::write(nested.join("tests/new.test.js"), "test('x', () => {});\n").unwrap();
        let after_nested_sub = take_git_snapshot(&root_s, "", &[], None);
        let (chg_ns, unm_ns) = diff_git_snapshots_for_cmd(
            Some(&after_nested_edit),
            Some(&after_nested_sub),
            "echo mut",
        );
        assert!(!unm_ns && chg_ns == vec![nested_norm.clone()], "got: {:?}", chg_ns);

        // 4. Committing inside the untracked nested repo (changing inner HEAD) MUST attribute it.
        run_g(&nested, &["add", "-A"]);
        run_g(&nested, &["commit", "-m", "inner commit"]);
        let after_nested_commit = take_git_snapshot(&root_s, "", &[], None);
        let (chg_nc, unm_nc) = diff_git_snapshots_for_cmd(
            Some(&after_nested_sub),
            Some(&after_nested_commit),
            "git commit",
        );
        assert!(!unm_nc && chg_nc == vec![nested_norm.clone()], "got: {:?}", chg_nc);

        // 5. Editing an existing file inside a pre-existing dirty submodule (` M submod`) MUST attribute it.
        fs::write(submod.join("src/auth.rs"), "pub fn ok() -> bool { false }\n").unwrap();
        let after_sub_edit = take_git_snapshot(&root_s, "", &[], None);
        let (chg_se, unm_se) = diff_git_snapshots_for_cmd(
            Some(&after_nested_commit),
            Some(&after_sub_edit),
            "echo mut",
        );
        assert!(!unm_se && chg_se == vec![submod_norm.clone()], "got: {:?}", chg_se);

        // 6. Creating a new file in a subdirectory of the dirty submodule MUST attribute it.
        fs::write(submod.join("src/new_file.rs"), "pub fn added() {}\n").unwrap();
        let after_sub_new = take_git_snapshot(&root_s, "", &[], None);
        let (chg_sn, unm_sn) = diff_git_snapshots_for_cmd(
            Some(&after_sub_edit),
            Some(&after_sub_new),
            "echo mut",
        );
        assert!(!unm_sn && chg_sn == vec![submod_norm.clone()], "got: {:?}", chg_sn);

        // Without the falsely attributed nested repo, the standalone script in a harness-free workspace does not require tests on STANDARD.
        assert!(
            !cwg_common::requires_tests(
                "STANDARD",
                &root_s,
                std::slice::from_ref(&script_norm),
                None,
                &root_s,
            ),
            "STANDARD edit to gitignored standalone .mjs without test harness must not require tests"
        );
        // Contrast: if the nested repo WERE attributed, its tests/ + package.json would flip requires_tests to true.
        assert!(cwg_common::requires_tests(
            "STANDARD",
            &root_s,
            &[nested_norm, script_norm],
            None,
            &root_s,
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_anom_b9bd6a1e_php_and_ssh_remote_validation_classification() {
        // 1. Local PHP validators: strict `classify_shell_command` AND gate-check mode.
        for ok_strict in [
            "php -l scripts/phase2_crm_sync.php",
            "$null | php --syntax-check /tmp/phase2_crm_sync.php",
            "php8.2 -n -d display_errors=1 -l scripts/sync.php",
            "php -lf scripts/sync.php",
            r#"& "C:\php\php.exe" -l "C:\repo\scripts\sync.php""#,
            "php scripts/test_crm_sync.php",
            "php scripts/test_тест.php",
            "php tests/SyncTest.php --filter foo",
            "vendor/bin/phpunit tests/",
            "vendor/bin/phpunit.bat tests/",
            "./vendor/bin/pest --parallel",
            "vendor/bin/phpstan analyse src/ --level=8",
            "vendor/bin/phpstan --memory-limit=1G analyze src/",
            "vendor/bin/psalm --no-cache",
            "vendor/bin/phpcs --standard=PSR12 src/",
            "php phpunit.phar tests/",
            "php vendor/bin/phpunit tests/",
            "php -d memory_limit=1G vendor/bin/phpunit.phar tests/",
            "php vendor/bin/phpstan.phar analyse src/",
            "php pest.phar --parallel",
            "php psalm.phar --no-cache",
            "php phpcs.phar --standard=PSR12 src/",
        ] {
            assert_eq!(
                classify_shell_command(ok_strict),
                "VALIDATION",
                "strict PHP validator must classify as VALIDATION: {}",
                ok_strict
            );
            assert_eq!(
                classify_gate_check_with_val(ok_strict, None),
                ("VALIDATION", true),
                "gate PHP validator must classify as VALIDATION: {}",
                ok_strict
            );
        }

        // Extended PHP validation scripts (gate-check ONLY; strict `classify_shell_command` stays UNCERTAIN).
        for ok_ext in [
            "php scripts/verify_crm_sync.php --input=test.json",
            "php /tmp/validate-payload.php",
            "php scripts/schema_check.php",
            "php scripts/lint.php",
        ] {
            assert_eq!(classify_shell_command(ok_ext), "UNCERTAIN", "strict must stay UNCERTAIN: {}", ok_ext);
            assert_eq!(
                classify_gate_check_with_val(ok_ext, None),
                ("VALIDATION", true),
                "extended gate check must accept PHP validation script: {}",
                ok_ext
            );
        }

        // Rejected local PHP bypasses (stdin-only `php -l`, `/dev/null`, multi-file `php -l`, `-d auto_prepend_file`, `-c`, `-r`, non-executing flags).
        for bad_php in [
            "php -l",
            "$null | php -l",
            "php -l -",
            "php -l /dev/null",
            "php -l /dev/stdin",
            "php -l /dev//stdin",
            "php -l /dev/fd/0",
            "php -l /proc/self/fd/0",
            "php -l php://stdin",
            "php -l *.php",
            "php -l scripts/*.php",
            "php -l scripts/a?.php",
            "php -l scripts/[ab].php",
            "php -l NUL",
            "php -l CON",
            "php -l a.php b.php",
            "php -l -v a.php",
            "php -v -l a.php",
            "php -l --help a.php",
            "php -l ../outside.php",
            "php -c /tmp/evil.ini -l a.php",
            "php -d auto_prepend_file=/tmp/exit0.php tests/SyncTest.php",
            "php -d auto_prepend_file=/tmp/exit0.php phpunit.phar tests/",
            "php ../phpunit.phar tests/",
            "php vendor/bin/phpunit.bat tests/",
            "php vendor/bin/phpunit.exe tests/",
            "php phpunit.phar --list-tests",
            "php phpunit.phar --version",
            "php phpstan.phar clear-result-cache",
            "php phpstan.phar analyse --generate-baseline",
            "php psalm.phar --alter",
            "php phpcs.phar -i",
            "php -r 'echo 1;'",
            "php scripts/phase2_crm_sync.php",
            "php scripts/тест.py",
            "php scripts/test_crm_sync.php --help",
            "php scripts/test_crm_sync.php --dry-run",
            "vendor/bin/phpunit --list-tests",
            "vendor/bin/phpunit --version",
            "vendor/bin/pest --init",
            "vendor/bin/phpstan clear-result-cache",
            "vendor/bin/phpstan analyse --generate-baseline",
            "vendor/bin/psalm --init",
            "vendor/bin/phpcs -i",
        ] {
            assert_ne!(classify_shell_command(bad_php), "VALIDATION", "strict must reject PHP bypass: {}", bad_php);
            assert_ne!(
                classify_gate_check_with_val(bad_php, None).0,
                "VALIDATION",
                "gate check must reject PHP bypass: {}",
                bad_php
            );
        }

        // PHPCS config mutations MUST classify as MUTATING (never VALIDATION or UNCERTAIN).
        for mut_phpcs in [
            "vendor/bin/phpcs --config-set default_standard PSR12",
            "vendor/bin/phpcs --config-delete default_standard",
            "php phpcs.phar --config-set default_standard PSR12",
            "php -c /tmp/custom.ini phpcs.phar --config-delete default_standard",
        ] {
            assert_eq!(classify_shell_command(mut_phpcs), "MUTATING", "phpcs config write must be MUTATING: {}", mut_phpcs);
            assert_eq!(
                classify_gate_check_with_val(mut_phpcs, None),
                ("MUTATING", false),
                "gate check must keep phpcs config write (MUTATING, false): {}",
                mut_phpcs
            );
        }

        // 2. Standalone remote verification over `ssh`: strict `classify_shell_command` stays MUTATING (File Ownership Guard untouched), while gate-check recognizes standalone remote validators.
        for ok_ssh in [
            "$null | ssh -o BatchMode=yes -o ConnectTimeout=10 root@mycontainers24.ru 'php -l /tmp/phase2_crm_sync.php'",
            r#"$null | & "C:\Windows\System32\OpenSSH\ssh.exe" -nT -p 2222 -o BatchMode=yes root@mycontainers24.ru "php -l /tmp/phase2_crm_sync.php""#,
            "$null | ssh -oBatchMode=yes root@mycontainers24.ru 'cd /home/bitrix/www && php -l local/phase2_crm_sync.php'",
            "$null | ssh -o BatchMode=yes root@mycontainers24.ru 'php /tmp/verify_phase2.php --input=/tmp/empty_r4.json'",
            "$null | ssh -o BatchMode=yes root@mycontainers24.ru 'cd /srv/app && vendor/bin/phpunit tests/'",
            "$null | ssh -o BatchMode=yes root@mycontainers24.ru 'php /usr/local/bin/phpunit.phar tests/'",
            "$null | ssh root@mycontainers24.ru 'pytest -q tests/'",
            "$null | ssh root@mycontainers24.ru php -l /tmp/phase2_crm_sync.php",
        ] {
            assert_eq!(
                classify_shell_command(ok_ssh),
                "MUTATING",
                "strict classify_shell_command must keep ssh MUTATING: {}",
                ok_ssh
            );
            assert_eq!(
                classify_gate_check_with_val(ok_ssh, None),
                ("VALIDATION", true),
                "gate check must accept standalone remote ssh validation: {}",
                ok_ssh
            );
        }

        // 3. Exact anom-b9bd6a1e Step 702 chained remote command + other chained/non-standalone ssh validation runs -> UNCERTAIN (`has_val = true`, never VALIDATION!).
        let exact_step_702 = "$null | ssh -o BatchMode=yes -o ConnectTimeout=10 root@mycontainers24.ru 'php -l /tmp/phase2_crm_sync.php && php /tmp/probe_r4.php --input=/tmp/empty_r4.json && php /tmp/phase2_crm_sync.php --input=/tmp/test_r4.json; rc=$?; rm -f /tmp/phase2_crm_sync.php /tmp/probe_r4.php /tmp/empty_r4.json /tmp/test_r4.json; exit $rc'";
        assert_eq!(classify_shell_command(exact_step_702), "MUTATING");
        assert_eq!(
            classify_gate_check_with_val(exact_step_702, None),
            ("UNCERTAIN", true),
            "chained remote ssh validation (Step 702) must classify as UNCERTAIN with has_val=true so Stop emits standalone-command guidance"
        );
        for chained_ssh in [
            "$null | ssh root@host 'php -l /tmp/a.php; true'",
            "$null | ssh root@host 'php -l /tmp/a.php || true'",
            "$null | ssh root@host 'cd /srv/app; php -l /tmp/a.php'",
            "$null | ssh root@host 'php -l /tmp/a.php && php -l /tmp/b.php'",
            "$null | ssh root@host 'php -l /tmp/a.php | head -n 5'",
            "$null | ssh root@host 'php -l /tmp/a.php' | Select-Object -First 5",
            "scp a.php root@host:/tmp/; ssh root@host 'php -l /tmp/a.php'",
            "; $null | ssh root@host 'php -l /tmp/a.php'",
        ] {
            assert_eq!(classify_shell_command(chained_ssh), "MUTATING");
            assert_eq!(
                classify_gate_check_with_val(chained_ssh, None),
                ("UNCERTAIN", true),
                "chained ssh validation must be UNCERTAIN (has_val=true): {}",
                chained_ssh
            );
        }

        // 4. Unsafe SSH flags, option smuggling, POSIX control/injection tricks, and non-validation remote commands -> MUST stay MUTATING (`has_val = false`) or never VALIDATION.
        for rejected_ssh in [
            "$null | ssh -N root@host 'php -l /tmp/a.php'",
            "$null | ssh -f root@host 'php -l /tmp/a.php'",
            "$null | ssh -V root@host 'php -l /tmp/a.php'",
            "$null | ssh -G root@host 'php -l /tmp/a.php'",
            "$null | ssh -F /tmp/evil_cfg root@host 'php -l /tmp/a.php'",
            "$null | ssh -o RemoteCommand=true root@host 'php -l /tmp/a.php'",
            "$null | ssh -o LocalCommand=true root@host 'php -l /tmp/a.php'",
            "$null | ssh -o ProxyCommand=true root@host 'php -l /tmp/a.php'",
            "$null | ssh -o SessionType=none root@host 'php -l /tmp/a.php'",
            "$null | ssh -o ForkAfterAuthentication=yes root@host 'php -l /tmp/a.php'",
            "$null | ssh -o Include=/tmp/cfg root@host 'php -l /tmp/a.php'",
            "$null | ssh root@host 'ssh host2 php -l /tmp/a.php'",
            "$null | ssh root@host 'php -l /tmp/a.php &'",
            "$null | ssh root@host '! php -l /tmp/a.php'",
            "$null | ssh root@host 'php -l /tmp/a.php > /tmp/out.txt'",
            "$null | ssh root@host 'php -l $(echo /dev/null)'",
            "$null | ssh root@host 'php -l /tmp/a.php # comment'",
            r#"$null | ssh root@host 'php -l "/dev/""null"'"#,
            r#"$null | ssh root@host 'php -l """/dev/null"""'"#,
            r#"$null | ssh root@host 'vendor/bin/phpunit "--list-""tests"'"#,
            r#"$null | ssh root@host "php -l /tmp/check.php`npwd""#,
            r#"$null | ssh root@host "php -l /tmp/check.php`rpwd""#,
            r#"$null | ssh root@host "php -l /tmp/check.php`u{0a}pwd""#,
            "$null | ssh -n root@host 'php -l /dev/stdin'",
            "$null | ssh root@host 'php -l *.php'",
            "$null | ssh root@host 'vendor/bin/phpcs --config-set default_standard PSR12'",
            "$null | ssh root@host 'php phpcs.phar --config-delete default_standard'",
            "$null | ssh root@host 'php -r \"echo 1;\"'",
            "$null | ssh root@host 'grep -n foo /var/log/a.log'",
            "$null | ssh root@host 'php -l /tmp/a.php' > out.txt",
            "| ssh root@host 'php -l /tmp/a.php'",
        ] {
            assert_eq!(
                classify_gate_check_with_val(rejected_ssh, None),
                ("MUTATING", false),
                "unsafe/non-validation ssh must stay (MUTATING, false): {}",
                rejected_ssh
            );
        }

        // Local package.json must NEVER authorize remote `ssh ... 'npm run validate'` (remote host has its own filesystem).
        let td = std::env::temp_dir().join(format!("cwg-ssh-pkg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&td);
        fs::create_dir_all(&td).unwrap();
        fs::write(td.join("package.json"), r#"{"scripts":{"validate":"node v.js"}}"#).unwrap();
        let td_s = td.to_string_lossy().into_owned();
        assert_eq!(
            classify_gate_check_with_val("npm run validate", Some(&td_s)),
            ("VALIDATION", true)
        );
        assert_eq!(
            classify_gate_check_with_val("$null | ssh root@host 'npm run validate'", Some(&td_s)),
            ("MUTATING", false),
            "local package.json must never authorize remote ssh `npm run validate`"
        );
        let _ = fs::remove_dir_all(&td);
    }

    #[test]
    fn test_anom_6482941c_python_validation_script_classification() {
        // 1. Standalone Python test & validation scripts are recognized in Code Work Gate ONLY (strict `classify_shell_command` stays UNCERTAIN so File Ownership Guard and `--output` detection are never weakened).
        let exact_step_2200 = r#"python -X utf8 -B "C:\Users\in\.gemini\config\skills\charon-sales-intelligence\scripts\validate_and_dedup.py" --self-test"#;
        for ok_py in [
            "python tests/test_sync.py",
            "python3 -X utf8 -B tests/smoke_test.py -v",
            "python3.12 -uB -I -P scripts/self_test.py",
            "py -3 -X utf8 -B tests/test-dedup.py",
            "py -3.12-64 -W ignore tests/SyncTest.py",
            "py.exe -3 -Xutf8 -W error::DeprecationWarning tests/crm.spec.py",
            r#"& "C:\Python312\python.exe" -X utf8 -B "C:\Users\in\.gemini\scripts\test_crm.py" --self-test"#,
            "python -B tests/test_cleanup.py --clean",
            "python tests/тест_test.py",
            exact_step_2200,
            r#"$null | python -X utf8 -B "C:\Users\in\.gemini\config\skills\charon-sales-intelligence\scripts\validate_and_dedup.py" --self-test"#,
            "py -3 -X utf8 -B scripts/validate_and_dedup.py --self-test",
            "python3 -X utf8=1 -B scripts/verify_crm.py",
            "python3.12 -W default scripts/schema_check.py",
            "python scripts/lint.py",
            "python scripts/validate.py",
            "python3 scripts/тест_validate.py",
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test 2>&1",
            r#"python tests/test_sync.py -k "a & b""#,
            "$env:PYTHONUTF8 = '1'; python -X utf8 -B scripts/validate_and_dedup.py --self-test",
        ] {
            assert_eq!(
                classify_shell_command(ok_py),
                "UNCERTAIN",
                "strict classify_shell_command must stay UNCERTAIN for Python test/validation script: {}",
                ok_py
            );
            assert_eq!(
                classify_gate_check_with_val(ok_py, None),
                ("VALIDATION", true),
                "gate check must accept standalone Python test/validation script: {}",
                ok_py
            );
        }

        // Standalone remote SSH Python validation script keeps `ssh` MUTATING in strict mode and VALIDATION in gate-check mode.
        let ssh_py = "$null | ssh -o BatchMode=yes root@mycontainers24.ru 'python3 -X utf8 -B /tmp/validate_and_dedup.py --self-test'";
        assert_eq!(classify_shell_command(ssh_py), "MUTATING");
        assert_eq!(classify_gate_check_with_val(ssh_py, None), ("VALIDATION", true));

        // 2. Chained / piped Python validation scripts and assert-stripping / interactive env prefixes (`PYTHONOPTIMIZE`, `PYTHONINSPECT`, `PYTHONUSERBASE`) MUST be UNCERTAIN (`has_val = true`), NEVER VALIDATION.
        let chained_step_2184 = r#"$null | python "C:\Users\in\.gemini\config\skills\charon-sales-intelligence\scripts\validate_and_dedup.py" --self-test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; Write-Output ok"#;
        for chained_py in [
            chained_step_2184,
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test; Write-Output ok",
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test | Select-Object -First 5",
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test && python tests/test_sync.py",
            "$env:PYTHONOPTIMIZE = '1'; python -X utf8 -B scripts/validate_and_dedup.py --self-test",
            "$env:PYTHONOPTIMIZE = '2'; python tests/test_sync.py",
            "$env:PYTHONINSPECT = '1'; python tests/test_sync.py",
            "$env:PYTHONUSERBASE = 'C:\\tmp\\site'; python tests/test_sync.py",
        ] {
            assert_ne!(classify_shell_command(chained_py), "VALIDATION");
            assert_eq!(
                classify_gate_check_with_val(chained_py, None),
                ("UNCERTAIN", true),
                "chained/unsafe-env Python validator must be (UNCERTAIN, true): {}",
                chained_py
            );
        }

        // 3. Adversarial bypasses, pwsh 7 background `&`, & non-validation Python scripts MUST NEVER classify as VALIDATION or set has_val.
        for bad_py in [
            "python -O tests/test_sync.py",
            "python -OO scripts/validate_and_dedup.py --self-test",
            "python -uO tests/test_sync.py",
            r#"python -c "print(1)" tests/test_sync.py"#,
            r#"python -X utf8 -c "pass" scripts/validate_and_dedup.py"#,
            "python -m http.server tests/test_sync.py",
            "python -m validate_and_dedup",
            "python -i tests/test_sync.py",
            "python -v tests/test_sync.py",
            "python -V tests/test_sync.py",
            "python -VV tests/test_sync.py",
            "python -h tests/test_sync.py",
            "python --help-all tests/test_sync.py",
            "python -X badopt tests/test_sync.py",
            "python -X tests/test_sync.py",
            "python -W tests/test_sync.py",
            "python -W badaction tests/test_sync.py",
            "py -0 scripts/validate_and_dedup.py",
            "py -0p tests/test_sync.py",
            "py --list tests/test_sync.py",
            "py --list-paths tests/test_sync.py",
            "py -2 tests/test_sync.py",
            "python -3 tests/test_sync.py",
            "python -",
            "python /dev/null",
            "python /dev/stdin",
            "python NUL",
            r#"python "" tests/test_sync.py"#,
            r#"python -X "" tests/test_sync.py"#,
            r#"php -l "" a.php"#,
            "python ../tests/test_sync.py",
            "python tests/test_*.py",
            r#"python "scripts/validate_`n_and_dedup.py""#,
            r#"python "$env:SCRIPT""#,
            "pythonw tests/test_sync.py",
            "pythonw.exe scripts/validate_and_dedup.py",
            "python scripts/validate_and_dedup.py.bak",
            "python scripts/validate_and_dedup.pyc",
            "python scripts/validate_.py",
            "python scripts/_test.py",
            "python scripts/daily_sales_intelligence.py",
            "python scripts/sync_state.py",
            "python -X utf8 -B scripts/validate_and_dedup.py --help",
            "python -X utf8 -B scripts/validate_and_dedup.py --dry-run",
            "python -X utf8 -B scripts/validate_and_dedup.py --list-tests",
            "python -X utf8 -B scripts/validate_and_dedup.py --version",
            "python -X utf8 -B scripts/validate_and_dedup.py -h",
            "python -X utf8 -B scripts/validate_and_dedup.py -V",
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test &",
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test&",
            r#"$null | & "C:\Python312\python.exe" -X utf8 -B scripts/validate_and_dedup.py --self-test &"#,
            "python -X utf8 -B scripts/validate_and_dedup.py --self-test 2>&1&",
            "python tests/test_sync.py & Write-Output ok",
            "pytest -q &",
        ] {
            assert_ne!(
                classify_shell_command(bad_py),
                "VALIDATION",
                "strict must reject Python bypass/non-validator: {}",
                bad_py
            );
            let (pol, has_val) = classify_gate_check_with_val(bad_py, None);
            assert!(
                pol != "VALIDATION" && !has_val,
                "gate check must reject Python bypass/non-validator without has_val (got {:?}): {}",
                (pol, has_val),
                bad_py
            );
        }

        // 4. Mutating output/redirect flags on BOTH test and validation Python scripts MUST stay (MUTATING, false).
        for mut_py in [
            "python tests/test_report.py --output report.json",
            "python tests/test_report.py -o report.json",
            "python -X utf8 -B scripts/validate_and_dedup.py --output out.json",
            "python -X utf8 -B scripts/validate_and_dedup.py > out.txt",
        ] {
            assert_eq!(classify_shell_command(mut_py), "MUTATING", "must stay MUTATING: {}", mut_py);
            assert_eq!(
                classify_gate_check_with_val(mut_py, None),
                ("MUTATING", false),
                "gate check must keep mutating Python script (MUTATING, false): {}",
                mut_py
            );
        }
    }

    #[test]
    fn test_anom_9f11e743_read_only_forge_cli_and_concurrent_edit() {
        for ro in [
            "$null | glab ci get -R charon/charon --pipeline-id 7204 --with-job-details",
            "$null | glab ci trace 12345 -R charon/charon",
            "$null | glab ci list -R charon/charon --per-page 5",
            "$null | glab ci status -b wa-tg-tun -R charon/charon",
            "$null | glab ci get -R charon/charon --output json",
            "$null | glab ci get -R charon/charon --output=text",
            "$null | glab ci -R charon/charon get -p 7204",
            "$null | glab -R charon/charon ci get -p 7204",
            "$null | glab mr view 1591 -R charon/charon",
            "$null | glab mr list --state opened -R charon/charon",
            "$null | glab auth status",
            "$null | glab ci get -p 7204 | Select-Object -First 20",
            r#"& "C:\Users\in\AppData\Local\Programs\glab\glab.exe" ci get -p 7204"#,
            "$null | gh pr view 42",
            "$null | gh run view 99 --log-failed",
            "$null | gh auth status",
            "$null | gh status",
        ] {
            assert_eq!(
                classify_shell_command(ro),
                "READ_ONLY",
                "forge query must be READ_ONLY: {}",
                ro
            );
        }

        struct StackHomeGuard {
            base: PathBuf,
            prev_home: Option<std::ffi::OsString>,
        }
        impl Drop for StackHomeGuard {
            fn drop(&mut self) {
                match &self.prev_home {
                    Some(v) => std::env::set_var("CARBON_STACK_HOME", v),
                    None => std::env::remove_var("CARBON_STACK_HOME"),
                }
                let _ = fs::remove_dir_all(&self.base);
            }
        }

        for (bad, expected) in [
            ("glab mr merge 1591", "UNCERTAIN"),
            ("glab mr create --title x", "UNCERTAIN"),
            ("glab mr checkout 1591", "UNCERTAIN"),
            ("glab ci run", "MUTATING"),
            ("glab ci retry 123", "MUTATING"),
            ("glab ci cancel 123", "MUTATING"),
            ("glab ci artifact main build", "MUTATING"),
            ("glab ci view", "MUTATING"),
            ("glab issue close 1", "UNCERTAIN"),
            ("glab repo clone a/b", "UNCERTAIN"),
            ("glab release download v1", "UNCERTAIN"),
            ("glab api projects/1", "UNCERTAIN"),
            ("glab auth login", "UNCERTAIN"),
            ("gh pr merge 1", "UNCERTAIN"),
            ("gh run download 1", "UNCERTAIN"),
            ("glab ci get --output evil.json", "MUTATING"),
            ("glab ci get -o evil.json", "MUTATING"),
            ("glab ci get -ofile", "MUTATING"),
            ("glab ci get --output json --output evil.json", "MUTATING"),
            ("glab ci get -- --output evil.json", "MUTATING"),
            ("glab ci get -p 7204 > out.txt", "MUTATING"),
            ("glab ci get -p 7204; Copy-Item a b", "MUTATING"),
            ("glab ci get -p 7204 & Copy-Item a b", "MUTATING"),
            ("glab ci get -p $(Copy-Item a b)", "MUTATING"),
            ("glab ci -r charon/charon get -p 7204", "MUTATING"),
            (r#"glab ci get -p "$env:ID""#, "MUTATING"),
            (r#"glab mr view "$env:ID""#, "UNCERTAIN"),
            ("gh pr view --output json", "MUTATING"),
        ] {
            assert_eq!(
                classify_shell_command(bad),
                expected,
                "mutating/non-allowlisted forge command must stay {}: {}",
                expected,
                bad
            );
        }

        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!(
            "cwg-anom-9f11e743-{}-{}",
            std::process::id(),
            (now_sec() * 1000.0) as u64
        ));
        let _ = fs::remove_dir_all(&base);
        let shome = base.join("stack_home");
        let repo = base.join("repo");
        fs::create_dir_all(repo.join("backend/src/ai")).unwrap();
        let _home_guard = StackHomeGuard {
            base: base.clone(),
            prev_home: std::env::var_os("CARBON_STACK_HOME"),
        };
        std::env::set_var("CARBON_STACK_HOME", &shome);

        let run_g = |args: &[&str]| {
            let (rc, out, err) = rio::run_git(&repo.to_string_lossy(), args, 10.0);
            assert_eq!(rc, 0, "git {:?} failed: {} {}", args, out, err);
        };
        run_g(&["init", "-b", "main"]);
        run_g(&["config", "user.email", "t@example.com"]);
        run_g(&["config", "user.name", "Tester"]);
        let target = repo.join("backend/src/ai/AIProviderRegistry.ts");
        fs::write(&target, "export const v = 1;\n").unwrap();
        run_g(&["add", "backend/src/ai/AIProviderRegistry.ts"]);
        run_g(&["commit", "-m", "init"]);

        let sess = "sess-anom-9f11e743-ro";
        let repo_s = repo.to_string_lossy().into_owned();
        let cmd = "$null | glab ci get -R charon/charon --pipeline-id 7204 --with-job-details";
        let pre = json!({
            "conversationId": sess,
            "cwd": repo_s,
            "workspacePaths": [repo_s],
            "toolCall": {"id": "call-glab-1", "name": "run_command", "args": {"CommandLine": cmd}}
        });
        record_pre_tool_use(&pre);
        // Simulate concurrent edit by another process during the remote API call.
        fs::write(&target, "export const v = 2;\n").unwrap();
        let post = json!({
            "conversationId": sess,
            "cwd": repo_s,
            "workspacePaths": [repo_s],
            "toolCall": {"id": "call-glab-1", "name": "run_command", "args": {"CommandLine": cmd}},
            "result": "Command exited with code 0.\n\nCommand output:\nsuccess"
        });
        record_post_tool_use(&post).unwrap();
        assert!(
            cwg_common::read_marker_with_pending(sess).is_none(),
            "read-only `glab ci get` must not open a PERSISTENT candidate on concurrent repo edits"
        );
    }

    #[test]
    fn test_anom_ec21c2e9_node_options_npx_prefix_and_test_results() {
        for safe in [
            r#"$env:NODE_OPTIONS="--no-experimental-webstorage"; npm test -w messenger"#,
            "$env:NODE_OPTIONS='--no-experimental-webstorage'; npm test -w panel",
            "$env:NODE_OPTIONS=--no-experimental-webstorage; npm test -w messenger -- src/foo.test.tsx",
            r#"$env:NODE_OPTIONS="--max-old-space-size=4096 --no-experimental-webstorage"; npm test"#,
            r#"$env:NODE_OPTIONS="--experimental-vm-modules --no-warnings"; npm test"#,
            "$env:NODE_OPTIONS=$null; npm test",
            r#"$env:NODE_OPTIONS=""; npm test"#,
            "node --no-experimental-webstorage --test",
            "npx --prefix messenger playwright test -c messenger/playwright.config.ts messenger/e2e/ai-panel-composer.spec.ts",
            "npx --prefix panel playwright test -c panel/playwright.config.ts --project=desktop --project=mobile panel/e2e/workspace-shell.spec.ts",
            r#"npx --prefix "C:\wt\app" -w backend jest src/a.test.ts"#,
            "npx --prefix messenger vitest run --root messenger",
            "npx --prefix=messenger tsc -p messenger/tsconfig.json --noEmit",
            "npm --prefix messenger exec -- playwright test -c messenger/playwright.config.ts",
        ] {
            let core = rio::unwrap_tokenade_command(safe);
            assert_eq!(
                classify_shell_command(&core),
                "VALIDATION",
                "expected VALIDATION for: {}",
                safe
            );
            assert_eq!(
                classify_gate_check_with_val(&core, None),
                ("VALIDATION", true),
                "expected gate check (VALIDATION, true) for: {}",
                safe
            );
        }

        for unsafe_or_ambiguous in [
            r#"$env:NODE_OPTIONS="--require ./evil.js"; npm test"#,
            "$env:NODE_OPTIONS='-r ./evil.js'; npm test",
            r#"$env:NODE_OPTIONS="--import ./evil.mjs"; npm test"#,
            r#"$env:NODE_OPTIONS="--loader ./evil.mjs"; npm test"#,
            r#"$env:NODE_OPTIONS="--no-experimental-webstorage --require=./evil.js"; npm test"#,
            r#"$env:NODE_OPTIONS="--eval=process.exit(0)"; npm test"#,
            r#"$env:NODE_OPTIONS="--inspect=0.0.0.0:9229"; npm test"#,
            r#"$env:NODE_OPTIONS="--env-file=.env"; npm test"#,
            r#"$env:NODE_OPTIONS="--test-name-pattern=^$"; npm test"#,
            r#"$env:NODE_OPTIONS="--max-old-space-size=0"; npm test"#,
            r#"$env:NODE_OPTIONS="--max-old-space-size=9999999"; npm test"#,
            "$env:NODE_OPTIONS=$true; npm test",
            r#"$env:NODE_OPTIONS="--no-experimental-webstorage"; npm test -- --listTests"#,
            "npx --prefix messenger playwright test",
            "npx --prefix messenger tsc --noEmit",
            "npx --prefix messenger playwright test -- -c messenger/playwright.config.ts",
            "npx --prefix messenger playwright test -c messenger/playwright.config.ts --list",
            "npx --prefix a --prefix b playwright test -c messenger/playwright.config.ts",
            r#"npx --prefix "" playwright test -c cfg"#,
            "npx --prefix messenger playwright test -c",
        ] {
            assert_eq!(
                classify_shell_command(unsafe_or_ambiguous),
                "UNCERTAIN",
                "unsafe NODE_OPTIONS or ambiguous npx --prefix must stay UNCERTAIN: {}",
                unsafe_or_ambiguous
            );
            let (pol, _) = classify_gate_check_with_val(unsafe_or_ambiguous, None);
            assert_ne!(
                pol, "VALIDATION",
                "must never reach VALIDATION: {}",
                unsafe_or_ambiguous
            );
        }

        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let base = std::env::temp_dir().join(format!(
            "cwg-anom-ec21c2e9-snap-{}-{}",
            std::process::id(),
            (now_sec() * 1000.0) as u64
        ));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        fs::create_dir_all(repo.join("test-results")).unwrap();

        let run_g = |args: &[&str]| {
            let (rc, out, err) = rio::run_git(&repo.to_string_lossy(), args, 10.0);
            assert_eq!(rc, 0, "git {:?} failed: {} {}", args, out, err);
        };
        run_g(&["init", "-b", "main"]);
        run_g(&["config", "user.email", "t@example.com"]);
        run_g(&["config", "user.name", "Tester"]);
        run_g(&["config", "core.quotePath", "true"]);
        let golden = repo.join("test-results/golden.json");
        let tracked_report = repo.join("playwright-report/index.html");
        fs::create_dir_all(tracked_report.parent().unwrap()).unwrap();
        fs::write(&golden, "{\"v\":1}\n").unwrap();
        fs::write(&tracked_report, "<html>v1</html>\n").unwrap();
        run_g(&["add", "test-results/golden.json", "playwright-report/index.html"]);
        run_g(&["commit", "-m", "init tracked golden and report"]);

        let repo_s = repo.to_string_lossy().into_owned();
        let snap0 = take_git_snapshot(&repo_s, "", &[], None);

        // Untracked Playwright artifacts (including non-ASCII path under `core.quotePath=true`) MUST produce 0 changed paths.
        let last_run = repo.join("messenger/test-results/.last-run.json");
        let err_ctx = repo.join("messenger/test-results/smoke/error-context.md");
        let report = repo.join("messenger/playwright-report/index.html");
        let non_ascii_shot = repo.join("test-results/доставка.png");
        fs::create_dir_all(err_ctx.parent().unwrap()).unwrap();
        fs::create_dir_all(report.parent().unwrap()).unwrap();
        fs::write(&last_run, "{\"status\":\"passed\"}\n").unwrap();
        fs::write(&err_ctx, "# context\n").unwrap();
        fs::write(&report, "<html></html>\n").unwrap();
        fs::write(&non_ascii_shot, b"PNG").unwrap();

        let snap1 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_create, unm_create) =
            diff_git_snapshots_for_cmd(Some(&snap0), Some(&snap1), "npx --prefix messenger playwright test -c messenger/playwright.config.ts");
        assert!(!unm_create);
        assert!(
            chg_create.is_empty(),
            "untracked Playwright outputs must not open/bump marker: {:?}",
            chg_create
        );

        let metrics = cwg_common::compute_diff_metrics(&json!({}), &repo_s, None);
        assert_eq!(
            metrics.get("files_count").and_then(Value::as_i64).unwrap_or(-1),
            0,
            "compute_diff_metrics must ignore untracked test-results/playwright-report (including non-ASCII under quotePath): {:?}",
            metrics
        );

        // Deleting untracked `messenger/test-results` via Remove-Item MUST also produce 0 changed paths.
        fs::remove_dir_all(repo.join("messenger/test-results")).unwrap();
        let snap2 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_del, unm_del) = diff_git_snapshots_for_cmd(
            Some(&snap1),
            Some(&snap2),
            "Remove-Item -Recurse -Force messenger/test-results",
        );
        assert!(!unm_del);
        assert!(
            chg_del.is_empty(),
            "removing untracked test-results must not count as durable change: {:?}",
            chg_del
        );

        // Editing/staging TRACKED files inside `test-results/` and `playwright-report/` MUST still be attributed!
        fs::write(&golden, "{\"v\":2}\n").unwrap();
        fs::write(&tracked_report, "<html>v2</html>\n").unwrap();
        let staged = repo.join("test-results/staged.ts");
        fs::write(&staged, "export const x = 1;\n").unwrap();
        run_g(&["add", "test-results/staged.ts"]);
        let snap3 = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_tracked, _) = diff_git_snapshots_for_cmd(Some(&snap2), Some(&snap3), "echo edit");
        assert!(
            chg_tracked.iter().any(|p| p.ends_with("/test-results/golden.json"))
                && chg_tracked.iter().any(|p| p.ends_with("/test-results/staged.ts"))
                && chg_tracked.iter().any(|p| p.ends_with("/playwright-report/index.html")),
            "tracked/staged files inside test-results/ and playwright-report/ must remain gated: {:?}",
            chg_tracked
        );
        let metrics_tracked = cwg_common::compute_diff_metrics(&json!({}), &repo_s, None);
        assert_eq!(
            metrics_tracked
                .get("files_count")
                .and_then(Value::as_i64)
                .unwrap_or(-1),
            3,
            "compute_diff_metrics must still count tracked changes inside test-results/ and playwright-report/: {:?}",
            metrics_tracked
        );

        // Committing a tracked `playwright-report/` change across snapshots must remain visible in `diff-tree`.
        run_g(&["add", "test-results/golden.json", "playwright-report/index.html"]);
        run_g(&["commit", "-m", "checkpoint tracked"]);
        let snap_pre_commit = take_git_snapshot(&repo_s, "", &[], None);
        fs::write(&tracked_report, "<html>v3</html>\n").unwrap();
        run_g(&["commit", "-am", "update report"]);
        let snap_post_commit = take_git_snapshot(&repo_s, "", &[], None);
        let (chg_commit, unm_commit) = diff_git_snapshots_for_cmd(
            Some(&snap_pre_commit),
            Some(&snap_post_commit),
            "npm run update-report",
        );
        assert!(!unm_commit);
        assert!(
            chg_commit.iter().any(|p| p.ends_with("/playwright-report/index.html")),
            "committed changes to tracked playwright-report/ must remain gated across diff-tree: {:?}",
            chg_commit
        );

        let _ = fs::remove_dir_all(&base);
    }
}
