use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::codex_lane;
use crate::cwg_common;
use crate::cwg_stop;
use crate::rio::{self, json_truthy, resolve_command_cwd, val_to_i64, val_to_str};

fn helium_policy_msg() -> String {
    format!(
        "[Model Policy Guard] Модели Gemini Flash отключены. Используйте `Gemini Helium` с уровнем размышления по сложности задачи: `{}` (атомарный smoke-check, <=150 строк перевода), `{}` (стандартный UI/перевод/разведка), `{}` (сложные многошаговые сценарии и спецификации) или `{}` (тяжёлая отладка состояний и гонок).",
        cwg_common::HELIUM_LOW_MODEL,
        cwg_common::HELIUM_MEDIUM_MODEL,
        cwg_common::HELIUM_HIGH_MODEL,
        cwg_common::HELIUM_XHIGH_MODEL,
    )
}

fn bare_worktree_remove_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bgit(?:\.exe)?\s+(?:[^\n;|&]*\s+)?worktree\s+remove\b")
            .expect("bare_worktree_remove_re")
    })
}

fn destructive_git_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\bgit(?:\.exe)?\s+(?:[^\n;|&]*\s+)?(?:reset\s+--hard|checkout\s+--\s+\.|restore\s+(?:--staged\s+--worktree\s+|--worktree\s+)?\.|clean\s+-[a-zA-Z]*f[a-zA-Z]*)",
        )
        .expect("destructive_git_re")
    })
}

fn is_protected_or_ambiguous_dest(dest: &str) -> bool {
    let trimmed = dest.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    let branch = low.strip_prefix("refs/heads/").unwrap_or(&low);
    if matches!(branch, "main" | "master" | "head" | "@") {
        return true;
    }
    trimmed.chars().any(|c| {
        matches!(
            c,
            '*' | '?' | '[' | '$' | '%' | '`' | '(' | ')' | '{' | '}'
        )
    })
}

fn refspec_destination(refspec: &str) -> (Option<&str>, bool) {
    let (forced, body) = match refspec.strip_prefix('+') {
        Some(rest) => (true, rest),
        None => (false, refspec),
    };
    let dest = body.split_once(':').map(|(_, dst)| dst);
    (dest, forced)
}

fn is_redirection_token(tok: &str) -> (bool, bool) {
    // Returns (is_redir, expects_next_target_arg)
    let t = tok.trim();
    if t.is_empty() {
        return (false, false);
    }
    let rest = t
        .strip_prefix(|c: char| c.is_ascii_digit() || c == '*' || c == '&')
        .unwrap_or(t);
    if let Some(after) = rest
        .strip_prefix(">>")
        .or_else(|| rest.strip_prefix('>'))
        .or_else(|| rest.strip_prefix('<'))
    {
        return (true, after.is_empty());
    }
    (false, false)
}

fn tokenize_shell_statements(cmd: &str) -> Vec<Vec<String>> {
    let mut stmts: Vec<Vec<String>> = Vec::new();
    let mut cur_stmt: Vec<String> = Vec::new();
    let mut cur_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    let flush_tok = |stmt: &mut Vec<String>, tok: &mut String| {
        if !tok.is_empty() {
            stmt.push(std::mem::take(tok));
        }
    };
    let flush_stmt = |stmts: &mut Vec<Vec<String>>, stmt: &mut Vec<String>, tok: &mut String| {
        flush_tok(stmt, tok);
        if !stmt.is_empty() {
            stmts.push(std::mem::take(stmt));
        }
    };

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur_tok.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else {
                cur_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\n' | '\r' | ';' | '|' => flush_stmt(&mut stmts, &mut cur_stmt, &mut cur_tok),
            '&' => {
                // Keep `&` inside redirections like `2>&1`, `*>&1`, `>&2`, `&>file`.
                if cur_tok.ends_with('>') || chars.peek() == Some(&'>') {
                    cur_tok.push('&');
                } else {
                    flush_stmt(&mut stmts, &mut cur_stmt, &mut cur_tok);
                }
            }
            '(' | ')' | '{' | '}' => flush_tok(&mut cur_stmt, &mut cur_tok),
            c if c.is_whitespace() => flush_tok(&mut cur_stmt, &mut cur_tok),
            _ => cur_tok.push(ch),
        }
    }
    flush_stmt(&mut stmts, &mut cur_stmt, &mut cur_tok);
    stmts
}

fn is_git_binary_token(tok: &str) -> bool {
    let base = tok.rsplit(['/', '\\']).next().unwrap_or(tok);
    base.eq_ignore_ascii_case("git") || base.eq_ignore_ascii_case("git.exe")
}

fn is_git_global_value_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-C" | "-c"
            | "--git-dir"
            | "--work-tree"
            | "--namespace"
            | "--super-prefix"
            | "--exec-path"
            | "--config-env"
            | "--list-cmds"
            | "--attr-source"
    )
}

fn is_push_value_long_flag(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    if low.contains('=') || !low.starts_with("--") {
        return false;
    }
    [
        "--repo",
        "--push-option",
        "--receive-pack",
        "--exec",
        "--recurse-submodules",
    ]
    .iter()
    .any(|&full| full.starts_with(low.as_str()) && low.len() >= 5)
}

fn is_unsafe_force_push_args(tokens: &[String]) -> bool {
    let mut has_force_flag = false;
    let mut force_all = false;
    let mut tags_only = false;
    let mut positionals: Vec<&str> = Vec::new();
    let mut skip_next = false;
    let mut after_double_dash = false;

    for raw in tokens {
        let tok = raw.as_str();
        if tok.is_empty() {
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        let (is_redir, expects_arg) = is_redirection_token(tok);
        if is_redir {
            if expects_arg {
                skip_next = true;
            }
            continue;
        }
        if !after_double_dash {
            if tok == "--" {
                after_double_dash = true;
                continue;
            }
            let low = tok.to_ascii_lowercase();
            if low == "--force" {
                has_force_flag = true;
                continue;
            }
            if "--mirror".starts_with(low.as_str()) && low.len() >= 4 {
                // INVARIANT: `git push --mirror` force-updates/deletes all remote refs even without `--force`.
                return true;
            }
            if ("--all".starts_with(low.as_str()) && low.len() >= 4)
                || ("--branches".starts_with(low.as_str()) && low.len() >= 4)
            {
                force_all = true;
                continue;
            }
            if low == "--tags" {
                tags_only = true;
                continue;
            }
            if low == "--no-tags" {
                tags_only = false;
                continue;
            }
            if is_push_value_long_flag(tok) {
                skip_next = true;
                continue;
            }
            if tok.starts_with('-') && !tok.starts_with("--") && tok.len() >= 2 {
                let mut chars = tok[1..].chars().peekable();
                while let Some(c) = chars.next() {
                    if c == 'f' || c == 'F' {
                        has_force_flag = true;
                    } else if c == 'o' {
                        if chars.peek().is_none() {
                            skip_next = true;
                        }
                        break;
                    }
                }
                continue;
            }
            if tok.starts_with('-') {
                continue;
            }
        }
        positionals.push(tok);
    }

    if has_force_flag && force_all {
        return true;
    }

    // INVARIANT: Per git-push(1), positionals[0] is always `<repository>` (even with `--repo`); refspecs start at index 1.
    let refspecs: &[&str] = if positionals.len() >= 2 {
        &positionals[1..]
    } else {
        &[]
    };
    if !refspecs.is_empty() {
        // INVARIANT: Force-push refspecs without explicit `:<dst>` still expand via `remote.<name>.push` in Git; require explicit non-protected `:<dst>`.
        return refspecs.iter().any(|spec| {
            let (dest_opt, plus_forced) = refspec_destination(spec);
            (has_force_flag || plus_forced)
                && dest_opt.is_none_or(is_protected_or_ambiguous_dest)
        });
    }

    // INVARIANT: Implicit `git push --force` / `-f` (without an explicit non-protected literal refspec) fails closed so env/CWD/`--git-dir`/`push.default`/`remote.*.push` overrides cannot overwrite `main`/`master`.
    has_force_flag && !tags_only
}

fn any_force_push_targets_protected(norm_cmd: &str) -> bool {
    for stmt in tokenize_shell_statements(norm_cmd) {
        let mut i = 0;
        while i < stmt.len() {
            if is_git_binary_token(&stmt[i]) {
                let mut j = i + 1;
                while j < stmt.len() {
                    let t = stmt[j].as_str();
                    if is_git_global_value_flag(t) {
                        j += 2;
                        continue;
                    }
                    if t.starts_with('-') {
                        j += 1;
                        continue;
                    }
                    break;
                }
                if j < stmt.len()
                    && stmt[j].eq_ignore_ascii_case("push")
                    && is_unsafe_force_push_args(&stmt[j + 1..])
                {
                    return true;
                }
                i = j + 1;
            } else {
                i += 1;
            }
        }
    }
    false
}

fn cmd_backtick_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"`([A-Za-z0-9_+/=:-])").expect("cmd_backtick_re"))
}

fn abspath_lexical(p: &Path) -> PathBuf {
    rio::resolve_abs_path(p)
}

fn abspath_lexical_str(raw: &str) -> String {
    abspath_lexical(Path::new(raw)).to_string_lossy().into_owned()
}

fn strip_cmd_backticks(text: &str) -> String {
    // SAFETY: Normalize PowerShell backtick-escaped command tokens in `norm_cmd` while `stripped` preserves literal paths.
    if !text.contains('`') {
        return text.to_string();
    }
    cmd_backtick_re().replace_all(text, "$1").into_owned()
}

pub fn guard_shell_command_with_session(
    cmd: &str,
    cwd: &str,
    _session: &str,
) -> (String, Option<String>) {
    let stripped = rio::unwrap_tokenade_command(cmd);
    if stripped.is_empty() {
        return ("allow".to_string(), None);
    }
    let norm_cmd = strip_cmd_backticks(&stripped);

    let low_norm_cmd = norm_cmd.to_lowercase();
    if !low_norm_cmd.contains("git") {
        return ("allow".to_string(), None);
    }
    if bare_worktree_remove_re().is_match(&norm_cmd)
        && !low_norm_cmd.contains("worktree_guard")
        && !low_norm_cmd.contains("worktree-guard")
    {
        let cs_bin = rio::normalize_path(&rio::carbon_stack_bin_path().to_string_lossy());
        return (
            "deny".to_string(),
            Some(format!(
                "[Worktree Safety Guard] Прямой вызов `git worktree remove` на Windows опасен (Git рекурсивно обходит NTFS junctions вроде `node_modules`/`.venv` и может удалить файлы основного дерева, а незакоммиченные правки теряются). Используйте безопасную обёртку: `& \"{}\" worktree-guard remove --worktree <path>`.",
                cs_bin
            )),
        );
    }

    if low_norm_cmd.contains("push") && any_force_push_targets_protected(&norm_cmd) {
        return (
            "deny".to_string(),
            Some(
                "[Git Push Protection] Прямой `git push --force` / `-f` в защищённую ветку (`main`/`master`), `--mirror` или force-push без явного назначения `:<dst>` заблокирован. Укажите явный refspec с не-защищённым назначением (`git push --force origin HEAD:refs/heads/<feature-branch>`) или используйте `--force-with-lease`."
                    .to_string(),
            ),
        );
    }

    if destructive_git_re().is_match(&norm_cmd) {
        let eff_cwd = resolve_command_cwd(&stripped, cwd, "");
        if let Some(git_root) = rio::git_toplevel(&eff_cwd, true) {
            if rio::is_unapproved_home_git_root(&eff_cwd, &git_root)
                && rio::fold_path(&abspath_lexical_str(&eff_cwd)) != rio::fold_path(&git_root)
            {
                return (
                    "deny".to_string(),
                    Some(
                        "[Dirty Worktree Protection] Разрушающая Git-команда запущена во вложенном каталоге без собственного `.git` и поднимется в корневой `$HOME/.git`, что грозит безвозвратной потерей файлов домашнего каталога."
                            .to_string(),
                    ),
                );
            }
            let (rc, st_out, _) = rio::run_git(&git_root, &["status", "--porcelain=v1"], 4.0);
            if (rc == 0 && !st_out.trim().is_empty()) || rc == 124 {
                let cs_bin = rio::normalize_path(&rio::carbon_stack_bin_path().to_string_lossy());
                return (
                    "deny".to_string(),
                    Some(format!(
                        "[Dirty Worktree Protection] Рабочее дерево содержит незакоммиченные изменения, которые будут безвозвратно уничтожены этой командой. Сначала сохраните снимок состояния без изменения индекса: `& \"{}\" worktree-guard snapshot --label before-reset`, либо откатывайте только конкретные собственные хунки.",
                        cs_bin
                    )),
                );
            }
        }
    }

    ("allow".to_string(), None)
}

#[cfg(test)]
pub fn guard_shell_command(cmd: &str, cwd: &str) -> (String, Option<String>) {
    guard_shell_command_with_session(cmd, cwd, "")
}

const MIN_DELEGATION_PROMPT_CHARS: usize = 16;

fn direct_worker_brief(brief: &str, sharded: bool) -> Option<String> {
    let prefix = format!("{}\n\n[Assignment]\n", crate::worker_packets::WORKER_RULES);
    ((!brief.is_empty() || sharded) && !brief.starts_with(&prefix))
        .then(|| format!("{prefix}{brief}"))
}

fn neon_xhigh(model: &str) -> bool {
    model.to_ascii_lowercase().chars().filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>().contains("neonxhigh")
}

pub fn guard_swarm_invocation_with_payload(
    args: &Value,
    payload: Option<&Value>,
) -> (String, Option<String>, Option<Value>) {
    let action = val_to_str(args.get("action")).trim().to_lowercase();
    if action != "add" && action != "model" {
        return ("allow".to_string(), None, None);
    }
    let model = val_to_str(args.get("model")).trim().to_string();
    if !model.is_empty() && cwg_common::is_flash_model(&model) {
        return ("deny".to_string(), Some(helium_policy_msg()), None);
    }
    if model.to_ascii_lowercase().contains("orchestrator") {
        return ("deny".to_string(), Some("[Swarm] Use a direct worker model, typically Gemini Helium High or Medium.".into()), None);
    }
    let wname = val_to_str(args.get("name"));
    let wname_low = wname.trim().to_ascii_lowercase();
    let brief = val_to_str(args.get("brief"));
    let prepared = crate::worker_packets::is_reference(&brief);
    let review_worker = cwg_common::is_review_swarm_worker_with_brief(&wname, Some(args), &brief);
    let sess = payload.map(rio::session_key).unwrap_or_default();
    let tp = payload
        .and_then(|p| p.get("transcriptPath").or_else(|| p.get("transcript_path")))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let simplify_worker = cwg_common::is_simplify_worker_name(&wname_low);
    if prepared && (simplify_worker || review_worker) {
        return ("deny".to_string(), Some("[Swarm] Use the dedicated CWG review brief for this worker.".into()), None);
    }
    if simplify_worker {
        let Some(lane) = cwg_common::canonical_simplify_lane_for_worker(&wname) else {
            return (
                "deny".to_string(),
                Some(format!(
                    "[Code Work Gate] Unrecognized simplify worker name `{}`. Use exact canonical lens worker names: `{}` (STANDARD) or `{}` (HIGH/XHIGH) on {}.",
                    wname.trim(),
                    cwg_common::SIMPLIFY_SWARM_LANE,
                    cwg_common::SIMPLIFY_SWARM_LENSES.join("`, `"),
                    cwg_common::simplify_model_chain_desc(),
                )),
                None,
            );
        };
        if let Some(err) = cwg_stop::simplify_lane_risk_error_for_session(&sess, tp, lane) {
            return ("deny".to_string(), Some(format!("[Code Work Gate] {}", err)), None);
        }
        if let Some(err) =
            cwg_stop::simplify_model_priority_error_for_session(&sess, tp, &model, lane)
        {
            return ("deny".to_string(), Some(format!("[Code Work Gate] {}", err)), None);
        }
        if action == "add" {
            if brief.trim().chars().count() < MIN_DELEGATION_PROMPT_CHARS {
                return (
                    "deny".to_string(),
                    Some(format!(
                        "[Code Work Gate] Simplify worker `{}` brief must include a bounded candidate scope packet (repo/cwd, changed files or diff range, core invariants); PreToolUse injects the fixed Claude prompt automatically.",
                        wname.trim()
                    )),
                    None,
                );
            }
            // INVARIANT: `Stop` independently verifies `[FIXED_SIMPLIFY_LENS: <lane>]` (`has_fixed_prompt`) as backstop.
            let scoped_brief = prepend_scoped_baseline_hint(&sess, tp, &brief);
            if let Some(fixed_brief) =
                cwg_common::build_fixed_simplify_brief(lane, &scoped_brief).filter(|b| b != &brief)
            {
                return ("allow".to_string(), None, Some(json!({"brief": fixed_brief})));
            }
        }
        return ("allow".to_string(), None, None);
    }

    if !review_worker && neon_xhigh(&model) {
        return ("deny".to_string(), Some("[Swarm] Use Helium High or Medium for an ownership slice. Use the CWG route for independent review.".into()), None);
    }
    if action == "add" {
        if payload.is_some() && review_worker {
            if model.is_empty() || model.eq_ignore_ascii_case("inherit") {
                return ("deny".to_string(), Some("[Swarm] Pin the independent reviewer to its CWG fallback model explicitly.".into()), None);
            }
            let min_risk = if wname_low.contains("xhigh")
                || cwg_common::is_review_tier_xhigh(&brief)
            {
                "XHIGH"
            } else {
                ""
            };
            if let Some(err) = cwg_stop::pre_review_simplify_block_for_session(&sess, tp, min_risk)
            {
                return ("deny".to_string(), Some(format!("[Code Work Gate] {}", err)), None);
            }
        }
        if !review_worker {
            if payload.and_then(|p| p.get("modelName")).and_then(Value::as_str).is_some_and(neon_xhigh) {
                return ("deny".to_string(), Some("[Swarm preflight] Switch the parent from Neon XHigh to Neon High or Helium, then resume the phase once.".into()), None);
            }
            let mut changes = Map::new();
            if model.is_empty() || model.eq_ignore_ascii_case("inherit") {
                changes.insert("model".into(), json!(cwg_common::HELIUM_HIGH_MODEL));
            }
            let sharded = args.get("tasks").and_then(Value::as_array).is_some_and(|tasks| !tasks.is_empty());
            let aligned = if prepared {
                let result = if sharded || val_to_i64(args.get("n")) > 1 {
                    Err("each prepared packet has exactly one worker".to_owned())
                } else if let Some(payload) = payload {
                    crate::worker_packets::resolve(&resolve_brain_root_for_payload(payload), &sess, &wname, &brief)
                } else {
                    Err("worker packet requires the prepare session".to_owned())
                };
                match result {
                    Ok(rendered) => Some(rendered),
                    Err(error) => return ("deny".to_string(), Some(format!("[Swarm packet] {error}. Run swarm-cache prepare --shared-context again.")), None),
                }
            } else {
                direct_worker_brief(&brief, sharded)
            };
            if let Some(aligned) = aligned {
                changes.insert("brief".into(), json!(aligned));
            }
            if !changes.is_empty() {
                return ("allow".to_string(), None, Some(Value::Object(changes)));
            }
        }
    }
    ("allow".to_string(), None, None)
}

#[cfg(test)]
pub fn guard_swarm_invocation(args: &Value) -> (String, Option<String>) {
    let (dec, reason, _) = guard_swarm_invocation_with_payload(args, None);
    (dec, reason)
}

fn active_constraints(cwd: &str, workspace_paths: &[String], session: &str) -> (String, String) {
    crate::continuity_hook::active_constraints(cwd, workspace_paths, None, session)
}

fn prepend_scoped_baseline_hint<'a>(
    sess: &str,
    tp: &str,
    text: &'a str,
) -> std::borrow::Cow<'a, str> {
    if !text.contains(crate::codex_lane::SCOPED_BASELINE_HINT_PREFIX) {
        if let Some(hint) = crate::codex_lane::active_scoped_baseline_hint_for_session(sess, tp) {
            return std::borrow::Cow::Owned(format!("{}\n\n{}", hint, text));
        }
    }
    std::borrow::Cow::Borrowed(text)
}

pub fn guard_subagent_invocation_with_payload(
    payload: &Value,
    args: &Value,
) -> (String, Option<String>, Option<Value>) {
    let transcript_path = payload
        .get("transcriptPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let prompt = val_to_str(args.get("Prompt")).trim().to_string();
    let req_model = val_to_str(args.get("Model")).trim().to_lowercase();
    let sub_type = val_to_str(args.get("TypeName")).trim().to_lowercase();
    let base_sub_type = sub_type.rsplit(':').next().unwrap_or("");

    if !req_model.is_empty() && cwg_common::is_flash_model(&req_model) {
        let suffix = if base_sub_type == "browser" {
            "Для `browser` запустите swarm-воркера на `gemini-helium-<low|medium|high|xhigh>`, который вызовет `invoke_subagent(TypeName='browser', Model='inherit')` (либо передайте `Model='inherit'` внутри Helium-сессии)."
        } else {
            "Запустите задачу через `swarm(action='add', model='gemini-helium-<low|medium|high|xhigh>')` или передайте `Model='inherit'` внутри Helium-сессии."
        };
        return (
            "deny".to_string(),
            Some(format!("{} {}", helium_policy_msg(), suffix)),
            None,
        );
    }

    let steps_head = rio::read_transcript_head(transcript_path, 8);
    let is_delegated = rio::is_subagent_session(transcript_path, Some(&steps_head));
    let conv_id = payload
        .get("conversationId")
        .or_else(|| payload.get("session_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let is_swarm_worker =
        rio::swarm_worker_model(transcript_path, Some(&steps_head), conv_id).is_some();
    if is_swarm_worker && req_model.contains("orchestrator") {
        return ("deny".to_string(), Some("[Swarm] Use a direct model for delegated work inside this worker.".into()), None);
    }

    let allow_swarm_delegation = is_swarm_worker
        && (req_model.is_empty() || req_model == "inherit")
        && base_sub_type == "browser";
    if is_delegated && !allow_swarm_delegation && !prompt.contains("[allow-nested-subagent]") {
        return (
            "deny".to_string(),
            Some(
                "[Subagent Nesting Guard] Вложенный запуск субагента изнутри субагента заблокирован во избежание каскадного размножения контекстов. Завершите свою ограниченную задачу и верните результат родительскому агенту."
                    .to_string(),
            ),
            None,
        );
    }

    if prompt.chars().count() < MIN_DELEGATION_PROMPT_CHARS {
        return (
            "deny".to_string(),
            Some(
                "[Subagent Delegation Guard] Промпт субагента слишком короткий и не содержит границ задачи и ожидаемого результата."
                    .to_string(),
            ),
            None,
        );
    }

    let mut eff_prompt = prompt.to_string();
    let mut prompt_changed = false;

    if cwg_common::SIMPLIFY_REVIEWERS.contains(&base_sub_type) {
        let sess = rio::session_key(payload);
        if let Some(err) =
            cwg_stop::simplify_lane_risk_error_for_session(&sess, transcript_path, base_sub_type)
        {
            return (
                "deny".to_string(),
                Some(format!("[Code Work Gate] {}", err)),
                None,
            );
        }
        if let Some(err) =
            cwg_stop::simplify_native_fallback_error_for_session(&sess, transcript_path, base_sub_type)
        {
            return (
                "deny".to_string(),
                Some(format!("[Code Work Gate] {}", err)),
                None,
            );
        }
        if let std::borrow::Cow::Owned(scoped) =
            prepend_scoped_baseline_hint(&sess, transcript_path, &eff_prompt)
        {
            eff_prompt = scoped;
            prompt_changed = true;
        }
    }

    if codex_lane::NATIVE_REVIEWERS.contains(&base_sub_type) {
        let sess = rio::session_key(payload);
        let min_risk = if base_sub_type == codex_lane::XHIGH_NATIVE_REVIEWER {
            "XHIGH"
        } else {
            ""
        };
        if let Some(err) =
            cwg_stop::pre_review_simplify_block_for_session(&sess, transcript_path, min_risk)
        {
            return (
                "deny".to_string(),
                Some(format!("[Code Work Gate] {}", err)),
                None,
            );
        }
    }

    if !eff_prompt.contains("[Canonical Constraints]") {
        let eff_cwd = rio::effective_cwd(payload);
        let wps: Vec<String> = payload
            .get("workspacePaths")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let session = rio::session_key(payload);
        let (active_req, cancelled_req) = active_constraints(&eff_cwd, &wps, &session);
        let mut extra_lines = Vec::new();
        if !active_req.is_empty() {
            extra_lines.push(format!("- Active Requirements: {}", active_req));
        }
        if !cancelled_req.is_empty() {
            extra_lines.push(format!("- Cancelled / Do NOT Reintroduce: {}", cancelled_req));
        }
        if !extra_lines.is_empty() {
            eff_prompt = format!(
                "{}\n\n[Canonical Constraints]\n{}",
                eff_prompt,
                extra_lines.join("\n")
            );
            prompt_changed = true;
        }
    }

    if prompt_changed {
        return ("allow".to_string(), None, Some(json!({"Prompt": eff_prompt})));
    }
    ("allow".to_string(), None, None)
}

#[cfg(test)]
pub fn guard_subagent_invocation(args: &Value) -> (String, Option<String>) {
    let empty_payload = Value::Object(Map::new());
    let (dec, reason, _) = guard_subagent_invocation_with_payload(&empty_payload, args);
    (dec, reason)
}

pub(crate) fn resolve_brain_root_for_payload(payload: &Value) -> PathBuf {
    if let Some(tp) = payload.get("transcriptPath").and_then(|v| v.as_str()) {
        if !tp.is_empty() {
            let p = fs::canonicalize(tp).unwrap_or_else(|_| abspath_lexical(Path::new(tp)));
            let is_sysgen = p
                .ancestors()
                .nth(2)
                .and_then(|a| a.file_name())
                .and_then(|n| n.to_str())
                == Some(".system_generated");
            if is_sysgen {
                if let Some(brain) = p.ancestors().nth(4) {
                    return brain.to_path_buf();
                }
            }
        }
    }
    rio::resolve_brain_root("")
}

fn worker_turn_after_wake(brain_root: &Path, minfo: &Value, last_assign_seq: i64) -> Option<(Value, bool)> {
    let w_cid = minfo
        .get("conversation_id")
        .or_else(|| minfo.get("conversationId"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if w_cid.is_empty() {
        return None;
    }
    let tp = rio::member_transcript_path(brain_root, w_cid);
    let w_steps = rio::read_transcript_steps(&tp.to_string_lossy(), 60);
    if w_steps.is_empty() {
        return None;
    }
    let turn = rio::inspect_worker_turn_after_wake(&w_steps, last_assign_seq);
    // INVARIANT: An earlier error followed by recovery work (peer post / tool calls) is NOT terminal; treat error as terminal ONLY when the latest transcript step itself is an error.
    let last_step_is_error = w_steps.last().is_some_and(|st| {
        let ssource = st.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let stype = st.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let sstatus = st.get("status").and_then(|v| v.as_str()).unwrap_or("");
        stype == "ERROR_MESSAGE" || (ssource == "MODEL" && stype != "GENERIC" && sstatus == "ERROR")
    });
    Some((turn, last_step_is_error))
}

fn turn_is_terminally_finished(turn: &Value, last_step_is_error: bool) -> bool {
    let pending_nonempty = turn
        .get("pending_bg")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    if !json_truthy(turn.get("woke_for_assign")) || !json_truthy(turn.get("has_tail")) || pending_nonempty {
        return false;
    }
    last_step_is_error
        || (json_truthy(turn.get("saw_model")) && json_truthy(turn.get("terminal_parked")))
}

fn is_worker_silently_parked(brain_root: &Path, minfo: &Value, last_assign_seq: i64) -> bool {
    let wake_mode = val_to_str(minfo.get("wake_mode")).trim().to_lowercase();
    let mstate = val_to_str(minfo.get("state")).trim().to_lowercase();
    let wait_since = val_to_i64(minfo.get("wait_since"));
    if (mstate == "waiting" || matches!(wake_mode.as_str(), "mentions" | "all" | "waiting"))
        && wait_since >= last_assign_seq
    {
        return true;
    }
    let Some((turn, last_err)) = worker_turn_after_wake(brain_root, minfo, last_assign_seq) else {
        return false;
    };
    !json_truthy(turn.get("called_post")) && turn_is_terminally_finished(&turn, last_err)
}

fn is_worker_turn_terminally_parked(brain_root: &Path, minfo: &Value, last_assign_seq: i64) -> bool {
    worker_turn_after_wake(brain_root, minfo, last_assign_seq)
        .is_some_and(|(turn, last_err)| turn_is_terminally_finished(&turn, last_err))
}

pub fn guard_swarm_wait(payload: &Value, args: Option<&Value>) -> (String, Option<String>) {
    // SAFETY: Prevent coordinator deadlock when calling `swarm_wait` after all active workers have already posted, parked without posting, or stalled.
    let tp = payload
        .get("transcriptPath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if rio::is_subagent_session(tp, None) {
        return ("allow".to_string(), None);
    }
    let session = rio::session_key(payload);
    if session.is_empty() || session == "unknown" {
        return ("allow".to_string(), None);
    }
    let brain_root = resolve_brain_root_for_payload(payload);
    let members = rio::load_swarm_members(&brain_root, &session);
    if members.is_empty() {
        return ("allow".to_string(), None);
    }
    let board_path = rio::swarm_dir(&brain_root, &session).join("board.jsonl");
    let raw_board = rio::read_jsonl(&board_path, Some(400));
    if raw_board.is_empty() {
        return ("allow".to_string(), None);
    }

    let eff_args = args.or_else(|| payload.get("toolCall").and_then(|t| t.get("args")));
    let since_val = val_to_i64(eff_args.and_then(|a| a.get("since")));

    let mut active_workers: Vec<String> = Vec::new();
    let mut in_flight: Vec<String> = Vec::new();
    let mut unposted_parked: Vec<String> = Vec::new();

    for (mname, minfo) in &members {
        if !minfo.is_object()
            || rio::is_swarm_role_member(mname, Some(minfo))
            || rio::is_swarm_member_killed(Some(minfo))
        {
            continue;
        }
        active_workers.push(mname.clone());
        let added_by = minfo
            .get("added_by")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (last_assign_seq, last_reply_seq) =
            rio::latest_board_assign_and_reply_seq(&raw_board, mname, added_by);
        if last_assign_seq == 0 || last_reply_seq < last_assign_seq {
            // INVARIANT: Always run transcript-backed silent-park detection before trusting `state == "working"` so a finished worker with stale `members.json` cannot deadlock `swarm_wait`.
            if last_assign_seq > 0 && is_worker_silently_parked(&brain_root, minfo, last_assign_seq)
            {
                unposted_parked.push(mname.clone());
            } else {
                in_flight.push(mname.clone());
            }
        } else {
            let mstate = val_to_str(minfo.get("wake_mode").or_else(|| minfo.get("state")))
                .trim()
                .to_ascii_lowercase();
            // INVARIANT: After a peer-to-peer post (`last_reply_seq >= last_assign_seq`), keep `state == "working"` in-flight ONLY while its transcript has not terminally parked.
            if mstate == "working"
                && !is_worker_turn_terminally_parked(&brain_root, minfo, last_assign_seq)
            {
                in_flight.push(mname.clone());
            }
        }
    }

    if !in_flight.is_empty() {
        let eff_cwd = rio::effective_cwd(payload);
        let empty_act = HashMap::new();
        let stalled = cwg_common::detect_stalled_workers(cwg_common::StallDetectInput {
            members: &members,
            board_messages: &raw_board,
            cwd: &eff_cwd,
            brain_root: Some(&brain_root),
            worker_last_activity: &empty_act,
            in_flight_names: &in_flight,
            now_ts: None,
            timeout_sec: None,
        });
        if !stalled.is_empty() {
            let desc: String = stalled
                .iter()
                .map(|s| {
                    format!(
                        "`{}` ({}s >= {}s)",
                        val_to_str(s.get("worker")),
                        val_to_str(s.get("idle_sec")),
                        val_to_str(s.get("timeout_sec")),
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            return (
                "deny".to_string(),
                Some(format!(
                    "[Swarm Stall Watchdog] Зависли: {}. Проверьте их сводки, адресно разбудите или замените зависших. До смены фазы не повторяйте ожидание.",
                    desc
                )),
            );
        }
    }

    if !active_workers.is_empty() && in_flight.is_empty() {
        let head_seq = raw_board
            .last()
            .and_then(|b| b.get("seq"))
            .and_then(|v| v.as_i64())
            .filter(|&x| x != 0)
            .unwrap_or(raw_board.len() as i64);
        if !unposted_parked.is_empty() {
            let since_note = if since_val > 0 {
                format!(", since={}", since_val)
            } else {
                String::new()
            };
            return (
                "deny".to_string(),
                Some(format!(
                    "[Swarm Wait Guard] head=#{}{}: {} завершили ход в `waiting` без `post_message`. Разбудите через `post_message('@<name> {}')` или замените воркера. До нового задания не повторяйте ожидание.",
                    head_seq,
                    since_note,
                    unposted_parked.join(", "),
                    cwg_common::SWARM_PUBLISH_NUDGE_TEXT,
                )),
            );
        }
        return (
            "deny".to_string(),
            Some(format!(
                "[Swarm Wait Guard] {} уже опубликовали ответы (head=#{}). Один раз прочтите новые записи Board, обработайте фазу и закройте воркеров по правилам CWG. До нового задания не повторяйте ожидание.",
                active_workers.join(", "),
                head_seq,
            )),
        );
    }

    ("allow".to_string(), None)
}

const LARGE_ARTIFACT_BYTES: u64 = 64 * 1024;
const MAX_ARTIFACT_READ_LINES: u64 = 250;

fn artifact_read_targets(args: &Value) -> Vec<(&str, &Value)> {
    let Some(fields) = args.as_object() else { return Vec::new() };
    let mut targets = Vec::new();
    for (name, value) in fields {
        if ["Path", "AbsolutePath", "FilePath", "Paths", "Files"]
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
        {
            if let Some(path) = value.as_str() {
                targets.push((path, args));
            } else if let Some(items) = value.as_array() {
                for item in items {
                    if let Some(path) = item.as_str() {
                        targets.push((path, args));
                    } else {
                        targets.extend(artifact_read_targets(item));
                    }
                }
            }
        }
    }
    targets
}

fn artifact_path(raw: &str, cwd: &str, payload: &Value) -> Option<(PathBuf, PathBuf)> {
    let raw = raw.trim().trim_matches('"');
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() || raw.starts_with("~/") || raw.starts_with("~\\") {
        let path = if path.is_absolute() { path } else { PathBuf::from(rio::normalize_path(raw)) };
        let canonical = fs::canonicalize(&path).ok()?;
        return Some((path, canonical));
    }
    std::iter::once(cwd)
        .chain(payload["workspacePaths"].as_array().into_iter().flatten().filter_map(Value::as_str))
        .chain(payload["artifactDirectoryPath"].as_str())
        .filter(|root| !root.is_empty())
        .find_map(|root| {
            let joined = Path::new(root).join(&path);
            fs::canonicalize(&joined).ok().map(|canonical| (joined, canonical))
        })
}

fn is_raw_system_artifact(path: &Path) -> bool {
    let path = rio::normalize_path(&path.to_string_lossy()).to_ascii_lowercase();
    let mut parts = path.rsplit('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(file), Some("logs"), Some(".system_generated"), _) => {
            file.starts_with("transcript") && file.ends_with(".jsonl")
        }
        (Some("output.txt"), Some(_), Some("steps"), Some(".system_generated")) => true,
        _ => false,
    }
}

fn read_arg_u64(args: &Value, key: &str) -> Option<u64> {
    let value = args.get(key)?;
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

fn read_window(args: &Value) -> Option<u64> {
    let (Some(first), Some(last)) = (read_arg_u64(args, "StartLine"), read_arg_u64(args, "EndLine"))
    else {
        return None;
    };
    (first > 0 && last >= first).then(|| last - first + 1)
}

fn has_narrow_read_window(args: &Value) -> bool {
    read_window(args).is_some_and(|size| size <= MAX_ARTIFACT_READ_LINES)
}

fn rewrite_offset_window(args: &Value) -> Option<Value> {
    if args.get("StartLine").is_some() || args.get("EndLine").is_some() {
        return None;
    }
    let offset = read_arg_u64(args, "offset")?;
    let limit = read_arg_u64(args, "limit")?;
    if !(1..=MAX_ARTIFACT_READ_LINES).contains(&limit) {
        return None;
    }
    let last = offset.checked_add(limit)?;
    let mut mapped = args.as_object()?.clone();
    mapped.remove("offset");
    mapped.remove("limit");
    mapped.insert("StartLine".to_string(), json!(offset + 1));
    mapped.insert("EndLine".to_string(), json!(last));
    Some(Value::Object(mapped))
}

fn is_explicit_visual_request(raw: &str) -> bool {
    static VISUAL: OnceLock<Regex> = OnceLock::new();
    static ACTION: OnceLock<Regex> = OnceLock::new();
    let text = rio::strip_user_request_wrapper(raw);
    VISUAL.get_or_init(|| Regex::new(r"(?i)\b(?:visual|screenshot|image|pdf|visual QA|скриншот\w*|визуальн\w*|изображени\w*|макет\w*|фото\w*)\b|\.(?:png|pdf)\b").unwrap()).is_match(text)
        && ACTION.get_or_init(|| Regex::new(r"(?i)\b(?:inspect|verify|audit|check|open|read|view|look|compare|analy[sz]e|extract|провер\w*|посмотр\w*|прочит\w*|свер\w*|сравн\w*|откро\w*|извл\w*|оцен\w*|разбер\w*|проанализ\w*)\b").unwrap()).is_match(text)
}

fn recently_read_media(
    payload: &Value,
    cwd: &str,
    canonical: &Path,
    metadata: &fs::Metadata,
) -> bool {
    let transcript = payload["transcriptPath"].as_str()
        .or_else(|| payload["transcript_path"].as_str()).unwrap_or_default();
    let mut steps = rio::read_compact_transcript_steps(transcript, 64);
    if steps.is_empty() {
        steps = rio::read_transcript_steps(transcript, 64);
    }
    let step_bound = read_arg_u64(payload, "stepIdx").unwrap_or(u64::MAX);
    let by_index: HashMap<u64, &Value> = steps.iter()
        .filter_map(|step| Some((step["step_index"].as_u64()?, step)))
        .collect();
    let target = rio::fold_path(&canonical.to_string_lossy());
    // The exported result step occupies the next index plus the call's position in the batch.
    // Count only completed results before this hook, including earlier results in the same batch.
    let previously_read = steps.iter().any(|plan| {
        let Some(index) = plan["step_index"].as_u64() else { return false };
        if plan["type"] != "PLANNER_RESPONSE" || index >= step_bound {
            return false;
        }
        plan["tool_calls"].as_array().into_iter().flatten().enumerate().any(|(position, call)| {
            if !matches!(call["name"].as_str(), Some("read_file" | "view_file")) {
                return false;
            }
            let Some(result_idx) = index.checked_add(position as u64 + 1) else { return false };
            let Some(result) = by_index.get(&result_idx) else { return false };
            if result_idx >= step_bound
                || result["status"] != "DONE"
                || !matches!(result["type"].as_str(), Some("GENERIC" | "VIEW_FILE" | "READ_FILE"))
            {
                return false;
            }
            let read_ts = result["created_at"].as_str().map(rio::parse_iso_ts).unwrap_or_default();
            if read_ts > 0.0 && rio::meta_mtime_sec(metadata).is_some_and(|mtime| mtime > read_ts) {
                return false;
            }
            artifact_read_targets(&call["args"]).into_iter().any(|(prior, _)| {
                artifact_path(prior, cwd, payload)
                    .is_some_and(|(_, original)| rio::fold_path(&original.to_string_lossy()) == target)
            })
        })
    });
    if !previously_read {
        return false;
    }
    let request = payload["lastUserInput"].as_str().filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| rio::last_user_input_step(transcript).map(|(_, text)| text));
    !request.as_deref().is_some_and(is_explicit_visual_request)
}

fn guard_artifact_read(
    payload: &Value,
    args: &Value,
    cwd: &str,
) -> (String, Option<String>, Option<Value>) {
    let mut overwrite = None;
    let targets = artifact_read_targets(args);
    let single_target = targets.len() == 1;
    let mut active_coordinator = None;
    let mut over_budget = None;
    for (raw, fields) in targets {
        let Some((path, canonical)) = artifact_path(raw, cwd, payload) else { continue };
        let Ok(metadata) = fs::metadata(&canonical) else { continue };
        let extensions = [&path, &canonical].map(|p| {
            p.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase()
        });
        if metadata.is_file() && extensions.iter().any(|ext| matches!(ext.as_str(),
            "rs" | "py" | "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "go" | "java" | "kt" |
            "cs" | "c" | "cpp" | "h" | "hpp" | "php" | "vue" | "svelte" | "rb" | "swift" |
            "sh" | "ps1" | "sql" | "diff" | "patch" | "log" | "jsonl"
        )) && read_window(fields).is_none_or(|size| size > 40) {
            if *active_coordinator.get_or_insert_with(|| has_active_swarm_workers(payload)) {
                return ("deny".into(), Some(
                    "[Thin Coordinator] Use the worker's Board summary or owned review slice. Find exact lines with rg/Serena and read up to 40 for direct verification.".into()
                ), None);
            }
            if *over_budget.get_or_insert_with(|| crate::cwg_pre_invocation::orchestrator_needs_checkpoint(payload)) {
                return ("deny".into(), Some("[Context budget] Checkpoint and resume with fresh context before broad reads.".into()), None);
            }
        }
        if !metadata.is_file() || metadata.len() <= LARGE_ARTIFACT_BYTES {
            continue;
        }
        if is_raw_system_artifact(&path) || is_raw_system_artifact(&canonical) {
            return ("deny".into(), Some(
                "[Artifact Read Guard] Системный лог больше 64 КиБ. Используйте rg с коротким выводом или выборку строк по ошибке.".into()
            ), None);
        }
        if extensions.iter().any(|ext| matches!(ext.as_str(), "diff" | "patch" | "json" | "log" | "sql" | "csv")) {
            if has_narrow_read_window(fields) {
                continue;
            }
            if single_target && std::ptr::eq(args, fields) {
                overwrite = rewrite_offset_window(args);
                if overwrite.is_some() {
                    continue;
                }
            }
            return ("deny".into(), Some(
                "[Artifact Read Guard] Файл больше 64 КиБ. Сначала найдите строки через rg/Serena, затем укажите StartLine и EndLine (до 250 строк).".into()
            ), None);
        }
        if extensions.iter().any(|ext| matches!(ext.as_str(), "png" | "pdf"))
            && recently_read_media(payload, cwd, &canonical, &metadata)
        {
            return ("deny".into(), Some(
                "[Artifact Read Guard] PNG/PDF уже прочитан. Используйте предыдущий результат. Повтор уместен для явно запрошенной проверки изображения или PDF.".into()
            ), None);
        }
    }
    ("allow".into(), None, overwrite)
}

fn has_active_swarm_workers(payload: &Value) -> bool {
    let session = rio::session_key(payload);
    if session == "unknown" {
        return false;
    }
    let brain = resolve_brain_root_for_payload(payload);
    rio::load_swarm_members(&brain, &session).iter().any(|(name, meta)| {
        !rio::is_swarm_role_member(name, Some(meta))
            && !rio::is_swarm_member_killed(Some(meta))
            && val_to_str(meta.get("wake_mode").or_else(|| meta.get("state"))).eq_ignore_ascii_case("working")
    })
}

pub fn evaluate_pre_tool_use(payload: &Value) -> (String, Option<String>, Option<Value>) {
    let session = rio::session_key(payload);
    let cwd = rio::effective_cwd(payload);
    let tc = payload.get("toolCall").and_then(|v| v.as_object());
    let tool_name = tc
        .and_then(|m| m.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let args = tc
        .and_then(|m| m.get("args"))
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));

    if let Some(reason) = crate::swarm_cache::guard_pending_eviction(payload, tool_name, &args) {
        return ("deny".into(), Some(reason), None);
    }

    let starts_work = match tool_name {
        "swarm" => args.get("action").and_then(Value::as_str).is_some_and(|a| a.eq_ignore_ascii_case("add")),
        "swarm_wait" | "invoke_subagent" | "edit_file" | "replace_file_content" | "multi_replace_file_content" => true,
        _ => false,
    };
    if starts_work && crate::cwg_pre_invocation::orchestrator_needs_checkpoint(payload) {
        return ("deny".into(), Some(
            "[Context budget] Checkpoint and resume with fresh context before more autonomous work. Cleanup and required verification remain available.".into()
        ), None);
    }
    match tool_name {
        "read_file" | "view_file" => return guard_artifact_read(payload, &args, &cwd),
        "run_command" => {
            let cmd = val_to_str(args.get("CommandLine"));
            let (dec, reason) = guard_shell_command_with_session(&cmd, &cwd, &session);
            if dec != "allow" {
                rio::log_hook_event(
                    "hygiene-events",
                    "shell_guard_deny",
                    json!({"session": session, "reason": reason.as_deref().unwrap_or("")}),
                );
                return (dec, reason, None);
            }
        }
        "swarm" => {
            let (dec, reason, overwrite) = guard_swarm_invocation_with_payload(&args, Some(payload));
            if dec != "allow" {
                rio::log_hook_event(
                    "hygiene-events",
                    "model_guard_deny",
                    json!({"session": session, "reason": reason.as_deref().unwrap_or("")}),
                );
                return (dec, reason, None);
            }
            if overwrite.is_some() {
                return ("allow".to_string(), None, overwrite);
            }
        }
        "swarm_wait" => {
            let (dec, reason) = guard_swarm_wait(payload, Some(&args));
            if dec != "allow" {
                rio::log_hook_event(
                    "hygiene-events",
                    "swarm_wait_guard_deny",
                    json!({"session": session, "reason": reason.as_deref().unwrap_or("")}),
                );
                return (dec, reason, None);
            }
        }
        "invoke_subagent" => {
            let (dec, reason, overwrite) = guard_subagent_invocation_with_payload(payload, &args);
            if dec != "allow" {
                let ev = if reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("[Model Policy Guard]")
                {
                    "model_guard_deny"
                } else {
                    "subagent_guard_deny"
                };
                rio::log_hook_event(
                    "hygiene-events",
                    ev,
                    json!({"session": session, "reason": reason.as_deref().unwrap_or("")}),
                );
                return (dec, reason, None);
            }
            if overwrite.is_some() {
                return ("allow".to_string(), None, overwrite);
            }
        }
        _ => {}
    }

    ("allow".to_string(), None, None)
}

pub fn run_cli(_args: &[String]) -> i32 {
    match rio::read_hook_stdin() {
        Ok(payload) => {
            let (decision, reason, overwrite) = evaluate_pre_tool_use(&payload);
            rio::emit_pre_tool(&decision, reason.as_deref(), overwrite);
            0
        }
        Err(err) => {
            rio::log_hook_event(
                "hook-errors",
                "stdin_error",
                json!({"hook": "safety_guards", "error": err}),
            );
            rio::emit_pre_tool("allow", None, None);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    struct HomeGuard(Option<std::ffi::OsString>);

    impl HomeGuard {
        fn enter(temp_home: &Path) -> Self {
            let _ = fs::create_dir_all(temp_home);
            let guard = Self(env::var_os("CARBON_STACK_HOME"));
            unsafe { env::set_var("CARBON_STACK_HOME", temp_home) };
            guard
        }
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => unsafe { env::set_var("CARBON_STACK_HOME", v) },
                None => unsafe { env::remove_var("CARBON_STACK_HOME") },
            }
        }
    }

    struct ReadFixture(PathBuf);

    impl ReadFixture {
        fn new() -> Self {
            let id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = env::temp_dir().join(format!("carbon-read-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        }

        fn evaluate(&self, tool: &str, args: Value) -> (String, Option<String>, Option<Value>) {
            evaluate_pre_tool_use(&json!({
                "cwd": self.0,
                "toolCall": {"name":tool, "args":args}
            }))
        }
    }

    impl Drop for ReadFixture {
        fn drop(&mut self) {
            if self.0.is_absolute() && self.0.parent() == Some(env::temp_dir().as_path()) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn test_read_artifact_guard_denies_large_raw_system_artifacts_even_with_a_range() {
        let fixture = ReadFixture::new();
        let initial = vec![b'x'; 65_537];
        let raw = fixture.file("brain/s/.system_generated/logs/transcript_full.jsonl", &initial);
        let (decision, reason, _) = fixture.evaluate(
            "read_file",
            json!({"Path":raw,"StartLine":5,"EndLine":12}),
        );
        assert_eq!(decision, "deny");
        assert!(reason.unwrap().contains("rg"));
        let step = fixture.file("brain/s/.system_generated/steps/19/output.txt", &initial);
        assert_eq!(
            fixture.evaluate("view_file", json!({"AbsolutePath":step})).0,
            "deny"
        );
        let small = fixture.file("brain/small/.system_generated/logs/transcript.jsonl", b"{}\n");
        assert_eq!(fixture.evaluate("read_file", json!({"Path":small})).0, "allow");
        assert_eq!(fixture.evaluate("grep_search", json!({"Path":raw})).0, "allow");
    }

    #[test]
    fn test_read_artifact_guard_requires_an_effective_bounded_window() {
        let fixture = ReadFixture::new();
        let heavy = vec![b'x'; 70_000];
        let relative = "brain/s/scratch/review_full.diff";
        fixture.file(relative, &heavy);
        let sql = fixture.file("fixtures/seed.SQL", &heavy);
        let ordinary = fixture.file("src/model.rs", &heavy);
        assert_eq!(fixture.evaluate("read_file", json!({"Path":relative})).0, "deny");
        assert_eq!(
            fixture.evaluate("read_file", json!({"Path":relative,"ByteOffset": 900})).0,
            "deny"
        );
        assert_eq!(
            fixture.evaluate("read_file", json!({"Path":relative,"StartLine": 1,"EndLine":251})).0,
            "deny"
        );
        assert_eq!(
            fixture.evaluate("read_file", json!({"Path":relative,"StartLine":"15","EndLine":"264"})).0,
            "allow"
        );
        assert_eq!(
            fixture.evaluate("view_file", json!({"AbsolutePath":sql,"StartLine":2,"EndLine":11})).0,
            "allow"
        );
        assert_eq!(
            fixture.evaluate("read_file", json!({"Paths":[{"Path":ordinary},{"Path":sql}]})).0,
            "deny"
        );
        assert_eq!(
            fixture.evaluate("read_file", json!({"Paths":[
                {"Path":ordinary},{"Path":sql,"StartLine":6,"EndLine":7}
            ]})).0,
            "allow"
        );
        let (decision, _, rewritten) = fixture.evaluate(
            "read_file",
            json!({"Path":relative,"offset":12,"limit":100}),
        );
        assert_eq!(decision, "allow");
        let rewritten = rewritten.expect("normalize convenience alias into supported native fields");
        assert_eq!(rewritten["StartLine"], 13);
        assert_eq!(rewritten["EndLine"], 112);
        assert!(rewritten.get("offset").is_none());
        assert_eq!(
            fixture.evaluate("read_file", json!({"Path":ordinary})).0,
            "allow",
            "regular source reads remain untouched"
        );
    }

    #[test]
    fn test_read_artifact_guard_denies_repeated_media_except_explicit_visual_work() {
        let fixture = ReadFixture::new();
        let screenshot = fixture.file("brain/s/scratch/screen.png", &vec![b'x'; 70_000]);
        let previous = json!({
            "step_index":3, "type":"PLANNER_RESPONSE", "status":"DONE",
            "tool_calls":[{"name":"read_file","args":{"Path":screenshot}}],
        });
        let completed = json!({"step_index":4, "type":"GENERIC", "status":"DONE"});
        let current = json!({
            "step_index":5, "type":"PLANNER_RESPONSE", "status":"DONE",
            "tool_calls":[{"name":"read_file","args":{"Path":screenshot}}],
        });
        let tp = fixture.file(
            ".system_generated/logs/transcript_full.jsonl",
            format!("{current}\n").as_bytes(),
        );
        let mut payload = json!({
            "cwd":fixture.0,"transcriptPath":tp,"stepIdx":6,
            "toolCall":{"name":"read_file","args":{"Path":screenshot}}
        });
        assert_eq!(evaluate_pre_tool_use(&payload).0, "allow");
        fs::write(&tp, format!("{previous}\n{completed}\n{current}\n")).unwrap();
        assert_eq!(evaluate_pre_tool_use(&payload).0, "deny");
        payload["lastUserInput"] = json!("Сравни скриншот с макетом и проверь визуальные отличия.");
        assert_eq!(evaluate_pre_tool_use(&payload).0, "allow");
    }

    #[test]
    fn test_all_regexes_compile() {
        let _ = bare_worktree_remove_re();
        let _ = destructive_git_re();
        let _ = cmd_backtick_re();
    }

    #[test]
    fn test_guard_shell_worktree_and_dirty_protection() {
        let (dec_wt, reason_wt) = guard_shell_command("git worktree remove ../wt-1", ".");
        assert_eq!(dec_wt, "deny");
        assert!(reason_wt.unwrap().contains("Worktree Safety Guard"));

        let (dec_ok, _) = guard_shell_command("git status", ".");
        assert_eq!(dec_ok, "allow");
        assert_eq!(guard_shell_command("cargo test --offline", ".").0, "allow");

        let (dec_fp_main, reason_fp_main) = guard_shell_command("git push --force origin main", ".");
        assert_eq!(dec_fp_main, "deny");
        assert!(reason_fp_main.unwrap().contains("Git Push Protection"));

        // Explicit protected, symbolic, wildcard, dynamic, quoted, short-cluster, and implicit force-push cases must deny.
        for deny_cmd in [
            "git push -f origin master",
            "git push origin main --force; echo ok",
            "git push --fo`rce origin main",
            "git push origin `+main",
            "git push --force origin feat:main",
            "git push --force origin feat/x:refs/heads/main",
            "git push --force origin :main",
            "git push --force origin refs/heads/main",
            "git push --force origin Refs/Heads/main",
            "git push --force publish feat/x",
            "git push --force origin feat/x",
            "git push --force origin release/main",
            "git push origin +main",
            "git push origin +feat/x",
            "git push --force-with-lease --force origin main",
            "git push --force origin main -o push",
            "& \"C:\\Program Files\\Git\\cmd\\git.exe\" push --force origin main",
            "git \"push\" --force origin main",
            "git push -4f origin main",
            "git push -fo foo origin",
            "git push --force --recurse-submodules no origin",
            "git push --force --branches",
            "git push --mirror origin",
            "git push --force --tags --no-tags",
            "git push --force origin HEAD",
            "git push --force origin @",
            "git push --force origin :",
            "git push --force origin refs/heads/*:refs/heads/*",
            "git push --force origin $branch",
            "git push --force",
            "git push -f origin",
            "git push --force origin 2>&1",
            "git push --force --repo=publish",
            "git push --force --repo=foo origin",
            "cd ../repo_main; git push --force",
            "$repo = 'C:\\repos\\release'; git -C $repo push --force",
            "git -C C:\\repos\\feature --git-dir=C:\\repos\\release.git push --force",
            "GIT_DIR=C:\\repos\\release.git git push --force",
            "(git push --force)",
            "$(git push --force origin main)",
        ] {
            assert_eq!(
                guard_shell_command(deny_cmd, ".").0,
                "deny",
                "command must be denied: {}",
                deny_cmd
            );
        }

        // Plain push, --force-with-lease, tags-only, and force-push with explicit concrete non-protected `:<dst>` must allow.
        for allow_cmd in [
            "git push origin main",
            "git push --force-with-lease",
            "git push --force-with-lease origin main",
            "git push --force-with-lease origin feat/test",
            "git push --force --tags",
            "git push -f --tags origin",
            "git push --force origin HEAD:refs/heads/feat/x",
            "git push --force origin feat/x:feat/x",
            "git push --force origin feat/x:feat/x 2>&1",
            "git push --force origin release/main:release/main",
            "git push --force origin main:feat/x",
            "git push --force origin HEAD:feat/x",
            "git push origin +HEAD:refs/heads/feat/x",
            "git checkout main; git push -f origin HEAD:feat/x",
            "git -C /work/main push -f origin HEAD:feat/x",
            "git -C C:\\repos\\feature --git-dir=C:\\repos\\release.git push --force origin HEAD:refs/heads/feat/x",
        ] {
            assert_eq!(
                guard_shell_command(allow_cmd, ".").0,
                "allow",
                "command must be allowed: {}",
                allow_cmd
            );
        }

        let dir = env::temp_dir().join(format!("carbon-sg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir_s = dir.to_string_lossy().into_owned();
        let (rc_init, _, _) = rio::run_git(&dir_s, &["init", "-b", "main"], 5.0);
        if rc_init == 0 {
            fs::write(dir.join("dirty.txt"), "uncommitted\n").unwrap();
            let (dec_dirty, reason_dirty) = guard_shell_command("git reset --hard", &dir_s);
            assert_eq!(dec_dirty, "deny");
            assert!(reason_dirty.unwrap().contains("Dirty Worktree Protection"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_quota_active_coordinator_uses_narrow_source_reads() {
        let fixture = ReadFixture::new();
        let source = fixture.file("workspace/src/main.rs", b"fn main() {}\n");
        let tp = fixture.file("brain/coord/.system_generated/logs/transcript.jsonl",
            b"{\"type\":\"USER_INPUT\",\"source\":\"USER_EXPLICIT\",\"step_index\":0}\n");
        let members = fixture.file("brain/coord/.system_generated/swarm/members.json",
            br#"{"builder":{"wake_mode":"working","phase":"RUNNING"}}"#);
        let mut payload = json!({"conversationId":"coord","transcriptPath":tp,
            "toolCall":{"name":"read_file","args":{"Path":source}}});
        assert_eq!(evaluate_pre_tool_use(&payload).0, "deny");
        payload["toolCall"]["args"]["StartLine"] = json!(1);
        payload["toolCall"]["args"]["EndLine"] = json!(20);
        assert_eq!(evaluate_pre_tool_use(&payload).0, "allow");
        fs::write(&members, br#"{"builder":{"wake_mode":"mentions","phase":"RUNNING"}}"#).unwrap();
        payload["toolCall"]["args"] = json!({"Path":source});
        assert_eq!(evaluate_pre_tool_use(&payload).0, "allow");
    }

    #[test]
    fn test_quota_orchestrator_blocks_cold_work_and_preserves_a_hot_loop() {
        let fixture = ReadFixture::new();
        let now = crate::win32_sqlite::now_sec();
        let trajectory = |start_age, model_ages: &[f64], cached| {
            let ts = |age| crate::win32_sqlite::format_iso_utc(now - age);
            let mut rows = vec![json!({
                "type":"USER_INPUT", "source":"USER_EXPLICIT", "step_index":1, "created_at":ts(start_age)
            })];
            rows.extend(model_ages.iter().enumerate().map(|(i, age)| json!({
                "type":"PLANNER_RESPONSE", "source":"MODEL", "step_index":i+2,
                "created_at":ts(*age), "input_tokens":160000-cached, "cache_read_tokens":cached
            })));
            rows.iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n"
        };
        let hot = trajectory(700.0, &[600.0, 490.0, 380.0, 270.0, 160.0, 40.0], 150_000);
        let tp = fixture.file("brain/coord/.system_generated/logs/transcript.jsonl", hot.as_bytes());
        let payload = json!({"conversationId":"coord","transcriptPath":tp,"modelName":"Orchestrator (Neon)",
            "toolCall":{"name":"swarm","args":{"action":"add","name":"codec","brief":"Own src/codec.rs. Run codec tests."}}});
        assert_eq!(evaluate_pre_tool_use(&payload).0, "allow", "a hot loop can run for over ten minutes");
        let idle = trajectory(400.0, &[320.0, 280.0], 150_000);
        fs::write(&tp, idle).unwrap();
        assert_eq!(evaluate_pre_tool_use(&payload).0, "deny", "a large context after an idle gap needs a checkpoint");
        let cold = trajectory(130.0, &[90.0, 10.0], 79_999);
        fs::write(&tp, &cold).unwrap();
        assert_eq!(evaluate_pre_tool_use(&payload).0, "deny");
        fs::write(&tp, format!("{cold}{{\"type\":\"CHECKPOINT\",\"step_index\":4}}\n")).unwrap();
        assert_eq!(evaluate_pre_tool_use(&payload).0, "allow");
    }

    #[test]
    fn test_quota_swarm_worker_default_is_helium_and_brief_shares_prefix() {
        let payload = json!({"modelName":"Gemini 4 Neon (High)"});
        let launch = |name, brief| {
            guard_swarm_invocation_with_payload(
                &json!({"action":"add","name":name,"brief":brief}),
                Some(&payload),
            )
        };
        let (decision, _, left) = launch("parser", "Own src/parser.rs. Run parser tests.");
        let (_, _, right) = launch("codec", "Own src/codec.rs. Run codec tests.");
        assert_eq!(decision, "allow");
        let left = left.unwrap();
        let right = right.unwrap();
        assert_eq!(left["model"], "gemini-helium-high");
        let left = left["brief"].as_str().unwrap();
        let right = right["brief"].as_str().unwrap();
        assert_eq!(
            left.strip_suffix("Own src/parser.rs. Run parser tests."),
            right.strip_suffix("Own src/codec.rs. Run codec tests.")
        );
        assert!(left.starts_with("[Swarm worker]"));
    }

    #[test]
    fn test_quota_worker_start_checks_parent_and_rejects_nested_orchestration() {
        let add = json!({"action":"add","name":"codec","model":"gemini-helium-medium","brief":"Own src/codec.rs. Run codec tests."});
        let xhigh = json!({"modelName":"Gemini 4 Neon (XHigh)"});
        assert_eq!(guard_swarm_invocation_with_payload(&add, Some(&xhigh)).0, "deny");
        let allowed_parent = json!({"modelName":"Orchestrator (Neon)"});
        assert_eq!(guard_swarm_invocation_with_payload(&add, Some(&allowed_parent)).0, "allow");
        let nested = json!({"action":"model","name":"codec","model":"gemini-pro-orchestrator-neon"});
        assert_eq!(guard_swarm_invocation_with_payload(&nested, Some(&allowed_parent)).0, "deny");
        let expensive = json!({"action":"model","name":"codec","model":"gemini-4-neon-xhigh"});
        assert_eq!(guard_swarm_invocation_with_payload(&expensive, Some(&allowed_parent)).0, "deny");
        let review = json!({"action":"add","name":"review-fixes","brief":"Check codec independently."});
        assert_eq!(guard_swarm_invocation_with_payload(&review, Some(&xhigh)).0, "deny");
    }

    #[test]
    fn test_guard_model_policies_swarm_and_subagent() {
        let (dec_flash_sw, reason_flash_sw) = guard_swarm_invocation(&json!({
            "action": "add",
            "name": "worker-1",
            "model": "gemini-3-flash-lite",
        }));
        assert_eq!(dec_flash_sw, "deny");
        assert!(reason_flash_sw.unwrap().contains("Model Policy Guard"));

        let (dec_non_flash, _) = guard_swarm_invocation(&json!({
            "action": "add",
            "name": "worker-1",
            "model": "gemini-helium-high",
        }));
        assert_eq!(dec_non_flash, "allow");

        let (dec_sub_flash, _) = guard_subagent_invocation(&json!({
            "TypeName": "research",
            "Model": "gemini-3-flash",
            "Prompt": "Inspect codebase callers and report back",
        }));
        assert_eq!(dec_sub_flash, "deny");

        let (dec_sub_short, _) = guard_subagent_invocation(&json!({
            "TypeName": "research",
            "Prompt": "too short",
        }));
        assert_eq!(dec_sub_short, "deny");
    }

    #[test]
    fn test_pre_tool_use_drops_cursor_ownership_and_post_message_and_keeps_wait_guard() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = env::temp_dir().join(format!("carbon-swg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _home_guard = HomeGuard::enter(&root.join("carbon-home"));
        let sid = format!("test-swg-sess-{}", std::process::id());
        let brain_root = root.join("brain");
        let tp = brain_root
            .join(&sid)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        let swarm_path = brain_root
            .join(&sid)
            .join(".system_generated")
            .join("swarm");
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        fs::create_dir_all(&swarm_path).unwrap();
        fs::write(
            &tp,
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"Run\"}\n",
        )
        .unwrap();
        fs::write(
            swarm_path.join("members.json"),
            r#"{"members":{"worker-a":{"role":"worker","state":"waiting"}}}"#,
        )
        .unwrap();
        let mut board_lines = String::new();
        for i in 1..=16 {
            let agent = if i == 1 { "coordinator" } else { "worker-a" };
            let text = if i == 1 { "@worker-a do work" } else { "done" };
            board_lines.push_str(&format!(
                "{{\"seq\":{},\"agent\":\"{}\",\"text\":\"{}\"}}\n",
                i, agent, text
            ));
        }
        fs::write(swarm_path.join("board.jsonl"), &board_lines).unwrap();

        for (tname, args) in [
            ("read_board", json!({})),
            ("post_message", json!({"text": "@worker-a ping"})),
            ("edit_file", json!({"Path": root.join("src/b.rs").to_string_lossy()})),
        ] {
            let payload = json!({
                "conversationId": sid,
                "transcriptPath": tp.to_string_lossy(),
                "toolCall": {"name": tname, "args": args}
            });
            assert_eq!(evaluate_pre_tool_use(&payload).0, "allow");
        }

        let sw_wait = json!({
            "conversationId": sid,
            "transcriptPath": tp.to_string_lossy(),
            "toolCall": {"name": "swarm_wait", "args": {"since": 16}}
        });
        let (dec_wait, reason_wait, _) = evaluate_pre_tool_use(&sw_wait);
        assert_eq!(dec_wait, "deny");
        assert!(reason_wait.unwrap().contains("Swarm Wait Guard"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_guard_swarm_wait_working_after_peer_post_and_waiting_deadlock() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = env::temp_dir().join(format!("carbon-swg-working-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _home_guard = HomeGuard::enter(&root.join("carbon-home"));
        let sid = format!("test-swg-work-{}", std::process::id());
        let brain_root = root.join("brain");
        let tp = brain_root
            .join(&sid)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        let swarm_path = brain_root
            .join(&sid)
            .join(".system_generated")
            .join("swarm");
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        fs::create_dir_all(&swarm_path).unwrap();
        fs::write(
            &tp,
            "{\"step_index\":0,\"source\":\"USER_EXPLICIT\",\"type\":\"USER_INPUT\",\"content\":\"Run\"}\n",
        )
        .unwrap();

        let now_iso = crate::win32_sqlite::format_iso_utc(crate::win32_sqlite::now_sec());
        let fresh_board = format!(
            "{{\"seq\":1,\"agent\":\"coordinator\",\"time\":\"{0}\",\"text\":\"@worker-a implement module and sync with @worker-b\"}}\n\
             {{\"seq\":2,\"agent\":\"worker-a\",\"time\":\"{0}\",\"text\":\"@worker-b schema ready, continuing implementation\"}}\n",
            now_iso
        );
        fs::write(swarm_path.join("board.jsonl"), &fresh_board).unwrap();

        let payload = json!({
            "conversationId": sid,
            "cwd": root.to_string_lossy(),
            "transcriptPath": tp.to_string_lossy(),
        });
        let args = json!({"since": 2});

        // Active worker still in `state == "working"` after a peer-to-peer post (`last_reply_seq >= last_assign_seq`) -> allow.
        fs::write(
            swarm_path.join("members.json"),
            r#"{"members":{"worker-a":{"role":"worker","state":"working"}}}"#,
        )
        .unwrap();
        let (dec_work, reason_work) = guard_swarm_wait(&payload, Some(&args));
        assert_eq!(dec_work, "allow");
        assert!(reason_work.is_none());

        // Same peer-to-peer board once worker finishes into `state == "waiting"` -> deny (deadlock prevention preserved).
        fs::write(
            swarm_path.join("members.json"),
            r#"{"members":{"worker-a":{"role":"worker","state":"waiting"}}}"#,
        )
        .unwrap();
        let (dec_wait, reason_wait) = guard_swarm_wait(&payload, Some(&args));
        assert_eq!(dec_wait, "deny");
        assert!(reason_wait.unwrap().contains("Swarm Wait Guard"));

        // Truly stalled `"working"` worker still triggers `[Swarm Stall Watchdog]`.
        fs::write(
            swarm_path.join("members.json"),
            r#"{"members":{"worker-a":{"role":"worker","state":"working"}}}"#,
        )
        .unwrap();
        let stale_board = concat!(
            "{\"seq\":1,\"agent\":\"coordinator\",\"time\":\"2020-01-01T00:00:00Z\",\"text\":\"@worker-a implement module\"}\n",
            "{\"seq\":2,\"agent\":\"worker-a\",\"time\":\"2020-01-01T00:00:10Z\",\"text\":\"@worker-b schema ready\"}\n"
        );
        fs::write(swarm_path.join("board.jsonl"), stale_board).unwrap();
        let (dec_stall, reason_stall) = guard_swarm_wait(&payload, Some(&args));
        assert_eq!(dec_stall, "deny");
        assert!(reason_stall.unwrap().contains("Swarm Stall Watchdog"));

        // Stale `state == "working"` whose transcript already terminally parked WITHOUT `post_message` -> deny (`Swarm Wait Guard`), NOT allow!
        let w_cid = format!("worker-silent-{}", std::process::id());
        let w_tp = brain_root
            .join(&w_cid)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(w_tp.parent().unwrap()).unwrap();
        let assign_board = format!(
            "{{\"seq\":1,\"agent\":\"coordinator\",\"time\":\"{0}\",\"text\":\"@worker-a finish module\"}}\n",
            now_iso
        );
        fs::write(swarm_path.join("board.jsonl"), &assign_board).unwrap();
        fs::write(
            swarm_path.join("members.json"),
            format!(
                r#"{{"members":{{"worker-a":{{"role":"worker","state":"working","conversation_id":"{}"}}}}}}"#,
                w_cid
            ),
        )
        .unwrap();
        fs::write(
            &w_tp,
            concat!(
                "{\"step_index\":0,\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"status\":\"DONE\",\"content\":\"[swarm] new board message #1\"}\n",
                "{\"step_index\":1,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"Done locally.\",\"tool_calls\":[]}\n"
            ),
        )
        .unwrap();
        let (dec_silent, reason_silent) = guard_swarm_wait(&payload, Some(&json!({"since": 1})));
        assert_eq!(dec_silent, "deny");
        assert!(reason_silent.unwrap().contains("Swarm Wait Guard"));

        // Stale `state == "working"` after a peer post whose transcript ALSO terminally parked -> deny!
        fs::write(swarm_path.join("board.jsonl"), &fresh_board).unwrap();
        fs::write(
            &w_tp,
            concat!(
                "{\"step_index\":0,\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"status\":\"DONE\",\"content\":\"[swarm] new board message #1\"}\n",
                "{\"step_index\":1,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"Posting peer sync.\",\"tool_calls\":[{\"name\":\"post_message\"}]}\n",
                "{\"step_index\":2,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"Finished turn.\",\"tool_calls\":[]}\n"
            ),
        )
        .unwrap();
        let (dec_parked_post, reason_parked_post) = guard_swarm_wait(&payload, Some(&args));
        assert_eq!(dec_parked_post, "deny");
        assert!(reason_parked_post.unwrap().contains("Swarm Wait Guard"));

        // Codex C3 R2 #2: worker recovered after an earlier error, posted a peer message, and is actively continuing work (`state == "working"`, non-terminal latest step) -> MUST allow!
        fs::write(
            &w_tp,
            concat!(
                "{\"step_index\":0,\"source\":\"SYSTEM\",\"type\":\"SYSTEM_MESSAGE\",\"status\":\"DONE\",\"content\":\"[swarm] new board message #1\"}\n",
                "{\"step_index\":1,\"source\":\"MODEL\",\"type\":\"ERROR_MESSAGE\",\"status\":\"ERROR\",\"content\":\"transient tool error\"}\n",
                "{\"step_index\":2,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"Recovered, syncing peer.\",\"tool_calls\":[{\"name\":\"post_message\"}]}\n",
                "{\"step_index\":3,\"source\":\"MODEL\",\"type\":\"PLANNER_RESPONSE\",\"status\":\"DONE\",\"content\":\"Continuing edit.\",\"tool_calls\":[{\"name\":\"edit_file\"}]}\n"
            ),
        )
        .unwrap();
        let (dec_recovered, reason_recovered) = guard_swarm_wait(&payload, Some(&args));
        assert_eq!(dec_recovered, "allow", "recovered working worker must be allowed, got: {:?}", reason_recovered);
        assert!(reason_recovered.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_guard_swarm_simplify_fixed_prompt_injection_and_model_chain() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = env::temp_dir().join(format!("carbon-simp-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _home_guard = HomeGuard::enter(&root.join("carbon-home"));
        let sid = format!("test-simp-guard-{}", std::process::id());
        let brain_root = root.join("brain");
        let tp = brain_root
            .join(&sid)
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        let now_iso = crate::win32_sqlite::format_iso_utc(crate::win32_sqlite::now_sec());
        fs::write(
            &tp,
            format!(
                "{}\n",
                json!({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": now_iso, "content": "simplify"})
            ),
        )
        .unwrap();

        let make_sw_payload = |args: Value| {
            json!({
                "conversationId": sid,
                "transcriptPath": tp.to_string_lossy(),
                "toolCall": {"name": "swarm", "args": args}
            })
        };

        // 1. Primary claude-sonnet-5-5-high -> allow + PreToolUse overwrite injects fixed Claude prompt + [FIXED_SIMPLIFY_LENS: ...].
        let (dec_ok, why_ok, ov_ok) = evaluate_pre_tool_use(&make_sw_payload(json!({
            "action": "add",
            "name": "simplify-reuse",
            "model": cwg_common::SONNET_HIGH_MODEL,
            "brief": "Repo C:/repo, changed rust/src/a.rs, keep API intact."
        })));
        assert_eq!(dec_ok, "allow", "unexpected deny: {:?}", why_ok);
        let injected = ov_ok
            .as_ref()
            .and_then(|v| v.get("brief"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            injected.contains("[FIXED_SIMPLIFY_LENS: simplify-reuse-reviewer]")
                && injected.contains("Repo C:/repo, changed rust/src/a.rs")
                && injected.contains("post_message"),
            "overwrite brief must inject fixed Claude prompt + marker + original scope: {}",
            injected
        );

        // 2. Reject unknown simplify-* worker name, short brief, disallowed models (Opus/Carbon/Flash/empty), and unverified Neon/Helium fallbacks.
        assert_eq!(
            evaluate_pre_tool_use(&make_sw_payload(json!({
                "action": "add", "name": "simplify-custom", "model": cwg_common::SONNET_HIGH_MODEL, "brief": "Repo C:/repo changed files"
            }))).0,
            "deny"
        );
        assert_eq!(
            evaluate_pre_tool_use(&make_sw_payload(json!({
                "action": "add", "name": "simplify-reuse", "model": cwg_common::SONNET_HIGH_MODEL, "brief": "short"
            }))).0,
            "deny"
        );
        for bad_model in ["", cwg_common::OPUS_HIGH_MODEL, cwg_common::CARBON_HIGH_MODEL, "gemini-3-flash", cwg_common::NEON_XHIGH_MODEL, cwg_common::HELIUM_XHIGH_MODEL] {
            let (d, _, _) = evaluate_pre_tool_use(&make_sw_payload(json!({
                "action": "add", "name": "simplify-reuse", "model": bad_model, "brief": "Repo C:/repo changed rust/src/a.rs"
            })));
            assert_eq!(d, "deny", "model `{}` must be denied before outages", bad_model);
        }

        // Native invoke_subagent(simplify-*) must be denied while swarm chain is available.
        let native_payload = json!({
            "conversationId": sid,
            "transcriptPath": tp.to_string_lossy(),
            "toolCall": {"name": "invoke_subagent", "args": {"TypeName": "simplify-reuse-reviewer", "Model": "inherit", "Prompt": "Repo C:/repo changed rust/src/a.rs"}}
        });
        assert_eq!(evaluate_pre_tool_use(&native_payload).0, "deny");

        // 3. After verified Sonnet 0% quota via `swarm(models)` -> Neon allowed (with fixed prompt overwrite), Helium still denied!
        let models_tx = |quotas: Value| -> String {
            format!(
                "{}\n{}\n",
                json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": now_iso, "tool_calls": [{"name": "swarm", "args": {"action": "models", "all": true}}]}),
                json!({"step_index": 2, "source": "SYSTEM", "type": "GENERIC", "status": "DONE", "created_at": now_iso, "content": json!({"models": [cwg_common::SONNET_HIGH_MODEL, cwg_common::NEON_XHIGH_MODEL, cwg_common::HELIUM_XHIGH_MODEL], "quotas": quotas}).to_string()})
            )
        };
        fs::write(&tp, models_tx(json!({cwg_common::SONNET_HIGH_MODEL: {"quota_remaining": "0%"}}))).unwrap();
        let (dec_neon, _, ov_neon) = evaluate_pre_tool_use(&make_sw_payload(json!({
            "action": "add", "name": "simplify-quality", "model": cwg_common::NEON_XHIGH_MODEL, "brief": "Repo C:/repo changed rust/src/a.rs"
        })));
        assert_eq!(dec_neon, "allow");
        assert!(ov_neon.and_then(|v| v.get("brief").and_then(|s| s.as_str()).map(|s| s.contains("[FIXED_SIMPLIFY_LENS: simplify-quality-reviewer]"))).unwrap_or(false));
        assert_eq!(
            evaluate_pre_tool_use(&make_sw_payload(json!({
                "action": "add", "name": "simplify-quality", "model": cwg_common::HELIUM_XHIGH_MODEL, "brief": "Repo C:/repo changed rust/src/a.rs"
            }))).0,
            "deny"
        );

        // 4. After Sonnet + Neon 0% quota -> Helium allowed, native invoke_subagent still denied.
        fs::write(&tp, models_tx(json!({
            cwg_common::SONNET_HIGH_MODEL: {"quota_remaining": "0%"},
            cwg_common::NEON_XHIGH_MODEL: {"quota_remaining": "0%"}
        }))).unwrap();
        assert_eq!(
            evaluate_pre_tool_use(&make_sw_payload(json!({
                "action": "add", "name": "simplify-efficiency", "model": cwg_common::HELIUM_XHIGH_MODEL, "brief": "Repo C:/repo changed rust/src/a.rs"
            }))).0,
            "allow"
        );
        assert_eq!(evaluate_pre_tool_use(&native_payload).0, "deny");

        // 5. After all 3 swarm simplify tiers have 0% quota -> native invoke_subagent last-resort fallback allowed.
        fs::write(&tp, models_tx(json!({
            cwg_common::SONNET_HIGH_MODEL: {"quota_remaining": "0%"},
            cwg_common::NEON_XHIGH_MODEL: {"quota_remaining": "0%"},
            cwg_common::HELIUM_XHIGH_MODEL: {"quota_remaining": "0%"}
        }))).unwrap();
        assert_eq!(evaluate_pre_tool_use(&native_payload).0, "allow");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_simplify_pretooluse_injects_scoped_baseline_into_packet() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let root = env::temp_dir().join(format!("carbon-simp-scope-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let _home_guard = HomeGuard::enter(&root.join("carbon-home"));
        let repo = root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let repo_s = repo.to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&repo_s, &["init"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["config", "user.email", "test@example.com"], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0).0, 0);

        let settled = repo.join("settled.rs");
        let old_f = repo.join("old_impl.rs");
        fs::write(&settled, "pub fn settled_v0() {}\n").unwrap();
        fs::write(&old_f, "pub fn old_v0() {}\n").unwrap();
        assert_eq!(rio::run_git(&repo_s, &["add", "."], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0).0, 0);
        let head1 = rio::run_git(&repo_s, &["rev-parse", "HEAD"], 5.0).1.trim().to_string();

        // Cycle 1 dirty modifications in both `settled.rs` and `old_impl.rs`.
        fs::write(&settled, "pub fn settled_v1() {}\n").unwrap();
        fs::write(&old_f, "pub fn old_v1() {}\n").unwrap();
        let blocked_tree = rio::capture_worktree_tree_oid(&repo_s, 10.0);
        assert!(cwg_common::is_git_oid(&blocked_tree));

        let sid = format!("test-simp-scope-{}", std::process::id());
        let tp = root.join("brain").join(&sid).join(".system_generated").join("logs").join("transcript.jsonl");
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        let now = crate::win32_sqlite::now_sec();
        fs::write(
            &tp,
            format!("{}\n", json!({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "created_at": crate::win32_sqlite::format_iso_utc(now), "content": "fix"})),
        )
        .unwrap();
        let norm_repo = rio::normalize_path(&repo_s);
        let norm_settled = rio::normalize_path(&settled.to_string_lossy());
        let norm_old = rio::normalize_path(&old_f.to_string_lossy());
        rio::write_json(&cwg_common::marker_path(&sid), &json!({
            "session": sid, "first_ts": now - 100.0, "last_durable_ts": now - 5.0,
            "cwd": norm_repo, "git_root": norm_repo,
            "paths": [norm_settled, norm_old],
            "declared_risk": "HIGH", "gate_max_review_rounds": 4, "closed": false,
        })).unwrap();
        let m_cur = rio::read_json(&cwg_common::marker_path(&sid)).unwrap();
        assert!(cwg_common::latch_marker_recovery_reset_for_marker_with_base(&sid, &m_cur, now - 10.0, &blocked_tree));

        // Clean redesign post-blocker: remove `old_impl.rs`, create `new_design.rs`, leave `settled.rs` untouched.
        fs::remove_file(&old_f).unwrap();
        let new_f = repo.join("new_design.rs");
        fs::write(&new_f, "pub fn redesigned_v2() {}\n").unwrap();

        let make_sw = |brief: &str| json!({
            "conversationId": sid,
            "transcriptPath": tp.to_string_lossy(),
            "toolCall": {"name": "swarm", "args": {
                "action": "add", "name": "simplify-reuse-c2",
                "model": cwg_common::SONNET_HIGH_MODEL, "brief": brief
            }}
        });
        let (dec, why, ov) = evaluate_pre_tool_use(&make_sw("Repo change packet for redesign verification"));
        assert_eq!(dec, "allow", "unexpected deny: {:?}", why);
        let injected = ov.as_ref().and_then(|v| v.get("brief")).and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            injected.contains("[FIXED_SIMPLIFY_LENS: simplify-reuse-reviewer]")
                && injected.contains("SCOPED BASELINE (recovery ")
                && injected.contains("old_impl.rs")
                && injected.contains("new_design.rs")
                && !injected.contains("settled.rs"),
            "post-blocker recovery simplify must scope to redesign files and exclude settled.rs: {}",
            injected
        );

        // Next, verify ordinary approved baseline narrowing on dirty uncommitted repo + HEAD commit invalidation.
        let mut clean_m = rio::read_json(&cwg_common::marker_path(&sid)).unwrap();
        clean_m.as_object_mut().unwrap().remove("recovery_cycle_reset");
        rio::write_json(&cwg_common::marker_path(&sid), &clean_m).unwrap();
        crate::codex_lane::save_approved_baseline(&repo_s, &head1, &blocked_tree, &std::collections::HashMap::new(), false);
        let (dec_app, _, ov_app) = evaluate_pre_tool_use(&make_sw("Repo incremental follow-up change packet"));
        assert_eq!(dec_app, "allow");
        let inj_app = ov_app.as_ref().and_then(|v| v.get("brief")).and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            inj_app.contains("SCOPED BASELINE (approved ")
                && inj_app.contains("new_design.rs")
                && !inj_app.contains("settled.rs"),
            "approved baseline must scope simplify to post-approval delta: {}",
            inj_app
        );

        // Finding 4: Escalating via cycle_declared_risk to XHIGH must stop reusing a HIGH-only approved_baseline.
        let mut esc_m = rio::read_json(&cwg_common::marker_path(&sid)).unwrap();
        esc_m["cycle_declared_risk"] = json!({"candidate_first_ts": now - 100.0, "risk": "XHIGH"});
        rio::write_json(&cwg_common::marker_path(&sid), &esc_m).unwrap();
        let (dec_esc, _, ov_esc) = evaluate_pre_tool_use(&make_sw("Escalated XHIGH change packet"));
        assert_eq!(dec_esc, "allow");
        let inj_esc = ov_esc.as_ref().and_then(|v| v.get("brief")).and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            !inj_esc.contains("SCOPED BASELINE ("),
            "XHIGH cycle escalation must not reuse HIGH-only approved_baseline: {}",
            inj_esc
        );
        esc_m.as_object_mut().unwrap().remove("cycle_declared_risk");
        rio::write_json(&cwg_common::marker_path(&sid), &esc_m).unwrap();

        // Finding 5: >24 changed files marks preview truncated and emits full-scope `--no-renames` git diff commands without dropping pathspecs on 9+ secondary files.
        for idx in 0..26 {
            fs::write(repo.join(format!("extra_bulk_{:02}.rs", idx)), format!("pub fn b{}() {{}}\n", idx)).unwrap();
        }
        let sec_repo = root.join("sec_repo");
        fs::create_dir_all(&sec_repo).unwrap();
        let sec_s = sec_repo.to_string_lossy().into_owned();
        assert_eq!(rio::run_git(&sec_s, &["init"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sec_s, &["config", "user.name", "Test"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sec_s, &["config", "user.email", "test@example.com"], 5.0).0, 0);
        assert_eq!(rio::run_git(&sec_s, &["config", "core.autocrlf", "false"], 5.0).0, 0);
        fs::write(sec_repo.join("unrelated_sec.rs"), "pub fn unrel0() {}\n").unwrap();
        assert_eq!(rio::run_git(&sec_s, &["add", "."], 5.0).0, 0);
        assert_eq!(rio::run_git(&sec_s, &["commit", "-m", "init-sec"], 5.0).0, 0);
        fs::write(sec_repo.join("unrelated_sec.rs"), "pub fn unrel_dirty() {}\n").unwrap();
        let mut sec_cand_paths = Vec::new();
        for idx in 0..10 {
            let p = sec_repo.join(format!("sec_cand_{:02}.rs", idx));
            fs::write(&p, format!("pub fn s{}() {{}}\n", idx)).unwrap();
            sec_cand_paths.push(rio::normalize_path(&p.to_string_lossy()));
        }
        let mut bulk_m = rio::read_json(&cwg_common::marker_path(&sid)).unwrap();
        let mut all_paths: Vec<Value> = bulk_m.get("paths").and_then(Value::as_array).cloned().unwrap_or_default();
        for sp in &sec_cand_paths {
            all_paths.push(Value::String(sp.clone()));
        }
        bulk_m["paths"] = Value::Array(all_paths);
        bulk_m["known_git_roots"] = json!([norm_repo, rio::normalize_path(&sec_s)]);
        rio::write_json(&cwg_common::marker_path(&sid), &bulk_m).unwrap();

        let (dec_many, _, ov_many) = evaluate_pre_tool_use(&make_sw("Bulk follow-up change packet"));
        assert_eq!(dec_many, "allow");
        let inj_many = ov_many.as_ref().and_then(|v| v.get("brief")).and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            inj_many.contains("truncated preview: first 24 of")
                && inj_many.contains("Full scope commands:")
                && inj_many.contains("diff --name-only --no-renames")
                && inj_many.contains("-- 'sec_cand_00.rs'")
                && inj_many.contains("'sec_cand_09.rs'")
                && !inj_many.contains("unrelated_sec.rs"),
            "25+ changed paths must warn about truncation and keep --no-renames + unbroken pathspecs across secondary roots: {}",
            inj_many
        );
        rio::write_json(&cwg_common::marker_path(&sid), &esc_m).unwrap();

        // Finding 6: Native fallback invoke_subagent(simplify-*) after all 3 swarm tiers hit 0% quota injects SCOPED BASELINE into Prompt.
        let models_tx = format!(
            "{}\n{}\n",
            json!({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": crate::win32_sqlite::format_iso_utc(now), "tool_calls": [{"name": "swarm", "args": {"action": "models", "all": true}}]}),
            json!({"step_index": 2, "source": "SYSTEM", "type": "GENERIC", "status": "DONE", "created_at": crate::win32_sqlite::format_iso_utc(now), "content": json!({"models": [cwg_common::SONNET_HIGH_MODEL, cwg_common::NEON_XHIGH_MODEL, cwg_common::HELIUM_XHIGH_MODEL], "quotas": {
                cwg_common::SONNET_HIGH_MODEL: {"quota_remaining": "0%"},
                cwg_common::NEON_XHIGH_MODEL: {"quota_remaining": "0%"},
                cwg_common::HELIUM_XHIGH_MODEL: {"quota_remaining": "0%"}
            }}).to_string()})
        );
        fs::write(&tp, models_tx).unwrap();
        let native_sw = json!({
            "conversationId": sid,
            "transcriptPath": tp.to_string_lossy(),
            "toolCall": {"name": "invoke_subagent", "args": {
                "TypeName": "simplify-reuse-reviewer",
                "Model": "inherit",
                "Prompt": "Repo incremental follow-up change packet for native fallback"
            }}
        });
        let (dec_nat, why_nat, ov_nat) = evaluate_pre_tool_use(&native_sw);
        assert_eq!(dec_nat, "allow", "unexpected native fallback deny: {:?}", why_nat);
        let nat_prompt = ov_nat.as_ref().and_then(|v| v.get("Prompt")).and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            nat_prompt.contains("SCOPED BASELINE (approved ")
                && nat_prompt.contains("native fallback"),
            "native simplify fallback must inject SCOPED BASELINE into Prompt: {}",
            nat_prompt
        );

        // Advancing HEAD via commit invalidates prior approved baseline.
        assert_eq!(rio::run_git(&repo_s, &["add", "."], 5.0).0, 0);
        assert_eq!(rio::run_git(&repo_s, &["commit", "-m", "commit-all"], 5.0).0, 0);
        let (dec_comm, _, ov_comm) = evaluate_pre_tool_use(&make_sw("Post-commit follow-up change packet"));
        assert_eq!(dec_comm, "allow");
        let inj_comm = ov_comm.as_ref().and_then(|v| v.get("brief")).and_then(|v| v.as_str()).unwrap_or("");
        assert!(
            !inj_comm.contains("SCOPED BASELINE ("),
            "advancing HEAD must invalidate prior approved baseline: {}",
            inj_comm
        );

        let _ = fs::remove_dir_all(&root);
    }
}
