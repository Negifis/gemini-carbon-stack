use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::chip_hooks;
use crate::code_search;
use crate::codex_lane;
use crate::continuity_hook;
use crate::cwg_common;
use crate::gate_inbox;
use crate::rio;
use crate::swarm_cache;
use crate::win32_sqlite::{run_command_with_job, SqlParam, SqliteConn, SQLITE_OPEN_READONLY};

const HOOK_EVENTS: &[&str] = &[
    "SessionStart",
    "PreInvocation",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];
const REQUIRED_GUARD_TOOLS: &[&str] = &["run_command", "edit_file", "write_file", "swarm_wait"];

fn hook_target_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:bin[/\\]carbon-stack(?:\.exe)?|(?:hooks|tools)[/\\][A-Za-z0-9._-]+\.(?:py|ps1|sh|mjs|js))"#,
        )
        .expect("hook_target_re")
    })
}

fn process_ls_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)language_server").expect("process_ls_re"))
}

pub fn find_agy_cli() -> Option<String> {
    rio::find_agy_cli()
}

fn find_tokenade_bin() -> Option<String> {
    for env_key in ["CARBON_TOKENADE_BIN", "TOKENADE_BIN"] {
        if let Ok(val) = env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && Path::new(trimmed).is_file() {
                return Some(trimmed.to_string());
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = env::var("APPDATA") {
            let trimmed = appdata.trim();
            if !trimmed.is_empty() {
                // INVARIANT: Prefer the compiled Rust `tokenade.exe` binary (~3 ms) over `tokenade.cmd` (~120 ms cmd+node shim).
                let native_exe = PathBuf::from(trimmed)
                    .join("npm")
                    .join("node_modules")
                    .join("@tokenade")
                    .join("cli")
                    .join("node_modules")
                    .join("@tokenade")
                    .join("cli-win32-x64")
                    .join("tokenade.exe");
                if native_exe.is_file() {
                    return Some(native_exe.to_string_lossy().into_owned());
                }
            }
        }
        if let Some(found) = rio::which_in_path("tokenade.exe") {
            return Some(found);
        }
    }
    rio::which_in_path("tokenade")
}

pub fn find_rust_binary() -> Option<String> {
    if let Ok(pure) = env::var("CARBON_PURE_PYTHON") {
        let low = pure.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes") {
            return None;
        }
    }
    if let Ok(ov) = env::var("CARBON_STACK_BIN") {
        let trimmed = ov.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            return Some(trimmed.to_string());
        }
    }
    let exe_name = if cfg!(windows) {
        "carbon-stack.exe"
    } else {
        "carbon-stack"
    };
    let plug_bin = rio::plugin_root().join("bin").join(exe_name);
    if plug_bin.is_file() {
        return Some(plug_bin.to_string_lossy().into_owned());
    }
    if let Ok(cur) = env::current_exe() {
        let low_name = cur
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        if (low_name == exe_name
            || low_name.starts_with("carbon_stack-")
            || low_name.starts_with("carbon-stack-"))
            && cur.is_file()
        {
            return Some(cur.to_string_lossy().into_owned());
        }
    }
    None
}

fn scan_language_server_processes() -> Vec<Value> {
    let mut found: Vec<Value> = Vec::new();
    #[cfg(windows)]
    {
        let args = vec![
            "/FO".to_string(),
            "CSV".to_string(),
            "/NH".to_string(),
        ];
        if let Ok(res) = run_command_with_job("tasklist", &args, None, &[], None, Some(3000)) {
            if !res.timed_out && res.code == 0 {
                for line in res.stdout_str().lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || !process_ls_re().is_match(trimmed) {
                        continue;
                    }
                    let cols: Vec<&str> = trimmed
                        .split(',')
                        .map(|c| c.trim().trim_matches('"'))
                        .collect();
                    let name = cols.first().copied().unwrap_or("language_server");
                    let pid = cols.get(1).and_then(|s| s.parse::<u32>().ok());
                    found.push(json!({ "name": name, "pid": pid }));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(entries) = fs::read_dir("/proc") {
            for ent in entries.flatten() {
                let fname = ent.file_name().to_string_lossy().into_owned();
                if let Ok(pid) = fname.parse::<u32>() {
                    let comm_path = ent.path().join("comm");
                    if let Ok(comm) = fs::read_to_string(comm_path) {
                        let name = comm.trim();
                        if process_ls_re().is_match(name) {
                            found.push(json!({ "name": name, "pid": pid }));
                        }
                    }
                }
            }
        } else if let Ok(res) = run_command_with_job(
            "ps",
            &["-eo".to_string(), "pid,comm".to_string()],
            None,
            &[],
            None,
            Some(3000),
        ) {
            if !res.timed_out && res.code == 0 {
                for line in res.stdout_str().lines() {
                    if process_ls_re().is_match(line) {
                        let mut parts = line.split_whitespace();
                        let pid = parts.next().and_then(|s| s.parse::<u32>().ok());
                        let name = parts.next().unwrap_or("language_server");
                        found.push(json!({ "name": name, "pid": pid }));
                    }
                }
            }
        }
    }
    found
}

fn query_ls_rpc_via_curl(addr: &str, csrf: &str, plugin_name: &str) -> Option<Value> {
    let curl_bin = code_search::which_in_path("curl.exe")
        .or_else(|| code_search::which_in_path("curl"))?;
    let candidates: Vec<String> = if addr.starts_with("http") {
        vec![addr.to_string()]
    } else {
        vec![format!("http://{}", addr), format!("https://{}", addr)]
    };

    for base in candidates {
        let url = format!(
            "{}/exa.language_server_pb.LanguageServerService/GetAllPlugins",
            base.trim_end_matches('/')
        );
        let args = vec![
            "-sS".to_string(),
            "-k".to_string(),
            "--max-time".to_string(),
            "3".to_string(),
            "-X".to_string(),
            "POST".to_string(),
            "-H".to_string(),
            "Content-Type: application/json".to_string(),
            "-H".to_string(),
            "Connect-Protocol-Version: 1".to_string(),
            "-H".to_string(),
            format!("x-codeium-csrf-token: {}", csrf),
            "-d".to_string(),
            "{}".to_string(),
            url,
        ];
        let Ok(res) = run_command_with_job(&curl_bin, &args, None, &[], None, Some(4000)) else {
            continue;
        };
        if res.timed_out || res.code != 0 || res.stdout.is_empty() {
            continue;
        }
        let Ok(body) = serde_json::from_str::<Value>(&res.stdout_str()) else {
            continue;
        };
        let plugins = body
            .get("plugins")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for item in plugins {
            let meta = item.get("plugin").and_then(|v| v.as_object());
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .or_else(|| meta.and_then(|m| m.get("name")).and_then(|v| v.as_str()))
                .or_else(|| item.get("id").and_then(|v| v.as_str()))
                .unwrap_or("");
            if name == plugin_name {
                let plugin_path = item
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or_else(|| meta.and_then(|m| m.get("path")).and_then(|v| v.as_str()))
                    .unwrap_or("");
                let mut rule_triggers = Map::new();
                if let Some(rules_arr) = item.get("rules").and_then(|v| v.as_array()) {
                    for r in rules_arr {
                        if let Some(robj) = r.as_object() {
                            let ps = robj
                                .get("scope")
                                .and_then(|v| v.get("projectScope"))
                                .and_then(|v| v.as_object());
                            let raw_path = ps
                                .and_then(|p| p.get("filePath"))
                                .or_else(|| robj.get("absolutePath"))
                                .or_else(|| robj.get("memoryId"))
                                .or_else(|| robj.get("path"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let rname = robj
                                .get("name")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string())
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    Path::new(raw_path)
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .map(|s| s.to_string())
                                })
                                .unwrap_or_else(|| "?".to_string());
                            let trig = ps
                                .and_then(|p| p.get("trigger"))
                                .or_else(|| robj.get("trigger"))
                                .cloned()
                                .unwrap_or_else(|| Value::String("unknown".to_string()));
                            rule_triggers.insert(rname, trig);
                        }
                    }
                }
                let has_hooks = item.get("hooksJson").is_some()
                    || item.get("hooks").is_some()
                    || (!plugin_path.is_empty()
                        && Path::new(plugin_path).join("hooks.json").is_file());
                return Some(json!({
                    "connected": true,
                    "ingested": true,
                    "enabled": !item.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false),
                    "skills_count": item.get("skills").and_then(|v| v.as_array()).map_or(0, |a| a.len()),
                    "agents_count": item.get("agents").and_then(|v| v.as_array()).map_or(0, |a| a.len()),
                    "rules_count": item.get("rules").and_then(|v| v.as_array()).map_or(0, |a| a.len()),
                    "rule_triggers": rule_triggers,
                    "has_hooks": has_hooks,
                    "errors": item.get("errors").cloned().unwrap_or_else(|| json!([])),
                }));
            }
        }
        return Some(json!({
            "connected": true,
            "ingested": false,
        }));
    }
    None
}

pub fn probe_language_server(plugin_name: &str) -> Value {
    let addr = env::var("ANTIGRAVITY_LS_ADDRESS").unwrap_or_default();
    let csrf = env::var("ANTIGRAVITY_CSRF_TOKEN").unwrap_or_default();
    let processes = scan_language_server_processes();
    let process_running = !processes.is_empty();

    if !addr.trim().is_empty() && !csrf.trim().is_empty() {
        if let Some(mut rpc_info) = query_ls_rpc_via_curl(addr.trim(), csrf.trim(), plugin_name) {
            if let Some(obj) = rpc_info.as_object_mut() {
                obj.insert("process_running".to_string(), json!(process_running));
                obj.insert("processes".to_string(), json!(processes));
            }
            return rpc_info;
        }
        return json!({
            "connected": false,
            "reason": "rpc_unreachable",
            "env_configured": true,
            "process_running": process_running,
            "processes": processes,
        });
    }

    json!({
        "connected": false,
        "reason": "outside_live_ls_env",
        "env_configured": false,
        "process_running": process_running,
        "processes": processes,
    })
}

fn list_skill_names(bundle_dir: &Path) -> Vec<String> {
    let skills_dir = bundle_dir.join("skills");
    let Ok(entries) = fs::read_dir(skills_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().is_dir() && e.path().join("SKILL.md").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

fn list_md_names(dir: &Path, strip_ext: bool) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("md"))
        })
        .filter_map(|p| {
            let target = if strip_ext {
                p.file_stem()
            } else {
                p.file_name()
            };
            target.and_then(|s| s.to_str()).map(|s| s.to_string())
        })
        .collect();
    names.sort();
    names
}

fn collect_hook_commands(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_hook_commands(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(cmd) = map.get("command").and_then(|v| v.as_str()) {
                out.push(cmd.to_string());
            }
            if let Some(inner) = map.get("hooks") {
                collect_hook_commands(inner, out);
            }
        }
        _ => {}
    }
}

fn extract_leading_command_exe(cmd: &str) -> String {
    let s = cmd.trim_start();
    if s.is_empty() {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").to_string();
    }
    if let Some(rest) = s.strip_prefix('\'') {
        return rest.split('\'').next().unwrap_or("").to_string();
    }
    s.split_whitespace().next().unwrap_or("").to_string()
}

fn is_carbon_stack_exe_token(exe: &str) -> bool {
    let norm = exe.replace('\\', "/");
    let fname = norm.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    fname == "carbon-stack" || fname == "carbon-stack.exe"
}

fn is_explicit_abs_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    raw.starts_with('/')
        || raw.starts_with('\\')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'))
        || Path::new(raw).is_absolute()
}

pub(crate) fn inspect_hooks_json_for_os(
    bundle_dir: &Path,
    hooks_val: Option<&Value>,
    is_windows: bool,
) -> (Value, bool, bool) {
    inspect_hooks_json_for_os_with_target(bundle_dir, hooks_val, is_windows, Some(bundle_dir))
}

pub(crate) fn inspect_hooks_json_for_os_with_target(
    bundle_dir: &Path,
    hooks_val: Option<&Value>,
    is_windows: bool,
    expected_target_bundle_dir: Option<&Path>,
) -> (Value, bool, bool) {
    let Some(Value::Object(root)) = hooks_val else {
        return (
            json!({
                "present": false,
                "group": Value::Null,
                "events_present": [],
                "missing_events": HOOK_EVENTS,
                "guards_matcher_ok": false,
                "commands_ok": false,
                "missing_targets": [],
            }),
            false,
            false,
        );
    };

    let mut group_objs: Vec<&serde_json::Map<String, Value>> = Vec::new();
    let mut group_name: Option<String> = None;
    if root.get("carbon-stack").and_then(|v| v.as_object()).is_some() {
        group_name = Some("carbon-stack".to_string());
    } else if root
        .get("safety-and-quality-guards")
        .and_then(|v| v.as_object())
        .is_some()
    {
        group_name = Some("safety-and-quality-guards".to_string());
    }
    for (gkey, gval) in root {
        if let Some(gm) = gval.as_object() {
            if HOOK_EVENTS.iter().any(|ev| gm.contains_key(*ev)) {
                if group_name.is_none() {
                    group_name = Some(gkey.clone());
                }
                group_objs.push(gm);
            }
        }
    }

    let mut events_present: Vec<String> = Vec::new();
    let mut missing_events: Vec<String> = Vec::new();
    let mut commands: Vec<String> = Vec::new();
    let mut matchers_acc: Vec<String> = Vec::new();

    if !group_objs.is_empty() {
        for &ev in HOOK_EVENTS {
            let mut found_ev = false;
            for grp in &group_objs {
                if let Some(ev_val) = grp.get(ev) {
                    if ev_val.as_array().is_some_and(|a| !a.is_empty()) {
                        found_ev = true;
                        collect_hook_commands(ev_val, &mut commands);
                    }
                }
            }
            if found_ev {
                events_present.push(ev.to_string());
            } else {
                missing_events.push(ev.to_string());
            }
        }
        for grp in &group_objs {
            if let Some(pre_arr) = grp.get("PreToolUse").and_then(|v| v.as_array()) {
                for item in pre_arr {
                    if let Some(mstr) = item.get("matcher").and_then(|v| v.as_str()) {
                        matchers_acc.push(mstr.to_string());
                    }
                }
            }
        }
    } else {
        for &ev in HOOK_EVENTS {
            missing_events.push(ev.to_string());
        }
    }
    let safety_matcher = matchers_acc.join("|");

    let guards_matcher_ok = REQUIRED_GUARD_TOOLS
        .iter()
        .all(|t| safety_matcher.contains(t));

    let mut missing_targets: Vec<String> = Vec::new();
    let exp_bundle = expected_target_bundle_dir.unwrap_or(bundle_dir);
    let exp_rel = if is_windows {
        "bin/carbon-stack.exe"
    } else {
        "bin/carbon-stack"
    };
    let exp_abs = rio::resolve_abs_path(&exp_bundle.join(exp_rel));
    let same_bundle = expected_target_bundle_dir.is_none()
        || rio::fold_path(&bundle_dir.to_string_lossy())
            == rio::fold_path(&exp_bundle.to_string_lossy());
    let norm_for_os = |p: &Path| -> String {
        let s = p.to_string_lossy();
        if is_windows {
            rio::fold_path(&s)
        } else {
            rio::normalize_path(&s)
        }
    };
    let check_carbon_bin = |eff_bin: &Path| -> bool {
        let exec_mode_ok =
            is_windows || crate::installer::is_posix_executable_file(eff_bin);
        eff_bin.is_file()
            && fs::metadata(eff_bin).map(|m| m.len() > 0).unwrap_or(false)
            && (is_windows || !crate::installer::has_mz_header(eff_bin))
            && exec_mode_ok
    };

    for cmd in &commands {
        let exe = extract_leading_command_exe(cmd);
        if is_explicit_abs_path(&exe) && is_carbon_stack_exe_token(&exe) {
            let exe_abs = rio::resolve_abs_path(Path::new(&exe));
            let target_matches_bundle = norm_for_os(&exe_abs) == norm_for_os(&exp_abs);
            let eff_bin = if same_bundle {
                exe_abs
            } else {
                bundle_dir.join(exp_rel)
            };
            if !((target_matches_bundle && check_carbon_bin(&eff_bin)) || missing_targets.contains(&exe))
            {
                missing_targets.push(exe);
            }
            continue;
        }
        for mat in hook_target_re().find_iter(cmd) {
            let rel = mat.as_str().replace('\\', "/");
            let candidate = bundle_dir.join(&rel);
            let exists = if rel.to_ascii_lowercase().starts_with("bin/carbon-stack") {
                // INVARIANT: On Unix (`!is_windows`), `hooks.json` must not reference `.exe`, and the exact `candidate` (`bin/carbon-stack`) must exist, be non-empty, lack an `MZ` header, and carry `+x` (`0o111`); on Windows, extensionless `bin/carbon-stack` resolves via `.exe` (`CreateProcessW`).
                let low_rel = rel.to_ascii_lowercase();
                let (rel_ok, eff_bin) = if is_windows {
                    let p = if low_rel.ends_with(".exe") {
                        candidate
                    } else {
                        bundle_dir.join("bin").join("carbon-stack.exe")
                    };
                    (true, p)
                } else {
                    (!low_rel.ends_with(".exe"), candidate)
                };
                rel_ok && check_carbon_bin(&eff_bin)
            } else {
                candidate.is_file()
            };
            if !exists && !missing_targets.contains(&rel) {
                missing_targets.push(rel);
            }
        }
    }

    let commands_ok = !commands.is_empty() && missing_targets.is_empty();
    let info = json!({
        "present": true,
        "group": group_name,
        "events_present": events_present,
        "missing_events": missing_events,
        "guards_matcher_ok": guards_matcher_ok,
        "commands_checked": commands.len(),
        "commands_ok": commands_ok,
        "missing_targets": missing_targets,
    });
    (info, guards_matcher_ok, commands_ok)
}

fn detect_external_nlm_bridge() -> Value {
    let cli = code_search::which_in_path("nlm-memory")
        .or_else(|| code_search::which_in_path("nlm-memory.cmd"));
    let codex_bridge = rio::home_dir().join(".codex").join("notebooklm-sync");
    let bridge_exists = codex_bridge.exists();
    json!({
        "nlm_memory_cli": cli,
        "codex_nlm_bridge_exists": bridge_exists,
        "available": cli.is_some() || bridge_exists,
    })
}

fn memory_stats(cwd: &str) -> Value {
    let pkey = rio::project_key(cwd, &[], "", "");
    let db_file = rio::state_dir().join("memory").join("memory.db");
    let db_path_str = db_file.to_string_lossy().into_owned();
    let bridge = detect_external_nlm_bridge();

    if !db_file.is_file() {
        return json!({
            "db_path": db_path_str,
            "project_key": pkey,
            "total_entries": 0,
            "active_entries": 0,
            "project_active_entries": 0,
            "external_nlm_bridge": bridge,
        });
    }

    match SqliteConn::open(&db_file, SQLITE_OPEN_READONLY) {
        Ok(conn) => {
            let total = conn
                .query("SELECT COUNT(*) FROM memories", &[])
                .ok()
                .and_then(|rows| rows.first().and_then(|r| r.first()).map(|v| v.as_i64()))
                .unwrap_or(0);
            let active = conn
                .query("SELECT COUNT(*) FROM memories WHERE status = 'ACTIVE'", &[])
                .ok()
                .and_then(|rows| rows.first().and_then(|r| r.first()).map(|v| v.as_i64()))
                .unwrap_or(0);
            let proj_active = conn
                .query(
                    "SELECT COUNT(*) FROM memories WHERE status = 'ACTIVE' AND project_key = ?",
                    &[SqlParam::Text(pkey.clone())],
                )
                .ok()
                .and_then(|rows| rows.first().and_then(|r| r.first()).map(|v| v.as_i64()))
                .unwrap_or(0);
            json!({
                "db_path": db_path_str,
                "project_key": pkey,
                "total_entries": total,
                "active_entries": active,
                "project_active_entries": proj_active,
                "external_nlm_bridge": bridge,
            })
        }
        Err(err) => json!({
            "db_path": db_path_str,
            "project_key": pkey,
            "total_entries": 0,
            "active_entries": 0,
            "project_active_entries": 0,
            "read_only_fallback": true,
            "error": err,
            "external_nlm_bridge": bridge,
        }),
    }
}

fn collect_swarm_cache_stats() -> Value {
    let brain_root = swarm_cache::resolve_brain_root("");
    let mut sessions_count: usize = 0;
    if let Ok(entries) = fs::read_dir(&brain_root) {
        for ent in entries.flatten() {
            if ent
                .path()
                .join(".system_generated")
                .join("swarm")
                .join("members.json")
                .is_file()
            {
                sessions_count += 1;
            }
        }
    }
    json!({
        "brain_root": rio::normalize_path(&brain_root.to_string_lossy()),
        "brain_root_exists": brain_root.is_dir(),
        "prompt_cache_ttl_seconds": cwg_common::SWARM_CACHE_SAFE_TTL_SECONDS,
        "swarm_sessions_count": sessions_count,
    })
}

fn collect_continuity_status(eff_cwd: &str) -> Value {
    let cp = continuity_hook::resolve_checkpoint_file(eff_cwd, &[], None, "");
    let ho = continuity_hook::load_handoff(eff_cwd, &[], None, "");
    let handoff_status = ho
        .as_ref()
        .and_then(|v| v.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    json!({
        "checkpoint_exists": cp.is_some(),
        "checkpoint_path": cp.map(|p| rio::normalize_path(&p.to_string_lossy())),
        "handoff_exists": ho.is_some(),
        "handoff_status": handoff_status,
    })
}

fn is_placeholder_secret(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    if v.starts_with('<') && v.ends_with('>') {
        return true;
    }
    // SAFETY: Compare ASCII prefixes on raw bytes so multi-byte UTF-8 secret values can never trigger a slice-boundary panic that leaks the string to stderr.
    let bytes = v.as_bytes();
    bytes
        .get(..5)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"your_"))
        || bytes
            .get(..13)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"replace_with_"))
}

fn read_configured_secret_key_names(path: &Path) -> Vec<String> {
    // SAFETY: Never read or expose secret values — collect strictly valid non-placeholder variable names.
    // INVARIANT: Mirrors placeholder/dotenv clearing semantics of `mcp_env_exec.py:parse_dotenv_text`.
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for line in raw.trim_start_matches('\u{feff}').lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let valid_key = !key.is_empty()
            && (key.as_bytes()[0].is_ascii_alphabetic() || key.as_bytes()[0] == b'_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_key {
            continue;
        }
        let mut val = v.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = val[1..val.len() - 1].trim();
        }
        if is_placeholder_secret(val) {
            keys.remove(key);
        } else {
            keys.insert(key.to_string());
        }
    }
    keys.into_iter().collect()
}

fn find_latest_winget_bins(
    la_dir: &Path,
    prefixes: &[(&'static str, &str)],
) -> BTreeMap<&'static str, PathBuf> {
    let mut best: BTreeMap<&'static str, (String, PathBuf)> = BTreeMap::new();
    let wg_pkgs = la_dir.join("Microsoft").join("WinGet").join("Packages");
    let Ok(entries) = fs::read_dir(&wg_pkgs) else {
        return BTreeMap::new();
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let fname_lossy = fname.to_string_lossy();
        for &(key, pkg_prefix) in prefixes {
            let prefix_bytes = pkg_prefix.as_bytes();
            // SAFETY: Compare ASCII prefix on raw bytes to avoid UTF-8 char-boundary panics on non-ASCII directory names.
            if fname_lossy
                .as_bytes()
                .get(..prefix_bytes.len())
                .is_some_and(|b| b.eq_ignore_ascii_case(prefix_bytes))
            {
                let exe_name = format!("{}.exe", key);
                let cand = ent.path().join(&exe_name);
                if cand.is_file() {
                    let sort_key = fname_lossy.to_ascii_lowercase();
                    let replace = best
                        .get(key)
                        .is_none_or(|(prev_key, _)| sort_key > *prev_key);
                    if replace {
                        best.insert(key, (sort_key, cand));
                    }
                }
            }
        }
    }
    best.into_iter().map(|(k, (_, p))| (k, p)).collect()
}

fn detect_suite_cli(name: &str, fast_paths: &[PathBuf]) -> Option<String> {
    for p in fast_paths {
        if p.is_file() {
            return Some(rio::normalize_path(&p.to_string_lossy()));
        }
    }
    // INVARIANT: `rio::which_in_path` already iterates `PATHEXT` on Windows; avoid redundant `.exe`/`.cmd` rescans.
    rio::which_in_path(name).map(|s| rio::normalize_path(&s))
}

fn collect_hook_error_breakdown(err_records: &[Value]) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for rec in err_records {
        let hook_name = rec
            .get("hook")
            .or_else(|| rec.get("event"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        *counts.entry(hook_name.to_string()).or_insert(0) += 1;
    }
    counts
}

fn is_plugin_disabled_in_config(config_json: Option<&Value>, plugin_name: &str) -> bool {
    let Some(cfg) = config_json else {
        return false;
    };
    if cfg
        .get("plugins")
        .and_then(|p| p.get(plugin_name))
        .and_then(|entry| entry.get("enabled"))
        .and_then(|v| v.as_bool())
        == Some(false)
    {
        return true;
    }
    if cfg
        .get(plugin_name)
        .and_then(|entry| entry.get("enabled"))
        .and_then(|v| v.as_bool())
        == Some(false)
    {
        return true;
    }
    false
}

fn audit_mcp_servers_map(
    servers: &Map<String, Value>,
    prefix: &str,
    non_lazy: &mut BTreeSet<String>,
    per_tool_eager: &mut BTreeSet<String>,
) {
    for (name, cfg) in servers {
        let is_disabled = cfg
            .get("disabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if is_disabled {
            continue;
        }
        let qualified_server = format!("{}{}", prefix, name);
        if cfg.get("eager").and_then(|v| v.as_bool()) != Some(false) {
            non_lazy.insert(qualified_server.clone());
        }
        if let Some(tools) = cfg.get("tools").and_then(|v| v.as_object()) {
            for (tool_name, tool_cfg) in tools {
                let tool_disabled = tool_cfg
                    .get("disabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !tool_disabled
                    && tool_cfg.get("eager").and_then(|v| v.as_bool()) == Some(true)
                {
                    per_tool_eager.insert(format!("{}.{}", qualified_server, tool_name));
                }
            }
        }
    }
}

fn collect_engineering_suite_status(
    gemini_dir: &Path,
    mcp_servers: Option<&Map<String, Value>>,
    err_records: &[Value],
) -> Value {
    let home = rio::home_dir();
    let local_bin = home.join(".local").join("bin");
    let mut active_mcp: Vec<String> = Vec::new();
    let mut disabled_mcp: Vec<String> = Vec::new();
    let mut non_lazy_mcp_set: BTreeSet<String> = BTreeSet::new();
    let mut per_tool_eager_set: BTreeSet<String> = BTreeSet::new();
    let mut checked_mcp_configs: Vec<String> = Vec::new();

    let primary_mcp_path = gemini_dir.join("config").join("mcp_config.json");
    if primary_mcp_path.is_file() {
        checked_mcp_configs.push(rio::normalize_path(&primary_mcp_path.to_string_lossy()));
    }
    if let Some(servers) = mcp_servers {
        for (name, cfg) in servers {
            let is_disabled = cfg
                .get("disabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_disabled {
                disabled_mcp.push(name.clone());
            } else {
                active_mcp.push(name.clone());
            }
        }
        audit_mcp_servers_map(servers, "", &mut non_lazy_mcp_set, &mut per_tool_eager_set);
    }

    for (rel_dir, prefix) in [
        ("antigravity", "antigravity:"),
        ("antigravity-cli", "antigravity-cli:"),
    ] {
        let cfg_path = gemini_dir.join(rel_dir).join("mcp_config.json");
        if cfg_path.is_file() {
            checked_mcp_configs.push(rio::normalize_path(&cfg_path.to_string_lossy()));
            if let Some(val) = rio::read_json(&cfg_path) {
                if let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) {
                    audit_mcp_servers_map(
                        servers,
                        prefix,
                        &mut non_lazy_mcp_set,
                        &mut per_tool_eager_set,
                    );
                }
            }
        }
    }

    let global_cfg_json = rio::read_json(&gemini_dir.join("config").join("config.json"));
    let cli_cfg_json = rio::read_json(&gemini_dir.join("antigravity-cli").join("config.json"));
    let cli_settings_json =
        rio::read_json(&gemini_dir.join("antigravity-cli").join("settings.json"));

    let plugin_roots: Vec<(PathBuf, &str, Vec<Option<&Value>>)> = vec![
        (
            gemini_dir.join("config").join("plugins"),
            "plugin:",
            vec![global_cfg_json.as_ref()],
        ),
        (
            gemini_dir.join("antigravity-cli").join("plugins"),
            "antigravity-cli-plugin:",
            vec![
                cli_cfg_json.as_ref(),
                cli_settings_json.as_ref(),
                global_cfg_json.as_ref(),
            ],
        ),
    ];

    for (plugins_root, prefix_base, disable_cfgs) in plugin_roots {
        if let Ok(rd) = fs::read_dir(&plugins_root) {
            let mut plugin_dirs: Vec<(String, PathBuf)> = rd
                .flatten()
                .filter_map(|ent| {
                    let p = ent.path();
                    if !p.is_dir() {
                        return None;
                    }
                    let name = ent.file_name().to_string_lossy().into_owned();
                    Some((name, p))
                })
                .collect();
            plugin_dirs.sort_by(|a, b| a.0.cmp(&b.0));

            for (plug_name, plug_dir) in plugin_dirs {
                let disabled = disable_cfgs
                    .iter()
                    .any(|cfg_opt| is_plugin_disabled_in_config(*cfg_opt, &plug_name));
                if disabled {
                    continue;
                }
                let prefix = format!("{}{}:", prefix_base, plug_name);
                let plug_mcp = plug_dir.join("mcp_config.json");
                if plug_mcp.is_file() {
                    checked_mcp_configs.push(rio::normalize_path(&plug_mcp.to_string_lossy()));
                    if let Some(val) = rio::read_json(&plug_mcp) {
                        if let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) {
                            audit_mcp_servers_map(
                                servers,
                                &prefix,
                                &mut non_lazy_mcp_set,
                                &mut per_tool_eager_set,
                            );
                        }
                    }
                }
                let plug_ext = plug_dir.join("gemini-extension.json");
                if plug_ext.is_file() {
                    if let Some(val) = rio::read_json(&plug_ext) {
                        if let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) {
                            checked_mcp_configs
                                .push(rio::normalize_path(&plug_ext.to_string_lossy()));
                            audit_mcp_servers_map(
                                servers,
                                &prefix,
                                &mut non_lazy_mcp_set,
                                &mut per_tool_eager_set,
                            );
                        }
                    }
                }
            }
        }
    }

    active_mcp.sort();
    disabled_mcp.sort();
    let non_lazy_mcp_servers: Vec<String> = non_lazy_mcp_set.into_iter().collect();
    let per_tool_eager_mcp: Vec<String> = per_tool_eager_set.into_iter().collect();
    let all_lazy_eager_false = mcp_servers.is_some() && non_lazy_mcp_servers.is_empty();
    let all_tools_lazy_eager_false = all_lazy_eager_false && per_tool_eager_mcp.is_empty();

    let la_dir = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let appdata_dir = env::var_os("APPDATA").map(PathBuf::from);
    let wg_links = la_dir
        .as_ref()
        .map(|d| d.join("Microsoft").join("WinGet").join("Links"));

    let mut drawio_paths = vec![local_bin.join("drawio.cmd")];
    if let Some(ref la) = la_dir {
        drawio_paths.push(la.join("Programs").join("draw.io").join("draw.io.exe"));
    }
    drawio_paths.push(PathBuf::from(r"C:\Program Files\draw.io\draw.io.exe"));

    let mut glab_paths = Vec::new();
    if let Some(ref la) = la_dir {
        glab_paths.push(la.join("Programs").join("glab").join("glab.exe"));
    }
    let npm_bin = appdata_dir.as_ref().map(|ad| ad.join("npm"));
    let npm_cmd = |cmd: &str| npm_bin.as_ref().map(|b| vec![b.join(cmd)]).unwrap_or_default();

    let mut trivy_found: Option<String> = None;
    let mut nomad_found: Option<String> = None;
    for (slot, exe) in [
        (&mut trivy_found, "trivy.exe"),
        (&mut nomad_found, "nomad.exe"),
    ] {
        let cand_local = local_bin.join(exe);
        if cand_local.is_file() {
            *slot = Some(rio::normalize_path(&cand_local.to_string_lossy()));
        } else if let Some(ref links) = wg_links {
            let cand_link = links.join(exe);
            if cand_link.is_file() {
                *slot = Some(rio::normalize_path(&cand_link.to_string_lossy()));
            }
        }
    }
    if let Some(local_app_data) = la_dir.as_ref().filter(|_| trivy_found.is_none() || nomad_found.is_none()) {
        let mut needed: Vec<(&'static str, &'static str)> = Vec::new();
        if trivy_found.is_none() {
            needed.push(("trivy", "AquaSecurity.Trivy"));
        }
        if nomad_found.is_none() {
            needed.push(("nomad", "Hashicorp.Nomad"));
        }
        let wg_hits = find_latest_winget_bins(local_app_data, &needed);
        if trivy_found.is_none() {
            if let Some(p) = wg_hits.get("trivy") {
                trivy_found = Some(rio::normalize_path(&p.to_string_lossy()));
            }
        }
        if nomad_found.is_none() {
            if let Some(p) = wg_hits.get("nomad") {
                nomad_found = Some(rio::normalize_path(&p.to_string_lossy()));
            }
        }
    }

    let bsl_paths = vec![
        local_bin.join("bsl-language-server.cmd"),
        PathBuf::from(r"C:\tools\bsl-language-server\bsl-language-server\bsl-language-server.exe"),
    ];

    let cli_specs = [
        ("codebase-memory-mcp", None, vec![local_bin.join("codebase-memory-mcp.exe")]),
        ("drawio", None, drawio_paths),
        ("d2", None, vec![PathBuf::from(r"C:\Program Files\D2\d2.exe")]),
        ("trivy", trivy_found, vec![]),
        ("nomad", nomad_found, vec![]),
        ("hurl", None, vec![local_bin.join("hurl.exe")]),
        ("schemathesis", None, vec![local_bin.join("schemathesis.exe")]),
        ("newman", None, npm_cmd("newman.cmd")),
        ("ast-grep", None, npm_cmd("ast-grep.cmd")),
        ("glab", None, glab_paths),
        ("bsl-language-server", None, bsl_paths),
        ("odiff", None, npm_cmd("odiff.cmd")),
    ];

    let mut cli_status = Map::new();
    let mut cli_ready: usize = 0;
    for (name, pre_resolved, fast_paths) in cli_specs {
        let found = pre_resolved.or_else(|| detect_suite_cli(name, &fast_paths));
        if found.is_some() {
            cli_ready += 1;
        }
        cli_status.insert(
            name.to_string(),
            found.map(Value::String).unwrap_or(Value::Null),
        );
    }

    let launcher_path = gemini_dir
        .join("config")
        .join("mcp-launchers")
        .join("mcp_env_exec.py");
    let secrets_env_path = gemini_dir.join("secrets").join("mcp-gate.env");
    let configured_secret_keys = read_configured_secret_key_names(&secrets_env_path);

    json!({
        "active_mcp_servers": active_mcp,
        "active_mcp_count": active_mcp.len(),
        "disabled_mcp_servers": disabled_mcp,
        "disabled_mcp_count": disabled_mcp.len(),
        "checked_mcp_configs": checked_mcp_configs,
        "all_lazy_eager_false": all_lazy_eager_false,
        "non_lazy_mcp_servers": non_lazy_mcp_servers,
        "per_tool_eager_mcp": per_tool_eager_mcp,
        "all_tools_lazy_eager_false": all_tools_lazy_eager_false,
        "mcp_env_launcher_present": launcher_path.is_file(),
        "configured_secret_keys": configured_secret_keys,
        "cli_ready": cli_ready,
        "cli_total": cli_status.len(),
        "cli_tools": cli_status,
        "hook_error_breakdown": collect_hook_error_breakdown(err_records),
    })
}

pub fn collect_doctor_report(cwd: &str, plugin_dir: Option<&str>, compact: bool) -> Value {
    collect_doctor_report_for_os(cwd, plugin_dir, compact, None, cfg!(windows), false)
}

pub(crate) fn collect_doctor_report_for_os(
    cwd: &str,
    plugin_dir: Option<&str>,
    compact: bool,
    prevalidated_agy: Option<(bool, String)>,
    is_windows: bool,
    allow_unbuilt_source_bin: bool,
) -> Value {
    let gemini_dir = rio::home_dir().join(".gemini");
    let installed_dir = gemini_dir
        .join("config")
        .join("plugins")
        .join("gemini-carbon-stack");

    let bundle_dir = match plugin_dir {
        Some(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
        _ => {
            if installed_dir.is_dir() {
                installed_dir.clone()
            } else {
                rio::plugin_root()
            }
        }
    };

    let plugin_json = rio::read_json(&bundle_dir.join("plugin.json"));
    let hooks_json_val = rio::read_json(&bundle_dir.join("hooks.json"));
    let skills = list_skill_names(&bundle_dir);
    let agents = list_md_names(&bundle_dir.join("agents"), true);
    let rules = list_md_names(&bundle_dir.join("rules"), false);

    let plugin_manifest = match plugin_json.as_ref().and_then(|v| v.as_object()) {
        Some(obj) => json!({
            "present": true,
            "name": obj.get("name").cloned().unwrap_or(Value::Null),
            "display_name": obj.get("displayName").cloned().unwrap_or(Value::Null),
            "version": obj.get("version").cloned().unwrap_or(Value::Null),
        }),
        None => json!({
            "present": false,
            "name": Value::Null,
            "display_name": Value::Null,
            "version": Value::Null,
        }),
    };

    let (hooks_info, swarm_guards_ok, commands_ok) =
        inspect_hooks_json_for_os(&bundle_dir, hooks_json_val.as_ref(), is_windows);

    let agy_bin = find_agy_cli();
    let mut agy_validate_ok: Option<bool> = None;
    let mut agy_validate_msg = String::new();
    if let Some((ok, msg)) = prevalidated_agy {
        agy_validate_ok = Some(ok);
        agy_validate_msg = msg;
    } else if let Some(ref agy) = agy_bin {
        if bundle_dir.is_dir() {
            let (ok, msg) = crate::installer::run_agy_plugin_validate(agy, &bundle_dir, 10_000);
            agy_validate_ok = Some(ok);
            agy_validate_msg = msg;
        }
    }

    let err_log = rio::state_dir().join("logs").join("hook-errors.jsonl");
    let err_records = rio::read_jsonl(&err_log, None);
    let recent_errors = err_records.len();

    let mcp_cfg_path = gemini_dir.join("config").join("mcp_config.json");
    let mcp_cfg = rio::read_json(&mcp_cfg_path);
    let mcp_servers = mcp_cfg
        .as_ref()
        .and_then(|v| v.get("mcpServers"))
        .and_then(|v| v.as_object());
    let mut mcp_server_names: Vec<String> = mcp_servers
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    mcp_server_names.sort();
    let serena_cfg = mcp_servers.and_then(|m| m.get("serena")).and_then(|v| v.as_object());
    let serena_lazy_filtered = serena_cfg.is_some_and(|s| {
        s.get("eager").and_then(|v| v.as_bool()) == Some(false)
            && s.get("enabledTools")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty())
    });

    let cli_settings_path = gemini_dir.join("antigravity-cli").join("settings.json");
    let cli_settings = rio::read_json(&cli_settings_path);
    let cli_use_g1_credits_safe = cli_settings
        .as_ref()
        .and_then(|v| v.get("useG1Credits"))
        .and_then(|v| v.as_bool())
        == Some(false);

    let token_opt_info = json!({
        "tokenade_cli": find_tokenade_bin(),
        "tokenade_auto_wrap": false,
        "ripgrep_cli": code_search::find_rg(),
        "uvx_cli": code_search::which_in_path("uvx").or_else(|| code_search::which_in_path("uvx.exe")),
        "mcp_servers": mcp_server_names,
        "serena_lazy_filtered": serena_lazy_filtered,
        "cli_use_g1_credits_safe": cli_use_g1_credits_safe,
    });

    let eff_cwd = if cwd.trim().is_empty() {
        env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        cwd.trim().to_string()
    };

    let mem = memory_stats(&eff_cwd);
    let codex_info = json!({
        "binary": codex_lane::find_codex_binary(),
        "breaker": codex_lane::breaker_status(),
    });
    let active_chips = chip_hooks::load_all_cards()
        .into_iter()
        .filter(|c| c.get("status").and_then(|v| v.as_str()) != Some("accepted"))
        .count();

    let handler_sess = gate_inbox::get_handler_session();
    let inbox_summary = gate_inbox::unresolved_summary(&handler_sess);
    let inbox_text = inbox_summary
        .get("summary")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let ls_info = probe_language_server("gemini-carbon-stack");
    let rust_bin = find_rust_binary();

    let swarm_ctl_ok = rust_bin.is_some();
    let swarm_skill_ok = skills.iter().any(|s| s == "swarm-orchestration");

    let git_check_dir = PathBuf::from(&eff_cwd);
    let mut gitignore_file = git_check_dir.join(".gitignore");
    if !gitignore_file.is_file() {
        if let Some(parent) = bundle_dir.parent() {
            let parent_gi = parent.join(".gitignore");
            if parent_gi.is_file() {
                gitignore_file = parent_gi;
            }
        }
    }
    let gitignore_has_swarm = if gitignore_file.is_file() {
        fs::read_to_string(&gitignore_file)
            .map(|txt| txt.contains(".swarm/"))
            .unwrap_or(false)
    } else {
        false
    };

    let swarm_v2_info = json!({
        "swarm_ctl": swarm_ctl_ok,
        "swarm_orchestration_skill": swarm_skill_ok,
        "guards_matcher_ok": swarm_guards_ok,
        "cursor_threshold": cwg_common::BOARD_CURSOR_THRESHOLD,
        "stall_timeout_sec": cwg_common::swarm_stall_timeout_sec(),
        "gitignore_has_swarm": gitignore_has_swarm,
    });

    let hook_groups_count = hooks_json_val
        .as_ref()
        .and_then(|v| v.as_object())
        .map_or(0, |m| m.len());

    let ok = plugin_json.as_ref().is_some_and(|v| v.is_object())
        && hooks_json_val.as_ref().is_some_and(|v| v.is_object())
        && (commands_ok || allow_unbuilt_source_bin)
        && skills.len() >= 10
        && agents.len() >= 4
        && !rules.is_empty()
        && swarm_ctl_ok
        && swarm_skill_ok
        && swarm_guards_ok
        && agy_validate_ok != Some(false);

    let mut report = Map::new();
    report.insert("ok".to_string(), json!(ok));
    report.insert(
        "installed_in_global_config".to_string(),
        json!(installed_dir.is_dir()),
    );
    report.insert(
        "bundle_dir".to_string(),
        json!(rio::normalize_path(&bundle_dir.to_string_lossy())),
    );
    report.insert(
        "stack_home".to_string(),
        json!(rio::normalize_path(&rio::stack_home().to_string_lossy())),
    );
    report.insert(
        "rust_engine".to_string(),
        json!({
            "available": rust_bin.is_some(),
            "binary": rust_bin,
            "version": env!("CARGO_PKG_VERSION"),
        }),
    );
    report.insert("agy_cli".to_string(), json!(agy_bin));
    report.insert(
        "agy_plugin_validate".to_string(),
        json!({
            "ok": agy_validate_ok,
            "output": agy_validate_msg,
        }),
    );
    report.insert("language_server".to_string(), ls_info);
    report.insert("plugin_manifest".to_string(), plugin_manifest);
    report.insert("hooks_json".to_string(), hooks_info);
    report.insert(
        "counts".to_string(),
        json!({
            "hook_groups": hook_groups_count,
            "skills": skills.len(),
            "agents": agents.len(),
            "rules": rules.len(),
        }),
    );
    report.insert("rules".to_string(), json!(rules));
    report.insert("swarm_v2".to_string(), swarm_v2_info);
    report.insert("codex_lane".to_string(), codex_info);
    report.insert("continuity".to_string(), collect_continuity_status(&eff_cwd));
    report.insert("swarm_cache".to_string(), collect_swarm_cache_stats());
    report.insert("token_optimization".to_string(), token_opt_info);
    report.insert("memory".to_string(), mem);
    report.insert("active_chips".to_string(), json!(active_chips));
    report.insert(
        "gate_anomaly_handler".to_string(),
        if handler_sess.is_empty() {
            Value::Null
        } else {
            Value::String(handler_sess)
        },
    );
    report.insert(
        "gate_inbox".to_string(),
        Value::String(if inbox_text.is_empty() {
            "clean".to_string()
        } else {
            inbox_text.to_string()
        }),
    );
    report.insert("gate_inbox_summary".to_string(), inbox_summary);
    report.insert("logged_hook_errors".to_string(), json!(recent_errors));

    if !compact || !ok {
        report.insert("skills".to_string(), json!(skills));
        report.insert("agents".to_string(), json!(agents));
        report.insert(
            "engineering_suite".to_string(),
            collect_engineering_suite_status(&gemini_dir, mcp_servers, &err_records),
        );
        let mut neon_levels = BTreeMap::new();
        neon_levels.insert("low", cwg_common::NEON_LOW_MODEL);
        neon_levels.insert("medium", cwg_common::NEON_MEDIUM_MODEL);
        neon_levels.insert("high", cwg_common::NEON_HIGH_MODEL);
        neon_levels.insert("xhigh", cwg_common::NEON_XHIGH_MODEL);
        let mut helium_levels = BTreeMap::new();
        helium_levels.insert("low", cwg_common::HELIUM_LOW_MODEL);
        helium_levels.insert("medium", cwg_common::HELIUM_MEDIUM_MODEL);
        helium_levels.insert("high", cwg_common::HELIUM_HIGH_MODEL);
        helium_levels.insert("xhigh", cwg_common::HELIUM_XHIGH_MODEL);
        let max_rounds = cwg_common::MAX_ORDINARY_REVIEW_ROUNDS;
        let max_closure = cwg_common::MAX_CLOSURE_PASSES_PER_CYCLE;
        let plugin_agents: BTreeSet<&str> = codex_lane::NATIVE_REVIEWERS
            .iter()
            .copied()
            .chain(cwg_common::SIMPLIFY_REVIEWERS.iter().copied())
            .chain(["code-explorer", "translator"])
            .collect();
        report.insert(
            "model_routing".to_string(),
            json!({
                "coordinator": cwg_common::ORCHESTRATOR_NEON_MODEL,
                "coordinator_scope": "native Antigravity Orchestrator (Neon/Carbon planner + Helium/Neon executor) for everyday engineering; use direct Neon/Carbon for deep architecture and Codex review fixes",
                "direct_engineering": {
                    "architecture_and_review_fixes": [
                        cwg_common::NEON_HIGH_MODEL,
                        cwg_common::NEON_XHIGH_MODEL,
                        cwg_common::CARBON_HIGH_MODEL,
                    ],
                    "orchestrator_default": cwg_common::ORCHESTRATOR_NEON_MODEL,
                },
                "pipeline_order": format!(
                    "unittest -> mandatory simplify (STANDARD: 1x {}; HIGH/XHIGH: 3 parallel fixed lenses [{}] via swarm {} -> {} -> {} before review) -> primary review (1..{}) -> APPROVED | (Round {} ESCALATE -> mandatory research -> fix + re-test -> <={} --closure passes); if blocked/exhausted -> fresh recovery cycle (docs/web research -> clean fix/redesign -> tests -> fresh simplify -> --fresh-cycle); draft-blocked ONLY on objective external blocker",
                    cwg_common::SIMPLIFY_SWARM_LANE,
                    cwg_common::SIMPLIFY_SWARM_LENSES.join(", "),
                    cwg_common::SONNET_HIGH_MODEL,
                    cwg_common::NEON_XHIGH_MODEL,
                    cwg_common::HELIUM_XHIGH_MODEL,
                    max_rounds, max_rounds, max_closure
                ),
                "mandatory_simplify": {
                    "enforcement": "PreToolUse fixed-prompt injection + model priority guard + hard Stop gate + Round 1 codex-lane pre-review guard",
                    "primary_model": cwg_common::SONNET_HIGH_MODEL,
                    "fallback_model": cwg_common::NEON_XHIGH_MODEL,
                    "secondary_fallback_model": cwg_common::HELIUM_XHIGH_MODEL,
                    "standard": cwg_common::SIMPLIFY_SWARM_LANE,
                    "high_and_xhigh": cwg_common::SIMPLIFY_SWARM_LENSES,
                    "canonical_lanes": {
                        "standard": cwg_common::SIMPLIFY_LANE,
                        "high_and_xhigh": cwg_common::SIMPLIFY_LENSES,
                    },
                    "fixed_prompts_source": "plugin/agents/simplify-*.md (embedded + injected via PreToolUse overwrite)",
                    "invocation": format!(
                        "swarm(action='add', name='{}'|'{}', model='{}' -> fallback '{}' -> '{}', brief='<scope packet>'); kill workers after completion; invoke_subagent(TypeName='simplify-*', Model='inherit') only after all 3 swarm tiers fail",
                        cwg_common::SIMPLIFY_SWARM_LANE,
                        cwg_common::SIMPLIFY_SWARM_LENSES.join("|"),
                        cwg_common::SONNET_HIGH_MODEL,
                        cwg_common::NEON_XHIGH_MODEL,
                        cwg_common::HELIUM_XHIGH_MODEL,
                    ),
                },
                "plugin_agents": plugin_agents,
                "external_review": format!(
                    "codex-cli (HIGH: {} medium, XHIGH: {} ultra; 1..{} rounds in one session; after Round {} ESCALATE: mandatory research -> fix + re-test -> <={} --closure passes; if blocked/exhausted: 5-step recovery cycle + --fresh-cycle; draft-blocked ONLY on objective external blocker)",
                    cwg_common::CODEX_SOL_MODEL, cwg_common::CODEX_ASTRA_MODEL, max_rounds, max_rounds, max_closure
                ),
                "internal_review": {
                    "primary_model": cwg_common::OPUS_HIGH_MODEL,
                    "high_escalation_model": cwg_common::NEON_XHIGH_MODEL,
                    "xhigh_escalation_model": cwg_common::CARBON_HIGH_MODEL,
                },
                "neon_swarm": {
                    "models_by_complexity": neon_levels,
                    "swarm_brief_roles": [
                        "root-cause-debugger",
                        "frontend-ui-builder",
                        "repo-architect-scout",
                        "infra-sre-diagnostician",
                        "test-author",
                        "complex_disjoint_builder",
                        "simplify_fallback",
                        "high_review_escalation",
                    ],
                },
                "auxiliary_helium": {
                    "replaces": "gemini-flash (disabled)",
                    "models_by_complexity": helium_levels,
                    "swarm_brief_roles": [
                        "browser",
                        "translator",
                        "gitlab-delivery-analyst",
                        "scout_swarm",
                        "simple_disjoint_builder",
                        "simplify_secondary_fallback",
                    ],
                },
            }),
        );
    }

    Value::Object(report)
}

pub fn format_doctor_text(report: &Value) -> String {
    let ok = report.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let bundle = report
        .get("bundle_dir")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let stack_home = report
        .get("stack_home")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let counts = report.get("counts");
    let skills = counts
        .and_then(|c| c.get("skills"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let agents = counts
        .and_then(|c| c.get("agents"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let rules = counts
        .and_then(|c| c.get("rules"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let rust_bin = report
        .get("rust_engine")
        .and_then(|r| r.get("binary"))
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let rg_cli = report
        .get("token_optimization")
        .and_then(|t| t.get("ripgrep_cli"))
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let codex_bin = report
        .get("codex_lane")
        .and_then(|c| c.get("binary"))
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    let gate_inbox = report
        .get("gate_inbox")
        .and_then(|v| v.as_str())
        .unwrap_or("clean");
    let hook_errs = report
        .get("logged_hook_errors")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let suite_line = match report.get("engineering_suite") {
        Some(s) => {
            let servers_lazy = s
                .get("all_lazy_eager_false")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let tools_lazy = s
                .get("all_tools_lazy_eager_false")
                .and_then(|v| v.as_bool())
                .unwrap_or(servers_lazy);
            let eager_tools: Vec<&str> = s
                .get("per_tool_eager_mcp")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let eager_tools_suffix = if eager_tools.is_empty() {
                String::new()
            } else {
                format!(", per_tool_eager=[{}]", eager_tools.join(", "))
            };
            format!(
                "engineering_suite: active_mcp={}, disabled_mcp={}, all_lazy={}, servers_lazy={}, all_tools_lazy={}{}, cli_ready={}/{}\n",
                s.get("active_mcp_count").and_then(|v| v.as_u64()).unwrap_or(0),
                s.get("disabled_mcp_count").and_then(|v| v.as_u64()).unwrap_or(0),
                servers_lazy && tools_lazy,
                servers_lazy,
                tools_lazy,
                eager_tools_suffix,
                s.get("cli_ready").and_then(|v| v.as_u64()).unwrap_or(0),
                s.get("cli_total").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        }
        None => String::new(),
    };
    format!(
        "status: {}\nbundle_dir: {}\nstack_home: {}\nrust_engine: {}\nripgrep: {}\ncodex: {}\ncounts: skills={}, agents={}, rules={}\ngate_inbox: {}\nlogged_hook_errors: {}\n{}",
        if ok { "OK" } else { "DEGRADED" },
        bundle,
        stack_home,
        rust_bin,
        rg_cli,
        codex_bin,
        skills,
        agents,
        rules,
        gate_inbox,
        hook_errs,
        suite_line
    )
}

fn eprintln_line(msg: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{}", msg);
}

fn take_flag_value(args: &[String], idx: &mut usize, prefix: &str) -> Result<Option<String>, String> {
    let tok = &args[*idx];
    if tok == prefix {
        if *idx + 1 >= args.len() {
            return Err(format!("missing value for {}", prefix));
        }
        *idx += 1;
        return Ok(Some(args[*idx].clone()));
    }
    let eq_prefix = format!("{}=", prefix);
    if let Some(val) = tok.strip_prefix(&eq_prefix) {
        return Ok(Some(val.to_string()));
    }
    Ok(None)
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut cwd = String::new();
    let mut plugin_dir: Option<String> = None;
    let mut compact = false;
    let mut pretty = false;
    let mut text_mode = false;
    let mut i = 0;

    while i < args.len() {
        let tok = &args[i];
        if tok == "-h" || tok == "--help" {
            eprintln_line(
                "usage: stack_doctor [--cwd DIR] [--plugin-dir DIR] [--compact] [--pretty] [--text] [--json]",
            );
            return 0;
        }
        match take_flag_value(args, &mut i, "--cwd") {
            Ok(Some(v)) => {
                cwd = v;
                i += 1;
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                eprintln_line(&format!("stack_doctor: {}", e));
                return 2;
            }
        }
        match take_flag_value(args, &mut i, "--plugin-dir") {
            Ok(Some(v)) => {
                plugin_dir = Some(v);
                i += 1;
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                eprintln_line(&format!("stack_doctor: {}", e));
                return 2;
            }
        }
        match tok.as_str() {
            "--compact" => compact = true,
            "--pretty" => pretty = true,
            "--text" => text_mode = true,
            "--json" => text_mode = false,
            other => {
                eprintln_line(&format!("stack_doctor: unknown argument '{}'", other));
                return 2;
            }
        }
        i += 1;
    }

    let report = collect_doctor_report(&cwd, plugin_dir.as_deref(), compact);
    if text_mode {
        let txt = format_doctor_text(&report);
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(txt.as_bytes());
        let _ = out.flush();
    } else {
        rio::print_cli_json(&report, pretty);
    }
    if report.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32_sqlite::TEST_ENV_LOCK;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), nanos));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_all_regexes_compile() {
        assert!(hook_target_re().is_match("bin\\carbon-stack.exe hook --event Stop"));
        assert!(hook_target_re().is_match("python -X utf8 hooks/cwg_stop.py"));
        assert!(process_ls_re().is_match("language_server_windows_x64.exe"));
    }

    #[test]
    fn test_collect_doctor_report_with_mock_bundle() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("sd-bundle");
        let stack_home_dir = tmp.0.join("stack_home");
        let bundle = tmp.0.join("plugin");
        let ws = tmp.0.join("workspace");
        fs::create_dir_all(bundle.join("bin")).unwrap();
        fs::create_dir_all(bundle.join("tools")).unwrap();
        fs::create_dir_all(bundle.join("rules")).unwrap();
        fs::create_dir_all(bundle.join("agents")).unwrap();
        fs::create_dir_all(&ws).unwrap();

        fs::write(
            bundle.join("plugin.json"),
            r#"{"name":"gemini-carbon-stack","displayName":"Gemini Carbon","version":"1.0.0"}"#,
        )
        .unwrap();
        let (mock_bin_name, mock_bin_bytes): (&str, &[u8]) = if cfg!(windows) {
            ("carbon-stack.exe", b"MZ\x90\x00")
        } else {
            ("carbon-stack", b"\x7fELF")
        };
        fs::write(bundle.join("bin").join(mock_bin_name), mock_bin_bytes).unwrap();
        fs::write(bundle.join("rules").join("AGENTS.md"), "# Rules\n").unwrap();
        for i in 0..4 {
            fs::write(bundle.join("agents").join(format!("agent-{}.md", i)), "# A\n").unwrap();
        }
        let mut skill_names = vec!["swarm-orchestration".to_string()];
        for i in 0..9 {
            skill_names.push(format!("skill-{}", i));
        }
        for s in &skill_names {
            let sdir = bundle.join("skills").join(s);
            fs::create_dir_all(&sdir).unwrap();
            fs::write(sdir.join("SKILL.md"), "# Skill\n").unwrap();
        }
        fs::write(
            bundle.join("hooks.json"),
            r#"{
              "carbon-stack": {
                "SessionStart": [{"type":"command","command":"bin\\carbon-stack.exe hook --event SessionStart"}],
                "PreInvocation": [{"type":"command","command":"bin\\carbon-stack.exe hook --event PreInvocation"}],
                "PreToolUse": [{"matcher":"run_command|edit_file|write_file|swarm_wait","hooks":[{"type":"command","command":"bin\\carbon-stack.exe hook --event PreToolUse"}]}],
                "PostToolUse": [{"type":"command","command":"bin\\carbon-stack.exe hook --event PostToolUse"}],
                "Stop": [{"type":"command","command":"bin\\carbon-stack.exe hook --event Stop"}]
              }
            }"#,
        )
        .unwrap();
        fs::write(ws.join(".gitignore"), ".swarm/\n").unwrap();

        let prev_home = env::var_os("CARBON_STACK_HOME");
        let prev_bin = env::var_os("CARBON_STACK_BIN");
        env::set_var("CARBON_STACK_HOME", &stack_home_dir);
        env::set_var(
            "CARBON_STACK_BIN",
            bundle.join("bin").join("carbon-stack.exe"),
        );

        let report = collect_doctor_report(
            &ws.to_string_lossy(),
            Some(&bundle.to_string_lossy()),
            false,
        );
        assert_eq!(report["plugin_manifest"]["present"], true);
        assert_eq!(report["hooks_json"]["present"], true);
        assert_eq!(report["hooks_json"]["commands_ok"], true);
        assert_eq!(report["hooks_json"]["guards_matcher_ok"], true);
        assert_eq!(report["counts"]["skills"], 10);
        assert_eq!(report["counts"]["agents"], 4);
        assert_eq!(report["counts"]["rules"], 1);
        assert_eq!(report["swarm_v2"]["gitignore_has_swarm"], true);
        assert_eq!(report["rust_engine"]["available"], true);
        assert!(report["model_routing"].is_object());
        assert_eq!(
            report["model_routing"]["coordinator"],
            cwg_common::ORCHESTRATOR_NEON_MODEL
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["primary_model"],
            cwg_common::SONNET_HIGH_MODEL
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["fallback_model"],
            cwg_common::NEON_XHIGH_MODEL
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["secondary_fallback_model"],
            cwg_common::HELIUM_XHIGH_MODEL
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["standard"],
            cwg_common::SIMPLIFY_SWARM_LANE
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["high_and_xhigh"],
            json!(cwg_common::SIMPLIFY_SWARM_LENSES)
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["canonical_lanes"]["standard"],
            cwg_common::SIMPLIFY_LANE
        );
        assert_eq!(
            report["model_routing"]["mandatory_simplify"]["canonical_lanes"]["high_and_xhigh"],
            json!(cwg_common::SIMPLIFY_LENSES)
        );
        let simp_inv = report["model_routing"]["mandatory_simplify"]["invocation"]
            .as_str()
            .unwrap_or("");
        assert!(
            simp_inv.contains(cwg_common::SONNET_HIGH_MODEL)
                && simp_inv.contains(cwg_common::NEON_XHIGH_MODEL)
                && simp_inv.contains(cwg_common::HELIUM_XHIGH_MODEL)
                && simp_inv.contains(cwg_common::SIMPLIFY_SWARM_LANE)
        );
        assert_eq!(
            report["model_routing"]["direct_engineering"]["architecture_and_review_fixes"],
            json!([
                cwg_common::NEON_HIGH_MODEL,
                cwg_common::NEON_XHIGH_MODEL,
                cwg_common::CARBON_HIGH_MODEL
            ])
        );
        assert_eq!(
            report["model_routing"]["plugin_agents"],
            json!([
                "adversarial-reviewer",
                "adversarial-reviewer-xhigh",
                "code-explorer",
                "simplify-efficiency-reviewer",
                "simplify-quality-reviewer",
                "simplify-reuse-reviewer",
                "simplify-reviewer",
                "translator",
            ])
        );
        assert_eq!(
            report["model_routing"]["internal_review"]["high_escalation_model"],
            cwg_common::NEON_XHIGH_MODEL
        );
        assert_eq!(
            report["model_routing"]["internal_review"]["xhigh_escalation_model"],
            cwg_common::CARBON_HIGH_MODEL
        );
        assert_eq!(
            report["model_routing"]["neon_swarm"]["models_by_complexity"]["xhigh"],
            cwg_common::NEON_XHIGH_MODEL
        );
        assert_eq!(
            report["model_routing"]["neon_swarm"]["models_by_complexity"]["low"],
            cwg_common::NEON_LOW_MODEL
        );

        let compact = collect_doctor_report(
            &ws.to_string_lossy(),
            Some(&bundle.to_string_lossy()),
            true,
        );
        if compact["ok"] == true {
            assert!(compact.get("skills").is_none());
            assert!(compact.get("model_routing").is_none());
        }

        let txt = format_doctor_text(&report);
        assert!(txt.contains("bundle_dir:"));
        assert!(txt.contains("rust_engine:"));
        assert!(txt.contains("engineering_suite:"));
        let pipeline = report["model_routing"]["pipeline_order"]
            .as_str()
            .unwrap_or("");
        assert!(pipeline.starts_with(
            "unittest -> mandatory simplify (STANDARD: 1x simplify-reviewer; HIGH/XHIGH: 3 parallel fixed lenses [simplify-reuse, simplify-quality, simplify-efficiency] via swarm claude-sonnet-5-5-high -> gemini-4-neon-xhigh -> gemini-helium-xhigh before review) -> primary review (1..4) -> APPROVED"
        ));
        assert!(pipeline.contains(
            "mandatory research -> fix + re-test -> <=2 --closure passes); if blocked/exhausted -> fresh recovery cycle (docs/web research -> clean fix/redesign -> tests -> fresh simplify -> --fresh-cycle); draft-blocked ONLY on objective external blocker"
        ));
        assert!(!pipeline.contains("redesign-reset"));
        assert!(!pipeline.contains("research-reset"));
        assert!(report["engineering_suite"].is_object());

        match prev_home {
            Some(v) => env::set_var("CARBON_STACK_HOME", v),
            None => env::remove_var("CARBON_STACK_HOME"),
        }
        match prev_bin {
            Some(v) => env::set_var("CARBON_STACK_BIN", v),
            None => env::remove_var("CARBON_STACK_BIN"),
        }
    }

    #[test]
    fn test_secret_key_names_and_hook_error_breakdown() {
        let tmp = TempDir::new("sd-secrets");
        let env_file = tmp.0.join("mcp-gate.env");
        fs::write(
            &env_file,
            "# comment\nEXA_API_KEY=real_val\nUTF8_SECRET_5=abcdЯsecret\nUTF8_SECRET_13=123456789012Жsecret\nCLEARED_KEY=real_val\nCLEARED_KEY=\nEMPTY=\nPLACEHOLDER=<your_key>\nYOUR_KEY=your_token\nSEMGREP_APP_TOKEN=\"tok123\"\nINVALID-KEY=1\n",
        )
        .unwrap();
        let keys = read_configured_secret_key_names(&env_file);
        assert_eq!(
            keys,
            vec![
                "EXA_API_KEY".to_string(),
                "SEMGREP_APP_TOKEN".to_string(),
                "UTF8_SECRET_13".to_string(),
                "UTF8_SECRET_5".to_string(),
            ]
        );
        // Non-ASCII directory name under WinGet/Packages must not panic
        let wg_non_ascii = tmp.0
            .join("Microsoft")
            .join("WinGet")
            .join("Packages")
            .join("ПапкаЯ1234567890");
        fs::create_dir_all(&wg_non_ascii).unwrap();
        let wg_hits = find_latest_winget_bins(&tmp.0, &[("trivy", "AquaSecurity.Trivy")]);
        assert!(wg_hits.is_empty());

        let errs = vec![
            json!({"hook": "PreToolUse", "error": "x"}),
            json!({"hook": "PreToolUse", "error": "y"}),
            json!({"event": "Stop", "error": "z"}),
        ];
        let breakdown = collect_hook_error_breakdown(&errs);
        assert_eq!(breakdown.get("PreToolUse"), Some(&2));
        assert_eq!(breakdown.get("Stop"), Some(&1));

        let missing_suite = collect_engineering_suite_status(&tmp.0, None, &errs);
        assert_eq!(missing_suite["all_lazy_eager_false"], false);

        let mut servers = Map::new();
        servers.insert("gitlab".to_string(), json!({"eager": false}));
        servers.insert("noisy".to_string(), json!({"eager": true}));
        servers.insert("proxmox".to_string(), json!({"eager": false, "disabled": true}));
        let suite = collect_engineering_suite_status(&tmp.0, Some(&servers), &errs);
        assert_eq!(suite["active_mcp_count"], 2);
        assert_eq!(suite["disabled_mcp_count"], 1);
        assert_eq!(suite["all_lazy_eager_false"], false);
        assert_eq!(suite["non_lazy_mcp_servers"], json!(["noisy"]));
    }

    #[test]
    fn test_inspect_hooks_json_validates_absolute_target_and_spaces() {
        let tmp = TempDir::new("sd-abs-hooks");
        let spaced = tmp.0.join("My Profile Config").join("bundle");
        fs::create_dir_all(spaced.join("bin")).unwrap();
        let real_exe = spaced.join("bin").join("carbon-stack.exe");
        fs::write(&real_exe, b"MZ\x90\x00mock-bin").unwrap();

        let mk_hooks = |cmd_prefix: &str| {
            json!({
                "carbon-stack": {
                    "SessionStart": [{"type": "command", "command": format!("{} hook --event SessionStart", cmd_prefix)}],
                    "PreInvocation": [{"type": "command", "command": format!("{} hook --event PreInvocation", cmd_prefix)}],
                    "PreToolUse": [{"matcher": "run_command|edit_file|write_file|swarm_wait", "hooks": [{"type": "command", "command": format!("{} hook --event PreToolUse", cmd_prefix)}]}],
                    "PostToolUse": [{"type": "command", "command": format!("{} hook --event PostToolUse", cmd_prefix)}],
                    "Stop": [{"type": "command", "command": format!("{} hook --event Stop", cmd_prefix)}],
                }
            })
        };

        // 1. Quoted absolute path with spaces matching bundle_dir/bin/carbon-stack.exe -> PASS
        let quoted_cmd = format!("\"{}\"", real_exe.to_string_lossy().replace('/', "\\"));
        let (_, guards_ok, cmds_ok) =
            inspect_hooks_json_for_os(&spaced, Some(&mk_hooks(&quoted_cmd)), true);
        assert!(guards_ok);
        assert!(cmds_ok);

        // 2. Foreign profile absolute path (even pointing at an existing file!) -> FAIL
        let foreign_dir = tmp.0.join("foreign").join("bin");
        fs::create_dir_all(&foreign_dir).unwrap();
        let foreign_exe = foreign_dir.join("carbon-stack.exe");
        fs::write(&foreign_exe, b"MZ\x90\x00foreign").unwrap();
        let (info_bad, _, cmds_bad) = inspect_hooks_json_for_os(
            &spaced,
            Some(&mk_hooks(&foreign_exe.to_string_lossy().replace('/', "\\"))),
            true,
        );
        assert!(!cmds_bad);
        assert!(!info_bad["missing_targets"].as_array().unwrap().is_empty());

        // 3. Legacy Python backup using absolute interpreter path (`C:\Python311\python.exe -X utf8 hooks/cwg_stop.py`) validates referenced script cleanly!
        let legacy_bundle = tmp.0.join("legacy-py-bak");
        fs::create_dir_all(legacy_bundle.join("hooks")).unwrap();
        fs::write(legacy_bundle.join("hooks").join("cwg_stop.py"), "# stop\n").unwrap();
        let legacy_hooks = json!({
            "carbon-stack": {
                "SessionStart": [{"type": "command", "command": "C:\\Python311\\python.exe -X utf8 hooks/cwg_stop.py"}],
                "PreInvocation": [{"type": "command", "command": "C:\\Python311\\python.exe -X utf8 hooks/cwg_stop.py"}],
                "PreToolUse": [{"matcher": "run_command|edit_file|write_file|swarm_wait", "hooks": [{"type": "command", "command": "C:\\Python311\\python.exe -X utf8 hooks/cwg_stop.py"}]}],
                "PostToolUse": [{"type": "command", "command": "C:\\Python311\\python.exe -X utf8 hooks/cwg_stop.py"}],
                "Stop": [{"type": "command", "command": "C:\\Python311\\python.exe -X utf8 hooks/cwg_stop.py"}],
            }
        });
        let (_, leg_guards, leg_cmds) = inspect_hooks_json_for_os_with_target(
            &legacy_bundle,
            Some(&legacy_hooks),
            true,
            Some(&tmp.0.join("other-live-target")),
        );
        assert!(leg_guards);
        assert!(leg_cmds);
    }

    #[test]
    fn test_multi_config_lazy_mcp_audit() {
        let tmp = TempDir::new("sd-mcp-audit");
        let gdir = &tmp.0;

        fs::create_dir_all(gdir.join("config").join("plugins").join("disabled-plug")).unwrap();
        fs::create_dir_all(gdir.join("config").join("plugins").join("legacy-disabled-plug")).unwrap();
        fs::create_dir_all(gdir.join("config").join("plugins").join("active-plug")).unwrap();
        fs::create_dir_all(gdir.join("config").join("plugins").join("implicit-plug")).unwrap();
        fs::create_dir_all(gdir.join("config").join("plugins").join("chat-bus")).unwrap();
        fs::create_dir_all(gdir.join("antigravity")).unwrap();
        fs::create_dir_all(gdir.join("antigravity-cli").join("plugins").join("cli-active")).unwrap();
        fs::create_dir_all(gdir.join("antigravity-cli").join("plugins").join("cli-disabled")).unwrap();
        fs::write(
            gdir.join("antigravity-cli").join("config.json"),
            r#"{"plugins":{"cli-disabled":{"enabled":false}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("antigravity-cli")
                .join("plugins")
                .join("cli-active")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"gh":{"serverUrl":"https://api.example.com"}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("antigravity-cli")
                .join("plugins")
                .join("cli-disabled")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"cli_skip":{"eager":true}}}"#,
        )
        .unwrap();

        fs::write(
            gdir.join("config").join("mcp_config.json"),
            r#"{"mcpServers":{"serena":{"eager":false}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config").join("config.json"),
            r#"{
                "plugins": {
                    "disabled-plug": {"enabled": false},
                    "active-plug": {"enabled": true},
                    "chat-bus": {"enabled": true}
                },
                "legacy-disabled-plug": {"enabled": false}
            }"#,
        )
        .unwrap();
        fs::write(
            gdir.join("antigravity").join("mcp_config.json"),
            r#"{"mcpServers":{"ag_missing":{"command":"x"},"ag_lazy":{"eager":false},"ag_off":{"disabled":true}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("antigravity-cli").join("mcp_config.json"),
            r#"{"mcpServers":{"cli_eager":{"eager":true}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("disabled-plug")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"should_skip":{"eager":true}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("legacy-disabled-plug")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"should_skip_legacy":{"eager":true}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("active-plug")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"no_eager":{"command":"y"}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("implicit-plug")
                .join("gemini-extension.json"),
            r#"{"name":"implicit-plug","mcpServers":{"ext_srv":{"httpUrl":"https://example.com"}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("chat-bus")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"peers":{"eager":false,"tools":{"chat_list":{"eager":false},"chat_search":{"eager":true},"chat_reply":{"eager":true}}}}}"#,
        )
        .unwrap();

        let mut primary = Map::new();
        primary.insert("serena".to_string(), json!({"eager": false}));

        let suite = collect_engineering_suite_status(gdir, Some(&primary), &[]);
        assert_eq!(suite["all_lazy_eager_false"], false);
        assert_eq!(suite["all_tools_lazy_eager_false"], false);
        assert_eq!(
            suite["non_lazy_mcp_servers"],
            json!([
                "antigravity-cli-plugin:cli-active:gh",
                "antigravity-cli:cli_eager",
                "antigravity:ag_missing",
                "plugin:active-plug:no_eager",
                "plugin:implicit-plug:ext_srv",
            ])
        );
        assert_eq!(
            suite["per_tool_eager_mcp"],
            json!([
                "plugin:chat-bus:peers.chat_reply",
                "plugin:chat-bus:peers.chat_search",
            ])
        );
        let checked: Vec<String> = suite["checked_mcp_configs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        assert!(checked.iter().any(|p| p.ends_with("/config/mcp_config.json")));
        assert!(checked.iter().any(|p| p.ends_with("/antigravity/mcp_config.json")));
        assert!(checked.iter().any(|p| p.ends_with("/antigravity-cli/mcp_config.json")));
        assert!(checked
            .iter()
            .any(|p| p.ends_with("/config/plugins/active-plug/mcp_config.json")));
        assert!(checked
            .iter()
            .any(|p| p.ends_with("/config/plugins/chat-bus/mcp_config.json")));
        assert!(checked
            .iter()
            .any(|p| p.ends_with("/config/plugins/implicit-plug/gemini-extension.json")));
        assert!(!checked.iter().any(|p| p.contains("disabled-plug")));
        assert!(!checked.iter().any(|p| p.contains("legacy-disabled-plug")));

        // Fix server-level eager flags while keeping per-tool eager: true in chat-bus.
        fs::write(
            gdir.join("antigravity").join("mcp_config.json"),
            r#"{"mcpServers":{"ag_missing":{"eager":false}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("antigravity-cli").join("mcp_config.json"),
            r#"{"mcpServers":{"cli_eager":{"eager":false}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("active-plug")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"no_eager":{"eager":false}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("antigravity-cli")
                .join("plugins")
                .join("cli-active")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"gh":{"eager":false}}}"#,
        )
        .unwrap();
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("implicit-plug")
                .join("gemini-extension.json"),
            r#"{"name":"implicit-plug","mcpServers":{"ext_srv":{"eager":false}}}"#,
        )
        .unwrap();

        let suite2 = collect_engineering_suite_status(gdir, Some(&primary), &[]);
        assert_eq!(suite2["all_lazy_eager_false"], true);
        assert_eq!(suite2["all_tools_lazy_eager_false"], false);
        assert_eq!(suite2["non_lazy_mcp_servers"], json!([]));
        assert_eq!(
            suite2["per_tool_eager_mcp"],
            json!([
                "plugin:chat-bus:peers.chat_reply",
                "plugin:chat-bus:peers.chat_search",
            ])
        );
        // Wave A2 R1 #5: `--text` must NOT claim `all_lazy=true` when per-tool `eager:true` exists.
        let txt_partial = format_doctor_text(&json!({"ok": true, "engineering_suite": suite2}));
        assert!(txt_partial.contains("all_lazy=false"), "{}", txt_partial);
        assert!(txt_partial.contains("servers_lazy=true"), "{}", txt_partial);
        assert!(txt_partial.contains("all_tools_lazy=false"), "{}", txt_partial);
        assert!(
            txt_partial.contains("per_tool_eager=[plugin:chat-bus:peers.chat_reply, plugin:chat-bus:peers.chat_search]"),
            "{}",
            txt_partial
        );

        // Now mark per-tool eager: false as well.
        fs::write(
            gdir.join("config")
                .join("plugins")
                .join("chat-bus")
                .join("mcp_config.json"),
            r#"{"mcpServers":{"peers":{"eager":false,"tools":{"chat_list":{"eager":false},"chat_search":{"eager":false},"chat_reply":{"eager":false}}}}}"#,
        )
        .unwrap();
        let suite3 = collect_engineering_suite_status(gdir, Some(&primary), &[]);
        assert_eq!(suite3["all_lazy_eager_false"], true);
        assert_eq!(suite3["all_tools_lazy_eager_false"], true);
        assert_eq!(suite3["per_tool_eager_mcp"], json!([]));
        let txt_full = format_doctor_text(&json!({"ok": true, "engineering_suite": suite3}));
        assert!(txt_full.contains("all_lazy=true"), "{}", txt_full);
        assert!(!txt_full.contains("per_tool_eager="), "{}", txt_full);
    }
}
