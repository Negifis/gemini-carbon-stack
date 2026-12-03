use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::cwg_common;
use crate::rio::{self, val_to_f64, val_to_i64, val_to_str};
use crate::win32_sqlite::now_sec;

pub const MAX_SWARM_WORKER_NAME_LEN: usize = 24;
pub const MAX_ROUND_HISTORY: usize = 16;

#[derive(Clone, Copy)]
pub(crate) struct GeminiCacheLimits {
    idle_seconds: u64,
    warm_tokens: i64,
    hard_tokens: i64,
}

impl GeminiCacheLimits {
    pub(crate) fn from_env() -> Self {
        fn positive(name: &str, default: i64) -> i64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default)
        }
        let hard_tokens = positive("CARBON_SWARM_HARD_CONTEXT_TOKENS", 140_000);
        Self {
            idle_seconds: positive("CARBON_SWARM_WARM_IDLE_SEC", 270) as u64,
            warm_tokens: positive("CARBON_SWARM_WARM_CONTEXT_TOKENS", 80_000).min(hard_tokens),
            hard_tokens,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WorkerCacheProfile {
    pub(crate) last_model_ts: f64,
    last_model_step: Option<i64>,
    model_turns: i64,
    input_tokens: i64,
    cache_read_tokens: i64,
    output_tokens: i64,
    prefix_reset: bool,
}

impl WorkerCacheProfile {
    fn context_tokens(&self) -> i64 {
        self.input_tokens.saturating_add(self.cache_read_tokens)
    }
}

fn timestamp(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::String(s)) => s.parse().unwrap_or_else(|_| rio::parse_iso_ts(s)),
        _ => val_to_f64(value),
    }
}

pub(crate) fn worker_cache_profile(steps: &[Value]) -> WorkerCacheProfile {
    let mut profile = WorkerCacheProfile::default();
    for step in steps {
        match step.get("source").and_then(Value::as_str) {
            Some("SYSTEM") if step.get("type").and_then(Value::as_str) == Some("CHECKPOINT") => {
                profile.prefix_reset = true;
            }
            Some("MODEL") => {
                profile.model_turns += 1;
                let at = timestamp(step.get("created_at"));
                if at >= profile.last_model_ts {
                    profile.last_model_ts = at;
                    profile.last_model_step = step.get("step_index").and_then(Value::as_i64)
                        .or(profile.last_model_step);
                }
                let legacy = step.pointer("/metadata/modelUsage");
                let read = |flat: &str, old: &str| val_to_i64(step.get(flat)
                    .or_else(|| legacy.and_then(|m| m.get(old)))).max(0);
                let input = read("input_tokens", "inputTokens");
                let cached = read("cache_read_tokens", "cacheReadTokens");
                // Zero placeholder fields on tool/result rows do not describe the model context.
                if input == 0 && cached == 0 {
                    continue;
                }
                let prev_context = profile.context_tokens();
                if cached > 0 {
                    profile.prefix_reset = false;
                } else if prev_context >= 100_000 && input < prev_context / 2 {
                    profile.prefix_reset = true;
                }
                profile.input_tokens = input;
                profile.cache_read_tokens = cached;
                profile.output_tokens = read("output_tokens", "outputTokens");
            }
            _ => {}
        }
    }
    profile
}

fn is_gemini_worker(model: &str) -> bool {
    model.starts_with("gemini-")
}

fn is_parked_worker(meta: &Value) -> bool {
    let wake = val_to_str(meta.get("wake_mode")).to_ascii_lowercase();
    let state = val_to_str(meta.get("state")).to_ascii_lowercase();
    // Live members keep phase RUNNING while suspended for mentions/board activity.
    wake != "working"
        && !matches!(state.as_str(), "working" | "running")
        && (matches!(wake.as_str(), "mentions" | "anything")
            || matches!(state.as_str(), "waiting" | "parked" | "idle"))
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct WorkerEviction {
    worker: String,
    conversation_id: String,
    model: String,
    reason: &'static str,
    last_active_ts: f64,
    context_tokens: i64,
    last_model_step: Option<i64>,
    cached_tokens: i64,
}

impl WorkerEviction {
    fn evaluation(&self) -> Value {
        json!({
            "reason": self.reason,
            "last_active_ts": self.last_active_ts,
            "last_active_ms": (self.last_active_ts * 1_000.0).round() as i64,
            "last_model_step": self.last_model_step,
            "context_tokens": self.context_tokens,
            "cached_tokens": self.cached_tokens,
            "model": self.model,
        })
    }
}

pub(crate) fn gemini_parked_eviction(
    worker: &str,
    meta: &Value,
    profile: WorkerCacheProfile,
    now: f64,
    limits: GeminiCacheLimits,
) -> Option<WorkerEviction> {
    let model = val_to_str(meta.get("model")).trim().to_ascii_lowercase();
    if !is_gemini_worker(&model)
        || !is_parked_worker(meta)
        || member_kill_confirmed(meta)
    {
        return None;
    }
    // members.json wait_since is a board cursor. The transcript carries clock time.
    let last_active_ts = profile.last_model_ts;
    let context_tokens = profile.context_tokens();
    let reason = if profile.prefix_reset {
        "prefix_reset"
    } else if context_tokens > limits.hard_tokens {
        "context_hard_cap"
    } else if last_active_ts > 0.0
        && now - last_active_ts > limits.idle_seconds as f64
        && context_tokens > limits.warm_tokens
    {
        "cold_large_context"
    } else {
        return None;
    };
    Some(WorkerEviction {
        worker: worker.to_string(),
        conversation_id: val_to_str(meta.get("conversation_id").or_else(|| meta.get("conversationId"))),
        model,
        reason,
        last_active_ts,
        context_tokens,
        last_model_step: profile.last_model_step,
        cached_tokens: profile.cache_read_tokens,
    })
}

pub(crate) fn extract_review_findings(text: &str, repo_root: &str) -> Vec<Value> {
    static LOC: OnceLock<Regex> = OnceLock::new();
    let location = LOC.get_or_init(|| Regex::new(
        r#"(?i)(?:\x60(?P<quoted>[^\x60\r\n]+?)|(?P<plain>(?:[a-z]:)?[^\s\x60<>()\[\]":]+))(?::|#L)(?P<line>[1-9]\d{0,8})(?:-L?(?P<end>[1-9]\d{0,8}))?"#,
    ).expect("review location"));
    let heading = |line: &str| line.trim().trim_start_matches('#').trim()
        .trim_matches(['*', ':']).trim().to_ascii_lowercase();
    let has_findings_section = text.lines().any(|line| heading(line) == "findings");
    let mut in_findings = !has_findings_section;
    let mut findings = Vec::new();
    for line in text.lines().map(str::trim) {
        let label = heading(line);
        if label == "findings" {
            in_findings = true;
            continue;
        }
        if matches!(label.as_str(), "coverage" | "out-of-scope observations" | "summary") {
            in_findings = false;
        }
        if !in_findings || line.len() > 2_048 {
            continue;
        }
        for loc in location.captures_iter(line) {
            let raw = loc.name("quoted").or_else(|| loc.name("plain")).unwrap().as_str();
            if !raw.contains(['.', '/', '\\']) {
                continue;
            }
            let candidate = raw.strip_prefix("file:///").unwrap_or(raw);
            let resolved = cwg_common::resolve_repo_rel_info(candidate, repo_root);
            let Some(file) = resolved.0.filter(|rel| resolved.1 && !rel.is_empty()) else {
                continue;
            };
            let line_no: u64 = loc["line"].parse().expect("bounded decimal line number");
            let end = loc.name("end").and_then(|v| v.as_str().parse::<u64>().ok())
                .unwrap_or(line_no).max(line_no);
            let finding = json!({"file": file, "line": line_no, "end_line": end, "note": line});
            if !findings.contains(&finding) {
                findings.push(finding);
                if findings.len() >= 32 {
                    return findings;
                }
            }
        }
    }
    findings
}

pub(crate) struct WorkerHandoffEvidence<'a> {
    pub(crate) cwd: &'a str,
    pub(crate) blocker: &'a str,
    pub(crate) checks: &'a crate::cwg_stop::ChecksEvidence,
    pub(crate) review: Option<&'a Value>,
}

fn bounded_handoff_items<'a>(
    seq: impl IntoIterator<Item = &'a Value>,
    budget: usize,
) -> (Vec<&'a Value>, usize) {
    let mut available = budget;
    let mut kept = Vec::new();
    let mut omitted = 0;
    for item in seq {
        let bytes = item.to_string().len().saturating_add(1);
        if bytes <= available {
            available -= bytes;
            kept.push(item);
        } else {
            omitted += 1;
        }
    }
    (kept, omitted)
}

fn handoff_directory(brain: &Path, session: &str) -> PathBuf {
    brain.join(rio::safe_key(session, "session")).join("scratch").join("swarm-handoff")
}

fn handoff_file_name(worker: &str, body: &[u8]) -> String {
    let key = rio::safe_key(worker, "worker");
    let tag = rio::sha256_hex(body);
    format!("handoff-{}-{}.json", key, &tag[..16])
}

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct PendingKill {
    conversation_id: String,
    handoff: String,
}

type PendingKills = BTreeMap<String, PendingKill>;

fn pending_kills_path(brain: &Path, session: &str) -> PathBuf {
    brain.join(rio::safe_key(session, "session")).join("scratch").join("swarm-pending-kill.json")
}

fn has_pending_kills(brain: &Path, session: &str) -> bool {
    let path = pending_kills_path(brain, session);
    path.exists() || path.with_extension("lock").exists()
}

fn with_pending_kills<T>(
    brain: &Path,
    session: &str,
    operation: impl FnOnce(&mut PendingKills) -> T,
) -> Result<T, String> {
    let path = pending_kills_path(brain, session);
    rio::with_file_lock(&path.with_extension("lock"), 0.5, 120.0, |acquired| {
        if !acquired {
            return Err("pending_kill_lock_unavailable".into());
        }
        let mut pending = match fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data).map_err(|e| e.to_string())?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => PendingKills::new(),
            Err(error) => return Err(error.to_string()),
        };
        let original = pending.clone();
        let result = operation(&mut pending);
        if pending != original {
            if pending.is_empty() {
                fs::remove_file(&path).map_err(|e| e.to_string())?;
            } else {
                rio::write_json(&path, &json!(pending))?;
            }
        }
        Ok(result)
    })
}

fn member_cid(meta: &Value) -> &str {
    meta.get("conversation_id").or_else(|| meta.get("conversationId"))
        .and_then(Value::as_str).unwrap_or("")
}

fn member_kill_confirmed(meta: &Value) -> bool {
    // INVARIANT: desired_state is an intent, not confirmation that the conversation stopped.
    rio::json_truthy(meta.get("killed"))
        || meta["phase"].as_str().is_some_and(|phase| phase.eq_ignore_ascii_case("KILLED"))
}

fn reconcile_pending_kills(pending: &mut PendingKills, members: Option<&Map<String, Value>>) {
    if let Some(members) = members {
        pending.retain(|name, state| members.get(name).is_some_and(|meta| {
            let cid = member_cid(meta);
            !member_kill_confirmed(meta) && (cid.is_empty() || cid == state.conversation_id)
        }));
    }
}

fn eviction_session(payload: &Value) -> Option<(PathBuf, String)> {
    let transcript = payload.get("transcriptPath").or_else(|| payload.get("transcript_path"))
        .and_then(Value::as_str).unwrap_or("");
    let session = rio::session_key(payload);
    let (brain, session) = rio::swarm_brain_and_cid(transcript, if session == "unknown" { "" } else { &session });
    Some((brain?, session))
}

fn eviction_directive(worker: &str, pending: &PendingKill, brain: &Path, session: &str) -> String {
    let path = handoff_directory(brain, session).join(&pending.handoff);
    format!(
        "swarm kill {worker} (swarm(action=\"kill\", name=\"{worker}\")); после подтверждения запустите нового воркера на Hydrogen с handoff {}.",
        rio::normalize_path(&path.to_string_lossy())
    )
}

pub(crate) fn pending_eviction_notice(payload: &Value) -> Option<String> {
    let (brain, session) = eviction_session(payload)?;
    if !has_pending_kills(&brain, &session) {
        return None;
    }
    let pending = with_pending_kills(&brain, &session, |pending| {
        let members = rio::read_swarm_members(&brain, &session);
        reconcile_pending_kills(pending, members.as_ref());
        pending.iter().map(|(worker, state)| eviction_directive(worker, state, &brain, &session))
            .collect::<Vec<_>>()
    }).ok()?;
    (!pending.is_empty()).then(|| format!(
        "[Warm Worker Pool] Сначала завершите воркеров со статусом pending_kill. {}",
        pending.join("\n")
    ))
}

pub(crate) fn observe_swarm_kill(payload: &Value) {
    if payload.pointer("/toolCall/name").and_then(Value::as_str) != Some("swarm")
        || payload.pointer("/toolCall/args/action").and_then(Value::as_str) != Some("kill")
    {
        return;
    }
    if let Some((brain, session)) = eviction_session(payload) {
        if has_pending_kills(&brain, &session) {
            let _ = with_pending_kills(&brain, &session, |pending| {
                reconcile_pending_kills(pending, rio::read_swarm_members(&brain, &session).as_ref());
            });
        }
    }
}

pub(crate) fn guard_pending_eviction(payload: &Value, tool: &str, args: &Value) -> Option<String> {
    let arg = |key| args.get(key).and_then(Value::as_str).unwrap_or("");
    let action = arg("action");
    let relevant = match tool {
        "post_message" | "send_message" => true,
        "swarm" => matches!(action, "add" | "model" | "kill"),
        _ => false,
    };
    if !relevant {
        return None;
    }
    let (brain, mut session) = eviction_session(payload)?;
    if !has_pending_kills(&brain, &session) && matches!(tool, "post_message" | "send_message") {
        let transcript = payload.get("transcriptPath").or_else(|| payload.get("transcript_path"))
            .and_then(Value::as_str).unwrap_or("");
        let assignment = rio::resolve_swarm_worker_assignment(transcript, None, &session)?;
        session = assignment["coordinator"].as_str()?.to_owned();
    }
    if !has_pending_kills(&brain, &session) {
        return None;
    }
    let name = arg("name");
    with_pending_kills(&brain, &session, |pending| {
        let members = rio::read_swarm_members(&brain, &session);
        let kill_targets = if tool == "swarm" && action == "kill" {
            pending.iter().filter(|(worker, _)| worker.as_str() == name || name == "all" || args["all"] == true)
                .map(|(worker, state)| (worker.clone(), state.clone())).collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        reconcile_pending_kills(pending, members.as_ref());
        for (worker, state) in kill_targets {
            if !pending.contains_key(&worker) {
                return Some(format!("[Warm Worker Pool] Снимок для swarm kill {worker} больше не совпадает с текущим воркером. Проверьте состав роя."));
            }
            let path = handoff_directory(&brain, &session).join(&state.handoff);
            if let Err(error) = validate_handoff(&brain, &session, &path) {
                if members.as_ref().and_then(|roster| roster.get(&worker)).is_some_and(|meta| {
                    pending_worker_is_warm(&brain, &session, &path, &state, meta)
                }) {
                    pending.remove(&worker);
                    return Some(format!(
                        "[Warm Worker Pool] Воркер {worker} продолжил работу. Устаревший swarm kill отменён, прежний handoff больше не используйте. Проверьте состав роя."
                    ));
                }
                return Some(format!(
                    "[Warm Worker Pool] Снимок перед swarm kill {worker} не подтверждён ({error}). Сверьте состав роя и обновите handoff через CWG Stop. До этого не отправляйте воркеру работу: {}.",
                    rio::normalize_path(&path.to_string_lossy())
                ));
            }
        }
        for (worker, state) in pending {
            let wakes_on_any_post = members.as_ref().and_then(|roster| roster.get(worker))
                .and_then(|meta| meta["wake_mode"].as_str()) == Some("anything");
            let mentioned = |text| rio::text_mentions_swarm_worker(text, worker)
                || rio::text_contains_mention(text, "all");
            let targets = match tool {
                "post_message" => wakes_on_any_post || mentioned(arg("text")),
                "send_message" => [worker.as_str(), state.conversation_id.as_str()]
                    .contains(&arg("Recipient")),
                "swarm" if action == "add" => name == worker
                    || arg("fork") == worker
                    || worker.strip_prefix(name).and_then(|suffix| suffix.strip_prefix('-'))
                        .and_then(|idx| idx.parse::<usize>().ok()).is_some_and(|idx| {
                            let tasks = args["tasks"].as_array().map_or(0, Vec::len);
                            let copies = args["n"].as_u64().unwrap_or(1) as usize;
                            idx > 0 && (idx <= tasks || (copies > 1 && idx <= copies))
                        })
                    || wakes_on_any_post
                    || mentioned(arg("brief"))
                    || args["tasks"].as_array().into_iter().flatten().filter_map(Value::as_str).any(mentioned),
                "swarm" if action == "model" => name == worker,
                _ => false,
            };
            if targets {
                return Some(format!(
                    "[Warm Worker Pool] {worker} ожидает остановки. {}",
                    eviction_directive(worker, state, &brain, &session)
                ));
            }
        }
        None
    }).unwrap_or_else(|_| Some("[Warm Worker Pool] Состояние pending_kill сейчас недоступно. Повторите проверку состава роя перед новой раздачей.".into()))
}

fn read_worker_cache_profile(brain: &Path, id: &str) -> Option<WorkerCacheProfile> {
    if id.is_empty() || rio::safe_key(id, "worker") != id {
        return None;
    }
    let transcript = rio::member_transcript_path(brain, id);
    let resolved = rio::resolve_transcript_path(&transcript.to_string_lossy())?;
    Some(worker_cache_profile(&rio::read_jsonl(&resolved, Some(600))))
}

fn reread_eviction(brain: &Path, worker: &str, meta: &Value) -> Option<WorkerEviction> {
    let id = member_cid(meta);
    if !is_parked_worker(meta) || member_kill_confirmed(meta) {
        return None;
    }
    let profile = read_worker_cache_profile(brain, id)?;
    gemini_parked_eviction(worker, meta, profile, now_sec(), GeminiCacheLimits::from_env())
}

fn pending_worker_is_warm(
    brain: &Path,
    session: &str,
    path: &Path,
    state: &PendingKill,
    meta: &Value,
) -> bool {
    if member_cid(meta) != state.conversation_id || !is_parked_worker(meta)
        || rio::is_swarm_member_killed(Some(meta))
    {
        return false;
    }
    let Ok(handoff) = read_handoff_snapshot(brain, session, path) else { return false };
    let evaluation = &handoff["evaluation"];
    let Some(profile) = read_worker_cache_profile(brain, &state.conversation_id) else { return false };
    let limits = GeminiCacheLimits::from_env();
    let idle = now_sec() - profile.last_model_ts;
    if profile.prefix_reset || !(1..=limits.warm_tokens).contains(&profile.context_tokens())
        || profile.last_model_ts <= 0.0 || !(0.0..limits.idle_seconds as f64).contains(&idle)
    {
        return false;
    }
    let current_ms = (profile.last_model_ts * 1_000.0).round() as i64;
    let prior_ms = evaluation["last_active_ms"].as_i64().unwrap_or(0);
    (prior_ms > 0 && current_ms > prior_ms)
        || matches!((profile.last_model_step, evaluation["last_model_step"].as_i64()), (Some(new), Some(old)) if new > old)
}

pub(crate) fn write_worker_handoffs(
    brain: &Path,
    session: &str,
    evictions: &[WorkerEviction],
    evidence: WorkerHandoffEvidence<'_>,
) -> Vec<String> {
    if evictions.is_empty() || evidence.cwd.trim().is_empty() {
        return Vec::new();
    }
    let directory = handoff_directory(brain, session);
    let manifest = cwg_common::load_ownership_manifest(evidence.cwd);
    let live_members = rio::load_swarm_members(brain, session);
    let mut instructions = Vec::new();
    for eviction in evictions {
        let fresh = live_members.get(&eviction.worker)
            .and_then(|meta| reread_eviction(brain, &eviction.worker, meta));
        if fresh.as_ref() != Some(eviction) {
            continue;
        }
        let workers = manifest.get("workers");
        let base = base_worker_name(&eviction.worker);
        let paths = workers.and_then(|m| m.get(&eviction.worker).or_else(|| m.get(&base)))
            .and_then(|v| v.get("paths")).and_then(Value::as_array).map(Vec::as_slice)
            .unwrap_or(&[]);
        let patterns: Vec<String> = paths.iter().filter_map(Value::as_str).map(str::to_string).collect();
        let (paths, omitted_paths) = bounded_handoff_items(paths.iter().filter(|v| v.is_string()), 2_400);
        let review = evidence.review;
        let all_findings = review.and_then(|r| r.get("handoff_findings")).and_then(Value::as_array)
            .map(Vec::as_slice).unwrap_or(&[]);
        let owned_findings = all_findings.iter().filter(|f| f.get("file").and_then(Value::as_str)
            .is_some_and(|path| cwg_common::path_matches_any_glob(path, &patterns)));
        let (findings, omitted_findings) = bounded_handoff_items(owned_findings, 3_600);
        let checks = evidence.checks;
        let review_id = review.and_then(|r| r.get("review_id")).and_then(Value::as_str).unwrap_or("");
        let verdict = review.and_then(|r| r.get("verdict")).and_then(Value::as_str).unwrap_or("");
        let doc = json!({
            "session": session,
            "worker": eviction.worker,
            "conversation_id": eviction.conversation_id,
            "evaluation": eviction.evaluation(),
            "ownership": {"paths": paths, "omitted_paths": omitted_paths, "manifest": ".swarm/ownership.json"},
            "review": {"review_id": review_id, "verdict": verdict, "findings": findings,
                       "omitted_findings": omitted_findings},
            "checks": {"count": checks.checks_count, "passed": checks.passed_count,
                       "failed": checks.failed_count, "latest_pass_ts": checks.latest_pass_ts,
                       "latest_fail_ts": checks.latest_fail_ts, "saw_uncertain_pass": checks.saw_uncertain_pass},
            "gate_blocker": rio::truncate_chars(evidence.blocker, 256),
        });
        let body = doc.to_string();
        if body.len() > 8_192 {
            continue;
        }
        let filename = handoff_file_name(&eviction.worker, body.as_bytes());
        let published = with_pending_kills(brain, session, |pending| {
            let members = rio::read_swarm_members(brain, session)?;
            reconcile_pending_kills(pending, Some(&members));
            let fresh = reread_eviction(brain, &eviction.worker, members.get(&eviction.worker)?)?;
            if &fresh != eviction {
                return None;
            }
            if let Some(state) = pending.get(&eviction.worker) {
                let path = directory.join(&state.handoff);
                if validate_handoff(brain, session, &path).is_ok() {
                    return Some(path);
                }
            }
            let path = directory.join(&filename);
            rio::write_atomic_bytes(&path, body.as_bytes()).ok()?;
            pending.insert(eviction.worker.clone(), PendingKill {
                conversation_id: eviction.conversation_id.clone(),
                handoff: filename,
            });
            Some(path)
        }).ok().flatten();
        if let Some(path) = published {
            instructions.push(format!(
                "{} ({}) — {}",
                eviction.worker,
                eviction.reason,
                rio::normalize_path(&path.to_string_lossy()),
            ));
        }
    }
    instructions
}

fn read_handoff_snapshot(brain: &Path, session: &str, path: &Path) -> Result<Value, &'static str> {
    let directory = handoff_directory(brain, session).canonicalize()
        .map_err(|_| "handoff_directory_missing")?;
    let path = path.canonicalize().map_err(|_| "handoff_not_found")?;
    if path.parent() != Some(directory.as_path()) {
        return Err("handoff_outside_session");
    }
    let mut body = Vec::new();
    fs::File::open(&path).map_err(|_| "handoff_not_found")?
        .take(8_193).read_to_end(&mut body).map_err(|_| "handoff_read_failed")?;
    if body.len() > 8_192 {
        return Err("handoff_too_large");
    }
    let doc: Value = serde_json::from_slice(&body).map_err(|_| "handoff_not_json")?;
    let worker = val_to_str(doc.get("worker"));
    if doc.get("session").and_then(Value::as_str) != Some(session)
        || path.file_name().and_then(|v| v.to_str()) != Some(&handoff_file_name(&worker, &body))
    {
        return Err("invalid_handoff_snapshot");
    }
    Ok(doc)
}

fn validate_handoff(brain: &Path, session: &str, path: &Path) -> Result<Value, &'static str> {
    let doc = read_handoff_snapshot(brain, session, path)?;
    let worker = val_to_str(doc.get("worker"));
    let members = rio::load_swarm_members(brain, session);
    let fresh = members.get(&worker).and_then(|m| reread_eviction(brain, &worker, m))
        .ok_or("worker_no_longer_eligible")?;
    if doc.get("conversation_id") != Some(&json!(fresh.conversation_id)) {
        return Err("worker_replaced");
    }
    let mut evaluation = fresh.evaluation();
    let mut recorded = doc.get("evaluation").cloned().ok_or("handoff_evaluation_missing")?;
    // The integer timestamp projection compares exactly through JSON serialization.
    evaluation.as_object_mut().unwrap().remove("last_active_ts");
    recorded.as_object_mut().ok_or("invalid_handoff_evaluation")?.remove("last_active_ts");
    if evaluation != recorded {
        return Err("worker_activity_changed");
    }
    Ok(json!({
        "ok": true,
        "worker": worker,
        "conversation_id": fresh.conversation_id,
        "swarm_call": {"action": "kill", "name": worker},
    }))
}

fn round_suffix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)-r\d+\z").expect("round_suffix_re"))
}

fn eprintln_line(msg: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(msg.as_bytes());
    let _ = err.write_all(b"\n");
    let _ = err.flush();
}

pub fn base_worker_name(worker_name: &str) -> String {
    round_suffix_re()
        .replace(worker_name.trim(), "")
        .into_owned()
}

pub fn rotated_worker_name(base_name: &str, round_num: i64) -> String {
    // INVARIANT: Native Antigravity `swarm(action="add")` rejects worker names > 24 chars.
    let suffix = format!("-r{}", round_num);
    let limit = MAX_SWARM_WORKER_NAME_LEN.saturating_sub(suffix.len()).max(1);
    let raw_base = if base_name.is_empty() {
        "worker"
    } else {
        base_name
    };
    let stripped = base_worker_name(raw_base);
    let trimmed = stripped.trim_end_matches('-');
    let stem = if trimmed.is_empty() { "w" } else { trimmed };
    if stem.chars().count() <= limit {
        return format!("{}{}", stem, suffix);
    }
    if limit <= 5 {
        let head: String = stem.chars().take(limit).collect();
        return format!("{}{}", head, suffix);
    }
    let full_hex = rio::sha256_hex(stem.as_bytes());
    let digest = &full_hex[..4];
    let raw_prefix: String = stem.chars().take(limit - 5).collect();
    let trimmed_prefix = raw_prefix.trim_end_matches('-');
    let prefix = if trimmed_prefix.is_empty() {
        "w"
    } else {
        trimmed_prefix
    };
    format!("{}-{}{}", prefix, digest, suffix)
}

pub fn resolve_brain_root(brain_root_arg: &str) -> PathBuf {
    rio::resolve_brain_root(brain_root_arg)
}

fn matches_label(worker_name: &str, label: &str, model: &str, brief: &str) -> bool {
    let clean = label.trim().to_lowercase();
    if clean.is_empty() {
        return true;
    }
    let low = worker_name.trim().to_lowercase();
    let model_low = model.trim().to_lowercase();
    if clean == "review" {
        // INVARIANT: Align Warm Pool review-worker selection with the gate (`cwg_stop` /
        // `cwg_common`): allow only gate review models (`opus-high`, `carbon-high`, `neon-xhigh`,
        // or unset), and require role confirmation via name or assignment brief for multi-role
        // models (`carbon-high`, `neon-xhigh`) so Carbon builders never trigger `resume_in_place`
        // while brief-assigned Neon reviewers (e.g. `neon-audit`) are included.
        if model_low == cwg_common::OPUS_HIGH_MODEL {
            return true;
        }
        if !model_low.is_empty()
            && model_low != cwg_common::CARBON_HIGH_MODEL
            && model_low != cwg_common::NEON_XHIGH_MODEL
        {
            return false;
        }
        return cwg_common::is_review_worker_hint(&low, brief);
    }
    low.contains(&clean)
}

fn summarize_diff_stat(diff_text: &str) -> String {
    if diff_text.is_empty() {
        return "0 files changed".to_string();
    }
    let mut files: usize = 0;
    let mut adds: usize = 0;
    let mut dels: usize = 0;
    for line in diff_text.lines() {
        if line.starts_with("diff --git ") {
            files += 1;
        } else if line.starts_with('+') && !line.starts_with("+++ ") {
            adds += 1;
        } else if line.starts_with('-') && !line.starts_with("--- ") {
            dels += 1;
        }
    }
    format!(
        "{} file(s) changed, {} insertion(s)(+), {} deletion(s)(-)",
        files, adds, dels
    )
}

fn inspect_worker_transcript(worker_tp: &Path) -> (Value, WorkerCacheProfile) {
    let resolved = rio::resolve_transcript_path(&worker_tp.to_string_lossy())
        .unwrap_or_else(|| worker_tp.to_path_buf());
    let is_file = resolved.is_file();
    let t_bytes = if is_file {
        fs::metadata(&resolved).map(|m| m.len()).unwrap_or(0)
    } else {
        0
    };
    let steps = if is_file {
        rio::read_jsonl(&resolved, Some(120))
    } else {
        Vec::new()
    };

    let profile = worker_cache_profile(&steps);
    (json!({
        "transcript_path": rio::normalize_path(&resolved.to_string_lossy()),
        "transcript_bytes": t_bytes,
        "last_model_ts": profile.last_model_ts,
        "model_turns": profile.model_turns,
        "last_input_tokens": profile.input_tokens,
        "last_cache_read_tokens": profile.cache_read_tokens,
        "last_context_tokens": profile.context_tokens(),
        "last_output_tokens": profile.output_tokens,
        "prefix_reset": profile.prefix_reset,
    }), profile)
}

pub fn inspect_swarm_workers(
    session: &str,
    brain_root: &Path,
    ttl_seconds: u64,
    label: &str,
    now_ts: Option<f64>,
    current_round: i64,
) -> Value {
    let now = now_ts.unwrap_or_else(now_sec);
    let gemini_limits = GeminiCacheLimits::from_env();
    let members = rio::load_swarm_members(brain_root, session);
    let mut names: Vec<&String> = members.keys().collect();
    names.sort();

    let label_low = label.trim().to_lowercase();
    let known_workers = if label_low == "review" {
        rio::swarm_worker_names(&members)
    } else {
        Vec::new()
    };
    let mut board_briefs_cache: Option<std::collections::HashMap<String, String>> = None;

    let mut active: Vec<Value> = Vec::new();
    let mut killed_count: usize = 0;

    for name in names {
        let Some(meta) = members.get(name) else {
            continue;
        };
        if !meta.is_object() || rio::is_swarm_role_member(name, Some(meta)) {
            continue;
        }
        let model = val_to_str(meta.get("model")).trim().to_lowercase();
        let meta_brief = val_to_str(meta.get("brief"));
        let direct_match = matches_label(name, &label_low, &model, &meta_brief);
        let can_match_via_board = !direct_match
            && label_low == "review"
            && (model.is_empty()
                || model == cwg_common::CARBON_HIGH_MODEL
                || model == cwg_common::NEON_XHIGH_MODEL);
        if !direct_match && !can_match_via_board {
            continue;
        }
        let matched = if direct_match {
            true
        } else {
            let briefs = board_briefs_cache.get_or_insert_with(|| {
                let raw_board = cwg_common::read_swarm_board_tail(brain_root, session);
                cwg_common::collect_coordinator_board_briefs(
                    &raw_board,
                    &known_workers,
                    &known_workers,
                )
            });
            briefs
                .get(name)
                .is_some_and(|b| matches_label(name, &label_low, &model, b))
        };
        if rio::is_swarm_member_killed(Some(meta)) {
            if matched {
                killed_count += 1;
            }
            continue;
        }
        if !matched {
            continue;
        }

        let cid = val_to_str(
            meta.get("conversation_id")
                .or_else(|| meta.get("conversationId")),
        )
        .trim()
        .to_string();

        let (tinfo, profile) = if !cid.is_empty() {
            inspect_worker_transcript(&rio::member_transcript_path(brain_root, &cid))
        } else {
            (json!({
                "transcript_path": "",
                "transcript_bytes": 0,
                "last_model_ts": 0.0,
                "model_turns": 0,
                "last_input_tokens": 0,
                "last_cache_read_tokens": 0,
                "last_context_tokens": 0,
                "last_output_tokens": 0,
            }), WorkerCacheProfile::default())
        };

        let last_ts = val_to_f64(tinfo.get("last_model_ts"));
        let gemini = is_gemini_worker(&model);
        let observed_active_ts = last_ts;
        let age = if observed_active_ts > 0.0 { (now - observed_active_ts).max(0.0) } else { 0.0 };
        let eviction = gemini_parked_eviction(name, meta, profile, now, gemini_limits);
        let (cache_state, rem_s, rec_action) = if gemini {
            let rem = (gemini_limits.idle_seconds as f64 - age).max(0.0);
            if eviction.is_some() {
                ("EXPIRED", rem, "rotate_incremental")
            } else if val_to_str(meta.get("wake_mode")).eq_ignore_ascii_case("working")
                || matches!(val_to_str(meta.get("state")).to_ascii_lowercase().as_str(), "working" | "running")
            {
                ("ACTIVE", rem, "wait_or_assign")
            } else if last_ts <= 0.0 {
                ("NEW", rem, "wait_or_assign")
            } else if age <= gemini_limits.idle_seconds as f64
                && (1..=gemini_limits.warm_tokens).contains(&profile.context_tokens())
            {
                ("WARM", rem, "resume_in_place")
            } else {
                ("RETAIN", rem, "wait_or_assign")
            }
        } else if last_ts <= 0.0 {
            ("NEW", ttl_seconds as f64, "wait_or_assign")
        } else {
            let uses_ephemeral_ttl = model.is_empty() || model.starts_with("claude-");
            let rem = if uses_ephemeral_ttl {
                (((ttl_seconds as f64) - age).max(0.0) * 10.0).round() / 10.0
            } else {
                ttl_seconds as f64
            };
            if !uses_ephemeral_ttl || (age * 10.0).round() / 10.0 <= ttl_seconds as f64 {
                ("WARM", rem, "resume_in_place")
            } else {
                ("EXPIRED", rem, "rotate_incremental")
            }
        };

        let mut entry = Map::new();
        entry.insert("name".to_string(), Value::String(name.clone()));
        entry.insert("base_name".to_string(), Value::String(base_worker_name(name)));
        entry.insert("conversation_id".to_string(), Value::String(cid));
        entry.insert("model".to_string(), Value::String(model));
        entry.insert("cache_state".to_string(), Value::String(cache_state.to_string()));
        entry.insert("last_active_ts".to_string(), json!(observed_active_ts));
        entry.insert("age_seconds".to_string(), json!((age * 10.0).round() / 10.0));
        entry.insert("remaining_ttl_seconds".to_string(), json!(rem_s));
        if let Some(eviction) = eviction {
            entry.insert("eviction_reason".to_string(), json!(eviction.reason));
        }
        entry.insert(
            "recommended_action".to_string(),
            Value::String(rec_action.to_string()),
        );
        if let Value::Object(tmap) = tinfo {
            for (k, v) in tmap {
                entry.insert(k, v);
            }
        }
        active.push(Value::Object(entry));
    }

    let expired_workers: Vec<String> = active
        .iter()
        .filter(|w| w.get("cache_state").and_then(|v| v.as_str()) == Some("EXPIRED"))
        .filter_map(|w| w.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let warm_workers: Vec<String> = active
        .iter()
        .filter(|w| w.get("cache_state").and_then(|v| v.as_str()) == Some("WARM"))
        .filter_map(|w| w.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();

    let overall = if active.is_empty() {
        if current_round == 1 {
            "initial_spawn"
        } else if current_round >= 2 || killed_count > 0 {
            "spawn_incremental"
        } else {
            "initial_spawn"
        }
    } else if !expired_workers.is_empty() {
        "rotate_incremental"
    } else if !warm_workers.is_empty() {
        "resume_in_place"
    } else {
        "wait_or_assign"
    };

    let eff_label = if label.is_empty() { "all" } else { label };
    json!({
        "session": session,
        "label": eff_label,
        "anthropic_ephemeral_ttl_seconds": cwg_common::ANTHROPIC_EPHEMERAL_TTL_SECONDS,
        "safe_ttl_seconds": ttl_seconds,
        "gemini_policy": {
            "idle_seconds": gemini_limits.idle_seconds,
            "warm_context_tokens": gemini_limits.warm_tokens,
            "hard_context_tokens": gemini_limits.hard_tokens,
        },
        "active_count": active.len(),
        "killed_count": killed_count,
        "overall_action": overall,
        "expired_workers": expired_workers,
        "warm_workers": warm_workers,
        "workers": active,
    })
}

fn git_diff_pair(
    git_root: &str,
    old_oid: &str,
    new_oid: &str,
    paths: &[String],
) -> Result<String, String> {
    let mut args: Vec<&str> = vec![
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--output-indicator-new=+",
        "--output-indicator-old=-",
        "--output-indicator-context= ",
        "--full-index",
        old_oid,
        new_oid,
    ];
    if !paths.is_empty() {
        args.push("--");
        for p in paths {
            args.push(p.as_str());
        }
    }
    let (rc, out, err) = rio::run_git(git_root, &args, 15.0);
    if rc != 0 {
        let detail = if !err.trim().is_empty() {
            err.trim().to_string()
        } else if !out.trim().is_empty() {
            out.trim().to_string()
        } else {
            format!("rc={}", rc)
        };
        return Err(format!("git_diff_failed:{}", detail));
    }
    Ok(out)
}

fn has_uncovered_binary_diff(
    git_root: &str,
    old_oid: &str,
    new_oid: &str,
    paths: &[String],
    diff_text: &str,
) -> bool {
    if !diff_text.contains("\nBinary files ") && !diff_text.starts_with("Binary files ") {
        return false;
    }
    let mut args: Vec<&str> = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--numstat",
        "-z",
        old_oid,
        new_oid,
    ];
    if !paths.is_empty() {
        args.push("--");
        for p in paths {
            args.push(p.as_str());
        }
    }
    let (rc, out, _) = rio::run_git(git_root, &args, 15.0);
    if rc != 0 {
        return true;
    }
    for rec in out.split('\0') {
        if rec.is_empty() {
            continue;
        }
        let mut parts = rec.splitn(3, '\t');
        let (Some(added), Some(deleted), Some(rel)) = (parts.next(), parts.next(), parts.next())
        else {
            return true;
        };
        if added == "-" && deleted == "-" && !cwg_common::is_known_binary_artifact_rel(rel) {
            return true;
        }
    }
    false
}

fn format_crlf_notes(notes: &[(String, String)]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let mut out = String::from("# Working-tree CRLF files (normalized to LF in Git tree):\n");
    for (rel, sha) in notes {
        out.push_str("#   ");
        out.push_str(rel);
        out.push_str(" (raw_sha256=");
        out.push_str(sha);
        out.push_str(")\n");
    }
    out
}

fn write_scratch_text(path: &Path, content: &str) -> Result<String, String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir_failed:{}", e))?;
    }
    fs::write(path, content.as_bytes()).map_err(|e| format!("write_failed:{}", e))?;
    Ok(rio::normalize_path(&path.to_string_lossy()))
}

struct SyncDiffResult {
    full_diff_path: String,
    incremental_diff_path: String,
    incremental_stat: String,
    text_covered: Option<bool>,
    wrote_full: bool,
}

struct RoundSyncInput<'a> {
    git_root: &'a str,
    head_oid: &'a str,
    prev_head_oid: &'a str,
    cur_tree_oid: &'a str,
    prev_tree_oid: &'a str,
    cur_crlf_summary: &'a str,
    prev_crlf_summary: &'a str,
    rel_paths: &'a [String],
    scratch_dir: &'a Path,
    clean_label: &'a str,
    cur_round: i64,
    regen: bool,
    enforce_text_coverage: bool,
}

fn format_head_diff_body(header: &str, full_diff: &str, cur_crlf_summary: &str) -> String {
    let diff_body = if full_diff.is_empty() && cur_crlf_summary.is_empty() {
        "# No diff against HEAD.\n"
    } else {
        full_diff
    };
    let mut body =
        String::with_capacity(header.len() + diff_body.len() + cur_crlf_summary.len() + 2);
    body.push_str(header);
    body.push_str(diff_body);
    if !cur_crlf_summary.is_empty() {
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str(cur_crlf_summary);
    }
    body
}

fn diff_snapshot_tag(
    base_oid: &str,
    cur_tree_oid: &str,
    extra_meta: &str,
    rel_paths: &[String],
) -> String {
    let mut material =
        String::with_capacity(base_oid.len() + cur_tree_oid.len() + extra_meta.len() + 32);
    material.push_str(base_oid);
    material.push('\0');
    material.push_str(cur_tree_oid);
    material.push('\0');
    material.push_str(extra_meta);
    for p in rel_paths {
        material.push('\0');
        material.push_str(p);
    }
    rio::sha256_hex(material.as_bytes())
        .chars()
        .take(12)
        .collect()
}

fn sync_round_diffs(input: RoundSyncInput<'_>) -> Result<SyncDiffResult, String> {
    let RoundSyncInput {
        git_root,
        head_oid,
        prev_head_oid,
        cur_tree_oid,
        prev_tree_oid,
        cur_crlf_summary,
        prev_crlf_summary,
        rel_paths,
        scratch_dir,
        clean_label,
        cur_round,
        regen,
        enforce_text_coverage,
    } = input;
    let base_changed = cur_round >= 2 && (prev_head_oid.is_empty() || prev_head_oid != head_oid);
    let full_tag = diff_snapshot_tag(head_oid, cur_tree_oid, cur_crlf_summary, rel_paths);
    let full_file = scratch_dir.join(format!(
        "{}_r{}_{}_full.diff",
        clean_label, cur_round, full_tag
    ));
    let need_full = regen || !full_file.is_file();

    let inc_file = if cur_round >= 2 && (base_changed || !prev_tree_oid.is_empty()) {
        let (inc_base, inc_meta) = if base_changed {
            (
                head_oid,
                format!("BASE_SHIFT:{}\n{}", prev_head_oid, cur_crlf_summary),
            )
        } else {
            (
                prev_tree_oid,
                format!("{}\n---\n{}", prev_crlf_summary, cur_crlf_summary),
            )
        };
        let inc_tag = diff_snapshot_tag(inc_base, cur_tree_oid, &inc_meta, rel_paths);
        Some(scratch_dir.join(format!(
            "{}_r{}_{}_incremental.diff",
            clean_label, cur_round, inc_tag
        )))
    } else {
        None
    };
    let need_inc = inc_file
        .as_ref()
        .is_some_and(|f| regen || !f.is_file());
    let need_head_diff = need_full || (need_inc && base_changed);
    let full_diff = if need_head_diff {
        git_diff_pair(git_root, head_oid, cur_tree_oid, rel_paths)?
    } else {
        String::new()
    };
    let inc_diff = if need_inc && !base_changed && prev_tree_oid != cur_tree_oid {
        git_diff_pair(git_root, prev_tree_oid, cur_tree_oid, rel_paths)?
    } else {
        String::new()
    };

    let uncovered_head = need_head_diff
        && has_uncovered_binary_diff(git_root, head_oid, cur_tree_oid, rel_paths, &full_diff);
    let uncovered_inc = need_inc
        && !base_changed
        && prev_tree_oid != cur_tree_oid
        && has_uncovered_binary_diff(git_root, prev_tree_oid, cur_tree_oid, rel_paths, &inc_diff);
    let text_covered = if uncovered_head || uncovered_inc {
        Some(false)
    } else if need_head_diff {
        Some(true)
    } else {
        None
    };
    if enforce_text_coverage && text_covered == Some(false) {
        return Err("uncovered_binary_diff".to_string());
    }

    let full_diff_path = if need_full {
        if !full_diff.is_empty() && cur_crlf_summary.is_empty() {
            write_scratch_text(&full_file, &full_diff)?
        } else {
            let full_body = format_head_diff_body("", &full_diff, cur_crlf_summary);
            write_scratch_text(&full_file, &full_body)?
        }
    } else {
        rio::normalize_path(&full_file.to_string_lossy())
    };

    let Some(inc_path) = inc_file else {
        return Ok(SyncDiffResult {
            full_diff_path,
            incremental_diff_path: String::new(),
            incremental_stat: String::new(),
            text_covered,
            wrote_full: need_full,
        });
    };

    // INVARIANT: When `HEAD` shifts between rounds (`base_changed`), tree-to-tree comparison misses newly exposed `HEAD..tree` hunks; emit the full candidate diff against the new `HEAD` in `incremental_diff_path` as well.
    if base_changed {
        let (inc_diff_path, stat) = if need_inc {
            let stat = summarize_diff_stat(&full_diff);
            let prev_h_short: String = if prev_head_oid.is_empty() {
                "unknown".to_string()
            } else {
                prev_head_oid.chars().take(12).collect()
            };
            let cur_h_short: String = head_oid.chars().take(12).collect();
            let header = format!(
                "# Base HEAD changed Round {} -> Round {} ({}..{}); full candidate diff against new HEAD\n",
                cur_round - 1,
                cur_round,
                prev_h_short,
                cur_h_short
            );
            let body = format_head_diff_body(&header, &full_diff, cur_crlf_summary);
            (write_scratch_text(&inc_path, &body)?, stat)
        } else {
            let raw = fs::read(&inc_path).unwrap_or_default();
            let cached = String::from_utf8_lossy(&raw);
            (
                rio::normalize_path(&inc_path.to_string_lossy()),
                summarize_diff_stat(&cached),
            )
        };
        let incremental_stat = if stat.is_empty() {
            "HEAD base changed; no diff against new HEAD".to_string()
        } else {
            format!("HEAD base changed; full diff: {}", stat)
        };
        return Ok(SyncDiffResult {
            full_diff_path,
            incremental_diff_path: inc_diff_path,
            incremental_stat,
            text_covered,
            wrote_full: need_full,
        });
    }

    let eol_changed = prev_crlf_summary != cur_crlf_summary;
    let (inc_diff_path, raw_inc_empty, stat) = if need_inc {
        let raw_inc_empty = inc_diff.is_empty();
        let stat = summarize_diff_stat(&inc_diff);
        let prev_short: String = prev_tree_oid.chars().take(12).collect();
        let cur_short: String = cur_tree_oid.chars().take(12).collect();
        let header = format!(
            "# Incremental diff Round {} -> Round {}\n# Trees: {}..{}\n",
            cur_round - 1,
            cur_round,
            prev_short,
            cur_short
        );
        let mut body =
            String::with_capacity(header.len() + inc_diff.len() + cur_crlf_summary.len() + 64);
        body.push_str(&header);
        if raw_inc_empty && !eol_changed {
            body.push_str("# No textual changes since previous round.\n");
        } else {
            body.push_str(&inc_diff);
        }
        if eol_changed {
            if !body.ends_with('\n') {
                body.push('\n');
            }
            if cur_crlf_summary.is_empty() {
                body.push_str("# Working-tree CRLF files normalized to LF since previous round.\n");
            } else {
                body.push_str(cur_crlf_summary);
            }
        }
        (write_scratch_text(&inc_path, &body)?, raw_inc_empty, stat)
    } else {
        let raw = fs::read(&inc_path).unwrap_or_default();
        let cached = String::from_utf8_lossy(&raw);
        let stat = summarize_diff_stat(&cached);
        let raw_inc_empty = !cached.contains("\ndiff --git ");
        (
            rio::normalize_path(&inc_path.to_string_lossy()),
            raw_inc_empty,
            stat,
        )
    };

    let incremental_stat = if raw_inc_empty && eol_changed {
        "working-tree CRLF metadata changed".to_string()
    } else {
        stat
    };

    Ok(SyncDiffResult {
        full_diff_path,
        incremental_diff_path: inc_diff_path,
        incremental_stat,
        text_covered,
        wrote_full: need_full,
    })
}

fn entry_paths(entry: &Value) -> Vec<String> {
    entry
        .get("paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub struct PrepareRoundInput<'a> {
    pub session: &'a str,
    pub cwd: &'a str,
    pub brain_root: &'a Path,
    pub label: &'a str,
    pub ttl_seconds: u64,
    pub paths: &'a [String],
    pub reset: bool,
    pub now_ts: Option<f64>,
}

fn is_active_same_repo_marker(marker: &Value, folded_git_root: &str) -> bool {
    cwg_common::is_active_marker(marker) && {
        let m_gr = val_to_str(marker.get("git_root"));
        !m_gr.is_empty() && rio::fold_path(&m_gr) == folded_git_root
    }
}

fn stamp_rounds_marker_ts(state: &mut Map<String, Value>, marker_first_ts: f64) {
    let eff_mts = if marker_first_ts != 0.0 {
        marker_first_ts
    } else {
        val_to_f64(state.get("marker_first_ts"))
    };
    state.insert("marker_first_ts".to_string(), json!(eff_mts));
}

fn ensure_object_mut<'a>(
    map: &'a mut Map<String, Value>,
    key: &str,
) -> &'a mut Map<String, Value> {
    let slot = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !slot.is_object() {
        *slot = Value::Object(Map::new());
    }
    slot.as_object_mut().expect("object slot initialized")
}

// INVARIANT: Return `true` whenever capping `list` at 64 evicts an entry so bounded provenance windows fail closed by latching `snapshot_bound_required` for the remainder of the candidate cycle.
fn push_capped_64(list: &mut Vec<String>, item: String) -> bool {
    if item.is_empty() || list.iter().any(|s| s == &item) {
        return false;
    }
    list.push(item);
    if list.len() > 64 {
        list.drain(1..list.len() - 63);
        return true;
    }
    false
}

fn with_locked_marker<T, F>(skey: &str, mfile: &Path, f: F) -> Result<T, String>
where
    F: FnOnce(Option<Value>, Option<Value>, Vec<String>) -> Result<T, String>,
{
    rio::with_file_lock(&cwg_common::marker_lock_path(skey), 5.0, 30.0, |locked| {
        if !locked {
            return Err("marker_lock_timeout".to_string());
        }
        let raw_m = rio::read_json(mfile);
        if raw_m.is_none() && mfile.exists() {
            return Err("marker_read_failed".to_string());
        }
        let (merged_opt, consumed_ids) =
            cwg_common::apply_pending_marker_deltas(skey, raw_m.as_ref());
        f(raw_m, merged_opt, consumed_ids)
    })
}

fn marker_cycle_mismatch(cur_m: &Value, expected_cycle_ts: f64) -> bool {
    cwg_common::cycle_ts_mismatch(cwg_common::marker_cycle_first_ts(cur_m), expected_cycle_ts)
}

fn stamp_marker_prepare_cycle_ts(obj: &mut Map<String, Value>, cycle_ts: f64, fallback_ts: f64) {
    let prev_prep = val_to_f64(obj.get("swarm_prepare_cycle_ts"));
    let stamp_ts = if cycle_ts > 0.0 {
        cycle_ts
    } else {
        fallback_ts.max(1.0)
    };
    if prev_prep <= 0.0 || (cycle_ts > 0.0 && cwg_common::cycle_ts_mismatch(prev_prep, stamp_ts)) {
        obj.insert("swarm_prepare_cycle_ts".to_string(), json!(stamp_ts));
        obj.insert(
            "swarm_prepare_repo_state".to_string(),
            Value::Object(Map::new()),
        );
    }
}

fn sync_marker_under_lock(
    skey: &str,
    mfile: &Path,
    folded_git_root: &str,
    now_ts: Option<f64>,
    stamp_prepare_cycle: bool,
) -> Result<(Option<Value>, bool), String> {
    with_locked_marker(skey, mfile, |raw_m, merged_opt, consumed_ids| {
        let Some(merged) = merged_opt else {
            return Ok((None, false));
        };
        let mut caught = if is_active_same_repo_marker(&merged, folded_git_root)
            && (merged.get("content_marks").is_some()
                || val_to_str(merged.get("current_diff_hash")).is_empty())
        {
            let mark_now = now_ts.unwrap_or_else(now_sec);
            crate::cwg_stop::catch_up_unmeasured_changes_at(&merged, Some(mark_now))
        } else {
            merged
        };
        let had_prior_cycle_prepare = cwg_common::marker_has_prepare_cycle(Some(&caught));
        if stamp_prepare_cycle && cwg_common::is_active_marker(&caught) {
            let cycle_ts = cwg_common::marker_cycle_first_ts(&caught);
            let fallback_ts = now_ts.unwrap_or_else(now_sec);
            if let Some(obj) = caught.as_object_mut() {
                stamp_marker_prepare_cycle_ts(obj, cycle_ts, fallback_ts);
            }
        }
        if !consumed_ids.is_empty() || Some(&caught) != raw_m.as_ref() {
            if let Err(err) = rio::write_json(mfile, &caught) {
                return Err(format!("marker_persist_failed:{}", err));
            }
            if !consumed_ids.is_empty() {
                cwg_common::ack_pending_marker_deltas(skey, &consumed_ids);
            }
        }
        Ok((Some(caught), had_prior_cycle_prepare))
    })
}

#[derive(Clone, Copy)]
struct MarkerRepoPrepUpdate<'a> {
    skey: &'a str,
    mfile: &'a Path,
    folded_git_root: &'a str,
    expected_cycle_ts: f64,
    expected_last_durable_ts: f64,
    expected_dpaths: &'a [String],
    expected_diff_hash: &'a str,
    seen_heads: &'a [String],
    seen_fp_trees: &'a [String],
    snapshot_bound_required: bool,
    fallback_stamp_ts: f64,
}

fn remove_file_with_retry(path: &Path) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..5 {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                std::thread::sleep(std::time::Duration::from_millis(10 * (attempt + 1)));
            }
        }
    }
    Err(last_err)
}

fn check_marker_replaceable(mfile: &Path) -> Result<(), String> {
    if !mfile.exists() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // INVARIANT: Request `DELETE | GENERIC_WRITE` on Windows so handles lacking `FILE_SHARE_DELETE` (e.g. `share_mode(0x3)`) fail before `rounds.json` is written rather than only during `fs::rename`.
        const DELETE_AND_GENERIC_WRITE: u32 = 0x0001_0000 | 0x4000_0000;
        fs::OpenOptions::new()
            .access_mode(DELETE_AND_GENERIC_WRITE)
            .open(mfile)
            .map(|_| ())
            .map_err(|e| format!("marker_persist_failed:{}", e))
    }
    #[cfg(not(windows))]
    {
        fs::OpenOptions::new()
            .write(true)
            .open(mfile)
            .map(|_| ())
            .map_err(|e| format!("marker_persist_failed:{}", e))
    }
}

fn commit_rounds_under_marker_lock(
    rfile: &Path,
    rounds_doc: Option<&Value>,
) -> Result<(), String> {
    match rounds_doc {
        Some(doc) => rio::write_json(rfile, doc)
            .map_err(|err| format!("swarm_rounds_write_failed:{}", err)),
        None if rfile.is_file() => Ok(()),
        None => Err("concurrent_worktree_mutation".to_string()),
    }
}

fn persist_marker_repo_prepare_state(
    upd: MarkerRepoPrepUpdate<'_>,
    strict_commit: bool,
    persist_write: bool,
    rounds_file: &Path,
    rounds_doc: Option<&Value>,
) -> Result<Option<Value>, String> {
    // INVARIANT: Re-verify marker identity, pending hook deltas, durable path list, and measured fingerprint under `marker_lock_path`, and commit `rounds.json` inside the same lock so concurrent candidate turnover cannot race `prepare`.
    with_locked_marker(upd.skey, upd.mfile, |raw_m, merged_opt, consumed_ids| {
        let (mut next_m, ack_ids) = if strict_commit {
            if !consumed_ids.is_empty() {
                return Err("concurrent_worktree_mutation".to_string());
            }
            let Some(cur_m) = raw_m else {
                return Err("concurrent_worktree_mutation".to_string());
            };
            let live_dur = val_to_f64(cur_m.get("last_durable_ts"));
            if !is_active_same_repo_marker(&cur_m, upd.folded_git_root)
                || marker_cycle_mismatch(&cur_m, upd.expected_cycle_ts)
                || (live_dur - upd.expected_last_durable_ts).abs() > cwg_common::TS_EPS
                || cwg_common::durable_paths_from_val(cur_m.get("paths")) != upd.expected_dpaths
                || val_to_str(cur_m.get("current_diff_hash")) != upd.expected_diff_hash
                || (!upd.expected_dpaths.is_empty()
                    && cwg_common::content_fingerprint(
                        upd.expected_dpaths,
                        cwg_common::MAX_FINGERPRINT_FILE_BYTES,
                    ) != upd.expected_diff_hash)
            {
                return Err("concurrent_worktree_mutation".to_string());
            }
            if !persist_write && cwg_common::marker_has_prepare_cycle(Some(&cur_m)) {
                commit_rounds_under_marker_lock(rounds_file, rounds_doc)?;
                return Ok(Some(cur_m));
            }
            (cur_m, Vec::new())
        } else {
            let Some(cur_m) = merged_opt else {
                return Err("concurrent_worktree_mutation".to_string());
            };
            if !cwg_common::is_active_marker(&cur_m)
                || marker_cycle_mismatch(&cur_m, upd.expected_cycle_ts)
            {
                return Err("concurrent_worktree_mutation".to_string());
            }
            (cur_m, consumed_ids)
        };

        let cycle_ts = cwg_common::marker_cycle_first_ts(&next_m);
        let Some(obj) = next_m.as_object_mut() else {
            return Err("concurrent_worktree_mutation".to_string());
        };
        stamp_marker_prepare_cycle_ts(obj, cycle_ts, upd.fallback_stamp_ts);
        let rs_map = ensure_object_mut(obj, "swarm_prepare_repo_state");
        let prev_count = rs_map
            .get(upd.folded_git_root)
            .and_then(|v| v.get("prepare_count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        rs_map.insert(
            upd.folded_git_root.to_string(),
            json!({
                "prepare_count": prev_count.saturating_add(1),
                "seen_heads": upd.seen_heads,
                "seen_fp_trees": upd.seen_fp_trees,
                "snapshot_bound_required": upd.snapshot_bound_required,
            }),
        );
        // INVARIANT: Pre-verify `mfile` replaceability (`DELETE | GENERIC_WRITE` on Windows) before committing `rounds.json`, then snapshot prior `rounds.json` bytes, commit `rounds.json`, and persist `marker` under `marker_lock_path`. If `marker` persistence still fails, retry atomic rollback of `rounds.json` and surface any rollback error instead of ignoring it.
        check_marker_replaceable(upd.mfile)?;
        let prev_rounds_bytes = if rounds_doc.is_some() && rounds_file.exists() {
            match fs::read(rounds_file) {
                Ok(b) => Some(b),
                Err(err) => return Err(format!("swarm_rounds_read_failed:{}", err)),
            }
        } else {
            None
        };
        commit_rounds_under_marker_lock(rounds_file, rounds_doc)?;
        if let Err(err) = rio::write_json(upd.mfile, &next_m) {
            if rounds_doc.is_some() {
                let rollback_res = match prev_rounds_bytes {
                    Some(prev) => rio::write_atomic_bytes(rounds_file, &prev),
                    None => remove_file_with_retry(rounds_file),
                };
                if let Err(rb_err) = rollback_res {
                    return Err(format!(
                        "marker_persist_failed:{};rounds_rollback_failed:{}",
                        err, rb_err
                    ));
                }
            }
            return Err(format!("marker_persist_failed:{}", err));
        }
        if !ack_ids.is_empty() {
            cwg_common::ack_pending_marker_deltas(upd.skey, &ack_ids);
        }
        Ok(Some(next_m))
    })
}

struct RepoPrepareProvenance {
    seen_heads: Vec<String>,
    seen_fp_trees: Vec<String>,
    prior_other_head: bool,
    require_snapshot_bound: bool,
}

struct RepoPrepProvQuery<'a> {
    state: &'a Map<String, Value>,
    marker: Option<&'a Value>,
    folded_git_root: &'a str,
    head_oid: &'a str,
    cur_tree_oid: &'a str,
    same_repo_diff_hash: &'a str,
    had_prior_cycle_prepare: bool,
}

fn collect_repo_prepare_provenance(q: RepoPrepProvQuery<'_>) -> RepoPrepareProvenance {
    let RepoPrepProvQuery {
        state,
        marker,
        folded_git_root,
        head_oid,
        cur_tree_oid,
        same_repo_diff_hash,
        had_prior_cycle_prepare,
    } = q;
    let expected_repo_prefix = format!("{}|", folded_git_root);
    let marker_rps = cwg_common::active_cycle_repo_prepare_state(marker, folded_git_root);
    let marker_prep_count = marker_rps
        .and_then(|r| r.get("prepare_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let marker_upgraded_without_rps = had_prior_cycle_prepare && marker_rps.is_none();

    let mut seen_heads: Vec<String> = Vec::new();
    let mut seen_fp_trees: Vec<String> = Vec::new();
    let mut prior_other_head = false;
    let mut prior_snapshot_bound = marker_rps
        .and_then(|r| r.get("snapshot_bound_required"))
        .and_then(Value::as_bool)
        == Some(true)
        || state
            .get("snapshot_bound_required")
            .and_then(Value::as_object)
            .and_then(|sm| sm.get(folded_git_root))
            .and_then(Value::as_bool)
            == Some(true);

    if let Some(rps) = marker_rps {
        if let Some(arr) = rps.get("seen_heads").and_then(Value::as_array) {
            for sh in arr.iter().filter_map(Value::as_str).filter(|s| !s.is_empty()) {
                if sh != head_oid {
                    prior_other_head = true;
                }
                prior_snapshot_bound |= push_capped_64(&mut seen_heads, sh.to_string());
            }
        }
        if let Some(arr) = rps.get("seen_fp_trees").and_then(Value::as_array) {
            for ft in arr.iter().filter_map(Value::as_str).filter(|s| !s.is_empty()) {
                prior_snapshot_bound |= push_capped_64(&mut seen_fp_trees, ft.to_string());
            }
        }
    }

    let mut rounds_had_repo_provenance = false;
    if let Some(arr) = state
        .get("seen_heads")
        .and_then(Value::as_object)
        .and_then(|sm| sm.get(folded_git_root))
        .and_then(Value::as_array)
    {
        for sh in arr.iter().filter_map(Value::as_str).filter(|s| !s.is_empty()) {
            rounds_had_repo_provenance = true;
            if sh != head_oid {
                prior_other_head = true;
            }
            prior_snapshot_bound |= push_capped_64(&mut seen_heads, sh.to_string());
        }
    }

    if let Some(lanes_map) = state.get("lanes").and_then(Value::as_object) {
        for (k, v) in lanes_map {
            if !k.starts_with(&expected_repo_prefix) {
                continue;
            }
            let Some(arr) = v.as_array() else {
                continue;
            };
            if !arr.is_empty() {
                rounds_had_repo_provenance = true;
                if marker_upgraded_without_rps
                    && arr.first().is_some_and(|f| val_to_i64(f.get("round")) > 1)
                {
                    prior_snapshot_bound = true;
                }
            }
            for ent in arr {
                let eh = val_to_str(ent.get("head_oid"));
                if eh.is_empty() || eh != head_oid {
                    prior_other_head = true;
                }
                prior_snapshot_bound |= push_capped_64(&mut seen_heads, eh);
                if !val_to_str(ent.get("head_bound_diff_hash")).is_empty() {
                    prior_snapshot_bound = true;
                }
                let edh = val_to_str(ent.get("diff_hash"));
                let etr = val_to_str(ent.get("tree_oid"));
                if !edh.is_empty() && !etr.is_empty() {
                    prior_snapshot_bound |=
                        push_capped_64(&mut seen_fp_trees, format!("{}|{}", edh, etr));
                }
            }
        }
    }

    prior_snapshot_bound |= push_capped_64(&mut seen_heads, head_oid.to_string());
    let prior_other_tree_for_fp = !same_repo_diff_hash.is_empty()
        && seen_fp_trees.iter().any(|ft| {
            ft.split_once('|')
                .is_some_and(|(fp, tr)| fp == same_repo_diff_hash && tr != cur_tree_oid)
        });
    if !same_repo_diff_hash.is_empty() && !cur_tree_oid.is_empty() {
        prior_snapshot_bound |= push_capped_64(
            &mut seen_fp_trees,
            format!("{}|{}", same_repo_diff_hash, cur_tree_oid),
        );
    }
    let lost_rounds_provenance =
        (marker_prep_count > 0 || marker_upgraded_without_rps) && !rounds_had_repo_provenance;
    let require_snapshot_bound = prior_other_head
        || prior_other_tree_for_fp
        || prior_snapshot_bound
        || lost_rounds_provenance;

    RepoPrepareProvenance {
        seen_heads,
        seen_fp_trees,
        prior_other_head,
        require_snapshot_bound,
    }
}

struct UncoveredFailInput<'a> {
    skey: &'a str,
    mfile: &'a Path,
    rounds_file: &'a Path,
    marker_first_ts: f64,
    cur_tree_oid: &'a str,
    marker_upd: Option<MarkerRepoPrepUpdate<'a>>,
}

fn uncovered_prepare_error_json(cur_tree_oid: &str, direct_read_allowed: bool) -> Value {
    json!({
        "ok": false,
        "candidate_diff_covered": false,
        "direct_read_allowed": direct_read_allowed,
        "current_diff_hash": "",
        "current_tree_oid": cur_tree_oid,
        "error": "partial_or_uncovered_candidate_diff",
    })
}

fn record_uncovered_and_fail(
    state: &mut Map<String, Value>,
    inp: UncoveredFailInput<'_>,
) -> Value {
    stamp_rounds_marker_ts(state, inp.marker_first_ts);
    state.insert("uncovered_prepare".to_string(), Value::Bool(true));
    let rounds_doc = Value::Object(state.clone());
    let commit_res = if let Some(upd) = inp.marker_upd {
        persist_marker_repo_prepare_state(
            upd,
            false,
            true,
            inp.rounds_file,
            Some(&rounds_doc),
        )
        .map(|_| ())
    } else {
        with_locked_marker(inp.skey, inp.mfile, |_, merged_opt, _| {
            let Some(cur_m) = merged_opt else {
                return Err("concurrent_worktree_mutation".to_string());
            };
            if !cwg_common::is_active_marker(&cur_m)
                || marker_cycle_mismatch(&cur_m, inp.marker_first_ts)
            {
                return Err("concurrent_worktree_mutation".to_string());
            }
            commit_rounds_under_marker_lock(inp.rounds_file, Some(&rounds_doc))
        })
    };
    if let Err(err) = commit_res {
        if err.starts_with("swarm_rounds_write_failed:") {
            return json!({
                "ok": false,
                "candidate_diff_covered": false,
                "direct_read_allowed": false,
                "current_diff_hash": "",
                "current_tree_oid": inp.cur_tree_oid,
                "error": err,
            });
        }
        return json!({
            "ok": false,
            "error": err,
        });
    }
    uncovered_prepare_error_json(inp.cur_tree_oid, false)
}

struct PrepareLockedCtx<'a> {
    input: &'a PrepareRoundInput<'a>,
    clean_label: &'a str,
    git_root: &'a str,
    folded_git_root: &'a str,
    rel_paths: &'a [String],
    skey: &'a str,
    shared_context: Option<&'a crate::worker_packets::SharedContext>,
}

fn prepare_round_locked(ctx: PrepareLockedCtx<'_>) -> Value {
    let PrepareLockedCtx {
        input,
        clean_label,
        git_root,
        folded_git_root,
        rel_paths,
        skey,
        shared_context,
    } = ctx;
    let mfile = cwg_common::marker_path(skey);

    let mut initial_had_cycle_prepare: Option<bool> = None;
    type CandidateSnapshot = (Option<Value>, String, String, String, bool, Vec<String>);
    let mut snapshot_pair: Option<CandidateSnapshot> = None;
    for _attempt in 0..2 {
        let (synced_marker, had_prior) = match sync_marker_under_lock(
            skey,
            &mfile,
            folded_git_root,
            input.now_ts,
            !rel_paths.is_empty(),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return json!({
                    "ok": false,
                    "error": err,
                });
            }
        };
        initial_had_cycle_prepare.get_or_insert(had_prior);

        let same_repo_active = synced_marker
            .as_ref()
            .is_some_and(|m| is_active_same_repo_marker(m, folded_git_root));
        let dpaths = synced_marker
            .as_ref()
            .filter(|_| same_repo_active)
            .map(|m| cwg_common::durable_paths_from_val(m.get("paths")))
            .unwrap_or_default();
        let fp_before = synced_marker
            .as_ref()
            .filter(|_| same_repo_active)
            .map(|m| val_to_str(m.get("current_diff_hash")))
            .unwrap_or_default();

        let head_1 = rio::git_head_oid(git_root);
        let tree_1 = rio::capture_worktree_tree_oid(git_root, 15.0);
        if tree_1.is_empty() {
            return json!({
                "ok": false,
                "error": "capture_worktree_tree_oid_failed",
            });
        }
        let fp_after = if same_repo_active && !dpaths.is_empty() {
            cwg_common::content_fingerprint(&dpaths, cwg_common::MAX_FINGERPRINT_FILE_BYTES)
        } else {
            fp_before.clone()
        };
        if fp_before != fp_after {
            continue;
        }
        // INVARIANT: Bracket `fp_before == fp_after` with two `HEAD` + worktree tree captures so concurrent edits to non-marker files or refs during `prepare_round` retry or fail closed with `concurrent_worktree_mutation`.
        let tree_2 = rio::capture_worktree_tree_oid(git_root, 15.0);
        let head_2 = rio::git_head_oid(git_root);
        if head_1 == head_2 && tree_1 == tree_2 {
            snapshot_pair = Some((
                synced_marker,
                head_1,
                tree_1,
                fp_before,
                same_repo_active,
                dpaths,
            ));
            break;
        }
    }

    let Some((
        mut marker,
        raw_head,
        cur_tree_oid,
        same_repo_diff_hash,
        same_repo_active,
        dpaths_for_cov,
    )) = snapshot_pair
    else {
        return json!({
            "ok": false,
            "error": "concurrent_worktree_mutation",
        });
    };
    let had_prior_cycle_prepare = initial_had_cycle_prepare.unwrap_or(false) && same_repo_active;

    let head_oid = cwg_common::effective_head_oid_from_raw(&raw_head, cur_tree_oid.len());

    let now = input.now_ts.unwrap_or_else(now_sec);
    let has_any_active_marker = marker.as_ref().is_some_and(cwg_common::is_active_marker);
    let cov_crlf_notes = if same_repo_active
        && rel_paths.is_empty()
        && !same_repo_diff_hash.is_empty()
    {
        cwg_common::inspect_durable_paths_in_git_tree(git_root, &cur_tree_oid, &dpaths_for_cov)
    } else {
        None
    };
    let full_candidate_covered = cov_crlf_notes.is_some();
    let unfiltered_tree_match = cov_crlf_notes.as_ref().is_some_and(Vec::is_empty);
    let cur_crlf_summary = cov_crlf_notes
        .as_deref()
        .map(format_crlf_notes)
        .unwrap_or_default();
    let marker_first_ts = marker.as_ref().map_or(0.0, cwg_common::marker_cycle_first_ts);

    let rounds_file = cwg_common::swarm_rounds_path(skey);
    let loaded_state = rio::read_json(&rounds_file);
    if loaded_state.is_none() && rounds_file.exists() {
        return json!({
            "ok": false,
            "error": "swarm_rounds_read_failed",
        });
    }
    let disk_requires_explicit_hash = cwg_common::rounds_doc_requires_explicit_hash(
        marker.as_ref(),
        &rounds_file,
        loaded_state.as_ref(),
    );
    let mut state: Map<String, Value> = match loaded_state {
        Some(Value::Object(map))
            if map.get("session").and_then(|v| v.as_str()) == Some(input.session) =>
        {
            let prev_mts = val_to_f64(map.get("marker_first_ts"));
            let uncommitted_prev = val_to_f64(map.get("require_marker_cycle_ts")) > 0.0
                && !initial_had_cycle_prepare.unwrap_or(false);
            if uncommitted_prev
                || (marker_first_ts > 0.0
                    && (prev_mts <= 0.0
                        || cwg_common::cycle_ts_mismatch(prev_mts, marker_first_ts)))
            {
                let mut fresh = Map::new();
                fresh.insert(
                    "session".to_string(),
                    Value::String(input.session.to_string()),
                );
                fresh.insert("marker_first_ts".to_string(), json!(marker_first_ts));
                fresh.insert("lanes".to_string(), Value::Object(Map::new()));
                fresh
            } else {
                map
            }
        }
        _ => {
            let mut fresh = Map::new();
            fresh.insert(
                "session".to_string(),
                Value::String(input.session.to_string()),
            );
            fresh.insert("marker_first_ts".to_string(), json!(marker_first_ts));
            fresh.insert("lanes".to_string(), Value::Object(Map::new()));
            fresh
        }
    };

    let cov_fp_for_prov = if full_candidate_covered {
        same_repo_diff_hash.as_str()
    } else {
        ""
    };
    let prov = collect_repo_prepare_provenance(RepoPrepProvQuery {
        state: &state,
        marker: marker.as_ref(),
        folded_git_root,
        head_oid,
        cur_tree_oid: &cur_tree_oid,
        same_repo_diff_hash: cov_fp_for_prov,
        had_prior_cycle_prepare,
    });
    let marker_last_durable_ts = marker
        .as_ref()
        .map_or(0.0, |m| val_to_f64(m.get("last_durable_ts")));
    let marker_upd = same_repo_active.then_some(MarkerRepoPrepUpdate {
        skey,
        mfile: &mfile,
        folded_git_root,
        expected_cycle_ts: marker_first_ts,
        expected_last_durable_ts: marker_last_durable_ts,
        expected_dpaths: &dpaths_for_cov,
        expected_diff_hash: &same_repo_diff_hash,
        seen_heads: &prov.seen_heads,
        seen_fp_trees: &prov.seen_fp_trees,
        snapshot_bound_required: prov.require_snapshot_bound,
        fallback_stamp_ts: now,
    });

    let mut seen_heads_updated = false;
    {
        let seen_map = ensure_object_mut(&mut state, "seen_heads");
        let next_val = Value::Array(
            prov.seen_heads
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        );
        if seen_map.get(folded_git_root) != Some(&next_val) {
            seen_map.insert(folded_git_root.to_string(), next_val);
            seen_heads_updated = true;
        }
    }
    let mut snapshot_bound_updated = false;
    if prov.require_snapshot_bound {
        let sb_map = ensure_object_mut(&mut state, "snapshot_bound_required");
        if sb_map.get(folded_git_root).and_then(Value::as_bool) != Some(true) {
            sb_map.insert(folded_git_root.to_string(), Value::Bool(true));
            snapshot_bound_updated = true;
        }
    }

    let has_existing_cycle_prepare = initial_had_cycle_prepare.unwrap_or(false)
        || disk_requires_explicit_hash
        || cwg_common::has_active_rounds_in_doc(&state, marker.as_ref());
    // INVARIANT: Only latch `uncovered_prepare` / `swarm_prepare_cycle_ts` when the caller requested a partial `--paths` slice or the cycle already had a prior `prepare` round; a fresh full-repo `prepare` that emits zero diff artifacts must stay cleanly eligible for direct file reading.
    let latch_uncovered_failure = !rel_paths.is_empty() || has_existing_cycle_prepare;
    let fail_uncovered = |st: &mut Map<String, Value>| -> Value {
        if !latch_uncovered_failure {
            return uncovered_prepare_error_json(&cur_tree_oid, true);
        }
        record_uncovered_and_fail(
            st,
            UncoveredFailInput {
                skey,
                mfile: &mfile,
                rounds_file: &rounds_file,
                marker_first_ts,
                cur_tree_oid: &cur_tree_oid,
                marker_upd,
            },
        )
    };

    if has_any_active_marker && !full_candidate_covered {
        return fail_uncovered(&mut state);
    }

    let raw_wt_digest = rio::capture_worktree_raw_digest(git_root, 15.0);

    let recorded_lane_diff_hash = if full_candidate_covered {
        same_repo_diff_hash.clone()
    } else {
        String::new()
    };
    let recorded_head_bound_dh = if full_candidate_covered && prov.require_snapshot_bound {
        cwg_common::head_bound_diff_hash(&same_repo_diff_hash, head_oid, &cur_tree_oid)
    } else {
        String::new()
    };
    let current_diff_hash = if full_candidate_covered {
        if prov.require_snapshot_bound {
            recorded_head_bound_dh.clone()
        } else {
            same_repo_diff_hash.clone()
        }
    } else if rel_paths.is_empty() {
        if prov.require_snapshot_bound {
            cwg_common::head_bound_diff_hash("", head_oid, &cur_tree_oid)
        } else {
            cur_tree_oid.clone()
        }
    } else {
        String::new()
    };

    ensure_object_mut(&mut state, "lanes");
    let lane_key = format!("{}|{}", folded_git_root, clean_label);
    let mut history: Vec<Value> = if input.reset {
        Vec::new()
    } else {
        state
            .get("lanes")
            .and_then(|l| l.get(&lane_key))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    };

    let changed_tree = history.is_empty()
        || history
            .last()
            .and_then(|h| h.get("tree_oid"))
            .and_then(|v| v.as_str())
            != Some(cur_tree_oid.as_str());
    let changed_head = history.last().is_some_and(|last| {
        let prev_h = val_to_str(last.get("head_oid"));
        prev_h.is_empty() || prev_h != head_oid
    });
    let changed_paths = history
        .last()
        .is_some_and(|last| entry_paths(last) != rel_paths);
    let changed_diff_hash = history.last().is_some_and(|last| {
        last.get("diff_hash").is_none()
            || val_to_str(last.get("diff_hash")) != recorded_lane_diff_hash
            || val_to_str(last.get("head_bound_diff_hash")) != recorded_head_bound_dh
            || last.get("unfiltered_tree_match").and_then(Value::as_bool)
                != Some(unfiltered_tree_match)
            || val_to_str(last.get("crlf_summary")) != cur_crlf_summary
            || val_to_str(last.get("raw_worktree_digest")) != raw_wt_digest
    });
    let had_prev_recorded_dh = history
        .last()
        .is_some_and(|last| !val_to_str(last.get("diff_hash")).is_empty());
    let advance_round = changed_tree
        || changed_head
        || (full_candidate_covered && had_prev_recorded_dh && changed_diff_hash && !changed_paths);

    if advance_round {
        let next_round = history
            .last()
            .map(|h| val_to_i64(h.get("round")) + 1)
            .unwrap_or(1);
        history.push(json!({
            "round": next_round,
            "head_oid": head_oid,
            "tree_oid": cur_tree_oid,
            "diff_hash": recorded_lane_diff_hash,
            "head_bound_diff_hash": recorded_head_bound_dh,
            "unfiltered_tree_match": unfiltered_tree_match,
            "crlf_summary": cur_crlf_summary,
            "raw_worktree_digest": raw_wt_digest,
            "paths": rel_paths,
            "ts": (now * 1000.0).round() / 1000.0,
        }));
        if history.len() > MAX_ROUND_HISTORY {
            let keep_from = history.len() - MAX_ROUND_HISTORY;
            history = history[keep_from..].to_vec();
        }
    } else if changed_paths || changed_diff_hash {
        if let Some(Value::Object(last_obj)) = history.last_mut() {
            last_obj.insert("head_oid".to_string(), Value::String(head_oid.to_string()));
            last_obj.insert("paths".to_string(), json!(rel_paths));
            last_obj.insert(
                "diff_hash".to_string(),
                Value::String(recorded_lane_diff_hash),
            );
            last_obj.insert(
                "head_bound_diff_hash".to_string(),
                Value::String(recorded_head_bound_dh),
            );
            last_obj.insert(
                "unfiltered_tree_match".to_string(),
                Value::Bool(unfiltered_tree_match),
            );
            last_obj.insert(
                "crlf_summary".to_string(),
                Value::String(cur_crlf_summary.clone()),
            );
            last_obj.insert(
                "raw_worktree_digest".to_string(),
                Value::String(raw_wt_digest.clone()),
            );
        }
    }

    let cur_round = history
        .last()
        .map(|h| val_to_i64(h.get("round")))
        .unwrap_or(1);
    let (prev_head_oid, prev_tree_oid, prev_crlf_summary) = if history.len() >= 2 {
        let prev = &history[history.len() - 2];
        (
            val_to_str(prev.get("head_oid")),
            val_to_str(prev.get("tree_oid")),
            val_to_str(prev.get("crlf_summary")),
        )
    } else {
        (String::new(), String::new(), String::new())
    };
    let head_changed_in_round = if cur_round >= 2 {
        prev_head_oid.is_empty() || prev_head_oid != head_oid
    } else {
        prov.prior_other_head
    };

    let proj_key = rio::project_key(git_root, &[], git_root, "");
    let scratch_dir = input
        .brain_root
        .join(input.session)
        .join("scratch")
        .join(proj_key);
    let missing_pre_marker_cov = !has_any_active_marker
        && history
            .last()
            .and_then(|h| h.get("pre_marker_text_covered"))
            .is_none();
    let diff_res = match sync_round_diffs(RoundSyncInput {
        git_root,
        head_oid,
        prev_head_oid: &prev_head_oid,
        cur_tree_oid: &cur_tree_oid,
        prev_tree_oid: &prev_tree_oid,
        cur_crlf_summary: &cur_crlf_summary,
        prev_crlf_summary: &prev_crlf_summary,
        rel_paths,
        scratch_dir: &scratch_dir,
        clean_label,
        cur_round,
        regen: advance_round || changed_paths || changed_diff_hash || missing_pre_marker_cov,
        enforce_text_coverage: full_candidate_covered,
    }) {
        Ok(res) => res,
        Err(err) if err == "uncovered_binary_diff" && has_any_active_marker => {
            return fail_uncovered(&mut state);
        }
        Err(err) => {
            return json!({
                "ok": false,
                "error": err,
            });
        }
    };

    let mut pre_marker_cov_updated = false;
    if let Some(tc) = diff_res.text_covered {
        if let Some(Value::Object(last_obj)) = history.last_mut() {
            if last_obj
                .get("pre_marker_text_covered")
                .and_then(Value::as_bool)
                != Some(tc)
            {
                last_obj.insert("pre_marker_text_covered".to_string(), Value::Bool(tc));
                pre_marker_cov_updated = true;
            }
        }
    }

    let state_mutated = advance_round
        || changed_paths
        || changed_diff_hash
        || seen_heads_updated
        || snapshot_bound_updated
        || pre_marker_cov_updated;
    let cleanup_fresh_diffs = |res: &SyncDiffResult| {
        if !has_existing_cycle_prepare && res.wrote_full && !res.full_diff_path.is_empty() {
            let _ = fs::remove_file(&res.full_diff_path);
        }
    };
    let marker_rps_missing =
        cwg_common::active_cycle_repo_prepare_state(marker.as_ref(), folded_git_root).is_none();
    if rio::git_head_oid(git_root) != raw_head
        || rio::capture_worktree_tree_oid(git_root, 15.0) != cur_tree_oid
    {
        cleanup_fresh_diffs(&diff_res);
        return json!({
            "ok": false,
            "error": "concurrent_worktree_mutation",
        });
    }
    let rounds_doc_opt = if state_mutated {
        ensure_object_mut(&mut state, "lanes").insert(lane_key, Value::Array(history));
        stamp_rounds_marker_ts(&mut state, marker_first_ts);
        if marker_upd.is_some() && !has_existing_cycle_prepare {
            // INVARIANT: Bind brand-new full-repo `rounds.json` to `marker` commit (`swarm_prepare_cycle_ts`) so a simultaneous dual-file rollback failure cannot leave an active round without a committed marker.
            let commit_ts = if marker_first_ts > 0.0 {
                marker_first_ts
            } else {
                now.max(1.0)
            };
            state.insert("require_marker_cycle_ts".to_string(), json!(commit_ts));
        } else {
            state.remove("require_marker_cycle_ts");
        }
        Some(Value::Object(state))
    } else {
        None
    };
    if let Some(upd) = marker_upd {
        match persist_marker_repo_prepare_state(
            upd,
            true,
            state_mutated || marker_rps_missing,
            &rounds_file,
            rounds_doc_opt.as_ref(),
        ) {
            Ok(updated_m) => {
                marker = updated_m;
            }
            Err(err) => {
                cleanup_fresh_diffs(&diff_res);
                let disk_m = rio::read_json(&mfile);
                let direct_read_allowed = !cwg_common::swarm_prepare_hash_policy(
                    input.session,
                    disk_m.as_ref(),
                    "",
                )
                .0;
                return json!({
                    "ok": false,
                    "direct_read_allowed": direct_read_allowed,
                    "error": err,
                });
            }
        }
    } else if let Err(err) = with_locked_marker(skey, &mfile, |_, merged_opt, _| {
        if merged_opt.is_some_and(|m| cwg_common::is_active_marker(&m)) {
            return Err("concurrent_worktree_mutation".to_string());
        }
        commit_rounds_under_marker_lock(&rounds_file, rounds_doc_opt.as_ref())
    }) {
        cleanup_fresh_diffs(&diff_res);
        return json!({
            "ok": false,
            "error": err,
        });
    }

    let worker_status = inspect_swarm_workers(
        input.session,
        input.brain_root,
        input.ttl_seconds,
        clean_label,
        Some(now),
        cur_round,
    );

    let mut next_names = Map::new();
    if let Some(workers_arr) = worker_status.get("workers").and_then(|v| v.as_array()) {
        for w in workers_arr {
            if w.get("cache_state").and_then(|v| v.as_str()) == Some("EXPIRED") {
                let wname = val_to_str(w.get("name"));
                let bname = val_to_str(w.get("base_name"));
                if !wname.is_empty() {
                    next_names.insert(
                        wname,
                        Value::String(rotated_worker_name(&bname, cur_round)),
                    );
                }
            }
        }
    }

    let marker_doc = marker
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}));
    let eff_repo_root = if !git_root.is_empty() {
        git_root
    } else {
        input.cwd
    };
    let diff_metrics = cwg_common::compute_diff_metrics(&marker_doc, eff_repo_root, None);

    let overall_action = val_to_str(worker_status.get("overall_action"));
    // Keep ownership-based prompts independent of the authoritative candidate diff and gate state.
    let ownership = crate::review_slices::ownership(git_root);
    let review_slices = crate::review_slices::prepare(crate::review_slices::ReviewInput {
        root: git_root,
        head: head_oid,
        tree: &cur_tree_oid,
        paths: rel_paths,
        diff: Path::new(&diff_res.full_diff_path),
        scratch: scratch_dir.parent().unwrap_or(&scratch_dir),
        ownership: &ownership,
    }).unwrap_or_else(|error| Some(json!({"error": error})));
    let worker_packets = shared_context.map(|context| crate::worker_packets::publish(
        input.brain_root, input.session, git_root, context, &ownership,
        review_slices.as_ref().unwrap_or(&Value::Null),
    )).transpose();
    let worker_packets = match worker_packets {
        Ok(packets) => packets,
        Err(error) => return json!({"ok": false, "error": error, "review_slices": review_slices}),
    };
    json!({
        "ok": true,
        "session": input.session,
        "label": clean_label,
        "git_root": rio::normalize_path(git_root),
        "head_oid": head_oid,
        "head_changed": head_changed_in_round,
        "round": cur_round,
        "candidate_diff_covered": full_candidate_covered,
        "current_diff_hash": current_diff_hash,
        "current_tree_oid": cur_tree_oid,
        "previous_tree_oid": prev_tree_oid,
        "full_diff_path": diff_res.full_diff_path,
        "incremental_diff_path": diff_res.incremental_diff_path,
        "review_slices": review_slices,
        "worker_packets": worker_packets,
        "incremental_stat": diff_res.incremental_stat,
        "diff_metrics": diff_metrics,
        "overall_action": overall_action,
        "next_worker_names": next_names,
        "worker_status": worker_status,
    })
}

#[cfg(test)]
pub fn prepare_round(input: PrepareRoundInput<'_>) -> Value {
    prepare_round_with_shared(input, None)
}

fn prepare_round_with_shared(
    input: PrepareRoundInput<'_>,
    shared_context: Option<&crate::worker_packets::SharedContext>,
) -> Value {
    let raw_label = if input.label.is_empty() {
        "review"
    } else {
        input.label
    };
    let clean_label = rio::safe_key(raw_label, "review");

    let eff_cwd = if input.cwd.trim().is_empty() {
        "."
    } else {
        input.cwd
    };
    let Some(git_root) = rio::git_toplevel(eff_cwd, false) else {
        return json!({
            "ok": false,
            "error": format!("not_in_git_repo:{}", input.cwd),
        });
    };

    let mut rel_paths: Vec<String> = Vec::new();
    for raw_p in input.paths {
        if raw_p.trim().is_empty() {
            continue;
        }
        let (rel_opt, inside) = cwg_common::resolve_repo_rel_info(raw_p, &git_root);
        if inside {
            if let Some(rel) = rel_opt {
                rel_paths.push(rel);
                continue;
            }
        }
        rel_paths.push(raw_p.replace('\\', "/"));
    }

    let skey = rio::safe_key(input.session, "default");
    let folded_git_root = rio::fold_path(&git_root);

    // INVARIANT: Serialize per-session `prepare_round` execution on `swarm_rounds_lock_path`, sample `HEAD` + worktree tree stability and persist `swarm_prepare_cycle_ts` strictly under locks, refuse (`ok: false`, writing zero diff files) any partial `--paths`, `-diff`/binary-masked text edit, or uncovered candidate snapshot when an active CWG marker exists, and key diff filenames by snapshot digest.
    rio::with_file_lock(
        &cwg_common::swarm_rounds_lock_path(&skey),
        15.0,
        60.0,
        |rounds_locked| {
            if !rounds_locked {
                return json!({
                    "ok": false,
                    "error": "swarm_rounds_lock_timeout",
                });
            }
            prepare_round_locked(PrepareLockedCtx {
                input: &input,
                clean_label: &clean_label,
                git_root: &git_root,
                folded_git_root: &folded_git_root,
                rel_paths: &rel_paths,
                skey: &skey,
                shared_context,
            })
        },
    )
}

fn take_flag_value(args: &[String], idx: &mut usize, flag_name: &str) -> Result<String, String> {
    let arg = &args[*idx];
    if let Some((_, val)) = arg.split_once('=') {
        return Ok(val.to_string());
    }
    if *idx + 1 >= args.len() {
        return Err(format!("argument {} expected one argument", flag_name));
    }
    *idx += 1;
    Ok(args[*idx].clone())
}

fn parse_status_args(args: &[String]) -> Result<(String, u64, String, String, bool), String> {
    let mut session = String::new();
    let mut ttl = cwg_common::SWARM_CACHE_SAFE_TTL_SECONDS;
    let mut label = String::new();
    let mut brain_root = String::new();
    let mut pretty = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--pretty" {
            pretty = true;
        } else if a == "--session" || a.starts_with("--session=") {
            session = take_flag_value(args, &mut i, "--session")?;
        } else if a == "--ttl" || a.starts_with("--ttl=") {
            let raw = take_flag_value(args, &mut i, "--ttl")?;
            ttl = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid --ttl value: {}", raw))?;
        } else if a == "--label" || a.starts_with("--label=") {
            label = take_flag_value(args, &mut i, "--label")?;
        } else if a == "--brain-root" || a.starts_with("--brain-root=") {
            brain_root = take_flag_value(args, &mut i, "--brain-root")?;
        } else {
            return Err(format!("unrecognized arguments: {}", a));
        }
        i += 1;
    }
    if session.is_empty() {
        return Err("the following arguments are required: --session".to_string());
    }
    Ok((session, ttl, label, brain_root, pretty))
}

fn check_eviction(args: &[String]) -> Result<Value, String> {
    let mut session = String::new();
    let mut handoff = String::new();
    let mut brain_root = String::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let name = arg.split('=').next().unwrap_or(arg);
        match name {
            "--session" => session = take_flag_value(args, &mut i, name)?,
            "--handoff" => handoff = take_flag_value(args, &mut i, name)?,
            "--brain-root" => brain_root = take_flag_value(args, &mut i, name)?,
            _ => return Err(format!("unrecognized arguments: {arg}")),
        }
        i += 1;
    }
    if session.is_empty() || handoff.is_empty() {
        return Err("required: --session ID --handoff FILE".to_string());
    }
    validate_handoff(&resolve_brain_root(&brain_root), &session, Path::new(&handoff))
        .map_err(str::to_string)
}

struct PrepareArgs {
    session: String,
    cwd: String,
    label: String,
    ttl: u64,
    brain_root: String,
    reset: bool,
    paths: Vec<String>,
    pretty: bool,
    shared_context: Option<PathBuf>,
}

fn parse_prepare_args(args: &[String]) -> Result<PrepareArgs, String> {
    let mut out = PrepareArgs {
        session: String::new(),
        cwd: ".".to_string(),
        label: "review".to_string(),
        ttl: cwg_common::SWARM_CACHE_SAFE_TTL_SECONDS,
        brain_root: String::new(),
        reset: false,
        paths: Vec::new(),
        pretty: false,
        shared_context: None,
    };

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--pretty" {
            out.pretty = true;
        } else if a == "--reset" {
            out.reset = true;
        } else if a == "--session" || a.starts_with("--session=") {
            out.session = take_flag_value(args, &mut i, "--session")?;
        } else if a == "--cwd" || a.starts_with("--cwd=") {
            out.cwd = take_flag_value(args, &mut i, "--cwd")?;
        } else if a == "--label" || a.starts_with("--label=") {
            out.label = take_flag_value(args, &mut i, "--label")?;
        } else if a == "--ttl" || a.starts_with("--ttl=") {
            let raw = take_flag_value(args, &mut i, "--ttl")?;
            out.ttl = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid --ttl value: {}", raw))?;
        } else if a == "--brain-root" || a.starts_with("--brain-root=") {
            out.brain_root = take_flag_value(args, &mut i, "--brain-root")?;
        } else if a == "--shared-context" || a.starts_with("--shared-context=") {
            out.shared_context = Some(take_flag_value(args, &mut i, "--shared-context")?.into());
        } else if a == "--paths" {
            while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                i += 1;
                out.paths.push(args[i].clone());
            }
        } else if let Some(val) = a.strip_prefix("--paths=") {
            if !val.is_empty() {
                out.paths.push(val.to_string());
            }
        } else {
            return Err(format!("unrecognized arguments: {}", a));
        }
        i += 1;
    }
    if out.session.is_empty() {
        return Err("the following arguments are required: --session".to_string());
    }
    Ok(out)
}

fn prepare_from_args(args: &PrepareArgs) -> Result<Value, String> {
    let brain_root = resolve_brain_root(&args.brain_root);
    let context = args.shared_context.as_deref()
        .map(crate::worker_packets::SharedContext::from_file).transpose()?;
    Ok(prepare_round_with_shared(PrepareRoundInput {
        session: &args.session,
        cwd: &args.cwd,
        brain_root: &brain_root,
        label: &args.label,
        ttl_seconds: args.ttl,
        paths: &args.paths,
        reset: args.reset,
        now_ts: None,
    }, context.as_ref()))
}

fn run_slice_findings(args: &[String]) -> Result<Value, String> {
    let mut root = ".".to_string();
    let mut input = None;
    let mut output = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].split_once('=').map_or(args[i].as_str(), |(name, _)| name);
        match flag {
            "--cwd" => root = take_flag_value(args, &mut i, "--cwd")?,
            "--input" => input = Some(take_flag_value(args, &mut i, "--input")?),
            "--output" => output = Some(take_flag_value(args, &mut i, "--output")?),
            _ => return Err(format!("unrecognized arguments: {}", args[i])),
        }
        i += 1;
    }
    let root = rio::git_toplevel(&root, false).ok_or("not_in_git_repo")?;
    let input = input.ok_or("missing --input")?;
    let output = output.ok_or("missing --output")?;
    crate::review_slices::slice_findings(&root, Path::new(&input), Path::new(&output))
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln_line("usage: swarm_cache <status|prepare|slice-findings|check-eviction> [options]");
        return 2;
    }
    match args[0].as_str() {
        "-h" | "--help" => {
            eprintln_line("usage: swarm_cache <status|prepare> [--session ID ...]\n       swarm_cache slice-findings --cwd ROOT --input FILE --output DIR\n       swarm_cache check-eviction --session ID --handoff FILE");
            0
        }
        "status" => match parse_status_args(&args[1..]) {
            Ok((session, ttl, label, brain_root, pretty)) => {
                let broot = resolve_brain_root(&brain_root);
                let out = inspect_swarm_workers(&session, &broot, ttl, &label, None, 0);
                rio::print_cli_json(&out, pretty);
                0
            }
            Err(err) => {
                eprintln_line(&format!("swarm_cache status: {}", err));
                2
            }
        },
        "check-eviction" => match check_eviction(&args[1..]) {
            Ok(out) => {
                rio::print_cli_json(&out, false);
                0
            }
            Err(error) => {
                rio::print_cli_json(&json!({"ok": false, "error": error, "swarm_call": null}), false);
                1
            }
        },
        "prepare" => match parse_prepare_args(&args[1..]) {
            Ok(pargs) => {
                let out = prepare_from_args(&pargs).unwrap_or_else(|error| {
                    json!({"ok": false, "error": error})
                });
                rio::print_cli_json(&out, pargs.pretty);
                if out.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                    0
                } else {
                    1
                }
            }
            Err(err) => {
                eprintln_line(&format!("swarm_cache prepare: {}", err));
                2
            }
        },
        "slice-findings" => match run_slice_findings(&args[1..]) {
            Ok(result) => {
                rio::print_cli_json(&result, false);
                0
            }
            Err(error) => {
                eprintln_line(&format!("swarm_cache slice-findings: {error}"));
                2
            }
        },
        other => {
            eprintln_line(&format!("swarm_cache: unknown subcommand '{}'", other));
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct EnvGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, val: &Path) -> Self {
            let prev = env::var_os(key);
            env::set_var(key, val);
            Self { key, prev }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => env::set_var(self.key, v),
                None => env::remove_var(self.key),
            }
        }
    }

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("{}-{}-{}", prefix, std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_regex_and_worker_name_rotation() {
        assert!(round_suffix_re().is_match("worker-r12"));
        assert!(!round_suffix_re().is_match("worker-r"));
        assert_eq!(base_worker_name("rev-audit-abcd-r3"), "rev-audit-abcd");

        let short = rotated_worker_name("review-opus", 2);
        assert!(short.len() <= MAX_SWARM_WORKER_NAME_LEN);
        assert_eq!(short, "review-opus-r2");

        let long_other = rotated_worker_name("very-long-adversarial-reviewer-worker-name", 4);
        assert!(long_other.len() <= MAX_SWARM_WORKER_NAME_LEN);
        assert!(long_other.ends_with("-r4"));
    }

    #[test]
    fn test_inspect_swarm_workers_ttl_and_tokens() {
        let brain = make_temp_dir("swarm-cache-inspect");
        let session = "sess-001";
        let worker_cid = "worker-cid-001";
        let warm_cid = "worker-cid-002";

        let swarm_meta_dir = brain.join(session).join(".system_generated").join("swarm");
        fs::create_dir_all(&swarm_meta_dir).unwrap();
        let members = json!({
            "members": {
                "coordinator": {"role": "coordinator", "conversation_id": session},
                "review-opus-r1": {"role": "worker", "model": cwg_common::OPUS_HIGH_MODEL, "conversation_id": worker_cid},
                "review-opus-warm-r1": {"role": "worker", "model": cwg_common::OPUS_HIGH_MODEL, "conversation_id": warm_cid},
                "review-neon-r1": {"role": "worker", "model": cwg_common::NEON_XHIGH_MODEL, "conversation_id": warm_cid},
                "review-old-r0": {"role": "worker", "model": cwg_common::OPUS_HIGH_MODEL, "killed": true}
            }
        });
        fs::write(
            swarm_meta_dir.join("members.json"),
            serde_json::to_string_pretty(&members).unwrap(),
        )
        .unwrap();

        let tp1_dir = brain.join(worker_cid).join(".system_generated").join("logs");
        fs::create_dir_all(&tp1_dir).unwrap();
        fs::write(
            tp1_dir.join("transcript.jsonl"),
            concat!(
                r#"{"source":"MODEL","created_at":"2026-11-17T10:00:00Z","input_tokens":120,"cache_read_tokens":880,"output_tokens":45}"#,
                "\n"
            ),
        )
        .unwrap();

        let tp2_dir = brain.join(warm_cid).join(".system_generated").join("logs");
        fs::create_dir_all(&tp2_dir).unwrap();
        fs::write(
            tp2_dir.join("transcript.jsonl"),
            concat!(
                r#"{"source":"MODEL","created_at":"2026-11-17T10:05:00Z","input_tokens":50,"cache_read_tokens":500,"output_tokens":20}"#,
                "\n"
            ),
        )
        .unwrap();

        let now = crate::win32_sqlite::parse_iso_ts("2026-11-17T10:06:00Z");
        let res = inspect_swarm_workers(
            session,
            &brain,
            cwg_common::SWARM_CACHE_SAFE_TTL_SECONDS,
            "review",
            Some(now),
            1,
        );
        assert_eq!(res["active_count"], json!(3));
        assert_eq!(res["killed_count"], json!(1));
        assert_eq!(res["overall_action"], json!("rotate_incremental"));
        assert_eq!(res["expired_workers"], json!(["review-opus-r1"]));
        assert_eq!(
            res["warm_workers"],
            json!(["review-neon-r1", "review-opus-warm-r1"])
        );

        let workers = res["workers"].as_array().unwrap();
        let w_warm = workers
            .iter()
            .find(|w| w["name"] == "review-opus-warm-r1")
            .unwrap();
        assert_eq!(w_warm["last_input_tokens"], json!(50));
        assert_eq!(w_warm["last_cache_read_tokens"], json!(500));
        assert_eq!(w_warm["last_output_tokens"], json!(20));
        assert_eq!(w_warm["last_context_tokens"], json!(550));

        let _ = fs::remove_dir_all(&brain);
    }

    #[test]
    fn gemini_parked_worker_expiration_uses_age_size_and_prefix_reset() {
        let brain = make_temp_dir("gemini-cache-boundaries");
        let session = "swarm-cache-boundaries";
        let mut members = Map::new();
        for (name, age, tokens, wake, reset) in [
            ("at-limits", 270.0, 80_000, "mentions", false),
            ("cold-large", 271.0, 80_001, "anything", false),
            ("cold-small", 271.0, 80_000, "mentions", false),
            ("recent-large", 269.0, 140_000, "mentions", false),
            ("at-hard-cap", 270.0, 140_000, "mentions", false),
            ("above-hard-cap", 2.0, 140_001, "mentions", false),
            ("checkpoint", 2.0, 40_000, "mentions", true),
            ("still-running", 300.0, 200_000, "working", false),
        ] {
            let now = 1_800_000_000.0;
            members.insert(name.into(), json!({
                "model": "gemini-4-hydrogen-high",
                "conversation_id": name,
                "phase": "RUNNING",
                "desired_state": "RUNNING",
                "wake_mode": wake,
                "wait_since": (now - age) as u64,
            }));
            let tp = rio::member_transcript_path(&brain, name);
            fs::create_dir_all(tp.parent().unwrap()).unwrap();
            let generation = json!({
                "source": "MODEL", "type": "PLANNER_RESPONSE",
                "created_at": now - age, "input_tokens": tokens - 100, "cache_read_tokens": 100
            });
            let checkpoint = if reset {
                format!("{}\n", json!({
                    "source": "SYSTEM", "type": "CHECKPOINT", "created_at": now - age + 1.0,
                    "input_tokens": 50_000, "cache_read_tokens": 0
                }))
            } else {
                String::new()
            };
            fs::write(tp, format!("{generation}\n{checkpoint}")).unwrap();
        }
        let dir = rio::swarm_dir(&brain, session);
        fs::create_dir_all(&dir).unwrap();
        rio::write_json(&dir.join("members.json"), &json!({"members": members})).unwrap();

        let status = inspect_swarm_workers(session, &brain, 270, "", Some(1_800_000_000.0), 2);
        assert_eq!(status["expired_workers"], json!(["above-hard-cap", "checkpoint", "cold-large"]));
        assert_eq!(status["warm_workers"], json!(["at-limits"]));
        let workers = status["workers"].as_array().unwrap();
        let worker = |name| workers.iter().find(|x| x["name"] == name).unwrap();
        assert_eq!(worker("still-running")["cache_state"], "ACTIVE");
        assert_eq!(worker("recent-large")["cache_state"], "RETAIN");
        assert_eq!(worker("at-limits")["last_active_ts"], json!(1_799_999_730.0));
        let _ = fs::remove_dir_all(&brain);
    }

    #[test]
    fn gemini_handoff_does_not_publish_after_worker_runs_and_parks_again() {
        let brain = make_temp_dir("gemini-eviction-race");
        let repo = brain.join("repo");
        let cwd = repo.to_string_lossy();
        let session = "eviction-race";
        let worker = "parked";
        let tp = rio::member_transcript_path(&brain, worker);
        let meta = json!({"model": "gemini-4-hydrogen-high", "conversation_id": worker, "wake_mode": "mentions"});
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        rio::write_json(&rio::swarm_dir(&brain, session).join("members.json"), &json!({
            "members": {"parked": meta},
        })).unwrap();
        let step = |at, index| json!({"source": "MODEL", "created_at": at, "step_index": index,
            "input_tokens": 40_000, "cache_read_tokens": 110_000});
        let first = step(1_800_000_000.0, 10);
        fs::write(&tp, format!("{first}\n")).unwrap();
        let old_eviction = gemini_parked_eviction(
            worker, &meta, worker_cache_profile(std::slice::from_ref(&first)),
            1_800_000_001.0, GeminiCacheLimits::from_env(),
        ).unwrap();
        // Same CID, model, phase, token count and eviction reason. The actual work changed.
        fs::write(&tp, format!("{first}\n{}\n", step(1_800_000_000.0, 11))).unwrap();
        let checks = crate::cwg_stop::ChecksEvidence::default();
        let handoff = write_worker_handoffs(&brain, session, &[old_eviction], WorkerHandoffEvidence {
            cwd: &cwd, blocker: "Check required.", checks: &checks, review: None,
        });
        assert!(handoff.is_empty(), "{handoff:?}");
        let _ = fs::remove_dir_all(&brain);
    }

    #[test]
    fn pending_eviction_blocks_wakes_until_native_kill_is_observed() {
        let _lock = crate::win32_sqlite::TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let brain = make_temp_dir("gemini-pending-kill");
        let _env = EnvGuard::set("CARBON_STACK_HOME", &brain.join("stack-home"));
        let session = "coord";
        let worker = "parser-1";
        let cid = "child-parser";
        let coordinator_tp = rio::member_transcript_path(&brain, session);
        let tp = rio::member_transcript_path(&brain, cid);
        let members = rio::swarm_dir(&brain, session).join("members.json");
        let mut meta = json!({"model":"gemini-4-hydrogen-high","conversation_id":cid,
                             "wake_mode":"mentions","phase":"RUNNING"});
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        fs::create_dir_all(coordinator_tp.parent().unwrap()).unwrap();
        fs::write(&coordinator_tp, "").unwrap();
        let write_member = |record: &Value| {
            rio::write_json(&members, &json!({"members":{"parser-1":record}})).unwrap();
        };
        write_member(&meta);
        let step = json!({"source":"MODEL","created_at":now_sec() - 300.0,"step_index":2,
                          "input_tokens":40_000,"cache_read_tokens":110_000});
        fs::write(&tp, format!("{step}\n")).unwrap();
        let eviction = gemini_parked_eviction(
            worker, &meta, worker_cache_profile(&[step]), now_sec(), GeminiCacheLimits::from_env(),
        ).unwrap();
        let checks = crate::cwg_stop::ChecksEvidence::default();
        assert_eq!(write_worker_handoffs(&brain, session, &[eviction], WorkerHandoffEvidence {
            cwd: &brain.to_string_lossy(), blocker: "Check required.", checks: &checks, review: None,
        }).len(), 1);
        let call = |name, args| json!({"conversationId":session,"transcriptPath":coordinator_tp,
                                     "toolCall":{"name":name,"args":args}});
        let guard = |call: Value| crate::safety_guards::evaluate_pre_tool_use(&call);
        let post = call("post_message", json!({"text":"@parser Apply the fix"}));
        let (decision, reason, _) = guard(post.clone());
        assert_eq!(decision, "deny");
        let reason = reason.unwrap();
        assert!(reason.contains("swarm kill parser-1") && reason.contains("handoff-parser-1-"));
        assert_eq!(guard(call("post_message", json!({"text":"@all Apply the fix"}))).0, "deny");
        assert_eq!(guard(call("post_message", json!({"text":"@parser-10 Check CI"}))).0, "allow");
        assert_eq!(guard(call("send_message", json!({"Recipient":cid,"Message":"Apply the fix"}))).0, "deny");
        assert_eq!(guard(call("swarm", json!({"action":"add","name":"codec","fork":worker}))).0, "deny");
        let kill = call("swarm", json!({"action":"kill","name":worker}));
        assert_eq!(guard(kill.clone()).0, "allow");
        meta["desired_state"] = json!("KILLED");
        write_member(&meta);
        let mut failed_kill = kill.clone();
        failed_kill["toolResponse"] = json!("Error: native kill did not complete");
        observe_swarm_kill(&failed_kill);
        assert_eq!(guard(post.clone()).0, "deny", "intent alone must leave the guard armed");
        assert_eq!(guard(kill.clone()).0, "allow", "a failed kill can be retried for the same parked CID");
        fs::write(&members, b"{").unwrap();
        assert_eq!(guard(post.clone()).0, "deny", "an unreadable roster must not drop pending state");
        meta["desired_state"] = json!("RUNNING");
        write_member(&meta);
        let resumed = json!({"source":"MODEL","created_at":now_sec() - 3.0,"step_index":3,
                             "input_tokens":40_000,"cache_read_tokens":110_000});
        fs::write(&tp, format!("{resumed}\n")).unwrap();
        let (decision, reason, _) = guard(kill.clone());
        assert_eq!(decision, "deny", "a pending kill from old model activity must not run");
        assert!(reason.unwrap().contains("обновите handoff через CWG Stop"));
        assert_eq!(guard(post.clone()).0, "deny", "new activity alone cannot reopen a large worker");
        let warm = json!({"source":"MODEL","created_at":now_sec() - 2.0,"step_index":4,
                          "input_tokens":10_000,"cache_read_tokens":30_000});
        fs::write(&tp, format!("{warm}\n")).unwrap();
        let (decision, reason, _) = guard(kill.clone());
        assert_eq!(decision, "deny", "a now-warm worker must not be killed from a stale snapshot");
        assert!(reason.unwrap().contains("Устаревший swarm kill отменён"));
        assert_eq!(guard(post.clone()).0, "allow", "fresh warm evidence cancels the outdated plan");
        let resumed = json!({"source":"MODEL","created_at":now_sec() - 1.0,"step_index":5,
                             "input_tokens":40_000,"cache_read_tokens":110_000});
        fs::write(&tp, format!("{resumed}\n")).unwrap();
        let replacement_plan = gemini_parked_eviction(
            worker, &meta, worker_cache_profile(&[resumed]), now_sec(), GeminiCacheLimits::from_env(),
        ).unwrap();
        assert_eq!(write_worker_handoffs(&brain, session, &[replacement_plan], WorkerHandoffEvidence {
            cwd: &brain.to_string_lossy(), blocker: "Check required.", checks: &checks, review: None,
        }).len(), 1);
        assert_eq!(guard(kill.clone()).0, "allow");
        meta["phase"] = json!("KILLED");
        write_member(&meta);
        observe_swarm_kill(&kill);
        assert_eq!(guard(post).0, "allow");
        assert!(!pending_kills_path(&brain, session).exists());
        let _ = fs::remove_dir_all(&brain);
    }

    #[test]
    fn gemini_handoff_preserves_owned_line_locations_within_byte_budget() {
        let brain = make_temp_dir("gemini-eviction-byte-budget");
        let repo = brain.join("repo");
        let cwd = repo.to_string_lossy();
        cwg_common::save_ownership_manifest(&cwd, &json!({"workers": {
            "planner": {"paths": ["src/**"]},
        }})).unwrap();
        let session = "eviction-budget";
        let worker = "planner-r2";
        let tp = rio::member_transcript_path(&brain, worker);
        let meta = json!({"model": "gemini-4-hydrogen-high", "conversation_id": worker, "wake_mode": "mentions"});
        fs::create_dir_all(tp.parent().unwrap()).unwrap();
        rio::write_json(&rio::swarm_dir(&brain, session).join("members.json"), &json!({
            "members": {"planner-r2": meta},
        })).unwrap();
        let step = json!({"source": "MODEL", "created_at": 1_800_000_000.0, "step_index": 2,
            "input_tokens": 40_000, "cache_read_tokens": 110_000});
        fs::write(&tp, format!("{step}\n")).unwrap();
        let eviction = gemini_parked_eviction(
            worker, &meta, worker_cache_profile(&[step]), 1_800_000_001.0, GeminiCacheLimits::from_env(),
        ).unwrap();
        let exact = json!({"file": "src/owned.rs", "line": 7, "end_line": 8, "note": "Сохранить проверку на повторном запуске."});
        let mut findings = vec![exact.clone(), json!({
            "file": "other.rs", "line": 19, "end_line": 19, "note": "Other owner.",
        })];
        findings.extend((10..50).map(|i| json!({
            "file": "src/owned.rs", "line": i, "end_line": i, "note": "данные".repeat(90),
        })));
        let review = json!({"review_id": "cwg-verified", "verdict": "REVISE", "handoff_findings": findings});
        let checks = crate::cwg_stop::ChecksEvidence { checks_count: 2, passed_count: 1, failed_count: 1,
            ..Default::default() };
        let handoff = write_worker_handoffs(&brain, session, &[eviction], WorkerHandoffEvidence {
            cwd: &cwd, blocker: "Current candidate requires validation.", checks: &checks, review: Some(&review),
        });
        assert_eq!(handoff.len(), 1);
        let path = fs::read_dir(handoff_directory(&brain, session)).unwrap().next().unwrap().unwrap().path();
        let body = fs::read(&path).unwrap();
        assert!(body.len() <= 8_192);
        let document: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(document["ownership"]["paths"], json!(["src/**"]));
        assert_eq!(document["review"]["findings"][0], exact);
        assert!(document["review"]["findings"].as_array().unwrap().iter().all(|f| f["file"] == "src/owned.rs"));
        assert!(document["review"]["omitted_findings"].as_u64().unwrap() > 0);
        assert_eq!(document["checks"]["failed"], 1);
        let _ = fs::remove_dir_all(&brain);
    }

    #[test]
    fn test_prepare_round_non_git_and_diff_generation() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp_home = make_temp_dir("swarm-cache-home");
        let _env = EnvGuard::set("CARBON_STACK_HOME", &tmp_home);

        let non_git = make_temp_dir("swarm-cache-nongit");
        let brain = make_temp_dir("swarm-cache-brain");
        let non_git_s = non_git.to_string_lossy().into_owned();
        let err_res = prepare_round(PrepareRoundInput {
            session: "sess-nongit",
            cwd: &non_git_s,
            brain_root: &brain,
            label: "review",
            ttl_seconds: 270,
            paths: &[],
            reset: false,
            now_ts: None,
        });
        assert_eq!(err_res["ok"], json!(false));
        assert!(err_res["error"]
            .as_str()
            .unwrap()
            .starts_with("not_in_git_repo:"));

        let repo = make_temp_dir("swarm-cache-repo");
        let repo_s = repo.to_string_lossy().into_owned();
        let (rc_init, _, _) = rio::run_git(&repo_s, &["init"], 5.0);
        if rc_init == 0 {
            let _ = rio::run_git(&repo_s, &["config", "user.email", "t@example.com"], 5.0);
            let _ = rio::run_git(&repo_s, &["config", "user.name", "Test"], 5.0);
            fs::write(repo.join("a.txt"), "one\n").unwrap();
            let _ = rio::run_git(&repo_s, &["add", "a.txt"], 5.0);
            let _ = rio::run_git(&repo_s, &["commit", "-m", "init"], 5.0);
            fs::write(repo.join("a.txt"), "one\ntwo\n").unwrap();

            let r1 = prepare_round(PrepareRoundInput {
                session: "sess-git",
                cwd: &repo_s,
                brain_root: &brain,
                label: "review",
                ttl_seconds: 270,
                paths: &[],
                reset: false,
                now_ts: Some(1000.0),
            });
            assert_eq!(r1["ok"], json!(true));
            assert_eq!(r1["round"], json!(1));
            assert!(r1.get("fast_path_eligible").is_none());
            assert!(Path::new(r1["full_diff_path"].as_str().unwrap()).is_file());

            fs::write(repo.join("a.txt"), "one\ntwo\nthree\n").unwrap();
            let r2 = prepare_round(PrepareRoundInput {
                session: "sess-git",
                cwd: &repo_s,
                brain_root: &brain,
                label: "review",
                ttl_seconds: 270,
                paths: &[],
                reset: false,
                now_ts: Some(1005.0),
            });
            assert_eq!(r2["ok"], json!(true));
            assert_eq!(r2["round"], json!(2));
            assert!(Path::new(r2["incremental_diff_path"].as_str().unwrap()).is_file());
        }

        let _ = fs::remove_dir_all(&non_git);
        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&brain);
        let _ = fs::remove_dir_all(&tmp_home);
    }

    #[test]
    fn test_prepare_worker_packets_shared_context() {
        let args = ["--session", "session-packets", "--shared-context", "scout.json"]
            .map(str::to_owned);
        assert!(parse_prepare_args(&args).is_ok(), "prepare must accept the shared task, scout and checks");
    }

    #[test]
    fn test_prepare_publishes_lossless_owner_review_slices() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let home = make_temp_dir("review-slices-home");
        let _env = EnvGuard::set("CARBON_STACK_HOME", &home);
        let repo = make_temp_dir("review-slices-repo");
        let brain = make_temp_dir("review-slices-brain");
        let repo_s = repo.to_string_lossy();
        let git = |args: &[&str]| {
            let (rc, _, err) = rio::run_git(&repo_s, args, 10.0);
            assert_eq!(rc, 0, "{args:?}: {err}");
        };
        git(&["init"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "Test"]);
        fs::write(repo.join(".git/info/exclude"), "/.swarm/\n").unwrap();
        fs::create_dir_all(repo.join("api")).unwrap();
        fs::create_dir_all(repo.join("ui")).unwrap();
        fs::write(repo.join("api/сервис 1.txt"), "old\r\n").unwrap();
        fs::write(repo.join("ui/image sample.bin"), [0u8, 1, 2]).unwrap();
        fs::write(repo.join("other.txt"), "unowned\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "baseline"]);
        cwg_common::save_ownership_manifest(
            &repo_s, &json!({"workers": {
                "api-worker": {"paths": ["api/**"]},
                "ui-worker": {"paths": ["ui/**"]}
            }}),
        ).unwrap();
        fs::write(
            repo.join("api/сервис 1.txt"),
            format!("new\r\n{}", "данные\r\n".repeat(4_000)),
        ).unwrap();
        fs::write(repo.join("ui/image sample.bin"), [0u8, 7, 8, 9]).unwrap();
        fs::write(repo.join("other.txt"), "still unowned\n").unwrap();
        let scratch = brain.join("session-slices").join("scratch");
        fs::create_dir_all(&scratch).unwrap();
        rio::write_json(&scratch.join("verifier_blindspot_results.json"), &json!({
            "codex_tmp": {"hits": [
                {"file": "api/сервис 1.txt", "line": 7, "kind": "api-specific"},
                {"file": "other.txt", "line": 11, "kind": "unowned-specific"}
            ]},
            "findings": [
                {"code_location": {"absolute_file_path": repo.join("ui/image sample.bin")}, "kind": "ui-specific"}
            ]
        })).unwrap();
        let prepare = || prepare_round(PrepareRoundInput {
            session: "session-slices", cwd: &repo_s, brain_root: &brain, label: "review",
            ttl_seconds: 270, paths: &[], reset: false, now_ts: Some(1_000.0),
        });
        let output = prepare();
        assert_eq!(output["ok"], true, "{output}");
        let slices = &output["review_slices"];
        assert!(slices["owners"]["api-worker"].is_string(), "{output}");
        let mut reconstructed = Vec::new();
        for (index_path, own, other) in [
            (&slices["owners"]["api-worker"], "api-specific", "ui-specific"),
            (&slices["owners"]["ui-worker"], "ui-specific", "unowned-specific"),
            (&slices["unowned"], "unowned-specific", "api-specific"),
        ] {
            let index = rio::read_json(Path::new(index_path.as_str().unwrap())).unwrap();
            let dir = Path::new(index_path.as_str().unwrap()).parent().unwrap();
            let diff = index["diff"].as_array().unwrap();
            if own == "api-specific" {
                assert!(diff.len() > 1, "large file should occupy multiple chunks");
            }
            for entry in diff {
                let bytes = fs::read(dir.join(entry["file"].as_str().unwrap())).unwrap();
                assert!(bytes.len() <= 15 * 1024);
                let mut offset = 0;
                for span in entry["source_ranges"].as_array().unwrap() {
                    let len = span[1].as_u64().unwrap() as usize;
                    reconstructed.push((span[0].as_u64().unwrap(), bytes[offset..offset+len].to_vec()));
                    offset += len;
                }
                assert_eq!(offset, bytes.len());
            }
            let mut found = String::new();
            for entry in index["findings"].as_array().unwrap() {
                let text = fs::read_to_string(dir.join(entry["file"].as_str().unwrap())).unwrap();
                assert!(text.len() <= 15 * 1024);
                found.push_str(&text);
            }
            assert!(found.contains(own), "{found}");
            assert!(!found.contains(other), "{found}");
        }
        reconstructed.sort_by_key(|(offset, _)| *offset);
        let mut patch = Vec::new();
        for (offset, chunk) in reconstructed {
            assert_eq!(offset as usize, patch.len());
            patch.extend(chunk);
        }
        let full_path = output["full_diff_path"].as_str().unwrap();
        assert_eq!(patch, fs::read(full_path).unwrap());
        assert_eq!(prepare()["review_slices"], *slices);
        let owned_index = Path::new(slices["owners"]["api-worker"].as_str().unwrap());
        let owned = rio::read_json(owned_index).unwrap();
        let missing = owned_index.with_file_name(owned["diff"][0]["file"].as_str().unwrap());
        fs::remove_file(&missing).unwrap();
        assert_eq!(prepare()["review_slices"], *slices);
        assert!(missing.is_file(), "prepare must rebuild a missing published chunk");

        let manual = run_slice_findings(&[
            "--cwd".to_owned(), repo_s.to_string(),
            "--input".to_owned(), scratch.join("verifier_blindspot_results.json").display().to_string(),
            "--output".to_owned(), brain.join("manual").display().to_string(),
        ]).unwrap();
        let index = Path::new(manual["owners"]["api-worker"].as_str().unwrap());
        let manual_api = rio::read_json(index).unwrap();
        assert_eq!(manual_api["diff"], json!([]));
        assert_eq!(manual_api["findings"].as_array().unwrap().len(), 1);

        let context_file = scratch.join("shared-context.json");
        let scout = "The interface stays compatible across server and UI. ".repeat(20);
        rio::write_json(&context_file, &json!({
            "task": "Make server and UI report the same outcome.",
            "scout": scout,
            "checks": ["cargo test --locked", "pnpm test"],
            "assignments": {"api-worker": "Preserve the server response", "ui-worker": "Preserve UI ordering"},
        })).unwrap();
        let mut args = ["--session", "session-slices"].map(str::to_owned).to_vec();
        for (flag, value) in [("--cwd", repo.as_path()), ("--brain-root", brain.as_path()), ("--shared-context", context_file.as_path())] {
            args.extend([flag.to_owned(), value.to_string_lossy().into_owned()]);
        }
        let packets = prepare_from_args(&parse_prepare_args(&args).unwrap()).unwrap();
        assert_eq!(packets["ok"], true, "{packets}");
        let packet_set = &packets["worker_packets"];
        assert!(packet_set["shared_prefix_bytes"].as_u64().unwrap() > 1_000);
        let transcript = brain.join("session-slices/.system_generated/logs/transcript.jsonl");
        let launch = |args: &Value| crate::safety_guards::evaluate_pre_tool_use(&json!({
            "conversationId": "session-slices",
            "transcriptPath": transcript,
            "modelName": "Gemini 4 Neon (High)",
            "toolCall": {"name": "swarm", "args": args}
        }));
        let launch_brief = |worker| {
            let (decision, reason, changed) = launch(&packet_set["workers"][worker]);
            assert_eq!(decision, "allow", "{reason:?}");
            let changed = changed.unwrap();
            assert_eq!(changed["model"], "gemini-4-hydrogen-high");
            changed["brief"].as_str().unwrap().to_owned()
        };
        let left = launch_brief("api-worker");
        let right = launch_brief("ui-worker");
        let boundary = "\n\n[Worker assignment]\n";
        let (shared, api) = left.split_once(boundary).unwrap();
        let (shared_again, ui) = right.split_once(boundary).unwrap();
        assert_eq!(shared.as_bytes(), shared_again.as_bytes());
        assert_eq!(shared.len(), packet_set["shared_prefix_bytes"].as_u64().unwrap() as usize);
        assert_eq!(left.bytes().zip(right.bytes()).take_while(|(l, r)| l == r).count(),
            shared.len() + boundary.len() + "Worker ID: ".len());
        assert!(shared.contains(&scout) && shared.ends_with("cargo test --locked\npnpm test"));
        assert!(!shared.contains("api-worker") && !shared.contains("api/**") && !shared.contains("slices_"));
        assert!(api.contains("api/**") && api.contains("Preserve the server response"));
        assert!(ui.contains("ui/**") && ui.contains("Preserve UI ordering"));
        assert!(api.contains(packets["review_slices"]["owners"]["api-worker"].as_str().unwrap()));
        assert!(ui.contains(packets["review_slices"]["owners"]["ui-worker"].as_str().unwrap()));
        assert!(!api.contains("ui/**") && !ui.contains("api/**"));
        let mut wrong_worker = packet_set["workers"]["api-worker"].clone();
        wrong_worker["name"] = json!("unknown-worker");
        assert_eq!(launch(&wrong_worker).0, "deny");
        wrong_worker = packet_set["workers"]["api-worker"].clone();
        wrong_worker["tasks"] = json!(["one", "two"]);
        assert_eq!(launch(&wrong_worker).0, "deny");
        wrong_worker = packet_set["workers"]["api-worker"].clone();
        wrong_worker["n"] = json!(2);
        assert_eq!(launch(&wrong_worker).0, "deny", "one ownership packet cannot fan out with n");
        cwg_common::save_ownership_manifest(&repo_s, &json!({"workers":{"api-worker":{"paths":["elsewhere/**"]}}})).unwrap();
        assert_eq!(launch(&packet_set["workers"]["api-worker"]).0, "deny");
        for p in [repo, brain, home] {
            let _ = fs::remove_dir_all(p);
        }
    }

    #[test]
    fn test_matches_label_neon_routing() {
        assert!(matches_label(
            "internal-reviewer",
            "review",
            cwg_common::NEON_XHIGH_MODEL,
            ""
        ));
        assert!(matches_label(
            "internal-reviewer-xhigh",
            "review",
            cwg_common::CARBON_HIGH_MODEL,
            ""
        ));
        assert!(matches_label(
            "neon-audit",
            "review",
            cwg_common::NEON_XHIGH_MODEL,
            "Audit diff and emit VERDICT: APPROVED or REVISE"
        ));
        assert!(!matches_label(
            "builder-carbon",
            "review",
            cwg_common::CARBON_HIGH_MODEL,
            "Implement feature module"
        ));
        assert!(!matches_label(
            "root-cause-debugger",
            "review",
            cwg_common::NEON_XHIGH_MODEL,
            "Diagnose flaky test"
        ));
        assert!(!matches_label(
            "repo-architect-scout",
            "review",
            cwg_common::NEON_XHIGH_MODEL,
            ""
        ));
    }

    #[test]
    fn test_inspect_workers_review_role_and_overall_action() {
        let brain = make_temp_dir("swarm-cache-review-role");
        let now = 1_795_120_000.0;

        let write_warm_worker = |cid: &str| {
            let log_dir = brain.join(cid).join(".system_generated").join("logs");
            fs::create_dir_all(&log_dir).unwrap();
            let step = json!({
                "source": "MODEL",
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-11-19T20:26:00Z",
                "metadata": {"modelUsage": {"inputTokens": 40, "outputTokens": 10, "cacheReadTokens": 100}}
            });
            fs::write(
                log_dir.join("transcript_full.jsonl"),
                format!("{}\n", serde_json::to_string(&step).unwrap()),
            )
            .unwrap();
        };

        // Case 1: Active warm Carbon builder must NOT trigger `resume_in_place` for `--label review`.
        let sess_builder = "sess-carbon-builder-only";
        let sw_builder = rio::swarm_dir(&brain, sess_builder);
        fs::create_dir_all(&sw_builder).unwrap();
        write_warm_worker("cid-carbon-builder");
        fs::write(
            sw_builder.join("members.json"),
            serde_json::to_string(&json!({
                "members": {
                    "builder-carbon": {
                        "role": "worker",
                        "conversation_id": "cid-carbon-builder",
                        "model": cwg_common::CARBON_HIGH_MODEL,
                        "brief": "Implement parser module",
                        "killed": false
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let res_builder = inspect_swarm_workers(
            sess_builder,
            &brain,
            cwg_common::SWARM_CACHE_SAFE_TTL_SECONDS,
            "review",
            Some(now),
            1,
        );
        assert_eq!(res_builder["active_count"], json!(0));
        assert_eq!(res_builder["overall_action"], json!("initial_spawn"));

        // Case 2: Active warm Neon worker `neon-audit` assigned a review role via board.jsonl brief MUST trigger `resume_in_place`.
        let sess_neon_audit = "sess-neon-audit-brief-review";
        let sw_neon = rio::swarm_dir(&brain, sess_neon_audit);
        fs::create_dir_all(&sw_neon).unwrap();
        write_warm_worker("cid-neon-audit");
        fs::write(
            sw_neon.join("members.json"),
            serde_json::to_string(&json!({
                "members": {
                    "builder-carbon": {
                        "role": "worker",
                        "conversation_id": "cid-carbon-builder",
                        "model": cwg_common::CARBON_HIGH_MODEL,
                        "brief": "Implement parser module",
                        "killed": false
                    },
                    "neon-audit": {
                        "role": "worker",
                        "conversation_id": "cid-neon-audit",
                        "model": cwg_common::NEON_XHIGH_MODEL,
                        "killed": false
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            sw_neon.join("board.jsonl"),
            format!(
                "{}\n",
                serde_json::to_string(&json!({
                    "seq": 1,
                    "agent": "coordinator",
                    "time": "2026-11-19T20:25:00Z",
                    "text": "@neon-audit Adversarial audit of diff; report VERDICT: APPROVED or REVISE."
                }))
                .unwrap()
            ),
        )
        .unwrap();
        let res_neon = inspect_swarm_workers(
            sess_neon_audit,
            &brain,
            cwg_common::SWARM_CACHE_SAFE_TTL_SECONDS,
            "review",
            Some(now),
            1,
        );
        assert_eq!(res_neon["active_count"], json!(1));
        assert_eq!(res_neon["warm_workers"], json!(["neon-audit"]));
        assert_eq!(res_neon["overall_action"], json!("resume_in_place"));

        let _ = fs::remove_dir_all(&brain);
    }

    #[test]
    fn test_strict_prepare_commit_rejects_mid_prepare_marker_and_delta_mutations() {
        let _guard = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp_home = env::temp_dir().join(format!("swarm-cache-strict-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_home);
        fs::create_dir_all(&tmp_home).unwrap();
        let prev = env::var_os("CARBON_STACK_HOME");
        env::set_var("CARBON_STACK_HOME", &tmp_home);

        let repo_dir = tmp_home.join("repo");
        fs::create_dir_all(repo_dir.join("src")).unwrap();
        let fpath = repo_dir.join("src").join("lib.rs");
        fs::write(&fpath, "pub fn a() -> i32 { 1 }\n").unwrap();
        let fnorm = rio::normalize_path(&fpath.to_string_lossy());
        let fp1 = cwg_common::content_fingerprint(std::slice::from_ref(&fnorm), cwg_common::MAX_FINGERPRINT_FILE_BYTES);
        let gr_norm = rio::normalize_path(&repo_dir.to_string_lossy());
        let folded_gr = rio::fold_path(&gr_norm);

        let skey = "sess_strict_commit";
        let mfile = cwg_common::marker_path(skey);
        let base_marker = json!({
            "session": skey,
            "first_ts": 1000.0,
            "last_durable_ts": 1005.0,
            "git_root": gr_norm,
            "paths": [fnorm.clone()],
            "current_diff_hash": fp1.clone()
        });
        rio::write_json(&mfile, &base_marker).unwrap();
        let seen_h = vec!["1111111111111111111111111111111111111111".to_string()];
        let seen_t = vec![format!("{}|2222222222222222222222222222222222222222", fp1)];
        let dpaths = vec![fnorm.clone()];
        let rfile = cwg_common::swarm_rounds_path(skey);
        let sample_rounds = json!({"session": skey, "marker_first_ts": 1000.0, "lanes": {}});
        let upd = MarkerRepoPrepUpdate {
            skey,
            mfile: &mfile,
            folded_git_root: &folded_gr,
            expected_cycle_ts: 1000.0,
            expected_last_durable_ts: 1005.0,
            expected_dpaths: &dpaths,
            expected_diff_hash: &fp1,
            seen_heads: &seen_h,
            seen_fp_trees: &seen_t,
            snapshot_bound_required: false,
            fallback_stamp_ts: 1005.0,
        };
        assert!(persist_marker_repo_prepare_state(
            upd,
            true,
            true,
            &rfile,
            Some(&sample_rounds),
        )
        .is_ok());
        assert!(rfile.is_file());

        let _ = fs::remove_file(&rfile);
        assert_eq!(
            persist_marker_repo_prepare_state(upd, true, false, &rfile, None).unwrap_err(),
            "concurrent_worktree_mutation",
            "unlinked rounds.json during non-mutating prepare must fail closed"
        );

        let pdir = cwg_common::marker_pending_dir(skey);
        fs::create_dir_all(&pdir).unwrap();
        let delta_file = pdir.join("0001.json");
        rio::write_json(
            &delta_file,
            &json!({"ts": 1006.0, "durable": true, "paths": [fnorm], "measured_fp": "other_fp"}),
        )
        .unwrap();
        assert_eq!(
            persist_marker_repo_prepare_state(upd, true, false, &rfile, None).unwrap_err(),
            "concurrent_worktree_mutation"
        );
        assert!(
            delta_file.is_file(),
            "aborted strict commit must leave concurrent pending delta intact"
        );
        let _ = fs::remove_file(&delta_file);

        fs::write(&fpath, "pub fn a() -> i32 { 2 }\n").unwrap();
        assert_eq!(
            persist_marker_repo_prepare_state(upd, true, true, &rfile, Some(&sample_rounds))
                .unwrap_err(),
            "concurrent_worktree_mutation"
        );

        match prev {
            Some(v) => env::set_var("CARBON_STACK_HOME", v),
            None => env::remove_var("CARBON_STACK_HOME"),
        }
        let _ = fs::remove_dir_all(&tmp_home);
    }
}
