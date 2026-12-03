use serde_json::json;

use crate::{
    chip_hooks, comment_density_guard, continuity_hook, cwg_mark, cwg_pre_invocation, cwg_stop,
    rio, safety_guards,
};

pub(crate) fn evaluate_stop_chain(payload: &serde_json::Value) -> Option<String> {
    if let Some(cont_reason) = continuity_hook::decide_stop(payload) {
        return Some(cont_reason);
    }
    if let Some(chip_reason) = chip_hooks::decide_stop(payload) {
        return Some(chip_reason);
    }
    if let Some(gate_reason) = cwg_stop::decide_stop(payload) {
        return Some(gate_reason);
    }
    continuity_hook::mark_turn_closed(payload);
    None
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic"
    }
}

fn dispatch_with_panic_guard<F>(initial_event: &str, f: F) -> i32
where
    F: FnOnce(&mut String) -> i32,
{
    let mut resolved_event = initial_event.to_string();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut resolved_event))) {
        Ok(rc) => rc,
        Err(panic_val) => {
            rio::log_hook_event(
                "hook-errors",
                "hook_panic",
                json!({
                    "hook": "carbon-stack",
                    "event": resolved_event,
                    "error": panic_payload_message(panic_val.as_ref()),
                }),
            );
            rio::emit_default_for_event(&resolved_event);
            0
        }
    }
}

pub fn run_unified_hook(args: &[String]) -> i32 {
    let event = rio::parse_event_arg(args, "");
    dispatch_with_panic_guard(&event, run_unified_hook_inner)
}

fn run_unified_hook_inner(resolved_event: &mut String) -> i32 {
    let payload = match rio::read_hook_stdin() {
        Ok(val) => val,
        Err(err) => {
            rio::log_hook_event(
                "hook-errors",
                "stdin_error",
                json!({
                    "hook": "carbon-stack",
                    "event": resolved_event.as_str(),
                    "error": err,
                }),
            );
            rio::emit_default_for_event(resolved_event);
            return 0;
        }
    };

    if resolved_event.is_empty() {
        if let Some(ev) = payload.get("hookEventName").and_then(|v| v.as_str()) {
            *resolved_event = ev.to_string();
        }
    }

    match resolved_event.as_str() {
        "SessionStart" => {
            crate::installer::try_auto_heal_default_stage_retire();
            let (sys_msg, user_md) = continuity_hook::evaluate_session_start(&payload);
            if let Some(msg) = sys_msg {
                rio::emit_inject_system(&msg, user_md.as_deref());
            } else {
                rio::emit_json(&json!({}));
            }
        }
        "PreInvocation" => {
            crate::installer::try_auto_heal_default_stage_retire();
            let mut blocks: Vec<String> = Vec::new();
            if let Some(s) = continuity_hook::evaluate_pre_invocation(&payload) {
                if !s.trim().is_empty() {
                    blocks.push(s);
                }
            }
            if let Some(s) = chip_hooks::evaluate_pre_invocation(&payload) {
                if !s.trim().is_empty() {
                    blocks.push(s);
                }
            }
            if let Some(s) = cwg_pre_invocation::evaluate_pre_invocation(&payload) {
                if !s.trim().is_empty() {
                    blocks.push(s);
                }
            }
            if blocks.is_empty() {
                rio::emit_json(&json!({}));
            } else {
                rio::emit_inject_system(&blocks.join("\n\n"), None);
            }
        }
        "PreToolUse" => {
            let (sg_dec, sg_reason, sg_overwrite) = safety_guards::evaluate_pre_tool_use(&payload);
            if sg_dec != "allow" {
                rio::emit_pre_tool(&sg_dec, sg_reason.as_deref(), sg_overwrite);
                return 0;
            }
            let effective_payload = if let Some(ref ov) = sg_overwrite {
                let mut cloned = payload.clone();
                if let Some(tc_obj) = cloned.get_mut("toolCall").and_then(|v| v.as_object_mut()) {
                    // INVARIANT: Antigravity merges overwrite keys into the original tool arguments.
                    if let Some(changes) = ov.as_object() {
                        let args = tc_obj.entry("args").or_insert_with(|| json!({}));
                        if let Some(current) = args.as_object_mut() {
                            current.extend(changes.clone());
                        } else {
                            *args = ov.clone();
                        }
                    }
                }
                cloned
            } else {
                payload.clone()
            };
            if sg_overwrite.is_some() && effective_payload.pointer("/toolCall/name").and_then(serde_json::Value::as_str) == Some("swarm") {
                if let Some(reason) = effective_payload.pointer("/toolCall/args")
                    .and_then(|args| crate::swarm_cache::guard_pending_eviction(&effective_payload, "swarm", args))
                {
                    rio::emit_pre_tool("deny", Some(&reason), None);
                    return 0;
                }
            }
            let (cdg_dec, cdg_reason) = comment_density_guard::evaluate_pre_tool_use(&effective_payload);
            if cdg_dec != "allow" {
                rio::emit_pre_tool(&cdg_dec, cdg_reason.as_deref(), None);
                return 0;
            }
            let (lg_dec, lg_reason) = continuity_hook::evaluate_pre_tool_use(&effective_payload);
            if lg_dec != "allow" {
                rio::emit_pre_tool(&lg_dec, lg_reason.as_deref(), None);
                return 0;
            }
            cwg_mark::record_pre_tool_use(&effective_payload);
            rio::emit_pre_tool("allow", None, sg_overwrite);
        }
        "PostToolUse" => {
            crate::swarm_cache::observe_swarm_kill(&payload);
            return cwg_mark::evaluate_post_tool_use(&payload);
        }
        "Stop" => {
            if let Some(reason) = evaluate_stop_chain(&payload) {
                rio::emit_stop_continue(&reason);
                return 0;
            }
            rio::emit_stop_allow();
        }
        other => {
            rio::emit_default_for_event(other);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs};

    #[test]
    fn test_panic_payload_message_and_fail_open_guard() {
        let s: Box<dyn std::any::Any + Send> = Box::new("boom");
        assert_eq!(panic_payload_message(s.as_ref()), "boom");
        let owned: Box<dyn std::any::Any + Send> = Box::new(String::from("owned boom"));
        assert_eq!(panic_payload_message(owned.as_ref()), "owned boom");
        let num: Box<dyn std::any::Any + Send> = Box::new(42u32);
        assert_eq!(panic_payload_message(num.as_ref()), "non-string panic");

        let _lock = crate::win32_sqlite::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = env::temp_dir().join(format!("carbon-hook-panic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        struct HomeGuard(Option<std::ffi::OsString>);
        impl Drop for HomeGuard {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => env::set_var("CARBON_STACK_HOME", v),
                    None => env::remove_var("CARBON_STACK_HOME"),
                }
            }
        }
        let _home_guard = HomeGuard(env::var_os("CARBON_STACK_HOME"));
        env::set_var("CARBON_STACK_HOME", &tmp);
        let rc = dispatch_with_panic_guard("", |ev| {
            *ev = "PreToolUse".to_string();
            panic!("simulated hook crash");
        });
        assert_eq!(rc, 0);
        let log_path = tmp.join("state").join("logs").join("hook-errors.jsonl");
        let log_txt = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(log_txt.contains("\"hook_panic\""), "log: {}", log_txt);
        assert!(log_txt.contains("\"PreToolUse\""), "log: {}", log_txt);
        assert!(log_txt.contains("simulated hook crash"), "log: {}", log_txt);
        let _ = fs::remove_dir_all(&tmp);
    }
}
