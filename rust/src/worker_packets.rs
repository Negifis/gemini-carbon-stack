use crate::{review_slices, rio};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const WORKER_RULES: &str = "[Swarm worker]\nStay inside the assigned ownership paths. Search symbols or text before reading a narrow range. Verify the requested outcome with the supplied check. Post only the result, file and line pointers, and verification status to the Board.";
const LOCATOR: &str = "@carbon-packet:";
const WORKER_TAIL: &str = "\n\n[Worker assignment]\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SharedContext {
    task: String,
    scout: String,
    checks: Vec<String>,
    #[serde(default)]
    assignments: BTreeMap<String, String>,
}

impl SharedContext {
    pub(crate) fn from_file(path: &Path) -> Result<Self, String> {
        let context: Self =
            serde_json::from_value(rio::read_json(path).ok_or("cannot read shared-context JSON")?)
                .map_err(|error| error.to_string())?;
        if context.task.trim().is_empty()
            || context.checks.is_empty()
            || context.checks.iter().any(|check| check.trim().is_empty())
        {
            return Err("shared context requires a task and nonempty common checks".to_owned());
        }
        Ok(context)
    }

    fn prefix(&self) -> String {
        format!(
            "{WORKER_RULES}\n\n[Shared task]\n{}\n\n[Shared scout findings]\n{}\n\n[Common checks]\n{}",
            self.task,
            self.scout,
            self.checks.join("\n")
        )
    }
}

#[derive(Deserialize, Serialize)]
struct WorkerTail {
    paths: Vec<String>,
    review_index: Option<String>,
    assignment: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct PacketSet {
    session: String,
    root: String,
    shared: String,
    workers: BTreeMap<String, WorkerTail>,
}

fn packet_path(brain: &Path, session: &str, digest: &str) -> PathBuf {
    brain
        .join(rio::safe_key(session, "default"))
        .join("scratch")
        .join("swarm-packets")
        .join(format!("{digest}.json"))
}

pub(crate) fn publish(
    brain: &Path,
    session: &str,
    root: &str,
    shared: &SharedContext,
    ownership: &review_slices::Ownership,
    slices: &Value,
) -> Result<Value, String> {
    if ownership.is_empty() {
        return Err("shared worker packets require .swarm/ownership.json".to_owned());
    }
    if let Some(worker) = shared
        .assignments
        .keys()
        .find(|worker| !ownership.contains_key(*worker))
    {
        return Err(format!("assignment has no registered ownership: {worker}"));
    }
    let packet = PacketSet {
        session: rio::safe_key(session, "default"),
        root: root.to_owned(),
        shared: shared.prefix(),
        workers: ownership
            .iter()
            .map(|(worker, paths)| {
                (
                    worker.clone(),
                    WorkerTail {
                        paths: paths.clone(),
                        review_index: slices["owners"][worker.as_str()]
                            .as_str()
                            .map(str::to_owned),
                        assignment: shared.assignments.get(worker).cloned(),
                    },
                )
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&packet).map_err(|error| error.to_string())?;
    let digest = rio::sha256_hex(&bytes);
    rio::write_atomic_bytes(&packet_path(brain, session, &digest), &bytes)?;
    let passes = packet
        .workers
        .keys()
        .map(|worker| {
            (
                worker.clone(),
                json!({
                    "action": "add",
                    "name": worker,
                    "brief": format!("{LOCATOR}{digest}")
                }),
            )
        })
        .collect::<BTreeMap<_, _>>();
    Ok(json!({
        "shared_prefix_bytes": packet.shared.len(),
        "workers": passes,
    }))
}

pub(crate) fn is_reference(brief: &str) -> bool {
    brief.trim().starts_with(LOCATOR)
}

pub(crate) fn resolve(
    brain: &Path,
    session: &str,
    worker: &str,
    brief: &str,
) -> Result<String, String> {
    let digest = brief
        .trim()
        .strip_prefix(LOCATOR)
        .ok_or("invalid worker packet locator")?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid worker packet locator".to_owned());
    }
    if session == "unknown" {
        return Err("worker packet requires the prepare session".to_owned());
    }
    let bytes = fs::read(packet_path(brain, session, digest))
        .map_err(|_| "worker packet not found in this session")?;
    if rio::sha256_hex(&bytes) != digest {
        return Err("worker packet content changed".to_owned());
    }
    let packet: PacketSet = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    if packet.session != session {
        return Err("worker packet belongs to another session".to_owned());
    }
    let worker = worker.trim();
    let tail = packet
        .workers
        .get(worker)
        .ok_or("no worker packet for this ownership ID")?;
    let current = review_slices::ownership(&packet.root);
    if current.get(worker) != Some(&tail.paths) {
        return Err("worker ownership changed since prepare".to_owned());
    }
    let paths = tail
        .paths
        .iter()
        .map(|path| format!("- {path}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut rendered = format!(
        "{}{WORKER_TAIL}Worker ID: {worker}\nOwned paths:\n{paths}",
        packet.shared
    );
    if let Some(index) = &tail.review_index {
        rendered.push_str(&format!(
            "\nReview index (read only its chunks, each up to 15 KiB): {index}"
        ));
    }
    if let Some(assignment) = &tail.assignment {
        rendered.push_str(&format!("\nAssignment and acceptance:\n{assignment}"));
    }
    Ok(rendered)
}
