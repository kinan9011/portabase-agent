//! `restore_settle_probe` (#149): wait a bounded settle window after `compose_up`, then READ-ONLY report which containers of the restored compose project are up.
//! It only lists and inspects (`ping` / `containers` / `inspect_state`); it never starts, stops, restarts, creates or removes anything, and the result carries only
//! short closed enums plus numbers (no id, name, image, label, env, mount, command or log). A probe shows the containers were up at ONE moment; it proves nothing
//! about the restored data.
use super::docker_ops::{DockerOps, LABEL_HELPER, owned_by};
use super::{Code, Failure, Header, R, RestoreEnv, Task, paths, split};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

pub const DEFAULT_SETTLE_SECONDS: u64 = 30;
pub const MAX_SETTLE_SECONDS: u64 = 120;
pub const MAX_EXPECTED: usize = 64;
pub const MAX_SERVICES: usize = 64;
const MAX_RESTARTS: i64 = 1_000_000;
const PROJECT_LABEL: &str = "com.docker.compose.project";
const SERVICE_LABEL: &str = "com.docker.compose.service";
const REPLICA_LABEL: &str = "com.docker.compose.container-number";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettleBody {
    #[serde(default)]
    pub settle_seconds: Option<u64>,
    #[serde(default)]
    pub expected_services: Option<Vec<String>>,
}

/// One reported container: closed strings and numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svc {
    pub service: String,
    pub replica: u32,
    pub state: &'static str,
    pub health: &'static str,
    pub restart_count: i64,
    pub exit_code: Option<i64>,
}

fn state_of(s: &str) -> Option<&'static str> {
    ["running", "restarting", "paused", "created", "exited", "dead", "removing"].into_iter().find(|k| *k == s)
}
fn health_of(h: Option<&str>) -> Option<&'static str> {
    match h {
        None => Some("none"),
        Some(h) => ["starting", "healthy", "unhealthy"].into_iter().find(|k| *k == h),
    }
}
fn replica_of(label: Option<&String>) -> u32 {
    label.and_then(|l| l.parse::<u32>().ok()).filter(|n| (1..=999).contains(n)).unwrap_or(0)
}

/// The closed result object. `all_up` is true only when nothing is missing, ignored or truncated and every container is `running` with health `none` or `healthy`.
pub fn shape(project: &str, settle: u64, svcs: &[Svc], missing: Vec<String>, ignored: u32, truncated: bool) -> Value {
    let all_up = !svcs.is_empty() && !truncated && ignored == 0 && missing.is_empty() && svcs.iter().all(|s| s.state == "running" && matches!(s.health, "none" | "healthy"));
    let services: Vec<Value> = svcs.iter().map(|s| json!({"service": s.service, "replica": s.replica, "state": s.state, "health": s.health, "restart_count": s.restart_count, "exit_code": s.exit_code})).collect();
    json!({"project": project, "settle_seconds": settle, "services": services, "missing": missing, "ignored": ignored, "truncated": truncated, "all_up": all_up})
}

pub async fn run(env: &RestoreEnv, ops: &dyn DockerOps, _t: &Task<'_>, payload: &[u8]) -> R<Value> {
    let (h, b): (Header, SettleBody) = split(payload)?;
    h.check(env)?;
    let settle = b.settle_seconds.unwrap_or(DEFAULT_SETTLE_SECONDS);
    let expected = b.expected_services.unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    if settle > MAX_SETTLE_SECONDS || expected.len() > MAX_EXPECTED || expected.iter().any(|s| !paths::is_name(s, 128) || !seen.insert(s.as_str())) {
        return Err(Code::PayloadInvalid.into());
    }
    if !ops.ping().await {
        return Err(Code::DockerUnavailable.into()); // fail before waiting
    }
    // cancel-safe: nothing is held (no file, lock, journal, container); the executor deadline simply drops this future
    tokio::time::sleep(Duration::from_secs(settle)).await;

    // same ownership filter as `compose_up`: only this restore's containers of this project, never a helper, never a foreign or production container
    let mut ignored = 0u32;
    let mut mine = Vec::new();
    for c in ops.containers().await? {
        if !owned_by(&c.labels, &h.restore_id, &env.agent_id) || c.labels.get(PROJECT_LABEL).map(String::as_str) != Some(h.project.as_str()) || c.labels.contains_key(LABEL_HELPER) {
            continue;
        }
        match c.labels.get(SERVICE_LABEL) {
            Some(s) if paths::is_name(s, 128) => mine.push((s.clone(), replica_of(c.labels.get(REPLICA_LABEL)), c.id)),
            _ => ignored += 1,
        }
    }
    if mine.is_empty() && ignored == 0 {
        return Err(Failure::with(Code::NotInProject, "no_containers"));
    }
    mine.sort();
    let missing: Vec<String> = expected.iter().filter(|e| !mine.iter().any(|(s, _, _)| s == *e)).cloned().collect();
    let truncated = mine.len() > MAX_SERVICES;
    mine.truncate(MAX_SERVICES);
    let mut svcs = Vec::new();
    for (service, replica, id) in mine {
        let Some(st) = ops.inspect_state(&id).await? else {
            ignored += 1; // vanished between list and inspect
            continue;
        };
        let (Some(state), Some(health)) = (state_of(&st.status), health_of(st.health.as_deref())) else {
            ignored += 1;
            continue;
        };
        let exit_code = if state == "exited" { st.exit_code.map(|c| c.clamp(i32::MIN as i64, i32::MAX as i64)) } else { None };
        svcs.push(Svc { service, replica, state, health, restart_count: st.restart_count.clamp(0, MAX_RESTARTS), exit_code });
    }
    Ok(shape(&h.project, settle, &svcs, missing, ignored, truncated))
}
