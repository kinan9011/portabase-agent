//! `restore_host_facts` (#141): READ-ONLY host facts for the dashboard's restore planner (`PlanInputV1.target.facts.arch / free_disk_bytes / image_platforms`).
//! It reads the agent build's architecture, `statvfs` of the allowed roots and the LOCAL image store (`ping` / `image_platform` = `docker image inspect`). It never
//! pulls, never contacts a registry, never writes a file and never creates, starts, stops or removes anything. The result is a snapshot at probe time.
use super::docker_ops::DockerOps;
use super::{Code, Failure, R, RestoreEnv, Task, probe};
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_IMAGES: usize = 64;
/// == the dashboard's `image_platforms` key bound (`z.string().max(512)`).
pub const MAX_REF: usize = 512;
/// Docker architecture names an image platform may report. The planner compares them by string equality with `arch`, so there is no catch-all value.
const ARCHES: [&str; 7] = ["amd64", "arm64", "arm", "386", "ppc64le", "s390x", "riscv64"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFactsBody {
    pub v: u8,
    pub images: Vec<String>,
}

/// Image reference grammar: 1..=512 bytes of `[A-Za-z0-9._/:@-]`, first byte alphanumeric, no `..`, no `//`. The reference becomes a Docker API URL path
/// segment (bollard does not escape it), so this rules out whitespace, `?`, `#`, `%`, quotes, shell metacharacters and path traversal. It never reaches a shell.
pub fn is_image_ref(s: &str) -> bool {
    (1..=MAX_REF).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b':' | b'@' | b'-'))
        && !s.contains("..")
        && !s.contains("//")
}

/// The agent build's architecture as a Docker name (`std::env::consts::ARCH`); `None` for anything but the two release targets.
pub fn arch_of(rust_arch: &str) -> Option<&'static str> {
    match rust_arch {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// A local image's platform as the planner compares it: only `linux` images with a known architecture (variant ignored).
pub fn platform_of(os: &str, arch: &str) -> Option<&'static str> {
    if os != "linux" {
        return None;
    }
    ARCHES.into_iter().find(|a| *a == arch)
}

/// The smallest free space over all roots; unknown (`None`) when any root, or no root, could be measured.
pub fn min_free(free: impl IntoIterator<Item = Option<u64>>) -> Option<u64> {
    free.into_iter().try_fold(None, |m: Option<u64>, f| f.map(|f| Some(m.map_or(f, |m| m.min(f))))).flatten()
}

pub async fn run(env: &RestoreEnv, ops: &dyn DockerOps, _t: &Task<'_>, payload: &[u8]) -> R<Value> {
    let b: HostFactsBody = serde_json::from_slice(payload).map_err(|_| Failure::from(Code::PayloadInvalid))?;
    let mut seen = std::collections::HashSet::new();
    if b.v != 1 || b.images.len() > MAX_IMAGES || b.images.iter().any(|r| !is_image_ref(r) || !seen.insert(r.as_str())) {
        return Err(Code::PayloadInvalid.into());
    }
    // paths come from the agent's own FORK_ALLOWED_PATH_ROOTS, never from the payload: every artifact is downloaded into a workspace under one of them
    let free = min_free(env.roots.iter().map(|r| probe::free_bytes(r)));
    let docker_up = ops.ping().await;
    let mut images = Vec::new();
    for r in &b.images {
        let (state, platforms) = if !docker_up {
            ("docker_unavailable", Value::Null)
        } else {
            match ops.image_platform(r).await {
                Ok(Some((os, arch))) => platform_of(&os, &arch).map_or(("platform_unknown", Value::Null), |p| ("present", json!([p]))),
                Ok(None) => ("absent", Value::Null),
                Err(_) => ("docker_unavailable", Value::Null),
            }
        };
        images.push(json!({"ref": r, "state": state, "platforms": platforms}));
    }
    Ok(json!({"arch": arch_of(std::env::consts::ARCH), "free_disk_bytes": free, "free_disk_reason": free.is_none().then_some("statvfs_failed"), "images": images}))
}
