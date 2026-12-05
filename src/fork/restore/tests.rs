//! W17-i engine tests: cross-language vectors signed by the dashboard code, a fake Docker (ownership / idempotency / cleanup rules), the artifact pipeline against
//! real stock-agent fixtures served by wiremock, hostile tars, the startup sweep. No test depends on the real clock vs a fixed past one (`now` is injected).
use super::artifact::{self, Limits};
use super::docker_ops::{DockerOps, Labels, owner_labels};
use super::*;
use crate::fork::crypto::parse_pin;
use crate::fork::state::Redacted;
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

// ---- vectors -----------------------------------------------------------------------------------------------------------------------------
#[derive(Deserialize, Clone)]
struct VPin {
    kid: String,
    pem: String,
}
#[derive(Deserialize, Clone)]
struct EnvCase {
    name: String,
    envelope: String,
    signature: String,
    payload_enc: Option<String>,
    expect: String,
}
#[derive(Deserialize, Clone)]
struct PCase {
    #[serde(rename = "type")]
    ty: String,
    name: String,
    payload: Value,
    agent: String,
}
#[derive(Deserialize, Clone)]
struct MCase {
    name: String,
    json: String,
    sig_b64: String,
    expect: String,
    rp_id: String,
    stack_id: String,
    sequence: u64,
    manifest_sha256: String,
    #[serde(default)]
    min_sequence: Option<u64>,
}
#[derive(Deserialize, Clone)]
struct MV2 {
    pin: VPin,
    cases: Vec<MCase>,
}
#[derive(Deserialize, Clone)]
pub(crate) struct StageWorld {
    pub(crate) json: String,
    pub(crate) sig_b64: String,
    pub(crate) sha256: String,
    pub(crate) rp_id: String,
    pub(crate) stack_id: String,
    pub(crate) volume_index: usize,
    pub(crate) db_index: usize,
}
#[derive(Deserialize, Clone)]
pub(crate) struct RV {
    pub(crate) now: i64,
    pub(crate) agent_id: String,
    pub(crate) enroll_id: String,
    pub(crate) own_capabilities: Vec<String>,
    pub(crate) pins: Vec<VPin>,
    task_key_b64: String,
    pub(crate) ids: BTreeMap<String, String>,
    pub(crate) codes: Vec<String>,
    pub(crate) types: BTreeMap<String, Vec<String>>,
    pub(crate) targeted: Vec<String>,
    pub(crate) cases: Vec<EnvCase>,
    pub(crate) payload_cases: Vec<PCase>,
    pub(crate) manifests: Vec<MCase>,
    manifests_v2: MV2,
    pub(crate) stage_world: StageWorld,
}
pub(crate) fn rv() -> RV {
    serde_json::from_str(include_str!("../tests/restore_vectors.json")).expect("restore_vectors.json")
}
fn pins_of(v: &RV) -> Vec<Pin> {
    v.pins.iter().map(|p| parse_pin(&p.kid, &p.pem).unwrap()).collect()
}

#[test]
fn codes_types_and_targeted_list_equal_the_dashboards() {
    let v = rv();
    assert_eq!(Code::RESTORE.iter().map(|c| c.as_str().to_string()).collect::<Vec<_>>(), v.codes);
    let mut got: Vec<_> = v.types.keys().cloned().collect();
    got.sort();
    // #149: types the agent knows before the dashboard's shared vectors list them. Each must still be ABSENT from the vectors, so the exemption fails loudly the moment the
    // dashboard catches up. Emptied once when the vectors gained `restore_settle_probe` (D8). #141: `restore_host_facts` waits for the dashboard half (D10).
    const PENDING_DASHBOARD: [&str; 1] = ["restore_host_facts"];
    for p in PENDING_DASHBOARD {
        assert!(!v.types.contains_key(p) && !v.targeted.iter().any(|t| t == p), "{p} is in the dashboard vectors now: drop it from PENDING_DASHBOARD");
    }
    let agent_targeted: Vec<String> = crate::fork::capabilities::TARGETED.iter().filter(|t| !PENDING_DASHBOARD.contains(*t)).map(|s| s.to_string()).collect();
    let mut want = agent_targeted.clone();
    want.sort();
    assert_eq!(got, want);
    assert_eq!(v.targeted, agent_targeted);
    for (t, req) in &v.types {
        assert_eq!(crate::fork::capabilities::task_requires(t).unwrap().iter().map(|s| s.to_string()).collect::<Vec<_>>(), *req, "{t}");
    }
    assert_eq!(deadline_of("restore_stage"), DEADLINE_STAGE);
}

#[test]
fn envelope_vectors_every_case_gets_the_expected_decision() {
    use crate::fork::verify::{Ctx, Decision, evaluate};
    let v = rv();
    let pins = pins_of(&v);
    let key: [u8; 32] = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &v.task_key_b64).unwrap().try_into().unwrap();
    let state = crate::fork::state::State::fresh(&v.enroll_id);
    for c in &v.cases {
        let ctx = Ctx { agent_id: &v.agent_id, enroll_id: &v.enroll_id, pins: &pins, task_key: &key, capabilities: &v.own_capabilities, state: &state, now: v.now };
        match (c.expect.as_str(), evaluate(&ctx, &c.envelope, &c.signature, c.payload_enc.as_deref())) {
            ("ok", Decision::Accept(_)) => {}
            (code, Decision::Reject(r)) => assert_eq!(r.code(), code, "{}", c.name),
            (e, g) => panic!("{}: expected {e}, got {g:?}", c.name),
        }
    }
    // a build without the capability refuses the whole class (honest degrade)
    let no_restore: Vec<String> = v.own_capabilities.iter().filter(|c| *c != "restore.target.v1").cloned().collect();
    let c = v.cases.iter().find(|c| c.name == "restore_stage_targeted_ok").unwrap();
    let ctx = Ctx { agent_id: &v.agent_id, enroll_id: &v.enroll_id, pins: &pins, task_key: &key, capabilities: &no_restore, state: &state, now: v.now };
    assert!(matches!(evaluate(&ctx, &c.envelope, &c.signature, c.payload_enc.as_deref()), Decision::Reject(r) if r.code() == "capability_missing"));
}

#[test]
fn manifest_vectors() {
    let v = rv();
    let pins = pins_of(&v);
    for c in &v.manifests {
        let sig = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &c.sig_b64).unwrap();
        let r = manifest::verify(c.json.as_bytes(), &sig, &pins, &manifest::Expect { rp_id: &c.rp_id, stack_id: &c.stack_id, sequence: Some(c.sequence), sha256: &c.manifest_sha256, min_sequence: c.min_sequence });
        match (c.expect.as_str(), r) {
            ("ok", Ok(_)) => {}
            (code, Err(f)) => assert_eq!(f.code.as_str(), code, "{}", c.name),
            (e, g) => panic!("{}: expected {e}, got {:?}", c.name, g.map(|_| ())),
        }
    }
    // a task signature never verifies as a manifest signature (domain separation): the envelope of a valid case is not a manifest
    let t = &v.cases[0];
    let sig = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &t.signature).unwrap();
    assert!(!crate::fork::crypto::verify_manifest(&pins[0], t.envelope.as_bytes(), &sig));
}

#[test]
fn manifest_v2_vectors() {
    let v = rv();
    let pins = vec![parse_pin(&v.manifests_v2.pin.kid, &v.manifests_v2.pin.pem).unwrap()];
    let mut seen = std::collections::BTreeSet::new();
    for c in &v.manifests_v2.cases {
        let sig = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &c.sig_b64).unwrap();
        let r = manifest::verify(c.json.as_bytes(), &sig, &pins, &manifest::Expect { rp_id: &c.rp_id, stack_id: &c.stack_id, sequence: Some(c.sequence), sha256: &c.manifest_sha256, min_sequence: c.min_sequence });
        seen.insert(c.expect.clone());
        match (c.expect.as_str(), r) {
            ("ok", Ok(_)) => {}
            (code, Err(f)) => assert_eq!(f.code.as_str(), code, "{}", c.name),
            (e, g) => panic!("{}: expected {e}, got {:?}", c.name, g.map(|_| ())),
        }
    }
    assert!(v.manifests_v2.cases.len() >= 20);
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["manifest_invalid", "manifest_signature", "manifest_unknown_kid", "ok"]);
}

/// Unsigned documents against an empty pin set: a document that survives parse + version/bounds ends at `manifest_unknown_kid` (the next step), a rejected one at `manifest_invalid`.
#[test]
fn manifest_v2_matrix_beyond_the_vectors() {
    let v = rv();
    let case = |n: &str| serde_json::from_str::<Value>(&v.manifests_v2.cases.iter().chain(&v.manifests).find(|c| c.name == n).unwrap().json).unwrap();
    let code = |m: &Value| manifest::verify(m.to_string().as_bytes(), b"", &[], &manifest::Expect { rp_id: "", stack_id: "", sequence: None, sha256: "", min_sequence: None }).map(|_| ()).unwrap_err().code;
    let (v2, v1) = (case("v2_valid"), case("valid"));
    let (ok, bad) = (Code::ManifestUnknownKid, Code::ManifestInvalid);
    assert_eq!(code(&v2), ok);
    assert_eq!(code(&v1), ok);
    // an artifact key / the top-level key: missing, wrong type
    for k in ["resource_key", "original_path"] {
        let mut m = v2.clone();
        m["artifacts"][0].as_object_mut().unwrap().remove(k);
        assert_eq!(code(&m), bad, "missing {k}");
        let mut m = v2.clone();
        m["artifacts"][0][k] = Value::from(7);
        assert_eq!(code(&m), bad, "number {k}");
        let mut m = v2.clone();
        m["artifacts"][1][k] = Value::Null;
        assert_eq!(code(&m), ok, "null {k}");
    }
    let mut m = v2.clone();
    m.as_object_mut().unwrap().remove("compose_sha256");
    assert_eq!(code(&m), bad, "missing compose_sha256");
    for (h, want) in [(Value::from(7), bad), (Value::from("A".repeat(64)), bad), (Value::from("a".repeat(63)), bad), (Value::from("a".repeat(65)), bad), (Value::from("a".repeat(64)), ok), (Value::Null, ok)] {
        let mut m = v2.clone();
        m["compose_sha256"] = h.clone();
        assert_eq!(code(&m), want, "compose_sha256 {h}");
    }
    // bounds in UTF-16 code units: resource_key 1..=256, original_path <= 1024
    let astral = "\u{1F600}"; // 1 code point, 2 UTF-16 units
    let units: Vec<(&str, String, Code)> = vec![
        ("resource_key", String::new(), bad),
        ("resource_key", "k".into(), ok),
        ("resource_key", "k".repeat(256), ok),
        ("resource_key", "k".repeat(257), bad),
        ("resource_key", astral.repeat(128), ok),
        ("resource_key", astral.repeat(129), bad),
        ("original_path", String::new(), ok),
        ("original_path", "p".repeat(1024), ok),
        ("original_path", "p".repeat(1025), bad),
        ("original_path", astral.repeat(512), ok),
        ("original_path", astral.repeat(513), bad),
    ];
    for (k, val, want) in units {
        let mut m = v2.clone();
        m["artifacts"][0][k] = Value::from(val.clone());
        assert_eq!(code(&m), want, "{k} units={}", val.encode_utf16().count());
    }
    // version gate and per-version strictness
    for ver in [Value::from(0), Value::from(3), Value::from("2"), Value::from(1.5)] {
        let mut m = v2.clone();
        m["manifest_version"] = ver.clone();
        assert_eq!(code(&m), bad, "version {ver}");
    }
    let mut m = v2.clone();
    m["manifest_version"] = Value::from(1); // v2 keys under version 1
    assert_eq!(code(&m), bad);
    let mut m = v1.clone();
    m["manifest_version"] = Value::from(2); // v1 body under version 2 (v2 keys missing)
    assert_eq!(code(&m), bad);
    let mut m = v1.clone();
    m["compose_sha256"] = Value::Null;
    assert_eq!(code(&m), bad, "v1 + compose_sha256");
    for k in ["resource_key", "original_path"] {
        let mut m = v1.clone();
        m["artifacts"][0][k] = Value::Null;
        assert_eq!(code(&m), bad, "v1 + {k}");
    }
    // unknown keys stay rejected in both versions
    for mut m in [v1.clone(), v2.clone()] {
        m["artifacts"][0]["extra"] = Value::Null;
        assert_eq!(code(&m), bad);
    }
}

// ---- fake Docker -----------------------------------------------------------------------------------------------------------------------
#[derive(Default)]
pub(crate) struct FakeState {
    pub(crate) volumes: BTreeMap<String, Labels>,
    pub(crate) networks: BTreeMap<String, Labels>,
    pub(crate) extracted: Vec<String>,
    pub(crate) wiped: Vec<String>,
    pub(crate) puts: Vec<(String, String, Vec<u8>)>,
    pub(crate) put_metas: Vec<super::docker_ops::FileMeta>,
    pub(crate) fail_extract_for: Option<String>,
    pub(crate) shared: bool,
    /// W17-ii: existing file metadata per (volume, relative path), `helper_rm` calls (in order with puts), render specs + canned render outputs, containers
    pub(crate) file_metas: BTreeMap<(String, String), super::docker_ops::FileMeta>,
    pub(crate) events: Vec<String>,
    pub(crate) renders: Vec<super::docker_ops::RenderSpec>,
    pub(crate) render_out: std::collections::VecDeque<Result<Vec<u8>, super::docker_ops::RenderError>>,
    pub(crate) containers: Vec<super::docker_ops::ContainerFacts>,
    pub(crate) removed_containers: Vec<String>,
    pub(crate) own_image: String,
    /// W-TR: `helper_check` calls (dir, argv) and canned outputs (popped in order; empty ⇒ exit 0, stdout `ok`).
    pub(crate) checks: Vec<(PathBuf, Vec<String>, Vec<String>)>,
    pub(crate) check_out: std::collections::VecDeque<Result<super::docker_ops::CheckOut, Code>>,
    /// W22a-f1: canned `inspect_state` answers by container id (absent ⇒ `Err(DockerUnavailable)` like before).
    pub(crate) states: BTreeMap<String, super::docker_ops::CState>,
    /// W22a-f1: `stop_remove` answers Ok but the container stays (a wipe leftover).
    pub(crate) keep_containers: bool,
    /// W23: `stop_container` answers Ok but the container keeps running (a `stop_incomplete` leftover); `stopped_containers` logs the ids it was asked to stop.
    pub(crate) keep_running: bool,
    pub(crate) stopped_containers: Vec<String>,
    /// #158: volume / network names whose removal answers `ContainerConflict` (a container still holds them); the resource stays.
    pub(crate) in_use: std::collections::BTreeSet<String>,
    /// #149: `ping` answers false / `containers` fails with this code / `inspect_state` answers `Ok(None)` (container vanished) for these ids.
    pub(crate) ping_down: bool,
    pub(crate) containers_err: Option<Code>,
    pub(crate) vanished: std::collections::BTreeSet<String>,
    /// #141: canned `image_platform` answers by reference (absent ⇒ `Ok(None)`, not in the local store), the references it was asked for, and `ping` calls.
    pub(crate) images: BTreeMap<String, Result<Option<(String, String)>, Code>>,
    pub(crate) image_inspects: Vec<String>,
    pub(crate) pings: usize,
}
pub(crate) struct Fake(pub(crate) Mutex<FakeState>);
impl Fake {
    pub(crate) fn new() -> Self {
        Fake(Mutex::new(FakeState { shared: true, own_image: "sha256:".to_string() + &"1".repeat(64), ..Default::default() }))
    }
}
#[async_trait]
impl DockerOps for Fake {
    async fn ping(&self) -> bool {
        let mut s = self.0.lock().unwrap();
        s.pings += 1;
        !s.ping_down
    }
    async fn read_from_bind(&self, dir: &Path, file: &str) -> Result<Option<Vec<u8>>, Code> {
        Ok(if self.0.lock().unwrap().shared { std::fs::read(dir.join(file)).ok() } else { None })
    }
    async fn volume_labels(&self, n: &str) -> Result<Option<Labels>, Code> {
        Ok(self.0.lock().unwrap().volumes.get(n).cloned())
    }
    async fn create_volume(&self, n: &str, l: &Labels) -> Result<(), Code> {
        self.0.lock().unwrap().volumes.insert(n.into(), l.clone());
        Ok(())
    }
    async fn remove_volume(&self, n: &str) -> Result<(), Code> {
        let mut s = self.0.lock().unwrap();
        if s.in_use.contains(n) {
            return Err(Code::ContainerConflict);
        }
        s.volumes.remove(n);
        Ok(())
    }
    async fn list_volumes(&self) -> Result<Vec<(String, Labels)>, Code> {
        Ok(self.0.lock().unwrap().volumes.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }
    async fn network_labels(&self, n: &str) -> Result<Option<Labels>, Code> {
        Ok(self.0.lock().unwrap().networks.get(n).cloned())
    }
    async fn create_network(&self, n: &str, l: &Labels) -> Result<(), Code> {
        self.0.lock().unwrap().networks.insert(n.into(), l.clone());
        Ok(())
    }
    async fn remove_network(&self, n: &str) -> Result<(), Code> {
        let mut s = self.0.lock().unwrap();
        if s.in_use.contains(n) {
            return Err(Code::ContainerConflict);
        }
        s.networks.remove(n);
        Ok(())
    }
    async fn list_networks(&self) -> Result<Vec<(String, Labels)>, Code> {
        Ok(self.0.lock().unwrap().networks.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }
    async fn helper_wipe(&self, v: &str) -> Result<(), Code> {
        self.0.lock().unwrap().wiped.push(v.into());
        Ok(())
    }
    async fn helper_extract(&self, v: &str, _f: &Path) -> Result<(), Code> {
        let mut s = self.0.lock().unwrap();
        if s.fail_extract_for.as_deref() == Some(v) {
            s.fail_extract_for = None; // fails once: the simulated crash
            return Err(Code::DockerUnavailable);
        }
        s.extracted.push(v.into());
        Ok(())
    }
    async fn helper_put_file(&self, v: &str, rel: &str, f: &Path, meta: super::docker_ops::FileMeta) -> Result<(), Code> {
        let mut s = self.0.lock().unwrap();
        s.events.push(format!("put:{v}:{rel}"));
        s.put_metas.push(meta);
        s.puts.push((v.into(), rel.into(), std::fs::read(f).unwrap()));
        Ok(())
    }
    async fn file_meta(&self, v: &str, rel: &str) -> Result<Option<super::docker_ops::FileMeta>, Code> {
        Ok(self.0.lock().unwrap().file_metas.get(&(v.to_string(), rel.to_string())).copied())
    }
    async fn helper_rm(&self, v: &str, paths: &[String]) -> Result<(), Code> {
        self.0.lock().unwrap().events.push(format!("rm:{v}:{}", paths.join(",")));
        Ok(())
    }
    async fn render(&self, spec: &super::docker_ops::RenderSpec) -> Result<Vec<u8>, super::docker_ops::RenderError> {
        let mut s = self.0.lock().unwrap();
        s.renders.push(spec.clone());
        // W22a-f1: with nothing canned, `compose config` of a mirror's `out.json` is the identity (the fake does not normalise)
        if s.render_out.is_empty() {
            if let Some(f) = spec.cmd.iter().find(|a| a.ends_with("/mirror/out.json")) {
                return std::fs::read(f).map_err(|_| super::docker_ops::RenderError::Failed("no out.json".into()));
            }
        }
        s.render_out.pop_front().unwrap_or(Err(super::docker_ops::RenderError::Failed("no canned render".into())))
    }
    async fn helper_check(&self, dir: &Path, argv: Vec<String>, _timeout: std::time::Duration) -> Result<super::docker_ops::CheckOut, Code> {
        let mut s = self.0.lock().unwrap();
        // record what is inside the bound directory at call time (the real helper sees it) — sorted relative file names
        let mut seen = Vec::new();
        fn walk(base: &Path, p: &Path, out: &mut Vec<String>) {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    let q = e.path();
                    if q.is_dir() { walk(base, &q, out); } else { out.push(q.strip_prefix(base).unwrap().display().to_string()); }
                }
            }
        }
        walk(dir, dir, &mut seen);
        seen.sort();
        s.checks.push((dir.to_path_buf(), argv, seen));
        s.check_out.pop_front().unwrap_or(Ok(super::docker_ops::CheckOut { code: 0, stdout: b"ok\n".to_vec() }))
    }
    async fn containers(&self) -> Result<Vec<super::docker_ops::ContainerFacts>, Code> {
        let s = self.0.lock().unwrap();
        s.containers_err.map_or_else(|| Ok(s.containers.clone()), Err)
    }
    async fn stop_remove(&self, id: &str) -> Result<(), Code> {
        let mut s = self.0.lock().unwrap();
        s.removed_containers.push(id.to_string());
        if !s.keep_containers {
            s.containers.retain(|c| c.id != id);
        }
        Ok(())
    }
    async fn image_of_container(&self, _own_id: &str) -> Result<String, Code> {
        Ok(self.0.lock().unwrap().own_image.clone())
    }
    async fn remove_helpers(&self) -> usize {
        3
    }
    async fn inspect_state(&self, id: &str) -> Result<Option<super::docker_ops::CState>, Code> {
        let s = self.0.lock().unwrap();
        if s.vanished.contains(id) {
            return Ok(None);
        }
        s.states.get(id).cloned().map(Some).ok_or(Code::DockerUnavailable)
    }
    async fn stop_container(&self, id: &str, _t: u32) -> Result<(), Code> {
        let mut s = self.0.lock().unwrap();
        s.stopped_containers.push(id.to_string());
        if !s.keep_running {
            if let Some(c) = s.containers.iter_mut().find(|c| c.id == id) {
                c.running = false;
            }
        }
        Ok(())
    }
    async fn start_container(&self, _id: &str) -> Result<(), Code> {
        Err(Code::DockerUnavailable)
    }
    async fn image_platform(&self, reference: &str) -> Result<Option<(String, String)>, Code> {
        let mut s = self.0.lock().unwrap();
        s.image_inspects.push(reference.to_string());
        s.images.get(reference).cloned().unwrap_or(Ok(None))
    }
}

// ---- rig -------------------------------------------------------------------------------------------------------------------------------
pub(crate) struct Rig {
    pub(crate) _root_dir: tempfile::TempDir,
    pub(crate) _state_dir: tempfile::TempDir,
    pub(crate) root: PathBuf,
    pub(crate) env: RestoreEnv,
    pub(crate) v: RV,
    pub(crate) pins: Vec<Pin>,
}
fn fixtures_key() -> String {
    let j: Value = serde_json::from_str(include_str!("../tests/fixtures.json")).unwrap();
    j["master_key_b64"].as_str().unwrap().to_string()
}
pub(crate) fn rig(host_role: HostRole, http_hosts: &[&str]) -> Rig {
    let v = rv();
    let rd = tempfile::tempdir().unwrap();
    let sd = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(rd.path()).unwrap();
    let env = RestoreEnv { roots: vec![root.clone()], host_role, http_hosts: http_hosts.iter().map(|s| s.to_string()).collect(), state_dir: std::fs::canonicalize(sd.path()).unwrap(), agent_id: v.agent_id.clone(), master_b64: Some(Redacted(fixtures_key())), compose: None };
    let pins = pins_of(&v);
    Rig { _root_dir: rd, _state_dir: sd, root, env, v, pins }
}
pub(crate) const NOW: i64 = 1_794_052_800;
pub(crate) fn task<'a>(ty: &'a str) -> Task<'a> {
    Task { id: "00000000-0000-4000-8000-000000000001", ty, now: NOW }
}
pub(crate) fn header(r: &Rig, restore_id: &str) -> Value {
    json!({"v":1,"restore_id":restore_id,"plan_id":r.v.ids["plan_id"],"plan_hash":"a".repeat(64),"stack_id":r.v.ids["stack_id"],"rp_id":r.v.ids["rp_id"],"purpose":"restore","mode":"selective",
        "host_role": if r.env.host_role == HostRole::Test {"test"} else {"production"}, "approvals": if r.env.host_role == HostRole::Test {json!([])} else {json!(["production_target"])},
        "workspace": format!("{}/restore/app", r.root.display()), "project":"app"})
}
pub(crate) fn merge(mut a: Value, b: Value) -> Vec<u8> {
    a.as_object_mut().unwrap().extend(b.as_object().unwrap().clone());
    serde_json::to_vec(&a).unwrap()
}
pub(crate) const RID: &str = "77777777-7777-4777-8777-777777777777";
const RID2: &str = "99999999-9999-4999-8999-999999999999";

fn stage_payload(r: &Rig, rid: &str, vol_url: &str, db_url: &str, sha_override: Option<&str>) -> Vec<u8> {
    let w = &r.v.stage_world;
    merge(header(r, rid), json!({
        "manifest": {"json_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, w.json.as_bytes()), "sig_b64": w.sig_b64, "sha256": sha_override.unwrap_or(&w.sha256)},
        "artifacts": [{"index": w.volume_index, "source": "archive", "url": vol_url}, {"index": w.db_index, "source": "archive", "url": db_url}],
        "paths": [{"index": w.volume_index, "dest": format!("{}/restore/app/files/vol", r.root.display())}],
    }))
}
fn apply_payload(r: &Rig, rid: &str, volumes: Value) -> Vec<u8> {
    merge(header(r, rid), json!({"manifest_sha256": r.v.stage_world.sha256, "volumes": volumes, "sqlite": [], "networks": [{"name": "app_default"}], "unpack": []}))
}
fn cleanup_payload(r: &Rig, rid: &str) -> Vec<u8> {
    merge(header(r, rid), json!({"workspace_remove": true, "volumes": true, "networks": true, "containers": false}))
}

use wiremock::matchers::{method, path as wpath};
use wiremock::{Mock, MockServer, ResponseTemplate};
const VOL_ENC: &[u8] = include_bytes!("../tests/lab-volume.tar.gz.enc");
const PG_ENC: &[u8] = include_bytes!("../tests/lab-postgres.tar.gz.enc");

async fn serve(srv: &MockServer, p: &str, body: Vec<u8>, times: u64) {
    Mock::given(method("GET")).and(wpath(p)).respond_with(ResponseTemplate::new(200).set_body_bytes(body)).expect(times).mount(srv).await;
}

#[tokio::test]
async fn stage_good_then_resume_skips_done_artifacts_then_apply_and_cleanup() {
    let r = rig(HostRole::Test, &["127.0.0.1"]);
    let srv = MockServer::start().await;
    serve(&srv, "/vol", VOL_ENC.to_vec(), 1).await; // exactly ONE download each, even though stage runs twice (resume)
    serve(&srv, "/db", PG_ENC.to_vec(), 1).await;
    let ops = Fake::new();
    let p = stage_payload(&r, RID, &format!("{}/vol?X-Amz-Signature=SECRET", srv.uri()), &format!("{}/db?X-Amz-Signature=SECRET", srv.uri()), None);
    let out = execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p).await.unwrap();
    assert_eq!(out["extracted"], 1);
    assert_eq!(out["staged"].as_array().unwrap().len(), 2);
    let ws = r.root.join("restore/app");
    for i in 1..=10 {
        assert!(ws.join(format!("files/vol/file-{i}.txt")).is_file(), "file-{i}");
    }
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(ws.join(".portabase")).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(std::fs::read_dir(ws.join(".portabase/tmp")).unwrap().next().is_none(), "tmp/ emptied at the end");
    assert!(ws.join(".portabase/stage/a0.tar.gz").is_file() && ws.join(".portabase/stage/a1.tar.gz").is_file());
    // same restore_id, second stage: resumes (no second download — the mock asserts it on drop)
    let again = execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p).await.unwrap();
    assert_eq!(again["extracted"], 1);
    // another run on the same workspace is refused
    let p2 = stage_payload(&r, RID2, "http://127.0.0.1:1/x", "http://127.0.0.1:1/y", None);
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p2).await.unwrap_err().code, Code::WorkspaceNotOwned);

    // ---- apply: volume created with ownership labels, consumed archive removed, PG dump stays staged ----
    let vols = json!([{"index": 0, "name": "app_appdata", "compose_volume": "appdata"}]);
    let a = execute(&r.env, &ops, &r.pins, &task("restore_apply"), &apply_payload(&r, RID, vols.clone())).await.unwrap();
    assert_eq!(a["volumes"][0]["status"], "created");
    {
        let s = ops.0.lock().unwrap();
        let l = &s.volumes["app_appdata"];
        assert_eq!(l["com.portabase.fork.restore_id"], RID);
        assert_eq!(l["com.portabase.fork.agent_id"], r.v.agent_id);
        assert_eq!(l["com.docker.compose.volume"], "appdata");
        assert_eq!(l["com.docker.compose.project"], "app");
        assert!(s.networks.contains_key("app_default"));
    }
    assert!(!ws.join(".portabase/stage/a0.tar.gz").exists() && ws.join(".portabase/stage/a1.tar.gz").exists());
    // idempotent: running apply again reuses
    let a2 = execute(&r.env, &ops, &r.pins, &task("restore_apply"), &apply_payload(&r, RID, vols)).await.unwrap();
    assert_eq!(a2["volumes"][0]["status"], "reused");
    assert_eq!(ops.0.lock().unwrap().extracted, vec!["app_appdata"]);

    // ---- cleanup: foreign volumes survive, owned ones and the workspace are gone ----
    {
        let mut s = ops.0.lock().unwrap();
        s.volumes.insert("app_foreign".into(), Labels::new());
        s.volumes.insert("app_other_run".into(), owner_labels(RID2, &r.v.agent_id));
        s.volumes.insert("unrelated".into(), Labels::new());
        s.networks.insert("app_foreign_net".into(), Labels::new());
    }
    let c = execute(&r.env, &ops, &r.pins, &task("restore_cleanup"), &cleanup_payload(&r, RID)).await.unwrap();
    assert_eq!(c["removed"], json!({"volumes": 1, "networks": 1, "containers": 0, "workspace": true}));
    assert_eq!(c["kept_foreign"], 3, "app_foreign, app_other_run, app_foreign_net match the project but are not ours");
    let s = ops.0.lock().unwrap();
    assert!(s.volumes.contains_key("app_foreign") && s.volumes.contains_key("app_other_run") && s.volumes.contains_key("unrelated") && !s.volumes.contains_key("app_appdata"));
    assert!(!ws.exists());
}

#[tokio::test]
async fn cleanup_never_removes_a_workspace_of_another_run_or_a_foreign_directory() {
    let r = rig(HostRole::Test, &["127.0.0.1"]);
    let ops = Fake::new();
    let ws = r.root.join("restore/app");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("precious"), b"x").unwrap();
    let c = execute(&r.env, &ops, &r.pins, &task("restore_cleanup"), &cleanup_payload(&r, RID)).await.unwrap();
    assert_eq!(c["removed"]["workspace"], false);
    assert!(ws.join("precious").exists());
    // owned by another run
    workspace::Workspace::open_or_create(&ws.join("sub"), &workspace::Claim { restore_id: RID2, stack_id: "s", rp_id: "r", project: "app", agent_id: &r.v.agent_id }, NOW).ok();
    std::fs::remove_file(ws.join("precious")).unwrap();
    std::fs::remove_dir_all(ws.join("sub")).ok();
    workspace::Workspace::open_or_create(&ws, &workspace::Claim { restore_id: RID2, stack_id: &r.v.ids["stack_id"], rp_id: &r.v.ids["rp_id"], project: "app", agent_id: &r.v.agent_id }, NOW).unwrap();
    let c = execute(&r.env, &ops, &r.pins, &task("restore_cleanup"), &cleanup_payload(&r, RID)).await.unwrap();
    assert_eq!(c["removed"]["workspace"], false);
    assert!(ws.join(".portabase/owner.json").exists());
    // containers:true is W17-ii
    let p = merge(header(&r, RID), json!({"workspace_remove": true, "volumes": true, "networks": true, "containers": true}));
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_cleanup"), &p).await.unwrap_err().code, Code::ModeUnsupported);
}

#[tokio::test]
async fn apply_refuses_foreign_volumes_and_resumes_after_a_crash_redoing_only_the_unfinished_volume() {
    let r = rig(HostRole::Test, &["127.0.0.1"]);
    let srv = MockServer::start().await;
    serve(&srv, "/vol", VOL_ENC.to_vec(), 1).await;
    serve(&srv, "/db", PG_ENC.to_vec(), 1).await;
    let ops = Fake::new();
    // stage with the volume artifact twice mapped (two volumes from the same staged archive is not planner output, but exercises the loop)
    let p = stage_payload(&r, RID, &format!("{}/vol", srv.uri()), &format!("{}/db", srv.uri()), None);
    execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p).await.unwrap();
    let vols = json!([{"index": 0, "name": "app_one", "compose_volume": "one"}]);
    // a foreign (unlabelled) volume with the same name ⇒ volume_exists, untouched
    ops.0.lock().unwrap().volumes.insert("app_one".into(), Labels::new());
    let e = execute(&r.env, &ops, &r.pins, &task("restore_apply"), &apply_payload(&r, RID, vols.clone())).await.unwrap_err();
    assert_eq!(e.code, Code::VolumeExists);
    assert!(ops.0.lock().unwrap().wiped.is_empty() && ops.0.lock().unwrap().extracted.is_empty(), "nothing touched");
    // labelled by ANOTHER run ⇒ volume_not_owned
    ops.0.lock().unwrap().volumes.insert("app_one".into(), owner_labels(RID2, &r.v.agent_id));
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_apply"), &apply_payload(&r, RID, vols.clone())).await.unwrap_err().code, Code::VolumeNotOwned);
    // crash during the extraction of an OWNED volume ⇒ the retry (same restore_id) wipes and redoes it
    ops.0.lock().unwrap().volumes.insert("app_one".into(), owner_labels(RID, &r.v.agent_id));
    ops.0.lock().unwrap().fail_extract_for = Some("app_one".into());
    assert!(execute(&r.env, &ops, &r.pins, &task("restore_apply"), &apply_payload(&r, RID, vols.clone())).await.is_err());
    let ok = execute(&r.env, &ops, &r.pins, &task("restore_apply"), &apply_payload(&r, RID, vols)).await.unwrap();
    assert_eq!(ok["volumes"][0]["status"], "redone");
    assert_eq!(ops.0.lock().unwrap().wiped.len(), 2);
    assert_eq!(ops.0.lock().unwrap().extracted, vec!["app_one"]);
}

#[tokio::test]
async fn stage_refuses_forged_manifest_before_any_download_and_writes_nothing() {
    let r = rig(HostRole::Test, &["127.0.0.1"]);
    let srv = MockServer::start().await;
    serve(&srv, "/vol", VOL_ENC.to_vec(), 0).await; // never contacted
    serve(&srv, "/db", PG_ENC.to_vec(), 0).await;
    let ops = Fake::new();
    // sha bound by the plan differs from the manifest bytes
    let p = stage_payload(&r, RID, &format!("{}/vol", srv.uri()), &format!("{}/db", srv.uri()), Some(&"0".repeat(64)));
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p).await.unwrap_err().code, Code::ManifestMismatch);
    // tampered manifest byte
    let mut v = r.v.clone();
    v.stage_world.json = v.stage_world.json.replace("\"app\"", "\"apq\"");
    let r2 = Rig { v, ..rig(HostRole::Test, &["127.0.0.1"]) };
    let p = stage_payload(&r2, RID, &format!("{}/vol", srv.uri()), &format!("{}/db", srv.uri()), None);
    assert_eq!(execute(&r2.env, &ops, &r2.pins, &task("restore_stage"), &p).await.unwrap_err().code, Code::ManifestSignature);
    assert!(!r2.root.join("restore/app/files").exists());
}

#[tokio::test]
async fn stage_hostile_artifacts_swapped_flipped_truncated_redirect_http_oversize() {
    let r = rig(HostRole::Test, &["127.0.0.1"]);
    let ops = Fake::new();
    let dest = r.root.join("restore/app/files");
    async fn run(r: &Rig, ops: &Fake, vol: String) -> Failure {
        let p = stage_payload(r, RID, &vol, &vol, None);
        execute(&r.env, ops, &r.pins, &task("restore_stage"), &p).await.unwrap_err()
    }
    // flipped ciphertext byte (GCM tag) and a swapped object (the other fixture) ⇒ checksum_mismatch, nothing extracted
    let mut flipped = VOL_ENC.to_vec();
    let n = flipped.len() / 2;
    flipped[n] ^= 1;
    for (name, body) in [("flipped", flipped), ("swapped", PG_ENC.to_vec()), ("truncated", VOL_ENC[..VOL_ENC.len() - 7].to_vec())] {
        let srv = MockServer::start().await;
        serve(&srv, "/o", body, 1).await;
        let e = run(&r, &ops, format!("{}/o", srv.uri())).await;
        assert_eq!(e.code, Code::ChecksumMismatch, "{name}");
        assert_eq!(e.artifact, Some(0), "{name}");
        assert!(!dest.exists(), "{name}");
    }
    // redirect: refused, and the redirect target is never contacted
    let target = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_bytes(VOL_ENC.to_vec())).expect(0).mount(&target).await;
    let srv = MockServer::start().await;
    Mock::given(method("GET")).and(wpath("/o")).respond_with(ResponseTemplate::new(302).insert_header("Location", format!("{}/x", target.uri()))).expect(1).mount(&srv).await;
    assert_eq!(run(&r, &ops, format!("{}/o", srv.uri())).await.code, Code::ArtifactUnavailable);
    // oversize body is cut at the cap
    let srv = MockServer::start().await;
    serve(&srv, "/o", vec![7u8; 3 * 1024 * 1024], 1).await;
    assert_eq!(run(&r, &ops, format!("{}/o", srv.uri())).await.code, Code::ArtifactUnavailable);
}

#[tokio::test]
async fn http_is_refused_without_the_host_exemption_and_userinfo_is_refused() {
    let r = rig(HostRole::Test, &[]); // FORK_ARTIFACT_HTTP_HOSTS empty
    let srv = MockServer::start().await;
    serve(&srv, "/o", VOL_ENC.to_vec(), 0).await;
    let ops = Fake::new();
    let p = stage_payload(&r, RID, &format!("{}/o", srv.uri()), &format!("{}/o", srv.uri()), None);
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p).await.unwrap_err().code, Code::ArtifactUnavailable);
    assert!(artifact::url_allowed("https://user:pw@h.example/x", &[]).is_err());
    assert!(artifact::url_allowed("https://h.example/x?sig=1", &[]).is_ok());
    assert!(artifact::url_allowed("http://h.example/x", &["other".into()]).is_err());
    assert!(artifact::url_allowed("http://h.example/x", &["h.example".into()]).is_ok());
    assert!(artifact::url_allowed("ftp://h.example/x", &["h.example".into()]).is_err());
}

#[tokio::test]
async fn a_root_that_is_not_shared_with_the_docker_daemon_refuses_stage() {
    let r = rig(HostRole::Test, &["127.0.0.1"]);
    let ops = Fake::new();
    ops.0.lock().unwrap().shared = false;
    let p = stage_payload(&r, RID, "http://127.0.0.1:1/a", "http://127.0.0.1:1/b", None);
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_stage"), &p).await.unwrap_err().code, Code::RootNotShared);
    // probe reports it instead of failing
    let out = execute(&r.env, &ops, &r.pins, &task("restore_probe"), br#"{"v":1}"#).await.unwrap();
    assert_eq!(out["roots"][0]["shared"], false);
    ops.0.lock().unwrap().shared = true;
    let out = execute(&r.env, &ops, &r.pins, &task("restore_probe"), br#"{"v":1}"#).await.unwrap();
    assert_eq!(out["roots"][0]["shared"], true);
    assert!(out["roots"][0]["free_bytes"].as_u64().unwrap() > 0);
    assert!(std::fs::read_dir(&r.root).unwrap().next().is_none(), "probe files are removed");
}

// ---- payload vectors -------------------------------------------------------------------------------------------------------------------
#[tokio::test]
async fn payload_vectors_get_the_expected_agent_decision() {
    let v = rv();
    for c in &v.payload_cases {
        let role = if c.payload["host_role"] == "production" { HostRole::Production } else { HostRole::Test };
        let r = rig(role, &["127.0.0.1"]);
        // the vectors use /srv/restore; the engine runs under a real temp root
        let text = serde_json::to_string(&c.payload).unwrap().replace("/srv/restore", &format!("{}/restore", r.root.display()));
        let ops = Fake::new();
        let ty = c.ty.as_str();
        let mut env = r.env.clone();
        env.compose = Some(crate::fork::compose::tests::compose_env());
        let got = if matches!(ty, "compose_render" | "restore_db" | "compose_up") {
            crate::fork::compose::execute(&env, &ops, &r.pins, &crate::fork::compose::tests::NullSink, &task(ty), text.as_bytes()).await
        } else {
            execute(&r.env, &ops, &r.pins, &task(ty), text.as_bytes()).await
        };
        if c.agent == "ok" {
            if let Err(f) = got {
                assert!(!matches!(f.code, Code::PayloadInvalid | Code::PathNotAllowed | Code::ModeUnsupported | Code::HostRoleMismatch | Code::ApprovalMissing | Code::OverrideInvalid), "{}: {:?}", c.name, f);
            }
        } else {
            assert_eq!(got.unwrap_err().code.as_str(), c.agent, "{}", c.name);
        }
    }
}

#[tokio::test]
async fn host_role_switch_default_test_production_needs_host_optin_and_approval() {
    let r = rig(HostRole::Test, &[]);
    let ops = Fake::new();
    let mut h = header(&r, RID);
    h["host_role"] = json!("production");
    h["approvals"] = json!(["production_target"]);
    let p = merge(h, json!({"workspace_remove": true, "volumes": false, "networks": false, "containers": false}));
    assert_eq!(execute(&r.env, &ops, &r.pins, &task("restore_cleanup"), &p).await.unwrap_err().code, Code::HostRoleMismatch);
    let rp = rig(HostRole::Production, &[]);
    let mut h = header(&rp, RID);
    h["approvals"] = json!([]);
    let p = merge(h, json!({"workspace_remove": true, "volumes": false, "networks": false, "containers": false}));
    assert_eq!(execute(&rp.env, &ops, &rp.pins, &task("restore_cleanup"), &p).await.unwrap_err().code, Code::ApprovalMissing);
    // env parsing: unset ⇒ test; garbage ⇒ error
    let st = std::path::Path::new("/tmp/x/state.json");
    assert_eq!(RestoreEnv::from_env(&|_| None, st, "a").unwrap().host_role, HostRole::Test);
    assert!(RestoreEnv::from_env(&|k| (k == "FORK_HOST_ROLE").then(|| "prod".to_string()), st, "a").is_err());
    assert_eq!(RestoreEnv::from_env(&|k| (k == "FORK_HOST_ROLE").then(|| "production".to_string()), st, "a").unwrap().host_role, HostRole::Production);
    assert!(RestoreEnv::from_env(&|k| (k == "FORK_ALLOWED_PATH_ROOTS").then(|| "/etc".to_string()), st, "a").is_err());
    assert!(RestoreEnv::from_env(&|_| None, st, "a").unwrap().roots.is_empty(), "no roots ⇒ restore.target.v1 not reported");
}

// ---- tar audit (hostile archives) --------------------------------------------------------------------------------------------------------
fn raw_tar(entries: &[(&str, tar::EntryType, u32, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, ty, mode, link, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(*ty);
        h.set_mode(*mode);
        h.set_size(data.len() as u64);
        h.set_mtime(0);
        {
            let g = h.as_gnu_mut().unwrap();
            g.name = [0; 100];
            g.name[..name.len()].copy_from_slice(name.as_bytes());
            if let Some(l) = link {
                g.linkname = [0; 100];
                g.linkname[..l.len()].copy_from_slice(l.as_bytes());
            }
        }
        h.set_cksum();
        out.extend_from_slice(h.as_bytes());
        out.extend_from_slice(data);
        out.extend(std::iter::repeat_n(0u8, (512 - data.len() % 512) % 512));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}
fn gz(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}
fn audit(entries: &[(&str, tar::EntryType, u32, Option<&str>, &[u8])], top: Option<&str>) -> Result<artifact::Audit, Code> {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("a.tar.gz");
    std::fs::write(&f, gz(&raw_tar(entries))).unwrap();
    artifact::audit_tar(&f, top, &Limits::with_inflated(1 << 30))
}
use tar::EntryType as T;

#[test]
fn tar_audit_accepts_a_normal_archive_and_refuses_every_hostile_one() {
    let ok: &[(&str, T, u32, Option<&str>, &[u8])] = &[("vol", T::Directory, 0o755, None, b""), ("vol/a.txt", T::Regular, 0o644, None, b"hi"), ("vol/l", T::Symlink, 0o777, Some("a.txt"), b""), ("vol/h", T::Link, 0o644, Some("vol/a.txt"), b"")];
    assert_eq!(audit(ok, Some("vol")).unwrap().entries, 4);
    let bad: Vec<(&str, Vec<(&str, T, u32, Option<&str>, &[u8])>)> = vec![
        ("absolute", vec![("/etc/passwd", T::Regular, 0o644, None, b"x")]),
        ("dotdot", vec![("a/../../etc/x", T::Regular, 0o644, None, b"x")]),
        ("through_symlink", vec![("l", T::Symlink, 0o777, Some("/etc"), b""), ("l/passwd", T::Regular, 0o644, None, b"x")]),
        ("device", vec![("dev", T::Char, 0o644, None, b"")]),
        ("fifo", vec![("f", T::Fifo, 0o644, None, b"")]),
        ("setuid", vec![("a", T::Regular, 0o4755, None, b"x")]),
        ("setgid", vec![("a", T::Regular, 0o2755, None, b"x")]),
        ("sticky", vec![("a", T::Directory, 0o1777, None, b"")]),
        ("hardlink_to_later", vec![("h", T::Link, 0o644, Some("later"), b""), ("later", T::Regular, 0o644, None, b"x")]),
        ("hardlink_to_symlink", vec![("l", T::Symlink, 0o777, Some("x"), b""), ("h", T::Link, 0o644, Some("l"), b"")]),
        ("type_change", vec![("a", T::Regular, 0o644, None, b"x"), ("a", T::Directory, 0o755, None, b"")]),
        ("control_char", vec![("a\u{7}b", T::Regular, 0o644, None, b"x")]),
        ("outside_top", vec![("other/a", T::Regular, 0o644, None, b"x")]),
    ];
    for (n, e) in &bad {
        assert_eq!(audit(e, Some("vol").filter(|_| *n == "outside_top")), Err(Code::ArchiveInvalid), "{n}");
    }
}

#[test]
fn gzip_must_be_complete_and_nothing_may_follow() {
    let d = tempfile::tempdir().unwrap();
    let good = gz(&raw_tar(&[("a", T::Regular, 0o644, None, b"hi")]));
    let f = d.path().join("g.gz");
    std::fs::write(&f, &good).unwrap();
    assert!(artifact::gzip_complete(&f, 1 << 20).is_ok());
    std::fs::write(&f, &good[..good.len() - 5]).unwrap();
    assert_eq!(artifact::gzip_complete(&f, 1 << 20), Err(Code::ArchiveInvalid), "truncated");
    let mut trailing = good.clone();
    trailing.extend_from_slice(b"junk");
    std::fs::write(&f, &trailing).unwrap();
    assert_eq!(artifact::gzip_complete(&f, 1 << 20), Err(Code::ArchiveInvalid), "trailing data");
    std::fs::write(&f, &good).unwrap();
    assert_eq!(artifact::gzip_complete(&f, 10), Err(Code::ArchiveInvalid), "inflated cap");
}

#[test]
fn pg_dump_check_detects_format_and_rejects_two_files() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("p.tar.gz");
    let lim = Limits::with_inflated(1 << 30);
    std::fs::write(&f, gz(&raw_tar(&[("x.dump", T::Regular, 0o644, None, b"PGDMP\x01\x10")]))).unwrap();
    assert_eq!(artifact::check_pg_dump(&f, Some(manifest::DumpFormat::PgCustom), &lim, d.path()), Ok(artifact::PgDump::Custom));
    assert_eq!(artifact::check_pg_dump(&f, Some(manifest::DumpFormat::PgDirectory), &lim, d.path()), Err(Code::DumpFormatMismatch));
    std::fs::write(&f, gz(&raw_tar(&[("x.sql", T::Regular, 0o644, None, b"-- plain sql")]))).unwrap();
    assert_eq!(artifact::check_pg_dump(&f, None, &lim, d.path()), Err(Code::DumpFormatMismatch));
    std::fs::write(&f, gz(&raw_tar(&[("a", T::Regular, 0o644, None, b"PGDMP"), ("b", T::Regular, 0o644, None, b"PGDMP")]))).unwrap();
    assert_eq!(artifact::check_pg_dump(&f, None, &lim, d.path()), Err(Code::DumpFormatMismatch));
    // -Fd: the single file is a gzip'd tar of the dump directory, audited like any archive
    let inner_ok = gz(&raw_tar(&[("toc.dat", T::Regular, 0o644, None, b"x")]));
    std::fs::write(&f, gz(&raw_tar(&[("d.tar.gz", T::Regular, 0o644, None, &inner_ok)]))).unwrap();
    assert_eq!(artifact::check_pg_dump(&f, Some(manifest::DumpFormat::PgDirectory), &lim, d.path()), Ok(artifact::PgDump::Directory));
    let inner_bad = gz(&raw_tar(&[("../x", T::Regular, 0o644, None, b"x")]));
    std::fs::write(&f, gz(&raw_tar(&[("d.tar.gz", T::Regular, 0o644, None, &inner_bad)]))).unwrap();
    assert_eq!(artifact::check_pg_dump(&f, None, &lim, d.path()), Err(Code::ArchiveInvalid));
}

// ---- sweep ---------------------------------------------------------------------------------------------------------------------------
#[tokio::test]
async fn startup_sweep_removes_secrets_and_tmp_keeps_fresh_stage_expires_old_stage_and_aborts_journals() {
    let r = rig(HostRole::Test, &[]);
    let claim = |rid| workspace::Claim { restore_id: rid, stack_id: "s", rp_id: "r", project: "app", agent_id: &r.v.agent_id };
    let fresh = workspace::Workspace::open_or_create(&r.root.join("a/app"), &claim(RID), NOW - 3600).unwrap();
    let old = workspace::Workspace::open_or_create(&r.root.join("b/app"), &claim(RID2), NOW - 25 * 3600).unwrap();
    for w in [&fresh, &old] {
        std::fs::write(w.secret().join("override.env"), b"SECRET=1").unwrap();
        std::fs::write(w.tmp().join("a0.enc"), b"x").unwrap();
        std::fs::write(w.stage().join("a0.tar.gz"), b"x").unwrap();
    }
    let foreign = r.root.join("c/other");
    std::fs::create_dir_all(foreign.join(".portabase/secret")).unwrap(); // no owner.json: not ours, never touched
    std::fs::write(foreign.join(".portabase/secret/x"), b"keep").unwrap();
    let mut j = journal::Journal::open(&r.env.state_dir, RID).unwrap();
    j.begin("t1", "restore_stage");
    j.step("t1", "restore_stage", "artifact:0", true, Some("abc"));
    let ops = Fake::new();
    let s = sweep::startup_sweep(&r.env, Some(&ops), NOW).await;
    assert_eq!((s.workspaces, s.stage_removed, s.helpers, s.journals_aborted), (2, 1, 3, 1));
    for w in [&fresh, &old] {
        assert!(!w.secret().exists() && !w.tmp().exists());
    }
    assert!(fresh.stage().join("a0.tar.gz").exists(), "fresh stage kept");
    assert!(!old.stage().exists(), "stage idle > 24 h removed");
    assert!(foreign.join(".portabase/secret/x").exists());
    let lines = journal::read_lines(&journal::dir(&r.env.state_dir).join(format!("{RID}.jsonl")));
    assert_eq!(lines.last().unwrap().ev, "abort");
    // idempotent: a second sweep finds nothing left to abort
    assert_eq!(sweep::startup_sweep(&r.env, None, NOW).await.journals_aborted, 0);
}

// ---- through the channel: heartbeats during a long task, deadline, targeting, degrade ---------------------------------------------------
mod channel_level {
    use super::*;
    use crate::fork::capabilities;
    use crate::fork::poll::{Handled, Runtime};
    use crate::fork::state;
    use crate::fork::transport::{Leased, Transport};
    use std::sync::Arc;
    use std::time::Duration;
    use wiremock::matchers::path_regex;

    const CRED: &str = "fork.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn runtime(r: &Rig, server_url: &str, state_path: PathBuf, configured: bool, ops: Option<Arc<dyn DockerOps>>) -> Runtime {
        let v = &r.v;
        let key: [u8; 32] = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &v.task_key_b64).unwrap().try_into().unwrap();
        Runtime {
            agent_id: v.agent_id.clone(),
            enroll_id: v.enroll_id.clone(),
            pins: pins_of(v),
            bundle_pins: pins_of(v),
            bundle_credential: CRED.to_string(),
            task_key: key,
            capabilities: capabilities::reported(configured, false, false, false),
            state: state::load(&state_path, &v.enroll_id).unwrap(),
            state_path,
            transport: Transport::new(server_url, &v.agent_id, CRED, true).unwrap(),
            renv: configured.then(|| r.env.clone()),
            ops,
            qenv: None,
            qops: None,
            restore_ok: configured,
            compose_ok: false,
            test_restore_ok: false,
            runner: None, mirror: None,
        }
    }
    fn leased(c: &EnvCase) -> Leased {
        serde_json::from_value(json!({"task_id": "00000000-0000-4000-8000-000000000999", "envelope": c.envelope, "signature": c.signature, "kid": "x", "payload_enc": c.payload_enc,
            "lease_id": "99999999-9999-4999-8999-999999999999", "lease_until": "2099-01-01T00:00:00Z"})).unwrap()
    }
    async fn mount_ok(server: &MockServer) {
        Mock::given(method("POST")).and(path_regex(r"^/api/fork/agent/[^/]+/tasks/[^/]+/(heartbeat|result)$")).respond_with(ResponseTemplate::new(200).set_body_json(json!({"ok": true}))).mount(server).await;
    }
    async fn bodies(server: &MockServer, suffix: &str) -> Vec<Value> {
        server.received_requests().await.unwrap().iter().filter(|r| r.url.path().ends_with(suffix)).map(|r| serde_json::from_slice(&r.body).unwrap()).collect()
    }

    #[tokio::test]
    async fn a_targeted_restore_probe_runs_through_the_channel_and_reports_roots() {
        let r = rig(HostRole::Test, &[]);
        let server = MockServer::start().await;
        mount_ok(&server).await;
        let st = tempfile::tempdir().unwrap();
        let mut rt = runtime(&r, &server.uri(), st.path().join("state.json"), true, Some(Arc::new(Fake::new())));
        let c = r.v.cases.iter().find(|c| c.name == "restore_probe_targeted_ok").unwrap();
        assert_eq!(rt.process(&leased(c), r.v.now).await, Handled::Executed("succeeded".into()));
        let res = bodies(&server, "/result").await;
        assert_eq!(res[0]["status"], "succeeded");
        assert_eq!(res[0]["result"]["roots"][0]["shared"], true);
        assert_eq!(res[0]["result"]["workspace_state"], Value::Null);
    }

    #[tokio::test]
    async fn untargeted_foreign_target_and_unconfigured_agent_never_execute() {
        let r = rig(HostRole::Test, &[]);
        for (name, expect, configured) in [("restore_probe_without_target", "target_mismatch", true), ("restore_stage_targeted_at_another_agent", "target_mismatch", true), ("restore_probe_targeted_ok", "capability_missing", false)] {
            let server = MockServer::start().await;
            mount_ok(&server).await;
            let st = tempfile::tempdir().unwrap();
            let mut rt = runtime(&r, &server.uri(), st.path().join("state.json"), configured, None);
            let c = r.v.cases.iter().find(|c| c.name == name).unwrap();
            assert_eq!(rt.process(&leased(c), r.v.now).await, Handled::Rejected(Box::leak(expect.to_string().into_boxed_str())), "{name}");
            assert!(bodies(&server, "/heartbeat").await.is_empty(), "{name}: nothing may start");
            assert_eq!(bodies(&server, "/result").await[0]["status"], "rejected", "{name}");
        }
        // an agent that is not configured for restores does not report the capability at all
        assert!(!capabilities::reported(false, false, false, false).iter().any(|c| c == "restore.target.v1") && capabilities::reported(true, false, false, false).iter().any(|c| c == "restore.target.v1"));
        // W17-ii: compose.render.v1 only on top of a working restore target and only when compose is ok
        assert!(!capabilities::reported(true, false, false, false).iter().any(|c| c == "compose.render.v1"));
        assert!(capabilities::reported(true, true, false, false).iter().any(|c| c == "compose.render.v1"));
        assert!(!capabilities::reported(false, true, false, false).iter().any(|c| c == "compose.render.v1"));
    }

    /// #164: `test-restore.volume-scan.v1` is reported exactly when `test-restore.v1` is, right after it, and is never part of a task's `requires`.
    #[test]
    fn volume_scan_capability_is_reported_exactly_with_test_restore() {
        assert_eq!(capabilities::TEST_RESTORE_VOLUME_SCAN, "test-restore.volume-scan.v1");
        for bits in 0..16u8 {
            let (restore, compose, quiesce, test) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            let caps = capabilities::reported(restore, compose, quiesce, test);
            let tr = caps.iter().position(|c| c == "test-restore.v1");
            let vs = caps.iter().position(|c| c == "test-restore.volume-scan.v1");
            assert_eq!(tr.is_some(), restore && test, "{bits}: test-restore.v1 only with restore + checkers");
            assert_eq!(vs.is_some(), tr.is_some(), "{bits}: volume-scan iff test-restore");
            if let (Some(t), Some(v)) = (tr, vs) {
                assert_eq!(v, t + 1, "{bits}: volume-scan directly after test-restore");
            }
        }
        assert!(!capabilities::reported(false, false, false, true).iter().any(|c| c == "test-restore.volume-scan.v1"), "no restore => no volume-scan");
        assert_eq!(capabilities::task_requires("restore_verify"), Some(&[capabilities::RESTORE_TARGET, capabilities::TEST_RESTORE][..]));
        for t in ["noop", "pin_add", "pin_revoke", "rotate_credential", "restore_probe", "restore_stage", "restore_apply", "restore_cleanup", "compose_render", "restore_db", "compose_up", "restore_verify", "quiesce", "quiesce_start", "runner_probe", "mirror_probe", "mirror_stage", "mirror_apply", "mirror_render", "mirror_finalize", "mirror_db", "mirror_up", "mirror_check", "mirror_wipe", "mirror_stop", "mirror_route"] {
            assert!(!capabilities::task_requires(t).unwrap().contains(&capabilities::TEST_RESTORE_VOLUME_SCAN), "{t}");
        }
    }

    #[tokio::test]
    async fn long_tasks_heartbeat_and_the_deadline_cuts_them_off() {
        use crate::fork::exec::{Ended, run_with_heartbeat_every};
        let server = MockServer::start().await;
        mount_ok(&server).await;
        let t = Transport::new(&server.uri(), "11111111-1111-4111-8111-111111111111", CRED, true).unwrap();
        // finishes after ~320 ms with a 50 ms period ⇒ several heartbeats, then the value
        let out = run_with_heartbeat_every(&t, "tid", "lid", Duration::from_secs(5), Duration::from_millis(50), async {
            tokio::time::sleep(Duration::from_millis(320)).await;
            42
        })
        .await;
        assert!(matches!(out, Ended::Done(42)));
        assert!(bodies(&server, "/heartbeat").await.len() >= 3);
        // a task that never ends is dropped at the deadline
        let out: Ended<()> = run_with_heartbeat_every(&t, "tid", "lid", Duration::from_millis(150), Duration::from_millis(50), std::future::pending()).await;
        assert!(matches!(out, Ended::Deadline));
    }
}

// ---- SEC-14 argv audit harness (W17-i part) ---------------------------------------------------------------------------------------------
/// The restore engine starts NO external process: Docker is driven through the API (bollard), data moves through files and streams. So no secret, URL,
/// path from a payload or override value can reach an argv / process list from this module, by construction. This guard fails the day someone adds one;
/// W17-ii (compose CLI) extends it with the fake-binary argv/env capture test.
#[test]
fn the_restore_engine_never_spawns_a_process() {
    // W17-ii: process spawning is confined to ONE file (`compose/run.rs`); the shell literals are the fixed scripts (wipe + the PostgreSQL ones in compose/db.rs)
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fork");
    let mut scanned = 0;
    for sub in ["restore", "compose", "policy"] {
        for e in std::fs::read_dir(base.join(sub)).unwrap().flatten() {
            let p = e.path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.extension().and_then(|x| x.to_str()) != Some("rs") || name == "tests.rs" {
                continue;
            }
            scanned += 1;
            let src = std::fs::read_to_string(&p).unwrap();
            let code: String = src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
            // the allowed `sh -c` literals: the fixed volume wipe script inside the hardened helper (docker_ops.rs) and the const scripts of db.rs
            let code = code.replace("rm -rf /vol/* /vol/.[!.]* /vol/..?*; true", "");
            let is_run = sub == "compose" && name == "run.rs";
            for banned in ["Command::new", "std::process", "tokio::process", "libc::system", "libc::exec"] {
                assert!(!code.contains(banned) || is_run, "{} contains `{banned}`", p.display());
            }
            if name != "docker_ops.rs" && name != "db.rs" {
                assert!(!code.contains("sh -c"), "{} contains a shell literal", p.display());
            }
            if name == "db.rs" {
                // the only `"sh", "-c"` argument pair of db.rs carries one of the three fixed consts, never a formatted string
                for l in code.lines().filter(|l| l.contains("\"sh\", \"-c\"")) {
                    assert!(l.contains("PG_ISREADY") || l.contains("PG_RESTORE_FD"), "db.rs shell argument is not a fixed const: {l}");
                }
                assert!(!code.contains("format!(\"u=") && !code.contains("PG_RESTORE_FC.replace"));
            }
        }
    }
    assert!(scanned >= 20, "scanned {scanned} files");
}

/// Secrets never show up in Debug output of the environment or failures (Redacted master key, no URLs in Failure).
#[test]
fn debug_output_hides_the_master_key_and_failures_carry_no_urls() {
    let r = rig(HostRole::Test, &[]);
    assert!(!format!("{:?}", r.env).contains(&fixtures_key()));
    let f = Failure::with(Code::ArtifactUnavailable, "https://h/x?X-Amz-Signature=abc");
    assert!(!f.detail.unwrap().contains('/') && !Failure::with(Code::RestoreFailed, "A B").detail.unwrap().contains(' '));
}

// ---- W-TR: restore_verify (engine integrity check of a data-only test restore, ADR-007 A16) -------------------------------------------------
mod verify_tests {
    use super::*;
    use super::super::integrity;

    const PG_BIN: &str = "/usr/lib/postgresql/17/bin/pg_restore";

    fn test_header(r: &Rig, rid: &str) -> Value {
        let mut h = header(r, rid);
        h["purpose"] = json!("test_restore");
        h["mode"] = json!("new_stack");
        h
    }
    /// Stage the lab world as a TEST restore (everything under scratch/), return the stage world indexes.
    async fn staged(r: &Rig, ops: &Fake) -> (MockServer, usize, usize) {
        let w = &r.v.stage_world;
        let srv = MockServer::start().await;
        serve(&srv, "/vol", VOL_ENC.to_vec(), 1).await;
        serve(&srv, "/db", PG_ENC.to_vec(), 1).await;
        let p = merge(test_header(r, RID), json!({
            "manifest": {"json_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, w.json.as_bytes()), "sig_b64": w.sig_b64, "sha256": w.sha256},
            "artifacts": [{"index": w.volume_index, "source": "archive", "url": format!("{}/vol", srv.uri())}, {"index": w.db_index, "source": "archive", "url": format!("{}/db", srv.uri())}],
            "paths": [{"index": w.volume_index, "dest": format!("{}/restore/app/scratch/volumes/vol", r.root.display())}],
        }));
        execute(&r.env, ops, &r.pins, &task("restore_stage"), &p).await.unwrap();
        (srv, w.volume_index, w.db_index)
    }
    fn verify_payload(r: &Rig, h: Value, checks: Value) -> Vec<u8> {
        merge(h, json!({"manifest_sha256": r.v.stage_world.sha256, "checks": checks}))
    }
    async fn run_verify(r: &Rig, ops: &Fake, payload: &[u8]) -> R<Value> {
        integrity::run_with(&r.env, ops, &r.pins, &task("restore_verify"), payload, Some(PG_BIN.to_string())).await
    }
    fn out(code: i64, stdout: &str) -> Result<super::super::docker_ops::CheckOut, Code> {
        Ok(super::super::docker_ops::CheckOut { code, stdout: stdout.as_bytes().to_vec() })
    }

    #[tokio::test]
    async fn pg_dump_ok_runs_one_hardened_helper_and_leaves_no_private_copy() {
        let r = rig(HostRole::Test, &["127.0.0.1"]);
        let ops = Fake::new();
        let (_srv, _v, db) = staged(&r, &ops).await;
        let p = verify_payload(&r, test_header(&r, RID), json!([{"index": db, "engine": "postgresql"}]));
        let res = run_verify(&r, &ops, &p).await.unwrap();
        assert_eq!(res["checks"][0]["status"], "ok");
        assert_eq!(res["checks"][0]["engine"], "postgresql");
        let s = ops.0.lock().unwrap();
        assert_eq!(s.checks.len(), 1);
        let (dir, argv, seen) = &s.checks[0];
        assert!(dir.starts_with(r.root.join("restore/app/.portabase/verify")), "the private copy lives inside the workspace metadata");
        assert_eq!(&argv[..3], &[PG_BIN.to_string(), "-f".to_string(), "/dev/null".to_string()]);
        assert!(argv[3].starts_with("/v/"), "the bound directory is the only path the engine sees");
        assert!(argv.iter().all(|a| !a.contains("network") && !a.starts_with("--")), "argv never carries a network flag");
        assert_eq!(seen.len(), 1, "the dump was extracted into the private directory");
        assert!(!r.root.join("restore/app/.portabase/verify").exists(), "private copy removed after the check");
    }

    #[tokio::test]
    async fn engine_failure_and_missing_engine_map_to_closed_codes_and_still_clean_up() {
        let r = rig(HostRole::Test, &["127.0.0.1"]);
        let ops = Fake::new();
        let (_srv, _v, db) = staged(&r, &ops).await;
        let p = verify_payload(&r, test_header(&r, RID), json!([{"index": db, "engine": "postgresql"}]));
        ops.0.lock().unwrap().check_out.push_back(out(1, "pg_restore: error: could not read from input file: end of file\n"));
        let e = run_verify(&r, &ops, &p).await.unwrap_err();
        assert_eq!((e.code, e.detail.as_deref(), e.artifact), (Code::IntegrityFailed, Some("postgresql"), Some(db)));
        assert!(e.result().unwrap().to_string().find("pg_restore").is_none(), "engine output never reaches the result");
        assert!(!r.root.join("restore/app/.portabase/verify").exists(), "cleaned up on failure too");
        ops.0.lock().unwrap().check_out.push_back(out(127, ""));
        assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, Code::EngineUnavailable);
        ops.0.lock().unwrap().check_out.push_back(out(126, ""));
        assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, Code::EngineUnavailable);
        ops.0.lock().unwrap().check_out.push_back(Err(Code::DeadlineExceeded));
        assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, Code::DeadlineExceeded);
        // no engine binary on this host's image at all
        let res = integrity::run_with(&r.env, &ops, &r.pins, &task("restore_verify"), &p, None).await;
        assert_eq!(res.unwrap_err().code, Code::EngineUnavailable);
    }

    #[tokio::test]
    async fn role_mismatch_staged_hash_mismatch_and_unstaged_artifact_are_refused() {
        let r = rig(HostRole::Test, &["127.0.0.1"]);
        let ops = Fake::new();
        let (_srv, vol, db) = staged(&r, &ops).await;
        // the volume artifact is not a sqlite file
        let p = verify_payload(&r, test_header(&r, RID), json!([{"index": vol, "engine": "sqlite"}]));
        let e = run_verify(&r, &ops, &p).await.unwrap_err();
        assert_eq!((e.code, e.artifact), (Code::ManifestMismatch, Some(vol)));
        // an index the manifest does not have
        let p = verify_payload(&r, test_header(&r, RID), json!([{"index": 9, "engine": "postgresql"}]));
        assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, Code::ManifestMismatch);
        // the staged archive was altered after stage: its plaintext hash no longer equals the signed one
        let staged_file = r.root.join(format!("restore/app/.portabase/stage/a{db}.tar.gz"));
        let mut bytes = std::fs::read(&staged_file).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&staged_file, &bytes).unwrap();
        let p = verify_payload(&r, test_header(&r, RID), json!([{"index": db, "engine": "postgresql"}]));
        let e = run_verify(&r, &ops, &p).await.unwrap_err();
        assert_eq!((e.code, e.artifact), (Code::ChecksumMismatch, Some(db)));
        std::fs::remove_file(&staged_file).unwrap();
        assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, Code::RestoreFailed);
        assert!(ops.0.lock().unwrap().checks.is_empty(), "no helper was started for a refused check");
    }

    #[tokio::test]
    async fn purpose_restore_host_role_bounds_unknown_keys_and_foreign_workspace_are_refused() {
        let r = rig(HostRole::Test, &["127.0.0.1"]);
        let ops = Fake::new();
        let (_srv, _v, db) = staged(&r, &ops).await;
        let ok_checks = json!([{"index": db, "engine": "postgresql"}]);
        // purpose restore: only a test restore is engine-checked
        let e = run_verify(&r, &ops, &verify_payload(&r, header(&r, RID), ok_checks.clone())).await.unwrap_err();
        assert_eq!(e.code, Code::ModeUnsupported);
        // host role mismatch (DD17)
        let mut h = test_header(&r, RID);
        h["host_role"] = json!("production");
        h["approvals"] = json!(["production_target"]);
        assert_eq!(run_verify(&r, &ops, &verify_payload(&r, h, ok_checks.clone())).await.unwrap_err().code, Code::HostRoleMismatch);
        // bounds: empty, duplicate index, > 100, bad hash
        for checks in [json!([]), json!([{"index": db, "engine": "postgresql"}, {"index": db, "engine": "postgresql"}]), json!((0..101).map(|i| json!({"index": i, "engine": "sqlite"})).collect::<Vec<_>>())] {
            assert_eq!(run_verify(&r, &ops, &verify_payload(&r, test_header(&r, RID), checks)).await.unwrap_err().code, Code::PayloadInvalid);
        }
        let bad_hash = merge(test_header(&r, RID), json!({"manifest_sha256": "xyz", "checks": ok_checks.clone()}));
        assert_eq!(run_verify(&r, &ops, &bad_hash).await.unwrap_err().code, Code::PayloadInvalid);
        // unknown keys (body and check)
        let extra = merge(test_header(&r, RID), json!({"manifest_sha256": r.v.stage_world.sha256, "checks": ok_checks, "extra": 1}));
        assert_eq!(run_verify(&r, &ops, &extra).await.unwrap_err().code, Code::PayloadInvalid);
        let extra2 = verify_payload(&r, test_header(&r, RID), json!([{"index": db, "engine": "postgresql", "path": "/etc"}]));
        assert_eq!(run_verify(&r, &ops, &extra2).await.unwrap_err().code, Code::PayloadInvalid);
        // another run's workspace
        let p = verify_payload(&r, test_header(&r, RID2), json!([{"index": db, "engine": "postgresql"}]));
        assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, Code::WorkspaceNotOwned);
        assert!(ops.0.lock().unwrap().checks.is_empty());
    }

    fn sqlite_file(dir: &std::path::Path, name: &str) {
        let mut b = b"SQLite format 3\0".to_vec();
        b.extend_from_slice(&[0u8; 100]);
        std::fs::write(dir.join(name), b).unwrap();
    }

    #[tokio::test]
    async fn sqlite_every_database_file_is_checked_and_stdout_must_be_exactly_ok() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("sub")).unwrap();
        sqlite_file(d.path(), "a.db");
        sqlite_file(&d.path().join("sub"), "b.sqlite");
        std::fs::write(d.path().join("notes.txt"), b"not a database").unwrap();
        let ops = Fake::new();
        assert_eq!(integrity::check_sqlite(&ops, d.path()).await.unwrap(), 2);
        {
            let s = ops.0.lock().unwrap();
            assert_eq!(s.checks.len(), 2);
            assert_eq!(s.checks[0].1[0], "/usr/bin/sqlite3");
            assert_eq!(s.checks[0].1[1], "/v/a.db");
            assert_eq!(s.checks[1].1[1], "/v/sub/b.sqlite");
            assert!(s.checks[0].1[2].contains("PRAGMA integrity_check"));
        }
        // anything but exactly `ok` (a corruption report) fails, even with exit 0
        ops.0.lock().unwrap().check_out.push_back(out(0, "*** in database main ***\nPage 2: btree page corrupt\n"));
        let e = integrity::check_sqlite(&ops, d.path()).await.unwrap_err();
        assert_eq!((e.code, e.detail.as_deref()), (Code::IntegrityFailed, Some("sqlite")));
        ops.0.lock().unwrap().check_out.push_back(out(1, ""));
        assert_eq!(integrity::check_sqlite(&ops, d.path()).await.unwrap_err().code, Code::IntegrityFailed);
        ops.0.lock().unwrap().check_out.push_back(out(127, ""));
        assert_eq!(integrity::check_sqlite(&ops, d.path()).await.unwrap_err().code, Code::EngineUnavailable);
        // no database inside the archive at all
        let empty = tempfile::tempdir().unwrap();
        std::fs::write(empty.path().join("x.txt"), b"hi").unwrap();
        let e = integrity::check_sqlite(&ops, empty.path()).await.unwrap_err();
        assert_eq!((e.code, e.detail.as_deref()), (Code::IntegrityFailed, Some("no_sqlite_file")));
    }

    #[test]
    fn pg_target_custom_directory_and_unknown_layouts() {
        // custom: one PGDMP file
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("db.dump"), b"PGDMP\x01\x0e rest").unwrap();
        let (fmt, target) = integrity::pg_target(d.path()).unwrap();
        assert!(fmt.is_empty());
        assert_eq!(target, std::path::PathBuf::from("db.dump"));
        // directory format: one gzip'd tar holding <dir>/toc.dat
        let inner = gz(&raw_tar(&[("dump/toc.dat", tar::EntryType::Regular, 0o600, None, b"toc"), ("dump/1.dat.gz", tar::EntryType::Regular, 0o600, None, b"data")]));
        let d2 = tempfile::tempdir().unwrap();
        std::fs::write(d2.path().join("dump.tar.gz"), inner).unwrap();
        let (fmt, target) = integrity::pg_target(d2.path()).unwrap();
        assert_eq!(fmt, vec!["-Fd".to_string()]);
        assert_eq!(target, std::path::PathBuf::from("inner-dir/dump"));
        assert!(d2.path().join("inner-dir/dump/toc.dat").is_file());
        // two files / garbage / no toc.dat
        let d3 = tempfile::tempdir().unwrap();
        std::fs::write(d3.path().join("a"), b"PGDMP1").unwrap();
        std::fs::write(d3.path().join("b"), b"PGDMP1").unwrap();
        assert_eq!(integrity::pg_target(d3.path()).unwrap_err().code, Code::IntegrityFailed);
        let d4 = tempfile::tempdir().unwrap();
        std::fs::write(d4.path().join("a"), b"hello world").unwrap();
        assert_eq!(integrity::pg_target(d4.path()).unwrap_err().code, Code::IntegrityFailed);
        let d5 = tempfile::tempdir().unwrap();
        std::fs::write(d5.path().join("x.tar.gz"), gz(&raw_tar(&[("dump/other.dat", tar::EntryType::Regular, 0o600, None, b"x")]))).unwrap();
        assert_eq!(integrity::pg_target(d5.path()).unwrap_err().code, Code::IntegrityFailed);
    }

    #[test]
    fn pg_restore_binary_is_the_highest_bundled_major() {
        let d = tempfile::tempdir().unwrap();
        for v in ["9.6", "14", "9", "17", "junk"] {
            std::fs::create_dir_all(d.path().join(v).join("bin")).unwrap();
            std::fs::write(d.path().join(v).join("bin/pg_restore"), b"#!/bin/sh").unwrap();
        }
        std::fs::create_dir_all(d.path().join("18/bin")).unwrap(); // a major without the binary is ignored
        assert_eq!(integrity::pg_restore_bin_in(d.path()), Some(format!("{}/17/bin/pg_restore", d.path().display())));
        assert_eq!(integrity::pg_restore_bin_in(&d.path().join("missing")), None);
    }

    #[tokio::test]
    async fn startup_sweep_removes_verify_directories_of_owned_workspaces() {
        let r = rig(HostRole::Test, &[]);
        let claim = workspace::Claim { restore_id: RID, stack_id: "s", rp_id: "r", project: "app", agent_id: &r.v.agent_id };
        let ws = workspace::Workspace::open_or_create(&r.root.join("a/app"), &claim, NOW - 60).unwrap();
        std::fs::create_dir_all(ws.meta().join("verify/a1")).unwrap();
        std::fs::write(ws.meta().join("verify/a1/db.dump"), b"PGDMP").unwrap();
        sweep::startup_sweep(&r.env, None, NOW).await;
        assert!(!ws.meta().join("verify").exists());
    }

    #[test]
    fn the_helper_container_is_hardened_in_source() {
        // mutation guard: removing any of these from `make_helper_as` / `helper_check` must turn this red
        let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fork/restore/docker_ops.rs")).unwrap();
        let helper = &src[src.find("async fn make_helper_as").unwrap()..src.find("async fn drop_helper").unwrap()];
        for needle in ["network_disabled: Some(true)", "network_mode: Some(\"none\".into())", "cap_drop: Some(vec![\"ALL\".into()])", "no-new-privileges", "LABEL_HELPER"] {
            assert!(helper.contains(needle), "make_helper_as lost `{needle}`");
        }
        let check = &src[src.find("async fn helper_check(&self, dir: &Path, argv: Vec<String>, timeout: std::time::Duration) -> Result<CheckOut, Code> {").unwrap()..src.find("async fn containers(&self) -> Result<Vec<ContainerFacts>, Code> {\n            let list").unwrap()];
        assert!(check.contains("&[], true, Some(argv), true)"), "no capabilities, read-only rootfs");
        assert!(check.contains(":/v:rw"), "exactly one bind");
        assert!(!check.contains("network_mode"), "the check never overrides the network settings");
    }

    // ---- #164: SQLite files inside volume archives ----------------------------------------------------------------------------------------
    use tar::EntryType as T;
    const PRAGMA: &str = "PRAGMA temp_store=MEMORY; PRAGMA integrity_check;";

    fn sqlite_bytes() -> Vec<u8> {
        let mut b = b"SQLite format 3\0".to_vec();
        b.extend_from_slice(&[0u8; 100]);
        b
    }
    /// tar.gz of the given regular members (names relative to `vol/`).
    fn vol_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let names: Vec<String> = files.iter().map(|(n, _)| format!("vol/{n}")).collect();
        let entries: Vec<_> = names.iter().zip(files).map(|(n, (_, d))| (n.as_str(), T::Regular, 0o644u32, None, *d)).collect();
        gz(&raw_tar(&entries))
    }
    /// Run `verify_volume` on `archive` with the given bounds; returns the result and the (removed) work dir.
    async fn scan(ops: &Fake, archive: &[u8], bounds: &integrity::ScanBounds) -> (R<Value>, std::path::PathBuf, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a0.tar.gz");
        std::fs::write(&f, archive).unwrap();
        let work = d.path().join("v0");
        let r = integrity::verify_volume(ops, &f, &work, &Limits::with_inflated(1 << 30), bounds).await;
        (r, work, d)
    }
    const DEFAULT: integrity::ScanBounds = integrity::ScanBounds::DEFAULT;

    #[tokio::test]
    async fn volume_sqlite_good_file_passes_with_the_exact_helper_argv_on_a_private_copy() {
        let ops = Fake::new();
        let a = vol_archive(&[("data/kuma.db", &sqlite_bytes()), ("readme.txt", b"hello")]);
        let (r, work, _d) = scan(&ops, &a, &DEFAULT).await;
        let r = r.unwrap();
        assert_eq!((r["status"].as_str(), r["sqlite_files"].as_u64(), r["checked"].as_u64(), r["skipped_count"].as_u64(), r["symlinks_ignored"].as_u64()), (Some("ok"), Some(1), Some(1), Some(0), Some(0)));
        assert!(r.get("note").is_none());
        let s = ops.0.lock().unwrap();
        assert_eq!(s.checks.len(), 1);
        assert_eq!(s.checks[0].1, vec!["/usr/bin/sqlite3".to_string(), "/v/f0/db".to_string(), PRAGMA.to_string()], "argv pinned exactly");
        assert_eq!(s.checks[0].2, vec!["f0/db".to_string()], "the helper sees only the fixed-name copy, never the archive's names or the other members");
        assert!(!work.exists(), "work dir removed after a pass");
    }

    #[tokio::test]
    async fn volume_sqlite_wal_and_journal_siblings_are_copied_beside_the_copy() {
        let ops = Fake::new();
        let a = vol_archive(&[("a.db", &sqlite_bytes()), ("a.db-wal", b"wal bytes"), ("a.db-journal", b"j"), ("b.txt-wal", b"unrelated")]);
        let (r, _, _d) = scan(&ops, &a, &DEFAULT).await;
        assert_eq!(r.unwrap()["checked"], 1);
        assert_eq!(ops.0.lock().unwrap().checks[0].2, vec!["f0/db".to_string(), "f0/db-journal".to_string(), "f0/db-wal".to_string()]);
    }

    #[tokio::test]
    async fn volume_sqlite_corruption_report_fails_with_the_member_path_and_no_engine_output_and_removes_the_work_dir() {
        let ops = Fake::new();
        let a = vol_archive(&[("data/kuma.db", &sqlite_bytes())]);
        ops.0.lock().unwrap().check_out.push_back(out(0, "*** in database main ***\nPage 2: btree page corrupt\n"));
        let (r, work, _d) = scan(&ops, &a, &DEFAULT).await;
        let e = r.unwrap_err();
        assert_eq!((e.code, e.detail.as_deref()), (Code::IntegrityFailed, Some("sqlite_volume")));
        let res = e.result().unwrap();
        assert_eq!((res["path"].as_str(), res["reason"].as_str()), (Some("data/kuma.db"), Some("integrity_check_failed")));
        let text = res.to_string();
        assert!(!text.contains("btree") && !text.contains("***"), "engine output never reaches the result");
        assert!(!work.exists(), "work dir removed on failure too");
    }

    #[tokio::test]
    async fn volume_sqlite_only_exit_zero_with_exactly_ok_passes_other_outcomes_have_closed_reasons() {
        let a = vol_archive(&[("x.db", &sqlite_bytes())]);
        for (o, reason) in [(out(0, ""), "integrity_check_failed"), (out(0, "ok\nextra\n"), "integrity_check_failed"), (out(0, "okay"), "integrity_check_failed"), (out(1, "ok\n"), "open_failed"), (out(2, ""), "open_failed")] {
            let ops = Fake::new();
            ops.0.lock().unwrap().check_out.push_back(o);
            let e = scan(&ops, &a, &DEFAULT).await.0.unwrap_err();
            assert_eq!((e.code, e.result().unwrap()["reason"].as_str().map(String::from)), (Code::IntegrityFailed, Some(reason.to_string())));
        }
        let ops = Fake::new();
        ops.0.lock().unwrap().check_out.push_back(out(0, " ok \n"));
        assert_eq!(scan(&ops, &a, &DEFAULT).await.0.unwrap()["status"], "ok");
        for (o, code) in [(out(127, ""), Code::EngineUnavailable), (out(126, ""), Code::EngineUnavailable), (Err(Code::DeadlineExceeded), Code::DeadlineExceeded)] {
            let ops = Fake::new();
            ops.0.lock().unwrap().check_out.push_back(o);
            assert_eq!(scan(&ops, &a, &DEFAULT).await.0.unwrap_err().code, code);
        }
    }

    #[tokio::test]
    async fn volume_without_sqlite_magic_reports_no_sqlite_found_and_starts_no_helper() {
        let ops = Fake::new();
        // a `.db` name is not enough; a 10-byte prefix of the magic is not enough
        let a = vol_archive(&[("fake.db", b"this is not a database at all"), ("short.sqlite", b"SQLite for"), ("empty.db", b"")]);
        let (r, work, _d) = scan(&ops, &a, &DEFAULT).await;
        let r = r.unwrap();
        assert_eq!((r["status"].as_str(), r["sqlite_files"].as_u64(), r["note"].as_str()), (Some("no_sqlite"), Some(0), Some("no_sqlite_found")));
        assert!(ops.0.lock().unwrap().checks.is_empty());
        assert!(!work.exists());
    }

    #[tokio::test]
    async fn volume_sqlite_header_only_file_is_still_checked_and_the_engine_verdict_fails_it() {
        let ops = Fake::new();
        let a = vol_archive(&[("t.db", b"SQLite format 3\0")]); // exactly the 16 header bytes, nothing else
        ops.0.lock().unwrap().check_out.push_back(out(1, "")); // `sqlite3`: file is not a database / disk image is malformed
        let e = scan(&ops, &a, &DEFAULT).await.0.unwrap_err();
        assert_eq!((e.code, e.result().unwrap()["path"].as_str().map(String::from)), (Code::IntegrityFailed, Some("t.db".to_string())));
        assert_eq!(ops.0.lock().unwrap().checks.len(), 1);
    }

    #[tokio::test]
    async fn volume_archive_with_traversal_absolute_or_outside_members_is_refused_before_any_copy() {
        for name in ["vol/../escape.db", "/etc/escape.db", "other/x.db", "vol/a/../../escape.db"] {
            let ops = Fake::new();
            let a = gz(&raw_tar(&[(name, T::Regular, 0o644, None, &sqlite_bytes())]));
            let (r, work, d) = scan(&ops, &a, &DEFAULT).await;
            assert_eq!(r.unwrap_err().code, Code::ArchiveInvalid, "{name}");
            assert!(ops.0.lock().unwrap().checks.is_empty() && !work.exists(), "{name}");
            assert!(!d.path().join("escape.db").exists() && !d.path().parent().unwrap().join("escape.db").exists());
        }
    }

    #[tokio::test]
    async fn volume_symlink_members_are_never_followed_or_copied_and_nothing_is_written_through_one() {
        let ops = Fake::new();
        let a = gz(&raw_tar(&[("vol/link.db", T::Symlink, 0o777, Some("/etc/passwd"), b""), ("vol/real.db", T::Regular, 0o644, None, &sqlite_bytes())]));
        let (r, _, _d) = scan(&ops, &a, &DEFAULT).await;
        let r = r.unwrap();
        assert_eq!((r["checked"].as_u64(), r["symlinks_ignored"].as_u64()), (Some(1), Some(1)));
        assert_eq!(ops.0.lock().unwrap().checks[0].2, vec!["f0/db".to_string()], "no link reached the helper's directory");
        // a member below a symlinked directory is an escape attempt
        let ops = Fake::new();
        let a = gz(&raw_tar(&[("vol/d", T::Symlink, 0o777, Some("/tmp"), b""), ("vol/d/evil.db", T::Regular, 0o644, None, &sqlite_bytes())]));
        assert_eq!(scan(&ops, &a, &DEFAULT).await.0.unwrap_err().code, Code::ArchiveInvalid);
        assert!(ops.0.lock().unwrap().checks.is_empty());
    }

    #[tokio::test]
    async fn volume_sqlite_count_and_byte_bounds_skip_with_a_reason_and_never_fail() {
        // default count bound: 33 databases -> 32 checked, 1 skipped
        let ops = Fake::new();
        let names: Vec<String> = (0..=MAX_FILES).map(|i| format!("d/{i:03}.db")).collect();
        const MAX_FILES: usize = integrity::MAX_VOLUME_SQLITE_FILES;
        let sq = sqlite_bytes();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), sq.as_slice())).collect();
        let (r, _, _d) = scan(&ops, &vol_archive(&files), &DEFAULT).await;
        let r = r.unwrap();
        assert_eq!((r["sqlite_files"].as_u64(), r["checked"].as_u64(), r["skipped_count"].as_u64()), (Some(33), Some(32), Some(1)));
        assert_eq!(r["skipped"][0], json!({"path": "d/032.db", "reason": "too_many_files"}));
        assert_eq!(ops.0.lock().unwrap().checks.len(), 32);
        // per-file bound (db + wal): the pair is over 120 bytes
        let ops = Fake::new();
        let small = integrity::ScanBounds { max_files: 8, max_file_bytes: 120, max_archive_bytes: 1000 };
        let a = vol_archive(&[("big.db", &sq), ("big.db-wal", &[1u8; 50]), ("ok.db", &sq)]);
        let (r, _, _d) = scan(&ops, &a, &small).await;
        let r = r.unwrap();
        assert_eq!((r["checked"].as_u64(), r["skipped"][0].clone()), (Some(1), json!({"path": "big.db", "reason": "file_too_large"})));
        // per-archive budget: two 116-byte databases, budget 200
        let ops = Fake::new();
        let tight = integrity::ScanBounds { max_files: 8, max_file_bytes: 1000, max_archive_bytes: 200 };
        let a = vol_archive(&[("a.db", &sq), ("b.db", &sq)]);
        let (r, _, _d) = scan(&ops, &a, &tight).await;
        let r = r.unwrap();
        assert_eq!((r["checked"].as_u64(), r["skipped"][0].clone()), (Some(1), json!({"path": "b.db", "reason": "archive_budget"})));
        // everything skipped: status says so (not `ok`), still not a failure
        let ops = Fake::new();
        let none = integrity::ScanBounds { max_files: 0, max_file_bytes: 1000, max_archive_bytes: 1000 };
        let (r, _, _d) = scan(&ops, &a, &none).await;
        assert_eq!(r.unwrap()["status"], "skipped");
        assert!(ops.0.lock().unwrap().checks.is_empty());
    }

    #[tokio::test]
    async fn volume_sqlite_bounds_are_inclusive_exactly_at_the_limit() {
        let sq = sqlite_bytes(); // 116 bytes
        // per file: db + wal == max_file_bytes is accepted, one byte more is skipped
        let a = vol_archive(&[("a.db", &sq), ("a.db-wal", &[1u8; 50])]);
        for (max, checked, skipped) in [(166u64, 1u64, 0u64), (165, 0, 1)] {
            let ops = Fake::new();
            let (r, _, _d) = scan(&ops, &a, &integrity::ScanBounds { max_files: 8, max_file_bytes: max, max_archive_bytes: 10_000 }).await;
            let r = r.unwrap();
            assert_eq!((r["checked"].as_u64(), r["skipped_count"].as_u64()), (Some(checked), Some(skipped)), "max_file_bytes {max}");
            if skipped == 1 {
                assert_eq!(r["skipped"][0]["reason"], "file_too_large");
            }
        }
        // per archive: two files filling the budget exactly are both checked, one byte less skips the second
        let a = vol_archive(&[("a.db", &sq), ("b.db", &sq)]);
        for (budget, checked) in [(232u64, 2u64), (231, 1)] {
            let ops = Fake::new();
            let (r, _, _d) = scan(&ops, &a, &integrity::ScanBounds { max_files: 8, max_file_bytes: 10_000, max_archive_bytes: budget }).await;
            let r = r.unwrap();
            assert_eq!(r["checked"].as_u64(), Some(checked), "max_archive_bytes {budget}");
            if checked == 1 {
                assert_eq!(r["skipped"][0], json!({"path": "b.db", "reason": "archive_budget"}));
            }
        }
    }

    #[tokio::test]
    async fn volume_reported_paths_are_cut_to_the_listed_maximum() {
        // a 306-character member path (3 components of 100) built with a GNU long-name header
        let path = format!("{}/{}/{}/x.db", "a".repeat(100), "b".repeat(100), "c".repeat(100));
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(sqlite_bytes().len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(T::Regular);
        b.append_data(&mut h, format!("vol/{path}"), sqlite_bytes().as_slice()).unwrap();
        let a = gz(&b.into_inner().unwrap());
        assert!(path.chars().count() > 256);
        let expect: String = path.chars().take(256).collect();
        // failure extra
        let ops = Fake::new();
        ops.0.lock().unwrap().check_out.push_back(out(1, ""));
        let e = scan(&ops, &a, &DEFAULT).await.0.unwrap_err();
        assert_eq!(e.result().unwrap()["path"].as_str(), Some(expect.as_str()));
        // skipped entry
        let ops = Fake::new();
        let (r, _, _d) = scan(&ops, &a, &integrity::ScanBounds { max_files: 0, max_file_bytes: 1000, max_archive_bytes: 1000 }).await;
        let r = r.unwrap();
        assert_eq!(r["skipped"][0]["path"].as_str(), Some(expect.as_str()));
        assert_eq!(r["skipped"][0]["path"].as_str().unwrap().chars().count(), 256);
    }

    #[tokio::test]
    async fn restore_verify_volumes_is_opt_in_validated_and_cleans_up() {
        let r = rig(HostRole::Test, &["127.0.0.1"]);
        let ops = Fake::new();
        let (_srv, vol, db) = staged(&r, &ops).await;
        // opt-in: volumes without checks is accepted; the result carries volume_scan
        let p = merge(test_header(&r, RID), json!({"manifest_sha256": r.v.stage_world.sha256, "checks": [], "volumes": [vol]}));
        let res = run_verify(&r, &ops, &p).await.unwrap();
        assert_eq!(res["checks"], json!([]));
        assert_eq!(res["volume_scan"][0]["index"], vol);
        assert!(["ok", "no_sqlite"].contains(&res["volume_scan"][0]["status"].as_str().unwrap()));
        assert!(!r.root.join("restore/app/.portabase/verify").exists(), "private copies removed");
        // absent `volumes`: today's result shape, no volume_scan key
        let p = verify_payload(&r, test_header(&r, RID), json!([{"index": db, "engine": "postgresql"}]));
        assert!(run_verify(&r, &ops, &p).await.unwrap().get("volume_scan").is_none());
        // a non-volume artifact in `volumes`, an unknown index, duplicates, empty and > 100 are refused
        for (vols, code) in [(json!([db]), Code::ManifestMismatch), (json!([9]), Code::ManifestMismatch), (json!([vol, vol]), Code::PayloadInvalid), (json!([]), Code::PayloadInvalid), (json!((0..101).collect::<Vec<_>>()), Code::PayloadInvalid)] {
            let p = merge(test_header(&r, RID), json!({"manifest_sha256": r.v.stage_world.sha256, "checks": [], "volumes": vols}));
            assert_eq!(run_verify(&r, &ops, &p).await.unwrap_err().code, code, "{vols}");
        }
        // staged volume altered after stage: refused before any scan
        let f = r.root.join(format!("restore/app/.portabase/stage/a{vol}.tar.gz"));
        let mut bytes = std::fs::read(&f).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&f, &bytes).unwrap();
        let p = merge(test_header(&r, RID), json!({"manifest_sha256": r.v.stage_world.sha256, "checks": [], "volumes": [vol]}));
        let e = run_verify(&r, &ops, &p).await.unwrap_err();
        assert_eq!((e.code, e.artifact), (Code::ChecksumMismatch, Some(vol)));
    }
}

// ---- #149: restore_settle_probe -------------------------------------------------------------------------------------------------------
mod settle_tests {
    use super::super::docker_ops::{CState, ContainerFacts, LABEL_HELPER};
    use super::super::settle::{self, Svc};
    use super::*;
    use crate::fork::capabilities;
    use std::time::Duration;
    use tokio::time::Instant;

    const TY: &str = "restore_settle_probe";
    const SECRET_IMAGE: &str = "registry.example/secret-image:tag";
    fn cid(n: usize) -> String {
        format!("{n:064x}")
    }
    fn labels(rid: &str, agent: &str, project: &str, service: &str, n: &str) -> Labels {
        let mut l = owner_labels(rid, agent);
        l.insert("com.docker.compose.project".into(), project.into());
        l.insert("com.docker.compose.service".into(), service.into());
        l.insert("com.docker.compose.container-number".into(), n.into());
        l
    }
    fn cs(status: &str, health: Option<&str>, restarts: i64, exit: Option<i64>) -> CState {
        CState { status: status.into(), running: status == "running", health: health.map(Into::into), restart_count: restarts, stop_timeout: None, exit_code: exit }
    }
    /// Adds one of OUR containers (restore `RID`, project `app`) with its inspect state.
    fn add(r: &Rig, f: &Fake, n: usize, service: &str, st: CState) {
        let mut s = f.0.lock().unwrap();
        s.containers.push(ContainerFacts { id: cid(n), names: vec![format!("secret-name-{n}")], image: SECRET_IMAGE.into(), labels: labels(RID, &r.env.agent_id, "app", service, "1"), running: st.running, ..Default::default() });
        s.states.insert(cid(n), st);
    }
    fn payload(r: &Rig, extra: Value) -> Vec<u8> {
        merge(header(r, RID), extra)
    }
    async fn go(r: &Rig, f: &Fake, extra: Value) -> R<Value> {
        settle::run(&r.env, f, &task(TY), &payload(r, extra)).await
    }
    /// Everything the fake can record that would show a mutation.
    fn mutations(f: &Fake) -> String {
        let s = f.0.lock().unwrap();
        format!("{:?}|{:?}|{:?}|{:?}|{}|{}|{}|{}|{}|{}", s.removed_containers, s.stopped_containers, s.events, s.checks, s.renders.len(), s.volumes.len(), s.networks.len(), s.wiped.len(), s.extracted.len(), s.puts.len())
    }

    #[tokio::test(start_paused = true)]
    async fn payload_matrix_is_refused_without_waiting_or_touching_docker() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        add(&r, &f, 1, "web", cs("running", None, 0, None));
        let long = "a".repeat(65);
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("settle 121", payload(&r, json!({"settle_seconds": 121}))),
            ("settle -1", payload(&r, json!({"settle_seconds": -1}))),
            ("settle string", payload(&r, json!({"settle_seconds": "30"}))),
            ("settle float", payload(&r, json!({"settle_seconds": 1.5}))),
            ("settle null-ish object", payload(&r, json!({"settle_seconds": {}}))),
            ("65 expected", payload(&r, json!({"expected_services": (0..65).map(|i| format!("s{i}")).collect::<Vec<_>>()}))),
            ("expected bad name", payload(&r, json!({"expected_services": ["web", "a b"]}))),
            ("expected slash", payload(&r, json!({"expected_services": ["../etc"]}))),
            ("expected empty name", payload(&r, json!({"expected_services": [""]}))),
            ("expected duplicate", payload(&r, json!({"expected_services": ["web", "web"]}))),
            ("expected not an array", payload(&r, json!({"expected_services": "web"}))),
            ("unknown key container_id", payload(&r, json!({"container_id": cid(1)}))),
            ("unknown key cmd", payload(&r, json!({"cmd": ["sh"]}))),
            ("unknown key args", payload(&r, json!({"args": "--rm"}))),
            ("unknown key path", payload(&r, json!({"path": "/etc"}))),
            ("not an object", b"[]".to_vec()),
            ("not json", b"{".to_vec()),
        ];
        // header violations: project grammar (uppercase, dot, too long, empty, workspace mismatch), version, a missing key
        for (name, proj) in [("project uppercase", "App".to_string()), ("project dot", "a.b".to_string()), ("project 65 chars", long.clone()), ("project empty", String::new()), ("project slash", "a/b".to_string())] {
            let mut h = header(&r, RID);
            h["project"] = json!(proj);
            cases.push((name, serde_json::to_vec(&h).unwrap()));
        }
        let mut h = header(&r, RID);
        h["workspace"] = json!(format!("{}/restore/other", r.root.display()));
        cases.push(("workspace does not end in project", serde_json::to_vec(&h).unwrap()));
        let mut h = header(&r, RID);
        h["v"] = json!(2);
        cases.push(("header v2", serde_json::to_vec(&h).unwrap()));
        let mut h = header(&r, RID);
        h.as_object_mut().unwrap().remove("restore_id");
        cases.push(("missing restore_id", serde_json::to_vec(&h).unwrap()));
        let mut h = header(&r, RID);
        h["restore_id"] = json!("not-a-uuid");
        cases.push(("restore_id not a uuid", serde_json::to_vec(&h).unwrap()));
        let t0 = Instant::now();
        for (name, p) in &cases {
            let e = settle::run(&r.env, &f, &task(TY), p).await.unwrap_err();
            assert_eq!(e.code, Code::PayloadInvalid, "{name}");
        }
        assert_eq!(Instant::now() - t0, Duration::ZERO, "a refused payload never waits");
        // header policy: a mirror header on a restore env, and a production env without the production approval
        let mut h = header(&r, RID);
        h["purpose"] = json!("mirror");
        h["host_role"] = json!("runner");
        h["mode"] = json!("new_stack");
        h["project"] = json!("pbm-app");
        h["workspace"] = json!(format!("{}/restore/pbm-app", r.root.display()));
        assert_eq!(settle::run(&r.env, &f, &task(TY), &serde_json::to_vec(&h).unwrap()).await.unwrap_err().code, Code::ModeUnsupported);
        let mut h = header(&r, RID);
        h["host_role"] = json!("production");
        assert_eq!(settle::run(&r.env, &f, &task(TY), &serde_json::to_vec(&h).unwrap()).await.unwrap_err().code, Code::HostRoleMismatch);
        let rp = rig(HostRole::Production, &[]);
        let mut h = header(&rp, RID);
        h["approvals"] = json!([]);
        assert_eq!(settle::run(&rp.env, &f, &task(TY), &serde_json::to_vec(&h).unwrap()).await.unwrap_err().code, Code::ApprovalMissing);
        assert_eq!(Instant::now() - t0, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn boundaries_are_accepted() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        add(&r, &f, 1, "web", cs("running", None, 0, None));
        let names: Vec<String> = (0..64).map(|i| format!("s{i}")).collect();
        let v = go(&r, &f, json!({"settle_seconds": 120, "expected_services": names})).await.unwrap();
        assert_eq!(v["settle_seconds"], 120);
        assert_eq!(v["missing"].as_array().unwrap().len(), 64);
        let v = go(&r, &f, json!({"settle_seconds": 0, "expected_services": ["a".repeat(128)]})).await.unwrap();
        assert_eq!(v["missing"], json!(["a".repeat(128)]));
        assert_eq!(go(&r, &f, json!({"expected_services": ["a".repeat(129)]})).await.unwrap_err().code, Code::PayloadInvalid);
    }

    #[tokio::test(start_paused = true)]
    async fn settle_wait_default_explicit_zero_and_cancel_safe() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        add(&r, &f, 1, "web", cs("running", None, 0, None));
        for (extra, secs) in [(json!({}), 30u64), (json!({"settle_seconds": 45}), 45), (json!({"settle_seconds": 0}), 0), (json!({"settle_seconds": 120}), 120)] {
            let t0 = Instant::now();
            let v = go(&r, &f, extra).await.unwrap();
            assert_eq!(Instant::now() - t0, Duration::from_secs(secs));
            assert_eq!(v["settle_seconds"], secs);
        }
        // cancel mid-wait (what the executor deadline does): nothing was touched, nothing is left behind
        let before = mutations(&f);
        let p = payload(&r, json!({"settle_seconds": 120}));
        let cancelled = tokio::time::timeout(Duration::from_secs(10), settle::run(&r.env, &f, &task(TY), &p)).await;
        assert!(cancelled.is_err(), "still waiting after 10 s");
        assert_eq!(mutations(&f), before);
        // the deadline leaves room for the longest settle plus the inspects
        assert!(deadline_of(TY) >= Duration::from_secs(settle::MAX_SETTLE_SECONDS + 60));
        assert_eq!(deadline_of(TY), DEADLINE_SETTLE);
    }

    #[tokio::test(start_paused = true)]
    async fn docker_unreachable_fails_before_the_wait_and_errors_keep_their_code() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        add(&r, &f, 1, "web", cs("running", None, 0, None));
        f.0.lock().unwrap().ping_down = true;
        let t0 = Instant::now();
        assert_eq!(go(&r, &f, json!({"settle_seconds": 100})).await.unwrap_err().code, Code::DockerUnavailable);
        assert_eq!(Instant::now() - t0, Duration::ZERO, "no wait when Docker is down");
        f.0.lock().unwrap().ping_down = false;
        for code in [Code::DockerUnavailable, Code::RestoreFailed] {
            f.0.lock().unwrap().containers_err = Some(code);
            assert_eq!(go(&r, &f, json!({"settle_seconds": 0})).await.unwrap_err().code, code);
        }
        f.0.lock().unwrap().containers_err = None;
        f.0.lock().unwrap().states.clear(); // inspect answers an error
        assert_eq!(go(&r, &f, json!({"settle_seconds": 0})).await.unwrap_err().code, Code::DockerUnavailable);
    }

    #[tokio::test(start_paused = true)]
    async fn no_containers_is_not_in_project_with_a_detail() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        let e = go(&r, &f, json!({"settle_seconds": 0})).await.unwrap_err();
        assert_eq!((e.code, e.detail.as_deref()), (Code::NotInProject, Some("no_containers")));
        // only foreign / helper / other-project containers exist: still "no containers", and none of them is inspected or reported
        let agent = r.env.agent_id.clone();
        let mut foreign = Vec::new();
        foreign.push(("other restore", labels(RID2, &agent, "app", "web", "1")));
        foreign.push(("other agent", labels(RID, "00000000-0000-4000-8000-0000000000aa", "app", "web", "1")));
        foreign.push(("other project", labels(RID, &agent, "prod", "web", "1")));
        let mut helper = labels(RID, &agent, "app", "web", "1");
        helper.insert(LABEL_HELPER.into(), "true".into());
        foreign.push(("helper", helper));
        foreign.push(("unlabelled", Labels::new()));
        for (i, (_, l)) in foreign.into_iter().enumerate() {
            let mut s = f.0.lock().unwrap();
            s.containers.push(ContainerFacts { id: cid(100 + i), labels: l, running: true, ..Default::default() });
            s.states.insert(cid(100 + i), cs("running", None, 0, None));
        }
        let e = go(&r, &f, json!({"settle_seconds": 0})).await.unwrap_err();
        assert_eq!((e.code, e.detail.as_deref()), (Code::NotInProject, Some("no_containers")));
    }

    #[tokio::test(start_paused = true)]
    async fn every_state_and_health_combination_is_shaped_and_only_ours_are_reported() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        let states = ["running", "restarting", "paused", "created", "exited", "dead", "removing"];
        let healths = [None, Some("starting"), Some("healthy"), Some("unhealthy")];
        let mut n = 0;
        for st in states {
            for h in healths {
                n += 1;
                add(&r, &f, n, &format!("svc{n:02}"), cs(st, h, n as i64, Some(100 + n as i64)));
            }
        }
        // a foreign container in the same project name (other restore) must not leak into the result
        f.0.lock().unwrap().containers.push(ContainerFacts { id: cid(999), labels: labels(RID2, &r.env.agent_id, "app", "foreign", "1"), running: true, ..Default::default() });
        let v = go(&r, &f, json!({"settle_seconds": 0})).await.unwrap();
        let svcs = v["services"].as_array().unwrap();
        assert_eq!(svcs.len(), 28);
        let mut i = 0;
        for st in states {
            for h in healths {
                i += 1;
                let e = svcs.iter().find(|s| s["service"] == format!("svc{i:02}")).unwrap();
                assert_eq!(e["state"], st);
                assert_eq!(e["health"], h.unwrap_or("none"));
                assert_eq!(e["restart_count"], i);
                assert_eq!(e["replica"], 1);
                assert_eq!(e["exit_code"], if st == "exited" { json!(100 + i) } else { Value::Null }, "exit code only for exited ({st})");
            }
        }
        assert!(!svcs.iter().any(|s| s["service"] == "foreign"));
        assert_eq!((v["all_up"].clone(), v["truncated"].clone(), v["ignored"].clone(), v["missing"].clone()), (json!(false), json!(false), json!(0), json!([])));
        // closed shape: exact key sets, and nothing identifying anywhere in the serialised result
        let mut top: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        top.sort();
        assert_eq!(top, ["all_up", "ignored", "missing", "project", "services", "settle_seconds", "truncated"]);
        for s in svcs {
            let mut k: Vec<_> = s.as_object().unwrap().keys().cloned().collect();
            k.sort();
            assert_eq!(k, ["exit_code", "health", "replica", "restart_count", "service", "state"]);
        }
        let text = v.to_string();
        for forbidden in [SECRET_IMAGE, "secret-name", &cid(1), "sha256", RID, "com.docker"] {
            assert!(!text.contains(forbidden), "result leaks `{forbidden}`");
        }
    }

    #[test]
    fn all_up_truth_table() {
        let svc = |state: &'static str, health: &'static str| Svc { service: "web".into(), replica: 1, state, health, restart_count: 0, exit_code: None };
        let all_up = |s: &[Svc], miss: Vec<String>, ign: u32, tr: bool| settle::shape("app", 0, s, miss, ign, tr)["all_up"].clone();
        let up = [svc("running", "none")];
        assert_eq!(all_up(&up, vec![], 0, false), json!(true));
        assert_eq!(all_up(&[svc("running", "healthy"), svc("running", "none")], vec![], 0, false), json!(true));
        assert_eq!(all_up(&[], vec![], 0, false), json!(false), "nothing reported is never all_up");
        assert_eq!(all_up(&up, vec!["db".into()], 0, false), json!(false), "missing");
        assert_eq!(all_up(&up, vec![], 1, false), json!(false), "ignored");
        assert_eq!(all_up(&up, vec![], 0, true), json!(false), "truncated");
        for (s, h) in [("running", "starting"), ("running", "unhealthy"), ("restarting", "none"), ("paused", "none"), ("created", "none"), ("exited", "none"), ("dead", "none"), ("removing", "none")] {
            assert_eq!(all_up(&[svc("running", "healthy"), svc(s, h)], vec![], 0, false), json!(false), "{s}/{h}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn bounds_clamp_truncate_missing_and_ignored() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        for n in 1..=70usize {
            add(&r, &f, n, &format!("s{n:02}"), cs("running", Some("healthy"), 0, None));
        }
        let v = go(&r, &f, json!({"settle_seconds": 0, "expected_services": ["s01", "s70", "ghost"]})).await.unwrap();
        assert_eq!(v["services"].as_array().unwrap().len(), settle::MAX_SERVICES);
        assert_eq!((v["truncated"].clone(), v["all_up"].clone()), (json!(true), json!(false)));
        assert_eq!(v["missing"], json!(["ghost"]), "a service beyond the cut-off is present, not missing");
        assert_eq!(v["services"][0]["service"], "s01", "sorted by service");
        // clamp, vanished, unknown status, unknown health, bad service label, bad replica label
        let f = Fake::new();
        add(&r, &f, 1, "big", cs("exited", None, 5_000_000, Some(i64::MAX)));
        add(&r, &f, 2, "neg", cs("running", None, -4, Some(7)));
        add(&r, &f, 3, "gone", cs("running", None, 0, None));
        f.0.lock().unwrap().vanished.insert(cid(3));
        add(&r, &f, 4, "weird", cs("hibernating", None, 0, None));
        add(&r, &f, 5, "weirdh", cs("running", Some("meh"), 0, None));
        add(&r, &f, 6, "ok", cs("running", None, 0, None));
        f.0.lock().unwrap().containers.last_mut().unwrap().labels.insert("com.docker.compose.container-number".into(), "9999".into());
        add(&r, &f, 7, "bad label!", cs("running", None, 0, None));
        let v = go(&r, &f, json!({"settle_seconds": 0})).await.unwrap();
        let by = |n: &str| v["services"].as_array().unwrap().iter().find(|s| s["service"] == n).cloned().unwrap();
        assert_eq!((by("big")["restart_count"].clone(), by("big")["exit_code"].clone()), (json!(1_000_000), json!(i32::MAX)));
        assert_eq!((by("neg")["restart_count"].clone(), by("neg")["exit_code"].clone()), (json!(0), Value::Null));
        assert_eq!(by("ok")["replica"], 0, "an out-of-range replica label reads as 0");
        assert_eq!(v["services"].as_array().unwrap().len(), 3);
        assert_eq!(v["ignored"], 4);
        assert_eq!(v["all_up"], false, "ignored containers make the probe not all_up");
    }

    /// Exactly `MAX_SERVICES` containers fit (not truncated); one more is cut to `MAX_SERVICES` and flagged.
    #[tokio::test(start_paused = true)]
    async fn truncation_boundary_is_exactly_the_service_cap() {
        assert_eq!(settle::MAX_SERVICES, 64);
        let r = rig(HostRole::Test, &[]);
        for (count, truncated) in [(63usize, false), (64, false), (65, true)] {
            let f = Fake::new();
            for n in 1..=count {
                add(&r, &f, n, &format!("s{n:02}"), cs("running", None, 0, None));
            }
            let v = go(&r, &f, json!({"settle_seconds": 0})).await.unwrap();
            assert_eq!(v["services"].as_array().unwrap().len(), count.min(64), "{count} containers");
            assert_eq!(v["truncated"], truncated, "{count} containers");
            assert_eq!(v["all_up"], !truncated, "{count} containers: truncated is never all_up");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unhealthy_or_exited_service_is_a_successful_honest_probe() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        add(&r, &f, 1, "web", cs("running", Some("unhealthy"), 3, None));
        add(&r, &f, 2, "job", cs("exited", None, 0, Some(1)));
        let v = go(&r, &f, json!({"settle_seconds": 0, "expected_services": ["web", "job", "db"]})).await.unwrap();
        assert_eq!(v["all_up"], false);
        assert_eq!(v["missing"], json!(["db"]));
        assert_eq!(v["project"], "app");
    }

    #[tokio::test(start_paused = true)]
    async fn the_probe_never_mutates_and_only_lists_and_inspects() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        for n in 1..=3 {
            add(&r, &f, n, &format!("s{n}"), cs(if n == 2 { "exited" } else { "running" }, None, 0, Some(1)));
        }
        let before = mutations(&f);
        let before_containers: Vec<_> = f.0.lock().unwrap().containers.iter().map(|c| (c.id.clone(), c.running)).collect();
        go(&r, &f, json!({"settle_seconds": 5})).await.unwrap();
        assert_eq!(mutations(&f), before);
        assert_eq!(f.0.lock().unwrap().containers.iter().map(|c| (c.id.clone(), c.running)).collect::<Vec<_>>(), before_containers, "nothing started, stopped or removed");
        // source pin: the probe's whole Docker surface is these three calls
        let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fork/restore/settle.rs")).unwrap();
        let code = &src;
        let mut calls: Vec<String> = code.match_indices("ops.").map(|(i, _)| code[i + 4..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()).collect();
        calls.sort();
        calls.dedup();
        assert_eq!(calls, ["containers", "inspect_state", "ping"]);
        for forbidden in ["Command", "std::fs", "tokio::fs", "stop_container", "start_container", "stop_remove", "remove_", "create_", "helper_", "render("] {
            assert!(!code.lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| l.contains(forbidden)), "settle.rs must not touch `{forbidden}`");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn restore_execute_routes_the_new_type_and_still_refuses_unknown_ones() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        add(&r, &f, 1, "web", cs("running", None, 0, None));
        let p = payload(&r, json!({"settle_seconds": 0}));
        let v = execute(&r.env, &f, &r.pins, &task(TY), &p).await.unwrap();
        assert_eq!(v["services"][0]["service"], "web");
        assert_eq!(execute(&r.env, &f, &r.pins, &task("restore_settle_probe2"), &p).await.unwrap_err().code, Code::PayloadInvalid);
    }

    #[test]
    fn capability_task_requires_and_targeting() {
        assert_eq!(capabilities::SETTLE_PROBE, "restore.settle-probe.v1");
        for bits in 0..16u8 {
            let (restore, compose, quiesce, test) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            let caps = capabilities::reported(restore, compose, quiesce, test);
            let c = caps.iter().position(|c| c == "compose.render.v1");
            let s = caps.iter().position(|c| c == "restore.settle-probe.v1");
            assert_eq!(s.is_some(), restore && compose, "{bits}: settle-probe exactly with compose.render.v1");
            assert_eq!(s.is_some(), c.is_some());
            if let (Some(c), Some(s)) = (c, s) {
                assert_eq!(s, c + 1, "{bits}: directly after compose.render.v1");
            }
        }
        for running_mirror in [false, true] {
            assert!(!capabilities::runner_reported(running_mirror).iter().any(|c| c == "restore.settle-probe.v1"), "never by a runner");
        }
        assert_eq!(capabilities::task_requires(TY), Some(&[capabilities::RESTORE_TARGET, capabilities::COMPOSE_RENDER, capabilities::SETTLE_PROBE][..]));
        assert!(capabilities::is_targeted(TY), "must name this agent");
        assert!(!capabilities::is_runner_only(TY) && !capabilities::is_common(TY) && !capabilities::is_mirror(TY), "a runner refuses it (role_forbidden)");
        // the capability grammar the dashboard enforces
        let re = |s: &str| s.split('.').count() >= 3 && s.rsplit('.').next().is_some_and(|v| v.starts_with('v')) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        assert!(re(capabilities::SETTLE_PROBE));
    }
}

// ---- #141: restore_host_facts --------------------------------------------------------------------------------------------------------
mod host_facts_tests {
    use super::super::host_facts;
    use super::*;
    use crate::fork::capabilities;

    const TY: &str = "restore_host_facts";
    fn p(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }
    async fn go(r: &Rig, f: &Fake, images: Value) -> R<Value> {
        host_facts::run(&r.env, f, &task(TY), &p(json!({"v": 1, "images": images}))).await
    }
    fn set(f: &Fake, reference: &str, a: Result<Option<(&str, &str)>, Code>) {
        f.0.lock().unwrap().images.insert(reference.into(), a.map(|o| o.map(|(os, arch)| (os.into(), arch.into()))));
    }
    /// Docker calls the fake saw: (pings, inspected references).
    fn calls(f: &Fake) -> (usize, Vec<String>) {
        let s = f.0.lock().unwrap();
        (s.pings, s.image_inspects.clone())
    }
    /// Everything the fake can record that would show a mutation (same set as the settle probe's).
    fn mutations(f: &Fake) -> String {
        let s = f.0.lock().unwrap();
        format!("{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}|{}|{}|{}|{}", s.removed_containers, s.stopped_containers, s.events, s.checks, s.containers, s.renders.len(), s.volumes.len(), s.networks.len(), s.wiped.len(), s.extracted.len(), s.puts.len())
    }
    fn digest_ref() -> String {
        format!("ghcr.io/org/app:1.2.3@sha256:{}", "a".repeat(64))
    }

    #[tokio::test]
    async fn payload_matrix_is_refused_before_any_docker_call() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        let many: Vec<String> = (0..=host_facts::MAX_IMAGES).map(|n| format!("img{n}:1")).collect();
        let mut bad: Vec<(String, Vec<u8>)> = vec![
            ("not json".into(), b"nope".to_vec()),
            ("array".into(), p(json!([]))),
            ("v 0".into(), p(json!({"v": 0, "images": []}))),
            ("v 2".into(), p(json!({"v": 2, "images": []}))),
            ("v string".into(), p(json!({"v": "1", "images": []}))),
            ("no v".into(), p(json!({"images": []}))),
            ("no images".into(), p(json!({"v": 1}))),
            ("images null".into(), p(json!({"v": 1, "images": null}))),
            ("images string".into(), p(json!({"v": 1, "images": "postgres:16"}))),
            ("item number".into(), p(json!({"v": 1, "images": [1]}))),
            ("item null".into(), p(json!({"v": 1, "images": [null]}))),
            ("unknown key".into(), p(json!({"v": 1, "images": [], "pull": true}))),
            ("header-ish key".into(), p(json!({"v": 1, "images": [], "restore_id": RID}))),
            ("too many".into(), p(json!({"v": 1, "images": many}))),
            ("duplicate".into(), p(json!({"v": 1, "images": ["postgres:16", "postgres:16"]}))),
            ("duplicate key".into(), br#"{"v":1,"images":[],"images":["a"]}"#.to_vec()),
        ];
        let bad_refs: Vec<String> = [
            String::new(), "a".repeat(host_facts::MAX_REF + 1), "-rm".into(), ".hidden".into(), "/abs".into(), ":tag".into(), "@sha".into(), "_x".into(),
            "a/../b".into(), "a..b".into(), "a//b".into(), "ünicode".into(), "a\u{0}b".into(), format!("{}é", "a".repeat(10)),
        ].into_iter().chain([" ", "\t", "\n", "\r", ";", "|", "&", "$", "`", "'", "\"", "\\", "(", ")", "<", ">", "*", "?", "!", "#", "%", "{", "}", "[", "]", "=", "+", ",", "~", "^"].iter().map(|m| format!("postgres{m}16"))).collect();
        for b in &bad_refs {
            bad.push((format!("ref {b:?}"), p(json!({"v": 1, "images": ["postgres:16", b]}))));
        }
        for (name, payload) in &bad {
            let e = host_facts::run(&r.env, &f, &task(TY), payload).await.unwrap_err();
            assert_eq!(e.code, Code::PayloadInvalid, "{name}");
            assert_eq!(calls(&f), (0, vec![]), "{name}: no Docker call before validation");
        }
    }

    #[test]
    fn the_image_ref_grammar_accepts_real_references_and_its_bounds() {
        for ok in ["postgres", "postgres:16", "library/postgres:16-alpine", "localhost:5000/team/app:v1", "registry.example.com:443/a/b_c/d-e:1.0", "my__repo/x", "sha256:0123abcd", "Postgres:Latest", "9app"] {
            assert!(host_facts::is_image_ref(ok), "{ok}");
        }
        assert!(host_facts::is_image_ref(&digest_ref()));
        assert!(host_facts::is_image_ref(&"a".repeat(host_facts::MAX_REF)));
        assert!(!host_facts::is_image_ref(&"a".repeat(host_facts::MAX_REF + 1)));
        assert!(host_facts::is_image_ref("a"), "one byte is enough");
        assert!(host_facts::is_image_ref("a.b/c"), "single dots and slashes are fine");
        assert_eq!((host_facts::MAX_IMAGES, host_facts::MAX_REF), (64, 512));
    }

    #[tokio::test]
    async fn boundaries_64_refs_and_512_bytes_are_accepted_in_payload_order() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        let mut refs: Vec<String> = (0..host_facts::MAX_IMAGES - 1).map(|n| format!("img{n:02}:1")).collect();
        refs.insert(0, "z".repeat(host_facts::MAX_REF));
        let v = go(&r, &f, json!(refs)).await.unwrap();
        let got: Vec<&str> = v["images"].as_array().unwrap().iter().map(|i| i["ref"].as_str().unwrap()).collect();
        assert_eq!(got, refs, "every ref, payload order, echoed exactly");
        assert_eq!(calls(&f).1, refs, "one inspect per ref");
        let all_max: Vec<String> = (0..host_facts::MAX_IMAGES).map(|n| format!("{n:02}{}", "a".repeat(host_facts::MAX_REF - 2))).collect();
        let v = go(&r, &Fake::new(), json!(all_max)).await.unwrap();
        assert!(serde_json::to_vec(&v).unwrap().len() < 64 * 1024, "fits the dashboard's MAX_RESULT_BYTES");
    }

    #[tokio::test]
    async fn result_is_a_closed_shape_with_short_enums_and_integers() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        set(&f, "postgres:16", Ok(Some(("linux", "amd64"))));
        set(&f, "app:arm", Ok(Some(("linux", "arm64"))));
        set(&f, "win:1", Ok(Some(("windows", "amd64"))));
        set(&f, "mips:1", Ok(Some(("linux", "mips64"))));
        set(&f, "blank:1", Ok(Some(("", ""))));
        set(&f, "broken:1", Err(Code::DockerUnavailable));
        let v = go(&r, &f, json!(["postgres:16", "app:arm", "gone:1", "win:1", "mips:1", "blank:1", "broken:1"])).await.unwrap();
        let mut top: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        top.sort();
        assert_eq!(top, ["arch", "free_disk_bytes", "free_disk_reason", "images"]);
        assert!(matches!(v["arch"].as_str(), Some("amd64" | "arm64")) || v["arch"].is_null());
        assert_eq!(v["arch"], json!(host_facts::arch_of(std::env::consts::ARCH)));
        // the value is the root's statvfs answer in plain bytes (allow drift from other writers between the two reads)
        let (got, now) = (v["free_disk_bytes"].as_u64().unwrap(), super::super::probe::free_bytes(&r.root).unwrap());
        assert!(got > 0 && got.abs_diff(now) <= (64 << 20).max(now / 100), "{got} vs statvfs {now}");
        assert!(v["free_disk_reason"].is_null());
        let rows: Vec<(String, String, Value)> = v["images"].as_array().unwrap().iter().map(|i| {
            let mut k: Vec<&str> = i.as_object().unwrap().keys().map(String::as_str).collect();
            k.sort();
            assert_eq!(k, ["platforms", "ref", "state"]);
            (i["ref"].as_str().unwrap().to_string(), i["state"].as_str().unwrap().to_string(), i["platforms"].clone())
        }).collect();
        let want = [
            ("postgres:16", "present", json!(["amd64"])),
            ("app:arm", "present", json!(["arm64"])),
            ("gone:1", "absent", Value::Null),
            ("win:1", "platform_unknown", Value::Null),
            ("mips:1", "platform_unknown", Value::Null),
            ("blank:1", "platform_unknown", Value::Null),
            ("broken:1", "docker_unavailable", Value::Null),
        ];
        assert_eq!(rows, want.iter().map(|(a, b, c)| (a.to_string(), b.to_string(), c.clone())).collect::<Vec<_>>());
        let text = serde_json::to_string(&v).unwrap();
        for forbidden in [r.root.to_string_lossy().as_ref(), "linux", "windows", "mips64", "sha256", "label", "env", "mount", "path", "id\""] {
            assert!(!text.contains(forbidden), "result must not carry {forbidden:?}: {text}");
        }
    }

    #[test]
    fn arch_and_platform_normalisation_is_closed() {
        assert_eq!(host_facts::arch_of("x86_64"), Some("amd64"));
        assert_eq!(host_facts::arch_of("aarch64"), Some("arm64"));
        for other in ["x86", "arm", "riscv64", "powerpc64", "s390x", "amd64", "arm64", "", "other"] {
            assert_eq!(host_facts::arch_of(other), None, "{other}: no `other` value that would compare equal on both sides");
        }
        for a in ["amd64", "arm64", "arm", "386", "ppc64le", "s390x", "riscv64"] {
            assert_eq!(host_facts::platform_of("linux", a), Some(a));
            assert_eq!(host_facts::platform_of("windows", a), None, "{a}: only linux images");
            assert_eq!(host_facts::platform_of("Linux", a), None);
        }
        for a in ["x86_64", "aarch64", "mips64", "AMD64", "", "amd64 ", "arm64/v8", "linux/amd64"] {
            assert_eq!(host_facts::platform_of("linux", a), None, "{a:?}");
        }
    }

    #[test]
    fn min_free_is_the_minimum_and_unknown_if_any_root_is() {
        assert_eq!(host_facts::min_free([Some(5), Some(3), Some(9)]), Some(3));
        assert_eq!(host_facts::min_free([Some(3), Some(5)]), Some(3));
        assert_eq!(host_facts::min_free([Some(7)]), Some(7));
        assert_eq!(host_facts::min_free([Some(0), Some(7)]), Some(0));
        assert_eq!(host_facts::min_free([Some(5), None, Some(1)]), None);
        assert_eq!(host_facts::min_free([None]), None);
        assert_eq!(host_facts::min_free(std::iter::empty()), None);
    }

    #[tokio::test]
    async fn docker_down_degrades_to_null_platforms_not_a_failure() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        f.0.lock().unwrap().ping_down = true;
        set(&f, "postgres:16", Ok(Some(("linux", "amd64"))));
        let v = go(&r, &f, json!(["postgres:16", "app:1"])).await.unwrap();
        assert_eq!(v["images"], json!([{"ref": "postgres:16", "state": "docker_unavailable", "platforms": null}, {"ref": "app:1", "state": "docker_unavailable", "platforms": null}]));
        assert_eq!(calls(&f), (1, vec![]), "ping down: no inspect at all");
        assert_eq!(v["arch"], json!(host_facts::arch_of(std::env::consts::ARCH)), "arch still answered");
        assert!(v["free_disk_bytes"].as_u64().is_some(), "disk still answered");
        // no image asked: the facts need no Docker
        let v = go(&r, &f, json!([])).await.unwrap();
        assert_eq!(v["images"], json!([]));
    }

    #[tokio::test]
    async fn statvfs_failure_is_null_with_a_reason() {
        let mut r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        let ok = go(&r, &f, json!([])).await.unwrap();
        assert!(ok["free_disk_bytes"].is_u64() && ok["free_disk_reason"].is_null());
        // a second root that cannot be measured makes the minimum unknown
        r.env.roots.push(r.root.join("no-such-dir"));
        let v = go(&r, &f, json!([])).await.unwrap();
        assert_eq!((v["free_disk_bytes"].clone(), v["free_disk_reason"].clone()), (Value::Null, json!("statvfs_failed")));
        assert!(!r.root.join("no-such-dir").exists(), "nothing was created");
    }

    #[tokio::test]
    async fn the_task_never_mutates_and_only_pings_and_inspects() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        set(&f, "postgres:16", Ok(Some(("linux", "amd64"))));
        let before = mutations(&f);
        let files_before: Vec<_> = std::fs::read_dir(&r.root).unwrap().map(|e| e.unwrap().path()).collect();
        go(&r, &f, json!(["postgres:16", "gone:1"])).await.unwrap();
        assert_eq!(mutations(&f), before);
        assert_eq!(calls(&f), (1, vec!["postgres:16".to_string(), "gone:1".to_string()]));
        assert_eq!(std::fs::read_dir(&r.root).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>(), files_before, "no probe file in a root");
        // source pin: the task's whole Docker surface is these two calls
        let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fork/restore/host_facts.rs")).unwrap();
        let mut calls: Vec<String> = src.match_indices("ops.").map(|(i, _)| src[i + 4..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()).collect();
        calls.sort();
        calls.dedup();
        assert_eq!(calls, ["image_platform", "ping"]);
        for forbidden in ["Command", "std::fs", "tokio::fs", "root_shared", "read_from_bind", "stop_", "start_", "remove_", "create_", "helper_", "render(", "pull", "registry", "distribution"] {
            assert!(!src.lines().filter(|l| !l.trim_start().starts_with("//")).any(|l| l.contains(forbidden)), "host_facts.rs must not touch `{forbidden}`");
        }
        // the real implementation reads the LOCAL store only
        let real = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/fork/restore/docker_ops.rs")).unwrap();
        let body = &real[real.find("async fn image_platform(&self, reference: &str) -> Result<Option<(String, String)>, Code> {\n").unwrap()..];
        let body = &body[..body.find("\n        }\n").unwrap()];
        assert!(body.contains("inspect_image(reference)") && !body.contains("create_image") && !body.contains("registry") && !body.contains("distribution"), "{body}");
        // textual pin (no daemon in unit tests): only 404 means "not in the local store"; every other error is `docker_unavailable`
        assert!(body.contains("status_code: 404, .. }) => Ok(None)") && body.contains("Err(_) => Err(Code::DockerUnavailable)"), "{body}");
    }

    #[tokio::test]
    async fn restore_execute_routes_the_new_type_with_the_probe_deadline() {
        let r = rig(HostRole::Test, &[]);
        let f = Fake::new();
        let pl = p(json!({"v": 1, "images": []}));
        let v = execute(&r.env, &f, &r.pins, &task(TY), &pl).await.unwrap();
        assert_eq!(v["images"], json!([]));
        assert_eq!(execute(&r.env, &f, &r.pins, &task("restore_host_facts2"), &pl).await.unwrap_err().code, Code::PayloadInvalid);
        assert_eq!(deadline_of(TY), DEADLINE_PROBE);
    }

    #[test]
    fn capability_task_requires_and_targeting() {
        assert_eq!(capabilities::HOST_FACTS, "restore.host-facts.v1");
        for bits in 0..16u8 {
            let (restore, compose, quiesce, test) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            let caps = capabilities::reported(restore, compose, quiesce, test);
            let t = caps.iter().position(|c| c == "restore.target.v1");
            let h = caps.iter().position(|c| c == "restore.host-facts.v1");
            assert_eq!(h.is_some(), restore, "{bits}: host-facts exactly when restore is enabled");
            if let (Some(t), Some(h)) = (t, h) {
                assert_eq!(h, t + 1, "{bits}: directly after restore.target.v1");
            }
            assert_eq!(caps.iter().filter(|c| *c == "restore.host-facts.v1").count(), usize::from(restore), "{bits}: at most once");
        }
        for mirror in [false, true] {
            assert!(!capabilities::runner_reported(mirror).iter().any(|c| c == "restore.host-facts.v1"), "never by a runner");
        }
        assert_eq!(capabilities::task_requires(TY), Some(&[capabilities::RESTORE_TARGET, capabilities::HOST_FACTS][..]));
        assert!(capabilities::is_targeted(TY), "must name this agent");
        assert!(!capabilities::is_runner_only(TY) && !capabilities::is_common(TY) && !capabilities::is_mirror(TY), "a runner refuses it (role_forbidden)");
        let re = |s: &str| s.split('.').count() >= 3 && s.rsplit('.').next().is_some_and(|v| v.starts_with('v')) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        assert!(re(capabilities::HOST_FACTS));
        assert!(capabilities::reported(true, true, true, true).len() <= 32, "dashboard MAX_CAPABILITIES");
    }
}
