//! `restore_verify` (W-TR, ADR-007 A16): engine integrity check of the staged artifacts of a data-only TEST restore. Each check re-hashes the staged plaintext archive
//! against the signed manifest, extracts it into a private directory under the workspace (`.portabase/verify/a<i>/`, 0700 / 0600, never outside the workspace), and
//! runs the engine's own reader in a hardened helper container (no network, caps dropped, read-only rootfs, helper label): `sqlite3 … PRAGMA integrity_check` or
//! `pg_restore -f /dev/null` (reads and decompresses every TOC entry and data block, writes nothing, needs no server). The result carries codes and counts only:
//! never stdout content, a path or a stderr line.
use super::artifact::{self, Limits};
use super::docker_ops::DockerOps;
use super::journal::Journal;
use super::manifest::{self, Expect, Role};
use super::stage::{role_name, staged_file};
use super::workspace::{Claim, Workspace};
use super::{CheckRef, Code, Engine, Failure, Purpose, R, RestoreEnv, Task, VerifyBody, paths, split};
use crate::fork::crypto::Pin;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SQLITE_BIN: &str = "/usr/bin/sqlite3";
const PG_BASE: &str = "/usr/lib/postgresql";
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// Per helper run (one file / one dump). The task deadline (`DEADLINE_VERIFY`) bounds the sum.
const HELPER_TIMEOUT: Duration = Duration::from_secs(15 * 60);

// ---- #164: SQLite files inside volume archives ----------------------------------------------------------------------------------------------
/// Per volume archive: SQLite files checked (further candidates are skipped with `too_many_files`, never a failure).
pub const MAX_VOLUME_SQLITE_FILES: usize = 32;
/// Per SQLite file: database + `-wal` + `-journal` bytes copied (`file_too_large` above).
pub const MAX_VOLUME_SQLITE_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Per volume archive: all copied bytes (`archive_budget` above).
pub const MAX_VOLUME_SQLITE_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Listed skips per archive in the result (the rest is only counted in `skipped_count`).
const MAX_SKIPS_LISTED: usize = 32;
const MAX_PATH_LISTED: usize = 256;
const SQLITE_PRAGMA: &str = "PRAGMA temp_store=MEMORY; PRAGMA integrity_check;";

#[derive(Debug, Clone, Copy)]
pub(crate) struct ScanBounds {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_archive_bytes: u64,
}
impl ScanBounds {
    pub const DEFAULT: ScanBounds = ScanBounds { max_files: MAX_VOLUME_SQLITE_FILES, max_file_bytes: MAX_VOLUME_SQLITE_FILE_BYTES, max_archive_bytes: MAX_VOLUME_SQLITE_ARCHIVE_BYTES };
}

/// Highest `<base>/<n>/bin/pg_restore` (numeric sort of `<n>`), as an absolute path.
pub fn pg_restore_bin_in(base: &Path) -> Option<String> {
    let mut best: Option<(u32, PathBuf)> = None;
    for e in std::fs::read_dir(base).ok()?.flatten() {
        let Some(n) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let bin = e.path().join("bin/pg_restore");
        if bin.is_file() && best.as_ref().is_none_or(|(b, _)| n > *b) {
            best = Some((n, bin));
        }
    }
    best.map(|(_, p)| p.display().to_string())
}
pub fn pg_restore_bin() -> Option<String> {
    pg_restore_bin_in(Path::new(PG_BASE))
}
/// The checkers exist in THIS filesystem (the helper container runs the agent's own image).
pub fn tools_present() -> bool {
    Path::new(SQLITE_BIN).is_file() && pg_restore_bin().is_some()
}

fn make_private_dir(p: &Path) -> R<()> {
    let _ = std::fs::remove_dir_all(p);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(|_| Failure::from(Code::RestoreFailed))?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).map_err(|_| Failure::from(Code::RestoreFailed))
}

/// After extraction: owner-only modes, and (when the agent runs as root) the tree owned by the agent so the helper (same uid) can read AND write without any capability.
fn normalize(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        let _ = std::os::unix::fs::lchown(&p, Some(unsafe { libc::geteuid() }), Some(unsafe { libc::getegid() }));
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700));
            normalize(&p);
        } else {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Regular files below `dir` (symlinks never followed), sorted, as paths relative to `dir`.
fn regular_files(dir: &Path) -> Vec<PathBuf> {
    fn walk(base: &Path, p: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(p) else { return };
        for e in rd.flatten() {
            let q = e.path();
            let Ok(md) = std::fs::symlink_metadata(&q) else { continue };
            if md.is_dir() {
                walk(base, &q, out);
            } else if md.is_file() {
                out.push(q.strip_prefix(base).unwrap_or(&q).to_path_buf());
            }
        }
    }
    let mut v = Vec::new();
    walk(dir, dir, &mut v);
    v.sort();
    v
}

fn is_sqlite(path: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut b)).is_ok() && &b == SQLITE_MAGIC
}

fn classify(engine: &str, out: &super::docker_ops::CheckOut, expect_ok_stdout: bool) -> R<()> {
    match out.code {
        126 | 127 => Err(Code::EngineUnavailable.into()),
        0 if !expect_ok_stdout || String::from_utf8_lossy(&out.stdout).trim() == "ok" => Ok(()),
        _ => Err(Failure::with(Code::IntegrityFailed, engine)),
    }
}

fn vpath(rel: &Path) -> String {
    format!("/v/{}", rel.display())
}

pub(crate) async fn check_sqlite(ops: &dyn DockerOps, dir: &Path) -> R<usize> {
    let files: Vec<PathBuf> = regular_files(dir).into_iter().filter(|r| is_sqlite(&dir.join(r))).collect();
    if files.is_empty() {
        return Err(Failure::with(Code::IntegrityFailed, "no_sqlite_file"));
    }
    for rel in &files {
        let argv = vec![SQLITE_BIN.to_string(), vpath(rel), SQLITE_PRAGMA.to_string()];
        classify("sqlite", &ops.helper_check(dir, argv, HELPER_TIMEOUT).await?, true)?;
    }
    Ok(files.len())
}

/// The staged archive holds one `-Fc` file, or one gzip'd tar of a `-Fd` directory (`artifact::check_pg_dump`): find what `pg_restore` must be pointed at.
pub(crate) fn pg_target(dir: &Path) -> R<(Vec<String>, PathBuf)> {
    let files = regular_files(dir);
    let [only] = files.as_slice() else { return Err(Failure::with(Code::IntegrityFailed, "no_dump")) };
    let mut head = [0u8; 5];
    {
        use std::io::Read;
        std::fs::File::open(dir.join(only)).and_then(|mut f| f.read_exact(&mut head)).map_err(|_| Failure::with(Code::IntegrityFailed, "no_dump"))?;
    }
    if &head == b"PGDMP" {
        return Ok((vec![], only.clone()));
    }
    if head[0] == 0x1f && head[1] == 0x8b {
        let inner_dir = dir.join("inner-dir");
        artifact::extract(&dir.join(only), &inner_dir).map_err(|c| Failure::from(c))?;
        normalize(&inner_dir);
        let found = regular_files(&inner_dir).into_iter().find(|r| r.file_name().is_some_and(|n| n == "toc.dat"));
        let Some(toc) = found else { return Err(Failure::with(Code::IntegrityFailed, "no_dump")) };
        let parent = toc.parent().map(Path::to_path_buf).unwrap_or_default();
        return Ok((vec!["-Fd".to_string()], Path::new("inner-dir").join(parent)));
    }
    Err(Failure::with(Code::IntegrityFailed, "no_dump"))
}

async fn check_pg(ops: &dyn DockerOps, dir: &Path, pg_bin: Option<&str>) -> R<usize> {
    let bin = pg_bin.ok_or_else(|| Failure::from(Code::EngineUnavailable))?.to_string();
    let (fmt, target) = pg_target(dir)?;
    let mut argv = vec![bin];
    argv.extend(fmt);
    argv.extend(["-f".to_string(), "/dev/null".to_string(), vpath(&target)]);
    classify("postgresql", &ops.helper_check(dir, argv, HELPER_TIMEOUT).await?, false)?;
    Ok(1)
}

// ---- volume archive scan (#164) --------------------------------------------------------------------------------------------------------------
struct Member {
    size: u64,
    magic: bool,
}

/// Member name below the `vol/` top directory (the archive was audited: no `..`, no absolute name, no control characters). `None` = the top directory itself.
fn member_key(raw: &[u8]) -> Option<String> {
    let name = String::from_utf8_lossy(raw);
    let p: Vec<&str> = name.split('/').filter(|s| !s.is_empty() && *s != ".").skip(1).collect();
    (!p.is_empty()).then(|| p.join("/"))
}
fn listed(path: &str) -> String {
    path.chars().take(MAX_PATH_LISTED).collect()
}
fn open_archive(path: &Path) -> R<tar::Archive<BufReader<flate2::bufread::GzDecoder<BufReader<std::fs::File>>>>> {
    let f = std::fs::File::open(path).map_err(|_| Failure::from(Code::RestoreFailed))?;
    Ok(tar::Archive::new(BufReader::new(flate2::bufread::GzDecoder::new(BufReader::new(f)))))
}
fn is_regular(ty: tar::EntryType) -> bool {
    ty.is_file() || ty == tar::EntryType::Continuous
}

/// A failing helper run of one SQLite file of a volume archive: exit 0 with stdout other than `ok` is a corruption report, any other non-zero exit is an open error.
/// Only the closed reason and the member path (a name, never content) leave this function; stdout / stderr are dropped.
fn classify_volume(path: &str, out: &super::docker_ops::CheckOut) -> R<()> {
    let reason = match out.code {
        126 | 127 => return Err(Code::EngineUnavailable.into()),
        0 if String::from_utf8_lossy(&out.stdout).trim() == "ok" => return Ok(()),
        0 => "integrity_check_failed",
        _ => "open_failed",
    };
    Err(Failure::with(Code::IntegrityFailed, "sqlite_volume").with_extra(json!({"path": listed(path), "reason": reason})))
}

/// Scan ONE audited volume archive (the staged plaintext `a<i>.tar.gz`, never the restored volume itself) for SQLite files by magic header and check each with
/// `PRAGMA integrity_check` in the helper. Candidates are copied under fixed names (`f<N>/db`, `db-wal`, `db-journal`) into `work`: archive names never become
/// filesystem paths and no link is ever created, so nothing can land outside `work`. `work` must already exist (private, empty).
pub(crate) async fn scan_volume(ops: &dyn DockerOps, staged: &Path, work: &Path, lim: &Limits, bounds: &ScanBounds) -> R<Value> {
    artifact::audit_tar(staged, Some("vol"), lim).map_err(Failure::from)?; // traversal / absolute / write-through-symlink / specials: refused before any copy
    // pass 1: names, sizes and magic of every regular member (nothing written); the last member of a name wins, like an extraction would
    let mut members: BTreeMap<String, Member> = BTreeMap::new();
    let mut symlinks = 0usize;
    for e in open_archive(staged)?.entries().map_err(|_| Failure::from(Code::ArchiveInvalid))? {
        let mut e = e.map_err(|_| Failure::from(Code::ArchiveInvalid))?;
        let ty = e.header().entry_type();
        if ty.is_symlink() {
            symlinks += 1; // never read, never followed, never copied
            continue;
        }
        let Some(key) = member_key(&e.path_bytes()) else { continue };
        if !is_regular(ty) {
            continue;
        }
        let size = e.header().size().map_err(|_| Failure::from(Code::ArchiveInvalid))?;
        let mut head = Vec::with_capacity(16);
        let magic = size >= 16 && e.by_ref().take(16).read_to_end(&mut head).is_ok() && head == SQLITE_MAGIC;
        members.insert(key, Member { size, magic });
    }
    let candidates: Vec<&String> = members.iter().filter(|(_, m)| m.magic).map(|(k, _)| k).collect();
    let size_of = |k: &str| members.get(k).map_or(0, |m| m.size);
    // bounds: a candidate over a bound is skipped with a reason, never a failure
    let mut accepted: Vec<(String, Option<String>, Option<String>)> = Vec::new(); // (db, wal, journal) member keys
    let mut skipped: Vec<(String, &'static str)> = Vec::new();
    let mut budget = 0u64;
    for k in &candidates {
        let (wal, jrn) = (format!("{k}-wal"), format!("{k}-journal"));
        let (wal, jrn) = (members.contains_key(&wal).then_some(wal), members.contains_key(&jrn).then_some(jrn));
        let total = size_of(k) + wal.as_deref().map_or(0, size_of) + jrn.as_deref().map_or(0, size_of);
        let reason = if accepted.len() >= bounds.max_files {
            Some("too_many_files")
        } else if total > bounds.max_file_bytes {
            Some("file_too_large")
        } else if budget.saturating_add(total) > bounds.max_archive_bytes {
            Some("archive_budget")
        } else {
            None
        };
        match reason {
            Some(r) => skipped.push(((*k).clone(), r)),
            None => {
                budget += total;
                accepted.push(((*k).clone(), wal, jrn));
            }
        }
    }
    // pass 2: copy the accepted members under fixed names (bounded by the size read in pass 1)
    if !accepted.is_empty() {
        let mut dest: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
        for (n, (db, wal, jrn)) in accepted.iter().enumerate() {
            dest.insert(db, (n, "db"));
            if let Some(w) = wal {
                dest.insert(w, (n, "db-wal"));
            }
            if let Some(j) = jrn {
                dest.insert(j, (n, "db-journal"));
            }
        }
        for e in open_archive(staged)?.entries().map_err(|_| Failure::from(Code::ArchiveInvalid))? {
            let mut e = e.map_err(|_| Failure::from(Code::ArchiveInvalid))?;
            if !is_regular(e.header().entry_type()) {
                continue;
            }
            let Some(key) = member_key(&e.path_bytes()) else { continue };
            let Some(&(n, leaf)) = dest.get(key.as_str()) else { continue };
            let dir = work.join(format!("f{n}"));
            if !dir.is_dir() {
                std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|_| Failure::from(Code::RestoreFailed))?;
            }
            let mut out = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(dir.join(leaf)).map_err(|_| Failure::from(Code::RestoreFailed))?;
            let want = e.header().size().map_err(|_| Failure::from(Code::ArchiveInvalid))?;
            std::io::copy(&mut e.by_ref().take(want), &mut out).map_err(|err| Failure::from(if err.raw_os_error() == Some(28) { Code::DiskFull } else { Code::ArchiveInvalid }))?;
        }
        normalize(work);
    }
    for (n, (db, _, _)) in accepted.iter().enumerate() {
        let argv = vec![SQLITE_BIN.to_string(), format!("/v/f{n}/db"), SQLITE_PRAGMA.to_string()];
        classify_volume(db, &ops.helper_check(work, argv, HELPER_TIMEOUT).await?)?;
    }
    let skipped_json: Vec<Value> = skipped.iter().take(MAX_SKIPS_LISTED).map(|(p, r)| json!({"path": listed(p), "reason": r})).collect();
    let found = candidates.len();
    let mut res = json!({
        "status": if found == 0 { "no_sqlite" } else if accepted.is_empty() { "skipped" } else { "ok" },
        "sqlite_files": found, "checked": accepted.len(), "skipped_count": skipped.len(), "skipped": skipped_json, "symlinks_ignored": symlinks,
    });
    if found == 0 {
        res["note"] = json!("no_sqlite_found");
    }
    Ok(res)
}

/// `scan_volume` in its own private directory that never outlives the call, whatever the outcome.
pub(crate) async fn verify_volume(ops: &dyn DockerOps, staged: &Path, work: &Path, lim: &Limits, bounds: &ScanBounds) -> R<Value> {
    let r = async {
        make_private_dir(work)?;
        scan_volume(ops, staged, work, lim, bounds).await
    }
    .await;
    let _ = std::fs::remove_dir_all(work);
    r
}

fn bounds_ok(checks: &[CheckRef], volumes: &[usize]) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut seen_vol = std::collections::HashSet::new();
    (1..=100).contains(&(checks.len() + volumes.len())) && checks.iter().all(|c| seen.insert(c.index)) && volumes.iter().all(|i| seen_vol.insert(*i))
}

pub async fn run(env: &RestoreEnv, ops: &dyn DockerOps, pins: &[Pin], t: &Task<'_>, payload: &[u8]) -> R<Value> {
    run_with(env, ops, pins, t, payload, pg_restore_bin()).await
}

/// `pg_bin` injected so unit tests do not depend on the host's PostgreSQL client installation.
pub(crate) async fn run_with(env: &RestoreEnv, ops: &dyn DockerOps, pins: &[Pin], t: &Task<'_>, payload: &[u8], pg_bin: Option<String>) -> R<Value> {
    let (h, b): (super::Header, VerifyBody) = split(payload)?;
    h.check(env)?;
    if h.purpose != Purpose::TestRestore {
        return Err(Code::ModeUnsupported.into()); // only a data-only test restore is engine-checked
    }
    if !super::is_hex64(&b.manifest_sha256) || !bounds_ok(&b.checks, &b.volumes) {
        return Err(Code::PayloadInvalid.into());
    }
    let ws_path = paths::check_task_path(&env.roots, &env.state_dir, &h.workspace)?;
    let mut j = Journal::open(&env.state_dir, &h.restore_id)?;
    j.begin(t.id, t.ty);
    let r = inner(env, ops, pins, t, &h, &b, &ws_path, &mut j, pg_bin.as_deref()).await;
    j.end(t.id, t.ty, r.is_ok());
    r
}

#[allow(clippy::too_many_arguments)]
async fn inner(env: &RestoreEnv, ops: &dyn DockerOps, pins: &[Pin], t: &Task<'_>, h: &super::Header, b: &VerifyBody, ws_path: &Path, j: &mut Journal, pg_bin: Option<&str>) -> R<Value> {
    let started = Instant::now();
    let claim = Claim { restore_id: &h.restore_id, stack_id: &h.stack_id, rp_id: &h.rp_id, project: &h.project, agent_id: &env.agent_id };
    let ws = Workspace::open_owned(ws_path, &claim, t.now)?;
    let json = std::fs::read(ws.stage().join("manifest.json")).map_err(|_| Failure::with(Code::RestoreFailed, "not_staged"))?;
    let sig = std::fs::read(ws.stage().join("manifest.sig")).map_err(|_| Failure::with(Code::RestoreFailed, "not_staged"))?;
    let m = manifest::verify(&json, &sig, pins, &Expect { rp_id: &h.rp_id, stack_id: &h.stack_id, sequence: None, sha256: &b.manifest_sha256, min_sequence: None })?;
    let verify_root = ws.meta().join("verify");
    let r = checks(ops, &ws, &m, b, t, j, pg_bin, &verify_root).await;
    let _ = std::fs::remove_dir_all(&verify_root); // every outcome: nothing of the private copies outlives the task
    r.map(|(done, scans)| {
        let mut res = json!({"checks": done, "seconds": started.elapsed().as_secs()});
        if !b.volumes.is_empty() {
            res["volume_scan"] = json!(scans); // #164: additive, only when the dashboard asked for it
        }
        res
    })
}

#[allow(clippy::too_many_arguments)]
async fn checks(ops: &dyn DockerOps, ws: &Workspace, m: &manifest::ManifestV1, b: &VerifyBody, t: &Task<'_>, j: &mut Journal, pg_bin: Option<&str>, verify_root: &Path) -> R<(Vec<Value>, Vec<Value>)> {
    let mut done = Vec::new();
    let mut ordered: Vec<&CheckRef> = b.checks.iter().collect();
    ordered.sort_by_key(|c| c.index);
    for c in ordered {
        let a = m.artifacts.get(c.index).ok_or_else(|| Failure::from(Code::ManifestMismatch).at(c.index))?;
        let role = manifest::role(a);
        let want = if c.engine == Engine::Sqlite { Role::Sqlite } else { Role::PgDump };
        if role != want {
            return Err(Failure::with(Code::ManifestMismatch, role_name(role)).at(c.index));
        }
        let (sha, staged) = rehash(ws, a, c.index).await?;
        let dir = verify_root.join(format!("a{}", c.index));
        let r: R<usize> = async {
            make_private_dir(&dir)?;
            artifact::extract(&staged, &dir).map_err(Failure::from)?;
            normalize(&dir);
            match c.engine {
                Engine::Sqlite => check_sqlite(ops, &dir).await,
                Engine::Postgresql => check_pg(ops, &dir, pg_bin).await,
            }
        }
        .await;
        let _ = std::fs::remove_dir_all(&dir); // every outcome: the private copy never outlives the check
        let n = r.map_err(|f| f.at(c.index))?;
        let step = format!("verify:{}", c.index);
        j.step(t.id, t.ty, &step, true, Some(&sha));
        done.push(json!({"index": c.index, "engine": if c.engine == Engine::Sqlite { "sqlite" } else { "postgresql" }, "status": "ok", "files": n}));
    }
    // #164: volume archives (opt-in `volumes`): SQLite files inside them are checked on a private copy
    let mut scans = Vec::new();
    let mut vols: Vec<usize> = b.volumes.clone();
    vols.sort_unstable();
    for index in vols {
        let a = m.artifacts.get(index).ok_or_else(|| Failure::from(Code::ManifestMismatch).at(index))?;
        let role = manifest::role(a);
        if role != Role::Volume {
            return Err(Failure::with(Code::ManifestMismatch, role_name(role)).at(index));
        }
        let (sha, staged) = rehash(ws, a, index).await?;
        let lim = Limits::with_inflated(a.plaintext_size.unwrap_or(0).saturating_mul(1024).max(1 << 30)); // the formula `restore_stage` audited with
        let mut scan = verify_volume(ops, &staged, &verify_root.join(format!("v{index}")), &lim, &ScanBounds::DEFAULT).await.map_err(|f| f.at(index))?;
        scan["index"] = json!(index);
        j.step(t.id, t.ty, &format!("verify:vol:{index}"), true, Some(&sha));
        scans.push(scan);
    }
    Ok((done, scans))
}

/// The staged archive of manifest artifact `index` must still be the signed plaintext (closes the gap between stage and verify). Returns (signed sha, staged path).
async fn rehash(ws: &Workspace, a: &manifest::Artifact, index: usize) -> R<(String, PathBuf)> {
    let (Some(sha), Some(size)) = (a.plaintext_sha256.clone(), a.plaintext_size) else { return Err(Failure::with(Code::ChecksumMismatch, "no_expected_hash").at(index)) };
    let staged = staged_file(ws, index);
    if !staged.is_file() {
        return Err(Failure::with(Code::RestoreFailed, "not_staged").at(index));
    }
    match crate::fork::hash::plaintext_hash(&staged).await {
        Ok((s, n)) if s == sha && n == size => Ok((sha, staged)),
        _ => Err(Failure::from(Code::ChecksumMismatch).at(index)),
    }
}
