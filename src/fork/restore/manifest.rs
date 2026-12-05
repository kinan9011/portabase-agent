//! Manifest verification on the agent (DD12, ADR-013, ADR-014 §3). Rust mirror of the dashboard's `ManifestV1` (strict: an unknown key is a rejection),
//! RSA PKCS#1 v1.5 / SHA-256 over the RAW bytes with a PINNED key (effective pins), then the binding to the planned RP and the plan's bound hash.
//! Expected plaintext hashes / sizes / formats come ONLY from here, never from the payload. No canonical-JSON check on the agent: the signature covers
//! the exact bytes (A1 rule), the dashboard checked canonical form before it enqueued.
use super::{Code, R};
use crate::fork::crypto::{Pin, sha256_hex, verify_manifest};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

pub const MAX_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ARTIFACTS: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKind {
    ResticSnapshot,
    ArchiveEnc,
    ArchivePlain,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DumpFormat {
    PgCustom,
    PgDirectory,
}

/// v2 "required but nullable" key: outer `None` = key absent, `Some(None)` = present `null`, `Some(Some(s))` = present string. Plain `Option` cannot tell the two apart.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Artifact {
    pub source_name: String,
    pub engine: String,
    pub archive_kind: ArchiveKind,
    pub dump_format: Option<DumpFormat>,
    pub archive_format_version: Option<u64>,
    pub encrypted: bool,
    pub channel_id: Option<String>,
    pub channel_kind: Option<String>,
    pub location: Option<String>,
    pub generated_id: Option<String>,
    pub size_bytes: Option<u64>,
    pub ciphertext_sha256: Option<String>,
    pub plaintext_sha256: Option<String>,
    pub plaintext_size: Option<u64>,
    pub plaintext_hash_source: String,
    pub required: bool,
    /// v2 only (#139, reader side): signed data, parsed and bounds-checked, NOT to be used before an allow-list exists.
    #[serde(default, deserialize_with = "present")]
    pub resource_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub original_path: Option<Option<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
pub struct Rp {
    pub id: String,
    pub stack_id: String,
    pub stack_name: String,
    pub sequence: u64,
    pub created_at: String,
    pub finalized_at: Option<String>,
    pub verified_at: String,
    pub consistency_level: String,
    pub inventory_version: Option<u64>,
    pub inventory_hash: Option<String>,
    pub required_artifact_count: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
/// Reads manifest v1 AND v2 (the name is kept for the consumers). v1 must not carry the v2-only keys, v2 must carry all of them (see `verify`).
pub struct ManifestV1 {
    pub manifest_version: u8,
    pub kid: String,
    pub signed_at: String,
    pub rp: Rp,
    pub artifacts: Vec<Artifact>,
    /// Kept opaque (it is signed; the engine reads nothing from it in W17-i).
    pub inventory: Option<Value>,
    /// v2 only (#139): same rules as the artifact v2 keys.
    #[serde(default, deserialize_with = "present")]
    pub compose_sha256: Option<Option<String>>,
}

/// What the artifact is, from the VERIFIED manifest only (engine + format), never from the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Files,
    Volume,
    PgDump,
    Sqlite,
    DbOther,
}
pub fn role(a: &Artifact) -> Role {
    if a.engine == "docker-volume" || a.source_name.starts_with("volume_") {
        Role::Volume
    } else if a.dump_format.is_some() || a.engine == "postgresql" {
        Role::PgDump
    } else if a.engine == "sqlite" {
        Role::Sqlite
    } else if a.source_name.starts_with("db_") {
        Role::DbOther
    } else {
        Role::Files
    }
}

pub struct Expect<'a> {
    pub rp_id: &'a str,
    pub stack_id: &'a str,
    /// `None` at `restore_apply` (the sequence is implied by the bound hash).
    pub sequence: Option<u64>,
    /// The hash the plan bound (payload `manifest.sha256` / `manifest_sha256`).
    pub sha256: &'a str,
    pub min_sequence: Option<u64>,
}

fn hex64(s: &str) -> bool {
    super::is_hex64(s)
}

/// Length in UTF-16 code units: zod `.max(n)` on the dashboard counts those, `.chars().count()` (code points) would be laxer for astral characters, so Rust must never be laxer than the TS reader.
fn u16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Per-version strictness of the v2-only keys (#139). v1: none may be present. v2: all present (nullable), with the dashboard's bounds.
fn v2_keys_ok(m: &ManifestV1) -> bool {
    if m.manifest_version == 1 {
        return m.compose_sha256.is_none() && m.artifacts.iter().all(|a| a.resource_key.is_none() && a.original_path.is_none());
    }
    m.compose_sha256.as_ref().is_some_and(|c| c.as_deref().is_none_or(hex64))
        && m.artifacts.iter().all(|a| {
            a.resource_key.as_ref().is_some_and(|k| k.as_deref().is_none_or(|k| (1..=256).contains(&u16_len(k))))
                && a.original_path.as_ref().is_some_and(|p| p.as_deref().is_none_or(|p| u16_len(p) <= 1024))
        })
}

/// Order: size → strict parse → version / bounds → pinned kid → signature → bound hash → RP / stack / sequence → floor. Fail closed; the code says WHY, never what was inside.
pub fn verify(bytes: &[u8], sig: &[u8], pins: &[Pin], e: &Expect) -> R<ManifestV1> {
    if bytes.len() > MAX_BYTES {
        return Err(Code::ManifestInvalid.into());
    }
    let m: ManifestV1 = serde_json::from_slice(bytes).map_err(|_| super::Failure::from(Code::ManifestInvalid))?;
    if !matches!(m.manifest_version, 1 | 2) || m.artifacts.len() > MAX_ARTIFACTS || m.kid.len() != 12 {
        return Err(Code::ManifestInvalid.into());
    }
    let bad = m.artifacts.iter().any(|a| {
        a.source_name.is_empty() || a.source_name.len() > 256 || [&a.ciphertext_sha256, &a.plaintext_sha256].iter().any(|h| h.as_deref().is_some_and(|h| !hex64(h)))
    });
    if bad || !v2_keys_ok(&m) {
        return Err(Code::ManifestInvalid.into());
    }
    let Some(pin) = pins.iter().find(|p| p.kid == m.kid) else { return Err(Code::ManifestUnknownKid.into()) };
    if !verify_manifest(pin, bytes, sig) {
        return Err(Code::ManifestSignature.into());
    }
    // ---- authentic from here ----
    if sha256_hex(bytes) != e.sha256 || m.rp.id != e.rp_id || m.rp.stack_id != e.stack_id || e.sequence.is_some_and(|q| m.rp.sequence != q) {
        return Err(Code::ManifestMismatch.into());
    }
    if e.min_sequence.is_some_and(|min| m.rp.sequence < min) {
        return Err(Code::ManifestMismatch.into());
    }
    Ok(m)
}
