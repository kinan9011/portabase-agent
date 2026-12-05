# Fork agent task channel (feature `fork-stacks`)

Fork-only code lives in `src/fork/`; the stock build (`cargo build`) contains none of it. Design + risk list: vault ADR-007 (restore architecture + agent channel, W15).

* Build the fork agent: `cargo build --release --features fork-stacks` (Docker: `--build-arg CARGO_FEATURES=fork-stacks`).
* Enable: `FORK_CHANNEL_ENABLED=true` and `FORK_CHANNEL_BUNDLE_FILE=/path/to/bundle` (the enrolment bundle shown ONCE by the dashboard; file mode **0600**, never argv). Optional: `FORK_CHANNEL_STATE_FILE` (default `$DATA_PATH/fork-channel-state.json`), `FORK_CHANNEL_POLL_SECONDS` (2–300, default 5).
* The channel is **https only**. The single exemption (fork lab) needs `FORK_ALLOW_INSECURE_LOOPBACK=true` **and** a loopback host (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`); it logs a warning on every start. A plain-HTTP LAN dashboard (e.g. `http://192.168.8.32:8887`) is refused: put the dashboard behind TLS first.
* Tasks are RSA-signed by the dashboard and verified against the public key **pinned in the bundle**; unsigned, forged, expired, replayed, rolled-back, foreign or unknown-type tasks are refused. After a dashboard database rollback or a suspected compromise: **re-enrol** the agent (new bundle).
* Upstream hooks (registry `scripts/fork/patch-registry.txt`): A01 `src/main.rs`, A02 `Cargo.toml`, A03 `src/services/backup/uploader.rs`, A04 `docker/Dockerfile`. Check: `bash scripts/fork/check-patches.sh`.
* Tests: `cargo test --features fork-stacks fork::`.

## Channel maintenance tasks (W15b, ADR-007 A11/A12)

Capability `channel-maint.v1`. Three signed task types, the **only** types that may change the agent's credential or trusted keys (each is verified like every other task first: pinned key, agent/enrolment, seq, expiry, payload hash):

* `pin_add` — trust one more dashboard public key (RSA SPKI PEM; the `kid` must equal the first 12 hex of SHA-256(SPKI DER); at most 8 pins).
* `pin_revoke` — stop trusting a key. Refused for the key that signed the task and for the last remaining pin.
* `rotate_credential` — switch to a new credential (`fork.<agent_id>.<43 base64url>`). The dashboard keeps the old one valid until the agent proves the new one.

Effects are written **first** to the replay state file (`FORK_CHANNEL_STATE_FILE`, mode 0600, atomic rename, fail closed) and only then used; a failed write changes nothing and reports `failed:state_unavailable`. The state file therefore now holds the rotated credential and runtime-added pins: keep its directory **outside any backed-up volume**. The bundle file itself is never rewritten (mount it `:ro`). Effective pins = bundle pins − revoked + added; 0 or more than 8 effective pins, or a stored pin that no longer parses, makes the channel refuse to start. Re-enrolling (new `enroll_id`) resets all of it and is the universal cure.

K2 (dashboard signing key) rotation: generate the new pair offline → `pin_add(new public key)` to every agent → swap `server_private.pem` on the dashboard and restart → `pin_revoke(old kid)` (now signed by the new key). Re-enrol stays the fallback.

## Fork agent image (W15b)

* Build locally, by digest: `bash scripts/fork/build-image.sh` (Docker buildx, `docker/Dockerfile` target `prod`, `--build-arg CARGO_FEATURES=fork-stacks`, one platform, default `linux/amd64`). It loads the image into the local engine, writes `target/fork-image/image.oci.tar` and records `target/fork-image/image.json` (OCI manifest digest, local image id, git rev, Dockerfile SHA-256, features, platform, buildx version). It never talks to a registry.
* `.github/workflows/fork-image.yml` (`workflow_dispatch` only, `contents: read`, no secrets, no registry access) runs the same script for `linux/amd64` and `linux/arm64` and uploads `image.json` + the OCI archive as artifacts.

### Local build record (not published)

| field | value |
|---|---|
| image tag (local) | `portabase-agent-fork:1.25.2-fork-a440e2ce66d0` (also tagged `portabase-agent-fork:w15b-lab`) |
| OCI manifest digest | `sha256:03dbb148ed2c275b9a181c060d16e53b100c6357bcd97d8b7ebd1365cbff5879` |
| git rev (agent) | `a440e2ce66d0e4ee14621e795e33d22bb5bf8d5a`, clean tree |
| cargo features / platform | `fork-stacks` / `linux/amd64` |
| built | 2026-11-07, buildx v0.36.1 |
| published | **no** (local build; release procedure below) |

### Publishing (releases)

Tag main as `<upstream version>-fork.<n>` (version part = `Cargo.toml` version), e.g. `git tag -a 1.26.3-fork.1 -m 1.26.3-fork.1 && git push origin 1.26.3-fork.1`. `.github/workflows/fork-release.yml` builds both platforms with `build-image.sh`, copies each OCI archive to `ghcr.io/<owner>/portabase-agent:<tag>-<arch>` with `skopeo copy --preserve-digests` (fails if the registry digest differs from `image.json`), then publishes the multi-arch tags `<tag>`, `<version>-fork`, `latest` and a GitHub release with the per-arch `image.json` records. `GITHUB_TOKEN` only. First publish: set the GHCR package to Public once (GitHub -> Packages). Deploy by `@sha256:<digest>` (the release notes show it). New upstream sync => `<new version>-fork.1`; fork-only fix => bump `.n`. Manual publishing (skopeo / crane) stays possible; `fork-image.yml` is still build-only.

## Restore target configuration (W17-i, ADR-007 A13)
An agent becomes a **restore target** only when its host is configured for it. Until then it is a plain backup agent: it does **not** report `restore.target.v1`, the dashboard's restore planner blocks with `target_capability_missing`, and any restore task is refused by the agent (`capability_missing`).

| Env var | Meaning |
|---|---|
| `FORK_ALLOWED_PATH_ROOTS` | Colon list of absolute directories restores may write under (default empty = not a restore target). Each must exist, be a real directory (no symlink in the path), and must not be, contain or lie under `/`, `/etc`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `/boot`, `/usr`, `/bin`, `/sbin`, `/lib*`, `/root`, `/var/lib/docker`, the docker socket or the agent state directory. One invalid root disables the whole feature (one log line). |
| `FORK_HOST_ROLE` | `test` (default) or `production`. A task whose plan says `production` is refused on a `test` host (`host_role_mismatch`); a `production` task also needs the dashboard's `production_target` approval (`approval_missing`). A production restore therefore needs the dashboard approval **and** this explicit host-side opt-in. |
| `FORK_ARTIFACT_HTTP_HOSTS` | Comma list of exact artifact hosts that may be fetched over plain `http` (default empty = https only; e.g. a LAN MinIO). Redirects are never followed. |

Requirements: the Docker socket is mounted (restores create labelled volumes and run hardened helper containers from the agent's own image), and **every root is bind-mounted into the agent container at the same host path** (`-v /srv/restore:/srv/restore`): the agent proves it at start of every stage with a probe file read back through a helper container (`root_not_shared` otherwise), because compose bind sources are *host* paths.

What the four tasks do (all signed, target-addressed, idempotent per `restore_id`, bounded by a deadline, heartbeating while they run):
`restore_probe` (roots, free space, workspace state) · `restore_stage` (verify the signed manifest with a pinned key, download each artifact with a size cap and no redirects, decrypt, compare SHA-256/size with the manifest, audit the tar, extract into the planned destinations) · `restore_apply` (labelled Docker volumes/networks, sqlite file placement, non-PostgreSQL dump unpack) · `restore_cleanup` (removes only resources carrying this run's `restore_id` + `agent_id` labels, and the workspace only if `.portabase/owner.json` carries this run). PostgreSQL restore, compose render and `compose_up` arrive with W17-ii. The signed manifest is read in version 1 or 2 (#139; each strict, `manifest_invalid` otherwise): v2 adds `compose_sha256`, per-artifact `resource_key` and `original_path` (required, nullable, lengths in UTF-16 units); the agent parses and bounds-checks them but does not use them yet. The agent's journal and replay state live next to the channel state file (`${DATA_PATH:-/config}`); keep that directory out of any backed-up volume.

`restore_cleanup` never removes a container the D29 guard protects (agent, Portabase/Arcane, docker-socket mounters, `FORK_PROTECTED_CONTAINERS`). When such a container (or any foreign one) still holds an owned volume or network, the rest of the cleanup still runs and the task fails with `protected_container` (`container_conflict` if no holder is protected), detail `volume_in_use` / `network_in_use`, and an extra `leftovers` object (`volumes` / `networks`, each entry `{name, holders, protected}` with full container ids) plus the `removed` counts: the operator detaches or removes the holder by hand. `docker_unavailable` is reserved for a daemon that cannot be reached (no answer or HTTP 5xx); an already-gone resource (404) counts as removed.

`restore_verify` (data-only test restore) re-hashes each staged archive against the signed manifest and runs the engine's own reader in a hardened helper (no network, caps dropped, read-only rootfs, helper label). Besides `checks[]` (`sqlite` / `postgresql` artifacts) the request may carry an optional `volumes` list of manifest indices of staged **volume** archives (#164; absent = unchanged behaviour and no `volume_scan` in the result; `checks` may then be empty, `checks` + `volumes` ≤ 100). Each listed archive is re-audited (no `..`, absolute or out-of-`vol/` member, nothing written through a symlink), then scanned for SQLite files by the 16-byte magic header (`SQLite format 3\0`; the extension is irrelevant). Candidates are copied under fixed names (`f<N>/db`, plus `db-wal` / `db-journal` siblings) into a private directory under the workspace (never the restored volume, never an archive-supplied path, symlink members are ignored and counted) and checked with `PRAGMA integrity_check`; the directory is removed in every outcome. Bounds: 32 SQLite files per archive, 2 GiB per file (with its wal/journal), 8 GiB copied per archive; a candidate over a bound is **skipped with a reason** (`too_many_files` / `file_too_large` / `archive_budget`), never a failure. Result (additive): `volume_scan: [{index, status: ok|no_sqlite|skipped, sqlite_files, checked, skipped_count, skipped: [{path, reason}] (≤ 32), symlinks_ignored, note: "no_sqlite_found" (only when none was found)}]`. A corrupt or unopenable file fails the task with the existing code `integrity_failed`, detail `sqlite_volume`, `artifact` = the manifest index, and extra `path` (member path inside the archive, without the `vol/` prefix) and `reason` (`integrity_check_failed` | `open_failed`); engine output is never returned or logged.

The agent reports the capability `test-restore.volume-scan.v1` exactly when it reports `test-restore.v1` (never without it, never as a runner); the dashboard sends `volumes` only to agents reporting both, and the capability is deliberately not part of the signed `requires` (`restore_verify` still requires `restore.target.v1` + `test-restore.v1`).

After a successful `restore_db` the staged plaintext PostgreSQL archives that task consumed (`.portabase/stage/a<index>.tar.gz`, only a regular file of that exact name) are deleted and the result carries `stage_cleanup: {removed, failed}`. A failed deletion never fails the restore; a failed `restore_db` keeps the staged files for the retry. The signed manifest, other staged artifacts and restored bind mounts are never touched.

## Compose (W17-ii)

`compose.render.v1` is reported only on a restore target (`FORK_ALLOWED_PATH_ROOTS`, Docker socket) whose image is the **fork overlay** (`docker/fork/Dockerfile`: Docker Compose v5.4.0 pinned by SHA-256 per architecture, the build fails closed on a mismatch) and whose own container id / image id the agent can resolve.

- `FORK_PROTECTED_CONTAINERS` — comma list of container names or 64-hex ids that `compose up` must never touch (in addition to the agent itself, Portabase / Arcane images (`getarcaneapp/*` on any registry, incl. v3 `manager` and `agent`) and every container that mounts the Docker socket). An invalid entry disables the capability.
- The agent refuses (`container_conflict`) to start a project whose name or `container_name`s collide with a container it does not own; it never stops, renames or recreates a foreign container.
- Images are built **locally only** (`bash scripts/fork/build-image.sh`, `published: false`). Never `docker push` from this script; publishing is a manual owner step.
- Private-registry images cannot be pulled (the agent has no registry credentials): `compose_failed`.

## Settle probe (#149) — `restore_settle_probe`

Read-only task: wait a bounded settle window after `compose_up`, then report which containers of the restored compose project are up. It is a separate task type (not an extension of `compose_up`, which mutates and has a 30-minute deadline), so an agent without it answers `unsupported_type` and the dashboard never sends it without the capability.

**Capability** `restore.settle-probe.v1`: reported exactly when `compose.render.v1` is (restore enabled and compose ok), directly after it; never by a runner. It IS part of the task's signed requires: `restore_settle_probe` → `["restore.target.v1", "compose.render.v1", "restore.settle-probe.v1"]`, and the type is targeted (its envelope must name this agent, like every restore-class type).

**Payload**: the standard restore header (the same 12 keys as `compose_up`: `v`, `restore_id`, `plan_id`, `plan_hash`, `stack_id`, `rp_id`, `purpose`, `mode`, `host_role`, `approvals`, `workspace`, `project`, checked by the agent exactly like every restore task, including the project-name rule) plus a strict body (unknown key ⇒ `payload_invalid`):
- `settle_seconds`: optional integer `0..=120`, default `30`.
- `expected_services`: optional array of at most 64 distinct service names (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`).

The payload never carries a container id, path, command or docker argument.

**Behaviour**: validate everything (any violation ⇒ `payload_invalid`, no wait, no Docker call); `ping` the daemon (down ⇒ `docker_unavailable`, before waiting); sleep `settle_seconds` (holds no file, lock or container, so a cancel or the 5-minute executor deadline just drops it; the lease heartbeat runs as for every long task); list containers and keep only those labelled with this `restore_id` + this agent + `com.docker.compose.project=<project>` and not helpers (the same ownership filter as `compose_up`; a foreign or production container is never read); inspect each (at most 64). It never starts, stops, restarts, creates or removes anything.

**Result** (succeeded; closed shape, every key always present):
```json
{"project": "app", "settle_seconds": 30,
 "services": [{"service": "web", "replica": 1, "state": "running", "health": "healthy", "restart_count": 0, "exit_code": null}],
 "missing": ["worker"], "ignored": 0, "truncated": false, "all_up": false}
```
- `state`: `running | restarting | paused | created | exited | dead | removing`. `health`: `none | starting | healthy | unhealthy` (`none` = no healthcheck).
- `restart_count`: integer clamped to `0..=1000000`. `exit_code`: integer, only for `exited` (else `null`). `replica`: compose container number `1..=999`, else `0`.
- `services`: at most 64, sorted by (service, replica); `truncated` is `true` when the project had more. `missing`: the `expected_services` with no container (at most 64). `ignored`: containers that vanished before inspect or carried an unknown status/health/service label.
- `all_up` is `true` only when nothing is missing, ignored or truncated, at least one container was reported, and every one is `running` with health `none` or `healthy`.
- No container id, name, image, label, env, mount, command or log is ever returned. Result size is below 10 KiB.

An unhealthy, restarting or exited service is a **succeeded** probe with an honest result, never a task failure. Failures use existing codes only: `payload_invalid`, `mode_unsupported` / `host_role_mismatch` / `approval_missing` (header policy), `docker_unavailable`, `restore_failed` (the daemon answered no), `not_in_project` with detail `no_containers` (no container of this restore in the project), `deadline_exceeded`.

**Honesty rule**: a probe shows that the containers were up (and healthy, where they define a healthcheck) at one moment. It never proves that the restored data is correct, and the dashboard must not present it as "restore-tested".

## Host facts (#141) — `restore_host_facts`

Read-only task: report the facts the dashboard's restore planner keeps `null` today (`PlanInputV1.target.facts.arch`, `free_disk_bytes`, `image_platforms`; D-W16-8). It is a separate task type, not an extension of `restore_probe`: `restore_probe` writes a probe file into every root and starts a helper container, and its `arch` uses Rust names (`x86_64`). An agent without the new type answers `unsupported_type`, and the dashboard never sends it without the capability.

**Capability** `restore.host-facts.v1`: reported exactly when `restore.target.v1` is, directly after it; never by a runner. It needs neither Compose nor the test-restore tools. It IS part of the task's signed requires: `restore_host_facts` → `["restore.target.v1", "restore.host-facts.v1"]`. The type is targeted: its envelope must name this agent, like every restore-class type. Deadline: 2 minutes (the `restore_probe` deadline).

**Payload** (strict; any violation ⇒ `payload_invalid` before any Docker call). There is no restore header, because the facts are needed before a plan or `restore_id` exists:
```json
{"v": 1, "images": ["postgres:16", "ghcr.io/org/app:1.2.3@sha256:<64 hex>"]}
```
- `v`: must be `1`. `images`: required array (may be empty) of at most 64 distinct image references. Unknown keys are rejected.
- Reference grammar: 1–512 bytes; the first byte is `[A-Za-z0-9]`; every byte is in `[A-Za-z0-9._/:@-]`; no `..`; no `//`. This excludes whitespace, quotes, `? # %`, shell metacharacters and every non-ASCII byte.
- The dashboard's inventory allows any reference up to 512 characters. The dashboard must filter references with this grammar and leave the others out (their platforms stay unknown). One bad reference fails the whole task.
- A reference is used only as the `docker image inspect` name (a Docker API path segment). It is never passed to a shell. Nothing is pulled and no registry is contacted.
- The payload never carries a path: the measured paths are the agent's own `FORK_ALLOWED_PATH_ROOTS`.

**Result** (succeeded; closed shape, every key always present):
```json
{"arch": "amd64", "free_disk_bytes": 53687091200, "free_disk_reason": null,
 "images": [{"ref": "postgres:16", "state": "present", "platforms": ["amd64"]},
            {"ref": "ghcr.io/org/app:1.2.3@sha256:…", "state": "absent", "platforms": null}]}
```
- `arch`: the agent build's architecture as a Docker name, `amd64 | arm64`, else `null`. There is no catch-all value, because the planner compares `arch` with `image_platforms` by string equality.
- `free_disk_bytes`: integer, bytes available to unprivileged users (`statvfs` `f_bavail × f_frsize`). It is the minimum over all allowed roots. It is `null` with `free_disk_reason: "statvfs_failed"` when any root cannot be measured; `free_disk_reason` is `null` otherwise.
- **Scope: the allowed roots only.** Every artifact is downloaded and staged into a workspace under one of them, so this is the space for downloaded artifacts. The Docker data root is NOT measured: the agent cannot see it without a mount or a helper container. A volume restore also consumes Docker-root space, so the dashboard must word this fact as "space for downloaded artifacts", never as covering Docker volumes.
- `images`: one entry per payload reference, in payload order. `ref` echoes the validated reference.
- `state` is one of:
  - `present`: the image is in the LOCAL store with OS `linux` and an architecture in `amd64 | arm64 | arm | 386 | ppc64le | s390x | riscv64`. `platforms` is then that one architecture. The variant (`arm/v7`, `arm64/v8`) is ignored.
  - `absent`: not in the local store (`compose_up` would pull it). `platforms` is `null`, so the dashboard should leave the reference out of `image_platforms`.
  - `platform_unknown`: another OS, or an unknown or empty architecture. `platforms` is `null`.
  - `docker_unavailable`: the daemon did not answer `ping` (then no inspect runs at all), or one inspect failed with an error other than 404. `platforms` is `null`.
- Docker being down is a succeeded task with `docker_unavailable` entries; `arch` and `free_disk_bytes` are still answered. Failure codes are only `payload_invalid` and `deadline_exceeded`.
- No env, label, id, digest, path (not even the root paths), mount or command is ever returned. Result size: at most about 37 KiB (64 × 512-byte references), below the dashboard's 64 KiB result cap.

**Honesty rule**: the facts are a snapshot at probe time. Free space and the local image store can change before the restore runs, so the agent's own checks at stage time (`disk_full`) remain authoritative. `arch` is the agent binary's build target: an agent running under emulation reports its own architecture, not the daemon's. The local store reports one platform per image; a multi-platform store shows only its default variant.

## Stop-during-backup (quiesce) — W17b, ADR-007 A15

The agent can stop selected containers of ONE compose project while the dashboard copies files / volumes, then start them again. **Off by default, three switches:**
the dashboard flag `FORK_QUIESCE_ENABLED`, a per-stack enable by a system administrator on the dashboard, and **this host**: set on the agent container

| Variable | Meaning |
|---|---|
| `FORK_QUIESCE_ENABLED=true` | Host owner opt-in. Without it the agent never reports `quiesce.v1` and refuses every quiesce task (`capability_missing`). |
| `FORK_QUIESCE_MAX_STOP_SECONDS` | Hard cap of the stop window on this host, 60–3600, default 1800. The agent restarts the containers when it elapses, whatever the dashboard says. |
| `FORK_PROTECTED_CONTAINERS` | Extra protected containers (names or 64-hex ids). The agent's own container, Portabase / agent / Arcane images and any container that mounts the Docker socket are always protected. |

Needs the Docker socket (`-v /var/run/docker.sock:/var/run/docker.sock`) and **a restart policy on the agent container (`unless-stopped`/`always`)**: if the host reboots or the agent is killed during a window, only the agent's boot replay starts the containers again (Docker does not restart containers that were stopped through the API).

**What it guarantees.** A journal (`<state dir>/fork-quiesce/<task>.json`, 0600, never inside a volume) is written before the first stop. At every agent start — even when the task channel is disabled or its bundle is broken — journaled containers that were running before and are not running now are started again, in reverse stop order, verified one by one (running, healthy when a healthcheck exists, still running after a 3 s settle). The agent-local deadline uses the monotonic clock and does not depend on the dashboard. Only containers named in the agent's own journal are ever started.

**What it refuses (whole task, nothing stopped):** a container outside the stack's compose project; the agent / Portabase / Arcane / a Docker-socket mounter anywhere in that project; an ambiguous or changed container id; a running second copy of a chosen service; paused / restarting containers; containers owned by a restore.

**Manual recovery.** If the dashboard is gone and the agent cannot start a container: `docker ps -a --filter label=com.docker.compose.project=<project>`; the containers it stopped are listed (names, ids) in the journal file in the agent's state volume; `docker start <id>`. Removing the journal file afterwards clears the `quiesce_pending` block.

## Mirror runner (W21 runner role, W22a-f1 mirror engine — ADR-008, ADR-007 A17)
A host started with `FORK_HOST_ROLE=runner` reports `runner.v1` (probe-only: `runner_probe`, W21). With a valid `FORK_MIRROR_ROOT` it also reports `mirror.v1` and executes the nine signed `mirror_*` task types; it
refuses every restore / compose / quiesce type (`role_forbidden`), and every non-runner refuses the mirror types.

| Variable | Meaning |
|---|---|
| `FORK_HOST_ROLE=runner` | the runner role (`RestoreEnv::from_env` never accepts it: a runner never takes the production restore path) |
| `FORK_MIRROR_ROOT` | the ONE directory mirrors live in (default on the dashboard side `/srv/portabase-mirrors`); it must be bind-mounted at the SAME path into the agent container (`root_not_shared` otherwise), canonical, not a system path, not containing the state dir |
| `FORK_ARTIFACT_HTTP_HOSTS` | exact artifact hosts that may be fetched over plain http (lab only; https otherwise) |
| `EDGE_KEY` | the instance master key is decoded from it **on a mirror-enabled runner** (staging production archives needs it): the realised residual R-W21-1 (ADR-008 §12, Kanzo #201) |

`mirror.v1` needs: Docker answers, the pinned Compose CLI, the agent's own container id, `FORK_MIRROR_ROOT` shared with the daemon, a decodable master key. Anything missing = one log line, no capability, probe-only runner.
Task types (payload contract = dashboard `mirror/payload-schema.ts`, shared signed vectors `src/fork/tests/restore_vectors.json`): `mirror_probe|stage|apply|render` reuse the W17 executors under a mirror header (purpose `mirror`, host role `runner`, no approvals, project `pbm-…`);
`mirror_finalize` (the Rust port of the W20 `applyMirrorSpec`, vectors `runner/corpus/compose-mirror-vectors.json` byte-identical to the dashboard's, + seed custody `<ws>/.portabase/mirror/seed` 0600) writes `<ws>/.portabase/mirror/out.json`
and uploads only the value-free FINAL policy view; `mirror_db` (credential resets over stdin, then the dumps), `mirror_up`, `mirror_check` (health + app smoke from the mirror's own access network) use only `out.json` and refuse
`final_view_mismatch` when its policy view differs from the hash the dashboard approved; `mirror_wipe` removes everything of one revision (owner labels + own agent id) and re-lists (`wipe_incomplete` on any leftover). `mirror_stop` (W23) stops (never removes) the running containers of one revision (owner labels + own agent id) and re-lists: any still running is `stop_incomplete`; its data stays so `mirror_up` can bring the mirror back.

`mirror_route` (W24) keeps one stable private access port per mirror. The runner runs ONE forwarder container per mirror (`pbm-route-<mirror_id>`, the agent's own image started as `app pbm-route /route/upstream` — hook A05 in `src/main.rs`, a no-op for every other start): user 65534, `cap_drop ALL`, `no-new-privileges`, read-only rootfs, 64 MiB / 64 pids, no log driver, published ONLY on `127.0.0.1:<route_port>`, attached to ONE network (the active revision's `<project>_pbm_access`), reading `<root>/pbm-route-<mirror_id>/upstream` (`<container>:<port>`, written by atomic `rename`) per new connection (≤ 256 connections, 5 s connect timeout, nothing logged). `switch` swaps the upstream file, re-creates the forwarder on the target network (Docker refuses to re-attach a container whose creation-time network was removed — ADR-017 R-W24-9), verifies the result and smokes THROUGH the forwarder from a helper on the target network (`route_smoke_failed` on failure); `remove` deletes only a container labelled `route=<mirror_id>` + this agent and a directory whose `route.json` marker matches, then re-lists (`route_incomplete` on a leftover); a foreign container or directory (`route_not_owned`) is never touched. A refresh revision's `mirror_finalize` may carry `seed_from` (the active revision's workspace): the runner copies that revision's seed (0600, never uploaded, never overwritten) so the test credentials survive; any problem is `seed_invalid`. `mirror_probe` also reports `mem_available_bytes` (`/proc/meminfo`; null if unreadable) for the dashboard's capacity preflight.
Lab (Flow D): `dev/fork-lab/runner/w22a.sh` + `src/fork/__tests__/e2e/w22a-mirror-lab.test.ts` in the dashboard repo. Real-VM proof (#125) is PENDING-HUMAN.
