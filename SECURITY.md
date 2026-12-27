# Security Model

## Security boundary and limits

Within a surviving local authority, across client retries, daemon crashes (`SIGKILL`), lost responses, network interruptions, clock jumps, and restarts, `spent` dispatches at most one physical HTTP write request per authorized `(work_key, revision)` for configured HTTP operations.

Four limits bound that guarantee:

- **Wire boundary:** Once request bytes enter the kernel TCP socket, upstream execution is unknown until confirmed by a validated response (`dispatched_unverified`) or independently established via positive lookup or operator attestation (`accepted`).
- **Local durability:** Relies on POSIX `fsync`, SQLite `PRAGMA synchronous = FULL` + `PRAGMA fullfsync = ON`, and the external witness surviving crashes. Simultaneous loss of both target root and witness requires operator reconciliation.
- **Process isolation:** Single-UID deployments enforce configured bounds, allowances, and the write fence mechanically against a *confused* agent, **not** against a *malicious* agent running as the same UID (which can edit `target.toml`, read credentials or SQLite, restart the daemon, or access `admin.sock`). Non-bypassability requires OS-enforced two-UID custody.
- **Upstream honesty:** `spent` cannot stop an upstream server from duplicating side effects internally after receiving one HTTP request or returning false responses.

Out-of-scope actors: host `root` / `CAP_DAC_OVERRIDE` / kernel compromise, a compromised controller UID (including in 3-account delegated-operator setups — the controller UID owns SQLite, `target.toml`, credentials, and the external witness), compromised TLS trust roots or malicious upstream servers, simultaneous storage corruption violating `fsync` across both target root and witness, and wall-clock timestamps near `i64::MAX`.

## Accounts, permissions, and sockets

Custody modes:

- **Single-UID (default, root `0700`):** Enforces the duplicate-write fence, route validation, `body_bounds`, `work_key_template`, `[allowance]`, and traffic controls against a confused caller. Does not isolate credentials, `effects.sqlite3`, or `admin.sock` from same-UID processes (`credential_custody: false`, `operator_separation: false`). Cannot be used with route `approval`.
- **Two-UID (root `0710`, owned by `controller:agent_group`):** `agent/` is `0750`, `agent.sock` is `0660`, `target.toml` and `effects.sqlite3` are `0600`, `credential` is `0400`, and `~/.spent-targets/` is `0700`. The agent group must differ from the controller's effective group, and agent processes must connect with a matching peer GID. OS permissions prevent agent UIDs from opening the database, config, credentials, `admin.sock`, or `~/.spent-targets/`.

### Two-UID setup (Linux)

2-account topology (`spent` is both controller and approving operator; `agent` calls `agent.sock` with primary effective group `spent-clients`, because `SO_PEERCRED` matches the connecting process's effective GID rather than supplementary groups):

```sh
sudo groupadd --system spent-clients
sudo useradd --system --home-dir /var/lib/spent --create-home --shell /usr/sbin/nologin spent
sudo usermod -aG spent-clients spent
sudo usermod -g spent-clients agent   # or invoke the agent with `sudo -u agent -g spent-clients ...` / systemd `Group=spent-clients`
sudo chmod 0711 /var/lib/spent        # allow agent traversal to /var/lib/spent/stripe/agent/agent.sock
sudo install -d -o spent -g spent-clients -m 0710 /var/lib/spent/stripe
sudo install -d -o spent -g spent -m 0700 /var/lib/spent/.spent-targets
sudo install -o spent -g spent -m 0600 examples/stripe.toml /var/lib/spent/stripe/target.toml
sudo install -o spent -g spent -m 0400 /path/to/stripe.credential /var/lib/spent/stripe/credential
# Set target.operator_uid = $(id -u spent) (or a third dedicated operator UID) and enable [routes.*.approval]
sudo -u spent spent --root /var/lib/spent/stripe check
sudo -u spent spent --root /var/lib/spent/stripe init
```

### Two-UID setup (macOS)

Create dedicated local accounts (`spentctrl` as controller/operator and `spentagent` with primary group `spentclients`, since `getpeereid` checks the connecting process's primary effective GID; add `spentctrl` to `spentclients` so the daemon can `chgrp` `agent/`):

```sh
OP_UID=$(id -u spentctrl)
sudo chmod 0711 /Users/spentctrl
sudo install -d -o spentctrl -g spentclients -m 0710 /Users/spentctrl/spent-stripe
sudo install -d -o spentctrl -g staff -m 0700 /Users/spentctrl/.spent-targets
sudo install -o spentctrl -g staff -m 0600 examples/stripe.toml /Users/spentctrl/spent-stripe/target.toml
sudo install -o spentctrl -g staff -m 0400 /path/to/stripe.credential /Users/spentctrl/spent-stripe/credential
# Set operator_uid = $OP_UID in target.toml before check/init
sudo -u spentctrl spent --root /Users/spentctrl/spent-stripe check
sudo -u spentctrl spent --root /Users/spentctrl/spent-stripe init
```

### Approval separation and peer authentication

- Peer authentication uses OS kernel credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS; other platforms are unsupported), matching the connecting process's effective UID and primary effective GID (not supplementary groups). `admin.sock` allows `controller_uid` and optional `operator_uid`; `agent.sock` allows authorized admins and, in two-UID mode, matching `agent_gid`. Clients verify the daemon's peer UID matches the socket owner before transmitting any frame.
- Any authority with at least one route declaring `[routes.<name>.approval]` fails closed in `spent check`, `spent init` (before creating any file/DB/witness), and `spent run` (before binding sockets or probing) unless:
  1. `target.operator_uid` is explicitly set and non-zero.
  2. Runtime custody is `TwoUid` with private `0600`/`0400` config/DB/credential files and a controller-owned `0700` witness anchor directory.
- On approval-bearing authorities, `controller_uid` and `operator_uid` are forbidden from submitting agent-originated mutations over `agent.sock` (`exit 3`, `unauthorized`; reads and `capabilities` remain allowed).
- `spent approve`, `spent deny`, and `spent resolve --replace` on approval-bearing routes require `peer_uid == operator_uid && peer_uid != caller_uid`, enforced in the daemon handler and inside the `BEGIN IMMEDIATE` storage transaction (plus guarded SQL `WHERE` clauses on `approve`/`deny` and a DDL `CHECK` constraint on `denied` rows).
- On `spent approve`, the daemon re-verifies the canonical `frozen_request_json` digest (`spent.frozen_request.v1\0`), `policy_digest`, live `binding_fp`, live `credential_fp`, `[allowance]` headroom, and work state inside `BEGIN IMMEDIATE`, atomically deletes the pending approval row, commits the witnessed admission, and dispatches the verified request directly — the operator authorizes the frozen request; the caller cannot substitute a different request after approval, and no transferable agent token is minted.
- When `operator_uid` differs from `controller_uid` (3-account delegated-operator setup), `admin/` is `0710` and `admin.sock` is `0660` (group-owned by the controller's primary group); delegated operators must also have filesystem traversal to the socket, and separation holds only if agents run under a different UID.
- Changing authority (credentials, `target.toml`, `effects.sqlite3`, witness, `operator_uid`) relies on OS authentication. No RPC reads, exports, or deletes credentials. Exclusivity cannot be enforced if agents also hold direct provider credentials.
- Target roots are canonicalized with a 100-byte socket path bound, hardened internal opens (`effects.sqlite3`, `credential_file`, `agent/`, `admin/`, and the external witness) reject symlinks (`O_NOFOLLOW`/`O_CLOEXEC`), the external witness lives in the `passwd`-resolved controller home (`~/.spent-targets/`, `0700`), and root identity, SQLite file identity, and witness continuity are verified before every witnessed transition and on `spent health`.
- Before reading config or credentials, `spent` sets `umask(0o077)`, disables core dumps (`RLIMIT_CORE = 0`), sets `PR_SET_DUMPABLE = 0` on Linux, and installs a redacted panic hook. On macOS, attach restrictions rely on SIP and separate user accounts.

## Clock and discontinuity safety

- Approval expiry uses monotonic `effective_now = max(wall_now_unix, durable_clock_high_water_unix, anchor_unix + elapsed_mono_secs)`.
- Every witnessed transition persists `clock_high_water_unix`, including when `approve` or `deny` observes and refuses an expired approval (preventing post-observation resurrection). Read-only `inspect` and `list` never mutate SQLite.
- A backward wall-clock step exceeding `5` seconds (or a non-positive wall clock) at startup or runtime latches `clock_discontinuity`, refusing approval creation, consumption, and denial (`exit 3`, `clock_discontinuity`).
- Running `spent resume` after correcting the host clock atomically invalidates every retained row whose stored state is `'pending'` (including retained derived-`expired` rows), clamps any retained `'denied'` rows stamped ahead of the corrected wall clock to at most their TTL window, resets `clock_high_water_unix` to the current wall clock, and clears the latch in one witnessed transition.

## Credentials and sensitive data

- Exactly two mutually exclusive at-rest sources are supported under `[target.auth]` (both forbidden with `loopback_relay`): `credential_file` (root-relative basename, regular file, controller-owned, exact `0400` or `0600`, `nlink == 1`, `<= 8 KiB`) and `systemd_credential` (basename read from `$CREDENTIALS_DIRECTORY` without following a final symlink and with no local fallback).
- Secrets require at least 4 bytes (at most one trailing LF/CRLF; no control characters), live in zeroized memory, and are redacted from errors and debug output. Raw secrets and scheme-specific encodings (Base64 for `basic`; percent-encoded forms for `query_param`) are rejected if echoed in upstream responses, `work_key`, request JSON, pause reasons, denial reasons, or attestation text. Credentials never enter `frozen_request_json` or `inspect --approval-ref`.
- Private operator denial reasons (`spent deny --reason`) are stored in SQLite and returned only on `admin.sock`, never on `agent.sock`.
- `scheme = "query_param"` requires `allow_query_secret = true`. The secret is attached only to the ephemeral outbound HTTPS request target and never persisted locally, but upstream services and TLS-terminating intermediaries may log request URLs. Prefer `header` or `basic` when supported.
- Work identity binds `(origin, verified_principal, scope)`, decoupled from credential material. Default `rotation_mode = "pause"` pauses on any credential change until `spent resume`. Opt-in `rotation_mode = "verify_on_change"` verifies the candidate against the pinned principal once before atomically activating it; credential drift invalidates pending approvals.
- `effects.sqlite3` stores canonical request payloads, frozen route snapshots, approval records (bounded to `64` live pending, `128` retained, `8 MiB` total frozen bytes, `256 KiB` per row), and selected receipts without automatic work expiry (`max_work_keys` defaults to `100,000`). Protect database files and backups accordingly.
- `spent run` writes diagnostic stderr lines as `spent event=...` (`starting`, `recovered`, `listening`, `lifecycle`, `approval_pending`, `draining`, `stopped`). They omit credentials, request bodies, work keys, receipts, and operator reasons, and are not an audit log.

## Network, storage, and IPC controls

- Outbound TLS uses `rustls` with `aws-lc-rs` hybrid post-quantum TLS key exchange (`X25519MLKEM768` with classical fallback). `target.origin` must be canonical `https://host[:port]` with no userinfo, path, query, or fragment.
- Loopback, RFC 1918 private, link-local, CGNAT, multicast, unspecified, and IPv6 ULA/mapped ranges are blocked pre-connect and re-verified on the connected peer address before TLS or HTTP bytes leave the host (unless explicit `loopback_relay` is configured).
- Transport enforces HTTP/1.1 only, `max_redirects(0)`, zero automatic retries, `Accept-Encoding: identity` (rejecting compressed responses), and a 1 MiB response cap. Truncated or oversized mutation responses settle as `unknown` while preserving rate-limit headers.
- Storage uses SQLite `PRAGMA application_id = SPNT`, `PRAGMA user_version = 2`, 7 `STRICT` tables, and exact `sqlite_schema` structural verification before WAL activation (leaving mismatched databases untouched), paired with external `SPENT-WITNESS-2` checkpoints covering `authority`, `allowance`, and `approvals` with chained `prev_witness_digest`.
- Durable SQLite `IMMEDIATE` admission and atomic external witness persistence strictly precede HTTP dispatch, followed by a final pre-send gate checking storage fault, drain state, origin, lifecycle, binding epoch, credential generation, and clock discontinuity.
- IPC uses a server-first binary preface (`SPNT\x03`, `SPRQ`/`SPRP` markers) with monotonic deadlines and bounded frames (`256 KiB` default, `1 MiB` max request; `1.5 MiB` max reply). Overload and shutdown reject before client submission (`exit 2`, not `exit 4`).

## Running the service

- **File descriptors (`RLIMIT_NOFILE`):** Size open-file limits for both independent IPC pools (`max_connections` on `agent.sock`, `8` on `admin.sock`), outbound sockets, SQLite WAL files, the witness, and listeners.
- **systemd templates (requires systemd `>= 242`):** Both `--systemd` and `--systemd-user` use `Type=notify` (`NotifyAccess=main`), signaling `READY=1` only after sockets are listening and `STOPPING=1` on graceful drain. `--systemd` emits `User=spent`, `Group=spent-ops`, and `SupplementaryGroups=spent-clients`, plus `/var/lib/spent/.spent-targets`; create the `spent-ops` system group (`sudo groupadd --system spent-ops`) before starting the unmodified unit, or adjust `Group=` in the generated unit to match your controller's primary group. `--systemd-user` is single-UID only (duplicate-write fence against a confused caller; no isolation from same-UID processes).
- **Shutdown:** `SIGTERM`/`SIGINT` stop new admissions, unlink sockets, and drain active senders and IPC handlers up to `shutdown_grace_ms` (`1..=25000`; templates set `35s` stop timeout). Interrupted `admitted` attempts recover as `unknown` on restart.

## Authority backup

1. Pause admission (`spent pause --reason backup`) and wait for active senders to settle.
2. Record `canonical_root` from `spent check`, and `authority_uuid` and `admission_seq` from `spent health`.
3. Stop the daemon cleanly (`SIGTERM`) and prevent automatic restart during the backup.
4. Capture a consistent SQLite backup (`sqlite3 .backup` or post-checkpoint copy) and copy the matching witness file from `~/.spent-targets/`.
5. Store backups with the same confidentiality and access controls as the target root; keep credentials separate from operational logs.

## Authority recovery

**Stale-pair warning:** A matching database and external witness prove consistency between those two files, not freshness. Restoring an older matching pair can silently erase knowledge of later dispatches, allowance usage, or denials.

- Never run the original authority and a restored copy concurrently, and keep callers isolated until recovery completes.
- Preserve any surviving newer external witness; never delete or fabricate a witness to bypass a continuity error (`witness continuity mismatch`).
- Restore the target directory at its original canonical path with controller ownership and `0700`/`0710` permissions (`target.toml` and `effects.sqlite3` `0600`).
- After startup, run `spent health`, `spent list --admin --unresolved`, and `spent list --pending-approvals`, reconcile any uncertain operations against the upstream provider, and run `spent resume` only after reconciliation.

## Verification

- **Crash corpus (`tests/crash_corpus.rs`):** 32 real-process groups covering `SIGTERM`/`SIGINT`/`SIGKILL`, witness double-crash, stale-database restore, approval creation/denial/consumption crashes, concurrent last-allowance races, policy/credential drift invalidation, `aborted_local` approval retry with `Idempotency-Key` parity, live allowance limit bumps, and clock-rollback invalidation across `resume`.
- **Stateful simulator (`tests/stateful_sim.rs`):** Seeded randomized sequences over SQLite, external witness, bounds, templates, allowances, approvals, concurrent lookups, and restarts asserting at-most-once wire dispatch per `(work_key, revision)`, monotonic `admission_seq` and `sum_used`, and one-shot approval consumption.
- **Security and fixture suites (`tests/security_hardening.rs`, `tests/local_fixture.rs`):** Two-UID custody enforcement, denial-reason privacy, sentinel redaction, CLI/IPC bounds, clean-break format/schema/witness/protocol negative checks, PQ TLS, traffic/breaker behavior, and wire-correlated lookups.
- **Kani bounded verification (`formal/kani/`, 25 harnesses):** Verifies exact properties across the evidence lattice, disposition and Phase A precedence, approval one-shot state transitions, strict `i64` body bounds, injective `work_key_template` parsing under terminators, checked `i64` allowance debit monotonicity and ceiling deltas, strict approval threshold (`>`), two-UID operator authorization separation, monotonic approval clock and inclusive expiry/reset, breaker/rate-limit math, non-public IPv4/IPv6 blocking, IPC preface/post-submit classification, drain cutoff, bodyless entity dispatch, query-auth opt-in, and credential-rotation activation guards.

Source-checkout verification commands:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo kani --manifest-path formal/kani/Cargo.toml --jobs 4 --output-format terse
cargo audit --deny warnings
```

Bundled examples (`examples/github.toml`, `examples/stripe.toml`) are locally schema- and fixture-validated; local tests do not establish live third-party provider compatibility.
