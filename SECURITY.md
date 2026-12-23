# Security Model

## Security boundary and limits

Within a surviving local authority, across client retries, daemon crashes (`SIGKILL`), lost responses, network interruptions, clock jumps, and restarts, `spent` dispatches at most one physical HTTP write request per authorized `(work_key, revision)`.

Four limits bound that guarantee:

- **Wire boundary:** Once request bytes enter the kernel TCP socket, upstream execution is unknown until confirmed by a validated response (`dispatched_unverified`) or independently established via positive lookup or operator attestation (`accepted`).
- **Local durability:** Relies on POSIX `fsync`, SQLite `PRAGMA synchronous = FULL`, and the external witness surviving crashes. Simultaneous loss of both target root and witness requires operator reconciliation.
- **Process isolation:** Single-UID deployments share OS privileges between caller and daemon.
- **Upstream honesty:** `spent` cannot stop an upstream server from duplicating side effects internally after receiving one HTTP request or returning false responses.

Out-of-scope actors: host `root` / `CAP_DAC_OVERRIDE` / kernel compromise, compromised TLS trust roots or malicious upstream servers, simultaneous storage corruption violating `fsync` across both target root and witness, and wall-clock timestamps near `i64::MAX`.

## Accounts, permissions, and sockets

Custody modes:

- **Single-UID (default, root `0700`):** Enforces the duplicate-write fence, route validation, and traffic controls. Does not isolate credentials, `effects.sqlite3`, or `admin.sock` from same-UID processes (`credential_custody: false`, `operator_separation: false`).
- **Two-UID (root `0710`, owned by `controller:agent_group`):** `agent/` is `0750`, `agent.sock` is `0660`, `target.toml` and `effects.sqlite3` are `0600`, and `credential` is `0400`. The agent group must differ from the controller's effective group, and agent processes must connect with a matching peer GID. OS permissions prevent agent UIDs from opening the database, credentials, `admin.sock`, or `~/.spent-targets/`.

Access and filesystem rules:

- Peer authentication uses OS kernel credentials (`SO_PEERCRED` on Linux, `getpeereid` on macOS; other platforms are unsupported). `admin.sock` allows `controller_uid` and optional `operator_uid`; `agent.sock` allows authorized admins and, in two-UID mode, matching `agent_gid`. Clients verify the daemon's peer UID matches the socket owner before transmitting any frame.
- When `operator_uid` differs from `controller_uid`, `admin/` is `0710` and `admin.sock` is `0660` (group-owned by the controller's primary group); delegated operators must also have filesystem traversal to the socket, and separation holds only if agents run under a different UID.
- Changing authority (credentials, `target.toml`, `effects.sqlite3`, witness, `operator_uid`) relies on OS authentication. No RPC reads, exports, or deletes credentials. Exclusivity cannot be enforced if agents also hold direct provider credentials.
- Run `spent check` as the controller before `spent init`. World-accessible roots such as `0755` exit `1` (and report `needs_operator` in `health`). Passing `check` does not verify remote identity or prove two-UID isolation.
- Target roots are canonicalized with a 100-byte socket path bound, hardened internal opens (`effects.sqlite3`, `credential_file`, `agent/`, `admin/`, and the external witness) reject symlinks (`O_NOFOLLOW`/`O_CLOEXEC`), the external witness lives in the `passwd`-resolved controller home (`~/.spent-targets/`, `0700`), and root identity, SQLite file identity, and witness continuity are verified before every admission and on `spent health`.
- Before reading config or credentials, `spent` sets `umask(0o077)`, disables core dumps (`RLIMIT_CORE = 0`), sets `PR_SET_DUMPABLE = 0` on Linux, and installs a redacted panic hook. On macOS, attach restrictions rely on SIP and separate user accounts.

## Credentials and sensitive data

- Exactly two mutually exclusive at-rest sources are supported under `[target.auth]` (both forbidden with `loopback_relay`): `credential_file` (root-relative basename, regular file, controller-owned, exact `0400` or `0600`, `nlink == 1`, `<= 8 KiB`) and `systemd_credential` (basename read from `$CREDENTIALS_DIRECTORY` without following a final symlink and with no local fallback; `spent check` reports `unavailable_outside_service` outside the service).
- Secrets require at least 4 bytes (at most one trailing LF/CRLF; no control characters), live in zeroized memory, and are redacted from errors and debug output. When a credential is loaded in daemon memory, raw secret values and scheme-specific encodings (Base64 for `basic`; percent-encoded forms for `query_param`) are rejected if echoed in upstream responses, `work_key`, request JSON, pause reasons, or attestation text; unbound or paused targets without a loaded credential cannot check echoes, so never place secrets in those inputs. Upstream response headers are discarded except `Retry-After`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset`.
- `scheme = "query_param"` requires `allow_query_secret = true`. The secret is attached only to the ephemeral outbound HTTPS request target and never persisted locally, but upstream services and TLS-terminating intermediaries may log request URLs. Prefer `header` or `basic` when supported.
- Work identity binds `(origin, verified_principal, scope)`, decoupled from credential material. Default `rotation_mode = "pause"` pauses on any credential change until `spent resume`. Opt-in `rotation_mode = "verify_on_change"` (requiring `identity_path` and `identity_pointer`) verifies the candidate against the pinned principal once before atomically activating it; same principal does not guarantee identical OAuth scopes or permissions, and in-flight senders never rotate-and-retry on HTTP 401.
- `effects.sqlite3` stores canonical request payloads, frozen route snapshots, and selected receipts without automatic expiry (`max_work_keys` defaults to `100,000`). Protect database files and backups accordingly.
- `spent run` writes lifecycle records to stderr as `spent event=...` containing only lifecycle state, readiness, orphan recovery counts, or drain outcome. They omit credentials, request bodies, work keys, receipts, and operator reasons. Startup errors may name filesystem paths. Lifecycle records are not an audit log.

## Network and dispatch controls

- Outbound TLS uses `rustls` with `aws-lc-rs` (`X25519MLKEM768` hybrid post-quantum TLS 1.3 with classical fallback). `target.origin` must be canonical `https://host[:port]` with no userinfo, path, query, or fragment.
- Loopback, RFC 1918 private, link-local, CGNAT, multicast, unspecified, and IPv6 ULA/mapped ranges are blocked pre-connect and re-verified on the connected peer address before TLS or HTTP bytes leave the host (unless explicit `loopback_relay` is configured).
- Transport enforces HTTP/1.1 only, `max_redirects(0)`, zero automatic retries, no gzip decompression, and a 1 MiB response cap. Truncated or oversized mutation responses settle as `unknown` while preserving rate-limit headers; read size rejections do not trip the circuit breaker.
- Durable SQLite `IMMEDIATE` admission and atomic external witness persistence strictly precede HTTP dispatch. Origin mismatch blocks all credential-bearing outbound requests. Per-work reconciliation locking prevents overlapping `resolve` operations on the same work.
- IPC uses a server-first binary preface (schema `2`) with monotonic deadlines and bounded frames (`256 KiB` default, `1 MiB` max request; `1.5 MiB` max reply) so overload and shutdown reject before client submission (`exit 2`, not `exit 4`). Rate-limit restrictions use `max(wall_clock, monotonic)` and circuit breakers rebase on restart. Post-dispatch persistence faults latch `storage_fault`, pause admission, and fail closed until restart.

## Running the service

- **File descriptors (`RLIMIT_NOFILE`):** Size open-file limits for both independent IPC pools (`max_connections` on `agent.sock`, `max(max_connections, 8)` on `admin.sock`), outbound sockets, SQLite WAL files, the witness, and listeners. Descriptor exhaustion during continuity checks latches `storage_fault` without dispatching writes; raise the limit, restart, and inspect `spent health` before resuming.
- **systemd templates (requires systemd `>= 242`):** Both `--systemd` and `--systemd-user` use `Type=notify` (`NotifyAccess=main`), signaling `READY=1` only after `agent.sock` and `admin.sock` are bound and listening (including when `unbound` or `paused`) and `STOPPING=1` on graceful drain; unusually high `request_timeout_ms` values may require a matching `TimeoutStartSec`. `--systemd` assumes `spent`, `spent-ops`, and `spent-clients` accounts/groups and a writable `/var/lib/spent/.spent-targets` matching the `spent` user's home (`ProtectHome=yes` makes a home-directory target unsuitable for the unmodified unit). `--systemd-user` targets unprivileged single-UID user services (duplicate-write fence only, no credential or operator isolation from same-UID processes; filesystem ownership and permissions determine custody, and persistence across logout depends on `loginctl enable-linger`).
- **launchd template:** Uses `KeepAlive` and documents multi-UID account settings in comments; it does not set `UserName`/`GroupName` or a persistent stderr log path automatically.
- **Shutdown:** `SIGTERM`/`SIGINT` stop new admissions, unlink sockets, and drain active senders and IPC handlers up to `shutdown_grace_ms` (`1..=25000`; templates set `35s` stop timeout). Interrupted `admitted` attempts recover as `unknown` on restart. Forced `SIGKILL` does not emit a final lifecycle record.

## Authority backup

1. Pause admission (`spent pause --reason backup`) and wait for active senders to settle.
2. Record `canonical_root` from `spent check`, and `authority_uuid` and `dispatch_seq` from `spent health`.
3. Stop the daemon cleanly (`SIGTERM`) and prevent automatic restart during the backup.
4. Capture a consistent SQLite backup (`sqlite3 .backup` or post-checkpoint copy) and copy the matching witness file from `~/.spent-targets/`.
5. Store backups with the same confidentiality and access controls as the target root; keep credentials separate from operational logs.

## Authority recovery

**Stale-pair warning:** A matching database and external witness prove consistency between those two files, not freshness. Restoring an older matching pair can silently erase knowledge of later dispatches.

- Never run the original authority and a restored copy concurrently, and keep callers isolated until recovery completes.
- Preserve any surviving newer external witness; never delete or fabricate a witness to bypass a continuity error (`witness.dispatch_seq > db.dispatch_seq` or UUID mismatch).
- Restore the target directory at its original canonical path with controller ownership and `0700`/`0710` permissions (`target.toml` and `effects.sqlite3` `0600`).
- After startup, run `spent health` and `spent list --admin --unresolved`, reconcile any uncertain or unverified recent operations against the upstream provider, and run `spent resume` only after reconciliation.

## Verification

- **Crash corpus (`tests/crash_corpus.rs`):** Real child-daemon `SIGTERM`/`SIGINT`/`SIGKILL`, witness double-crash, stale-database restore, and caller-kill scenarios against wire-only local fixtures.
- **Stateful simulator (`tests/stateful_sim.rs`):** Seeded randomized sequences over SQLite, external witness, and concurrent lookups asserting at-most-once wire dispatch per `(work_key, revision)`.
- **Security and fixture suites (`tests/security_hardening.rs`, `tests/local_fixture.rs`):** Custody, sentinel redaction, CLI/IPC bounds, PQ TLS, traffic/breaker behavior, and wire-correlated lookups.
- **Kani bounded verification (`formal/kani/`):** Harnesses covering the evidence lattice, disposition precedence, breaker/rate-limit math, IP guard, IPC classification, drain cutoff, and rotation guards.

Source-checkout verification commands:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo kani --manifest-path formal/kani/Cargo.toml --jobs 4 --output-format terse
cargo audit --deny warnings
```

Bundled examples (`examples/github.toml`, `examples/stripe.toml`) are locally schema- and fixture-validated; local tests do not establish live third-party provider compatibility.
