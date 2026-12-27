# Changelog

All notable changes to `spent` are documented in this file.

## [v0.3.0] - 2026-12-26

At-most-once HTTP write dispatch for agents with optional field bounds (`body_bounds`), validation-only `work_key_template`, finite non-renewing `[allowance]`, and OS-authenticated two-UID operator `approval` — with clean-break storage, witness, and IPC v3 contracts and zero new dependencies.

### Action Required
- **Clean-break machine contracts (zero silent migration):** `v0.3.0` uses SQLite `PRAGMA application_id = SPNT` + `PRAGMA user_version = 2` with structural `sqlite_schema` verification, `SPENT-WITNESS-2` external checkpoints, and IPC protocol v3 (`SPNT\x03`). Existing `v0.2.x` databases, witnesses, and `schema = 1` configs fail closed without modifying durable state. Drain and reconcile existing `v0.2.x` authorities, remove any legacy `schema = 1` key from `target.toml`, and initialize fresh `v0.3.0` target directories via `spent check && spent init`.
- **Rust library callers (`spent::ipc`):** `AgentRequest` and `AdminRequest` now use closed `AgentListScope` / `AdminListScope` enums and explicit `InspectWork` / `InspectApproval` / `Approve` / `Deny` variants; `protocol_schema` is removed from `capabilities`.

### For Agents
- **Strict request bounds (`body_bounds`) and key templates (`work_key_template`):** Per-route `min_int`, `max_int`, `max_bytes`, and `enum` bounds enforce strict scalar validation (`body_bound_violation`, exit `1`). Optional validation-only `work_key_template` rules verify caller-supplied `--work-key` values match required request parameters (`work_key_mismatch`, exit `1`) while preserving replay-before-policy precedence (`Phase A`) for already-settled works.
- **Finite, non-renewing `[allowance]`:** Optional `[allowance.admissions]` and homogeneous `[allowance.sum]` ceilings cap cumulative admitted requests and summed integer fields. Allowance debits at admission and never refunds or auto-renews; settled replays, reads, pending approvals, and denials consume zero allowance.
- **Approval-aware `call`, `inspect`, and `preview`:** Calls triggering route `approval` freeze the credential-free request without sending HTTP bytes and return exit `2` (`approval_pending`, `next: "inspect"`). `spent inspect <work_key>` returns a composite work + active approval view (never leaking private operator denial reasons on `agent.sock`). `spent preview <route> [--work-key KEY]` reports template validation, approval requirement, and proposed allowance debit offline.

### For Operators
- **OS-authenticated two-UID operator approval (`approve`, `deny`, `inspect --approval-ref`, `list --pending-approvals`):** Routes declaring `[routes.<name>.approval]` (`ttl_secs` with optional strict `>` `above` threshold) require non-zero `target.operator_uid` and two-UID `0710` custody in `check`, `init`, and `run`. Operators review frozen credential-free requests via `spent inspect --approval-ref <ref>` and dispatch verified requests directly from the daemon via `spent approve <ref> --confirm [--wait SECS]` (or block via `spent deny <ref> --reason TEXT`, permitted even while `paused`).
- **Live allowance limit tuning & operational health:** Allowance ceilings live in `target.toml` (only cumulative usage and the pinned sum domain persist in SQLite); adjusting limits and restarting takes effect immediately with zero DB write and without invalidating pending approvals. `spent health` reports `admission_seq`, remaining `allowance`, `approvals` counts/bytes, and `clock_discontinuity`.
- **Monotonic clock safety & drift invalidation:** Backward wall-clock steps exceeding `5` seconds latch `clock_discontinuity` and block approval transitions; `spent resume` atomically invalidates all retained `'pending'` approval rows (including derived-`expired` rows) and resets the high-water clock. Policy, operator, binding, or credential drift invalidates pending approvals cleanly.
- **Diagnostic approval event:** `spent run` emits non-blocking `spent event=approval_pending approval_ref=... route=... expires_at_unix=...` on stderr when a new approval is durably created (zero payload, `work_key`, or secret bytes).

### Security & Verification
- **Minimal footprint:** Zero new Cargo dependencies (`aws-lc-rs` hybrid post-quantum TLS key exchange + SHA-256; `#![forbid(unsafe_code)]` everywhere outside `src/os.rs`, zero explanatory comments in `src/`).
- **Verified release gates:** 33 real-process crash corpus groups (`tests/crash_corpus.rs`), expanded blind-wire-oracle stateful simulation (`tests/stateful_sim.rs`), comprehensive custody/clean-break/hardening suite (`tests/security_hardening.rs`), 25/25 Kani bounded-verification harnesses (`formal/kani/`), CI-validated `examples/stripe.toml` and `examples/github.toml`, and clean RustSec audit.

### Install
- Source (Rust 1.96+): `cargo install spent --locked`
- Prebuilt archives attached below: `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), and `aarch64-apple-darwin`.

### Verify
- Linux archives and SPDX SBOM: `sha256sum -c SHA256SUMS`
- macOS archive: `shasum -a 256 -c spent-v0.3.0-aarch64-apple-darwin.tar.gz.sha256`
- Build provenance (run once per artifact):
  - `gh attestation verify spent-v0.3.0-x86_64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.3.0-aarch64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.3.0-aarch64-apple-darwin.tar.gz -R tomismeta/spent`

[README](https://github.com/tomismeta/spent/blob/v0.3.0/README.md) · [SECURITY](https://github.com/tomismeta/spent/blob/v0.3.0/SECURITY.md) · [Changelog](https://github.com/tomismeta/spent/blob/v0.3.0/CHANGELOG.md)

## [v0.2.1] - 2026-12-24

Higher read, replay, and concurrent-IPC throughput with tighter memory bounds and local file/transport hardening — zero new dependencies, zero SQLite/config schema changes, and IPC protocol schema v2 preserved.

### Action Required
None for standard deployments. If an existing `target.toml` explicitly sets `Connection` or `Accept-Encoding` headers, is a symlink, or exceeds `1 MiB`, remove those headers and replace `target.toml` with a regular file before upgrading.

### For Agents
- **~3x faster live reads:** Safe read routes reuse outbound HTTP/TLS configuration and skip redundant SQLite writes on clean unchanged responses (`~9k–16k` req/s in local 2-vCPU loopback benchmarks) while keeping single-shot `Connection: close`, zero redirects, zero retries, and IP guards intact.
- **~2x faster replays and inspections under concurrency:** Settled write replays (`~16k–25k` req/s) and `spent inspect` lookups (`~25k` req/s at 1,500 works) scale cleanly under concurrent agent bursts without spawning a fresh OS thread per connection.
- **Fail-closed response encoding:** Outbound requests explicitly send `Accept-Encoding: identity` and reject compressed or non-UTF-8 `Content-Encoding` responses without reading the body or reflecting header values (`unsupported_content_encoding` exit `3` on reads; `unknown` exit `4` on mutations).

### For Operators
- **Tight memory and thread bounds under load:** Separate, bounded idle-expiring agent and admin worker pools reclaim burst threads and SQLite memory back to idle baseline (`~6 MB` idle / `~10–11 MB` post-burst RSS, `3` idle threads) while preserving immediate `connection_limit` rejection and sub-millisecond `admin.sock` non-starvation under agent flood.
- **Uniform local file-custody guards:** `target.toml` (across `run`, `init`, `check`, and `preview`), `effects.sqlite3` pre-checks, and external witnesses all open non-blocking without following symlinks and enforce regular-file and `1 MiB` config bounds, preventing symlink redirection or planted-FIFO hangs.
- **Clean authority lock release & shutdown teardown:** Authority lock files explicitly unlock after SQLite closes, and settlement/drain waits for background sender threads to release daemon handles before returning.

### Security & Verification
- **Minimal footprint:** Zero new dependencies, zeroized auto-growing transport buffers, `#![forbid(unsafe_code)]` everywhere outside `src/os.rs`, and `Cargo.toml` package metadata aligned with `README.md`.
- **Verified release gates:** 112+ Rust tests (real-process crash corpus, seeded fault simulation, security hardening), 17/17 Kani formal harnesses, clean RustSec audit, live GitHub API qualification, and `rust-macos` CI pinned to `macos-26-intel` across push, dispatch, and scheduled runs.

### Install
- Source (Rust 1.96+): `cargo install spent --locked`
- Prebuilt archives attached below: `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), and `aarch64-apple-darwin`.

### Verify
- Linux archives and SPDX SBOM: `sha256sum -c SHA256SUMS`
- macOS archive: `shasum -a 256 -c spent-v0.2.1-aarch64-apple-darwin.tar.gz.sha256`
- Build provenance (run once per artifact):
  - `gh attestation verify spent-v0.2.1-x86_64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.2.1-aarch64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.2.1-aarch64-apple-darwin.tar.gz -R tomismeta/spent`

[README](https://github.com/tomismeta/spent/blob/v0.2.1/README.md) · [SECURITY](https://github.com/tomismeta/spent/blob/v0.2.1/SECURITY.md) · [Changelog](https://github.com/tomismeta/spent/blob/v0.2.1/CHANGELOG.md)

## [v0.2.0] - 2026-12-22

Deployment, operator recovery, and custom-API onboarding improvements with zero new dependencies, zero SQLite/config schema changes, and IPC protocol schema v2 preserved.

### Action Required
- **Rust library callers (`spent::ipc`):** `AgentRequest` and `AdminRequest` are now `#[non_exhaustive]` and `AdminRequest::List` was added; downstream exhaustive `match` expressions require a wildcard arm. Existing variant construction and IPC wire schema v2 remain compatible (older daemons fail closed with exit `3` / `invalid_request` on `list --admin`).
- **Systemd service units:** Generated `--systemd` and `--systemd-user` units now use `Type=notify` with `ExecStart=":<bin>"` (requires systemd `>= 242`).

### For Operators
- **Admin-socket listing (`spent list --admin`):** Query unresolved and historical works over `admin.sock` even when `agent.sock` is saturated or isolated from a delegated `operator_uid`; health and capacity directives now point to `spent list --admin --unresolved`.
- **Offline dry-run request preview (`spent preview <route>`):** Project effective destination URL, spent-managed application headers, and encoded JSON/form/empty body from `target.toml` without opening credentials, SQLite, witnesses, sockets, or the network (only credential-derived values become placeholders; static headers, prefixes, parameters, and bodies print verbatim, excluding transport framing and admission checks).
- **Linux `Type=notify` readiness (`NOTIFY_SOCKET`):** Signals `READY=1` behind a zero-admission-window startup gate once both sockets are listening (including `unbound` and `paused` states) and `STOPPING=1` on graceful drain.
- **Single-UID user service template (`spent service --systemd-user`) & path escaping:** Generates an unprivileged `systemd --user` template alongside hardened `--systemd`, with strict path validation (`%` specifier escaping, `:` command prefix preventing `$VAR` expansion, and control/quote/non-UTF-8 rejection).

### Documentation & Verification
- **Docs & onboarding:** Synced `README.md` with `spent.sh`, consolidated tool-harness `work_key` ownership, `next`-action rules, positive lookup semantics, direct-HTTPS/WebPKI scope, and an inline custom REST API mapping checklist.
- **CI, release lanes & crash regression:** Decoupled Linux, macOS, and crates.io release lanes on immutable resolved commit SHAs, added overlapping-caller `in_flight` to settled replay coverage in `tests/crash_corpus.rs`, and added Linux `NOTIFY_SOCKET` and `spent preview` hardening tests.

### Install
- Source (Rust 1.96+): `cargo install spent --locked`
- Prebuilt archives attached below: `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), and `aarch64-apple-darwin`.

### Verify
- Linux archives and SPDX SBOM: `sha256sum -c SHA256SUMS`
- macOS archive: `shasum -a 256 -c spent-v0.2.0-aarch64-apple-darwin.tar.gz.sha256`
- Build provenance (run once per artifact):
  - `gh attestation verify spent-v0.2.0-x86_64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.2.0-aarch64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.2.0-aarch64-apple-darwin.tar.gz -R tomismeta/spent`

[README](https://github.com/tomismeta/spent/blob/v0.2.0/README.md) · [SECURITY](https://github.com/tomismeta/spent/blob/v0.2.0/SECURITY.md) · [Changelog](https://github.com/tomismeta/spent/blob/v0.2.0/CHANGELOG.md)

## [v0.1.0] - 2026-12-22

Initial public release of `spent` — a local at-most-once HTTP write boundary for agents.
Config schema v1 / SQLite state schema v1.

### Action Required
None.

### For Agents
- **At-most-once writes:** `spent call` requires an explicit `--work-key` on every mutation, persists intent before sending bytes, and replays the recorded receipt instead of dispatching a second write.
- **Deterministic recovery contract:** Uniform JSON on stdout and closed exit codes `0..=4` with a closed `next` action (`done`, `inspect`, `retry_same_request`, `fix_input`, `operator_required`).
- **Safe reads and preflight:** Read routes pass through with secret scrubbing and zero SQLite write overhead; `spent capabilities` exposes the exact route schema before calling.

### For Operators
- **Fail-closed credential custody:** Credentials live outside agent context (`credential_file` or `systemd_credential`), stay zeroized in memory, and are checked against strict permissions (`0600` / `0700`) via `spent check` and `spent health`.
- **Two-socket privilege split:** Separate `agent.sock` and `admin.sock` (with optional `operator_uid` peer-credential checks) isolate calling agents from pause, resume, and resolve authority.
- **Explicit ambiguity resolution:** Crashes or timeouts mid-flight fence further writes until verified by upstream lookup or explicitly resolved (`spent resolve --replace`).

### Security & Verification
- **Transport and footprint:** Single Rust + bundled-SQLite binary using `aws-lc-rs` hybrid post-quantum TLS (`X25519MLKEM768`) and SHA-256; `#![forbid(unsafe_code)]` everywhere outside `src/os.rs`.
- **Verified release gates:** 104 Rust tests (real-process crash corpus, seeded blind-oracle fault simulation, security hardening), 17/17 Kani formal harnesses, and clean RustSec audit.

### Install
- Source (Rust 1.96+): `cargo install spent --locked`
- Prebuilt archives attached below: `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), and `aarch64-apple-darwin`.

### Verify
- Checksums: `sha256sum -c SHA256SUMS`
- Build provenance: `gh attestation verify spent-v0.1.0-*.tar.gz -R tomismeta/spent`

[README](https://github.com/tomismeta/spent/blob/v0.1.0/README.md) · [SECURITY](https://github.com/tomismeta/spent/blob/v0.1.0/SECURITY.md) · [Changelog](https://github.com/tomismeta/spent/blob/v0.1.0/CHANGELOG.md)
