# Changelog

All notable changes to `spent` are documented in this file.

## [v0.4.0] - 2026-12-28

Complete write authority for agents with validated HTTP `402` business refusals, permanent approval tombstones and caller withdrawal (`withdraw`), explicit non-executed work closeout (`resolve --close`), closed nested JSON object selectors (RFC 6901), implicit-unit sum allowances, unified operator action queues (`list --admin --needs-action`), cursor pagination, and a clean-break `contract_version: 1` JSON envelope — with zero new dependencies.

### Action Required
- **Clean-break machine contracts (zero silent migration):** `v0.4.0` uses SQLite `PRAGMA application_id = SPNT` + `PRAGMA user_version = 3` (8 `STRICT` tables including `work_tombstones` and persisted `works.(action_basis, attempt_count, local_abort_count)`), `SPENT-WITNESS-3` external checkpoints binding a unified append-only `(seal_seq, seal_commitment)` chain across tombstones and work closeouts, IPC protocol v4 (`SPNT\x04`), and a `contract_version: 1` JSON envelope (`{contract_version, exit_code, next, error?, retry_after?, data?}` — removing top-level `ok`, `status`, `replayed`, and `directive`; moving `replayed` to `data.replayed`; replacing flat string `error` with `{"code", "message"}`). Existing `v0.3.x` authorities fail closed without modifying durable state; follow the `v0.3.x` cutover steps in [README.md](https://github.com/tomismeta/spent/blob/v0.4.0/README.md#upgrading-from-v03x).
- **CLI, config & JSON contract deltas from `v0.3.x`:**
  - `resolve --accepted` / `--acceptance-id` are renamed to `--executed` / `--execution-id` (old flags rejected with exit `1`); `[routes.<name>.lookup].acceptance_id_pointer` is renamed to `execution_id_pointer`.
  - Work and attempt states use explicit vocabulary: `dispatched_unverified` → `http_success_validated`, `accepted` → `execution_confirmed` (with `execution_source`: `route_lookup` or `operator_attestation`), `unknown` → `outcome_unknown`, plus new `http_refusal_validated` and `not_executed_closed`.
  - `spent inspect <work_key>` on an unknown key now exits `3` (`error.code = "not_found"`, `next = "fix_input"`) rather than exiting `0` with `{work: null, approval: null}`.
  - All `spent list` modes (`--pending-approvals`, `--unresolved`, `--needs-action`, default) emit unified `data.items` (replacing `data.works` and `data.approvals`).
  - Kernel `EACCES` socket/root denials now exit `3` (`error.code = "permission_denied"`, `next = "operator_required"`) instead of exit `2` (`daemon_unavailable`).
  - `spent deny <ref>` requires non-blank `--reason TEXT`, and `spent approve` / `spent resolve` (`--executed`, `--not-executed`, `--close`, `--replace`) require `--confirm` (exit `1`, `invalid_arguments` if omitted).
- **Rust library callers (`spent::ipc`):** `IpcResponse` now carries `{contract_version, exit_code, next, error: Option<IpcError>, retry_after, data}`; `AgentRequest::Withdraw`, `AdminRequest::{ResolveExecuted, ResolveClose}`, `AdminListScope::NeedsAction`, `Approve.wait_secs`, `ResolveNotExecuted.close`, and `cursor` fields on `List`/`InspectWork` were added.

### For Agents
- **Validated HTTP `402` business refusals (`[routes.<name>.refusal]`):** Routes declaring `statuses = [402]` and exact typed scalar `assert_json` predicates settle matching declines deterministically as `http_refusal_validated` (`exit 3`, `error.code = "upstream_refused"`, `next = "done"`, `data.http_status = 402`, `data.replayed = false` first / `true` on replay, zero unresolved burn, permanent allowance debit, `--replace` refused with `next = "done"`). Non-matching `402` responses remain `outcome_unknown` (exit `4`).
- **Caller withdrawal (`spent withdraw <work_key> --approval-ref <ref>`):** Original callers can permanently withdraw their own pending approval with exact anti-ABA `approval_ref`, freeing approval buffer capacity immediately while sealing a permanent `withdrawn` tombstone into the witness chain. Repeated identical withdrawals exit `0` (`next: "done"`); resubmitting the key exits `3` (`approval_withdrawn`, `next: "done"`); withdrawing already-admitted work exits `3` (`withdraw_refused`, `next: "inspect"`).
- **Closed nested JSON selectors (RFC 6901) & structured params:** `body_allowed`, `body_required`, `body_bounds`, `work_key_template`, `[allowance.sum]`, and `[routes.<name>.approval].above` now accept precompiled RFC 6901 JSON pointers (e.g. `"/payment/amount"`) on JSON routes with strict closed nested object ownership (undeclared sibling keys inside owned objects rejected). Query/body names support structured syntax (brackets/dots/colons) and path placeholders allow hyphens.
- **Implicit-unit sum allowances & native `approve --wait`:** `[allowance.sum]` supports operator-asserted `implicit_unit = "usd_cents"` (omitting `unit_field`/`unit_value`, reported as `unit_mode = "implicit"` in `health`) alongside body-field units for homogeneous APIs without an explicit currency field. `spent call` and `spent approve --confirm --wait SECS` settle natively in the daemon without client polling loops.
- **Unified traffic continuation, post-TLS gate & exact lookup:** Triggering requests after a `verify_on_change` probe wait one bounded legal pacing slot instead of spurious `min_spacing` self-deferral; a post-TLS pre-wire gate rechecks pause, lifecycle, credential, binding, clock, traffic, and live custody before HTTP byte 0; delayed echoes of rotated-out credentials are redacted; positive lookup requires exact HTTP `200` and discovers contradictions across historical attempts.

### For Operators
- **Unified operator queue & cursor pagination:** `spent health` reports O(1) maintained `data.actions` counts (`pending_approvals`, `unresolved_works`, `replacement_required`, `blocked_works`, `in_flight`, `retryable_works`) and `data.actions.authority` blockers alongside `credential_rotations_since_start` and `last_binding_verified_unix`. `spent list --admin --needs-action [--limit N] [--cursor TOKEN]` returns a unified paginated queue across actionable works (including `latest_attempt_ref` for immediate `resolve`) and standalone pending approvals plus `data.authority`. All `list` modes support opaque authority/filter/viewer-bound `--cursor` paging (`{items, next_cursor, has_more}`), and `spent inspect --admin <work_key> [--cursor TOKEN]` pages evidence in 100-row pages with `peer_uid`-bound cursors.
- **Three-account VFS custody, fd-free WAL/SHM hardening & wakeable accept loops:** Supports three-account (`0711` root with disjoint `0710` `admin/` & `agent/` subdirs, `0660` sockets) and two-UID (`0710`) custody with fail-closed non-`NotFound` stat checks, exact `0600`/`0400`/`0700`/socket validation, live custody drift revalidation, read-only pre-open sidecar validation + fd-free `fchmodat` WAL/SHM tightening, and wakeable dual accept loops (`~1.2 ms` median idle `SIGTERM` drain).
- **Explicit work closeout (`spent resolve --not-executed --close` / `--close`):** Operators can atomically confirm non-execution and permanently close a work, or close an already `not_executed` or exclusively `aborted_local` work via standalone `--close`, transitioning it to `not_executed_closed` (replays exit `3`, `work_closed`, `next: "done"`) and sealing the closeout into the witness chain.
- **Permanent denials without approval-lane DoS:** `spent deny` writes a permanent tombstone in `work_tombstones` and frees `approvals` buffer space immediately, eliminating retained-approval saturation while preventing evicted denial replay.
- **Static credential header warnings & config bounds:** `spent check` emits non-fatal warnings when static headers contain likely credential names; `[target.limits]` enforces explicit upper bounds on all knobs.

### Security & Verification
- **Minimal footprint:** Zero new Cargo dependencies (`aws-lc-rs` hybrid post-quantum TLS key exchange + SHA-256; `#![forbid(unsafe_code)]` everywhere outside `src/os.rs`, zero explanatory comments in `src/`).
- **Verified release gates:** Executable golden contract fixtures (`tests/contract_golden.rs`, `tests/fixtures/*.json`), 30/30 Kani bounded-verification harnesses (`formal/kani/`), 8-projection refinement checks, real-process crash corpus (`tests/crash_corpus.rs`), seeded stateful simulator (`tests/stateful_sim.rs`), security/hardening/fixture suites (`tests/security_hardening.rs`, `tests/local_fixture.rs`), and CI-validated `examples/stripe.toml` and `examples/github.toml`.

### Install
- Source (Rust 1.96+): `cargo install spent --locked`
- Prebuilt archives attached below: `x86_64-unknown-linux-musl` (static), `aarch64-unknown-linux-musl` (static), and `aarch64-apple-darwin`.

### Verify
- All release archives and SPDX SBOM: `sha256sum -c SHA256SUMS` (or `shasum -a 256 -c SHA256SUMS` on macOS)
- Build provenance (run once per artifact):
  - `gh attestation verify spent-v0.4.0-x86_64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.4.0-aarch64-unknown-linux-musl.tar.gz -R tomismeta/spent`
  - `gh attestation verify spent-v0.4.0-aarch64-apple-darwin.tar.gz -R tomismeta/spent`

[README](https://github.com/tomismeta/spent/blob/v0.4.0/README.md) · [SECURITY](https://github.com/tomismeta/spent/blob/v0.4.0/SECURITY.md) · [Changelog](https://github.com/tomismeta/spent/blob/v0.4.0/CHANGELOG.md)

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
