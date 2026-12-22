# Changelog

All notable changes to `spent` are documented in this file.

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
