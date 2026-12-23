# `spent` Contributor Invariants

- **Core guarantee:** At most one physical HTTP write dispatch per authorized `(work_key, revision)` within a surviving local authority. Unknown outcome means attempt spent — no second write unless non-execution is established and an operator explicitly authorizes a replacement revision.
- **Never build in core:** The caller owns durable business intent and must preserve the same `work_key` across retries and handoffs. Do not infer business identity from payloads, generate replacement intent, or absorb workflow orchestration into `spent`.
- **Minimal footprint:** CLI-only single Rust + bundled-SQLite binary; minimal normal dependencies (`aws-lc-rs` hybrid PQ TLS + SHA-256; no `ring`, `sha2`, `tokio`, `clap`, built-in secret vault, or `credential_cmd`).
- **Unsafe and comment policy:** `#![forbid(unsafe_code)]` in every production module except `src/os.rs`. Keep zero explanatory comments across `src/`, and require 1-line `// SAFETY:` comments on every `unsafe` block (`#![deny(clippy::undocumented_unsafe_blocks)]`).
- **Versioning:** Never hardcode release version literals in `src/`; derive from `env!("CARGO_PKG_VERSION")`.
- **Trust boundary:** Using granted authority goes over `agent.sock` / `admin.sock` (with optional `operator_uid`). Changing authority relies on OS-native authentication. Never add an RPC that reads, exports, or deletes credentials.
- **Verification discipline:** Maintain deterministic real-process crash tests (`tests/crash_corpus.rs`), Kani harnesses (`formal/kani/`), seeded stateful fault simulation (`tests/stateful_sim.rs`), and security hardening tests (`tests/security_hardening.rs`). Mock upstreams may observe only bytes on the HTTP wire.
- **Examples and docs:** Keep `examples/` minimal and CI-validated (`examples/github.toml`, `examples/stripe.toml`). Keep `README.md` and `SECURITY.md` plain, factual, and free of marketing copy.
