# spent

[![Release](https://img.shields.io/github/v/release/tomismeta/spent?label=release&color=0284c7)](https://github.com/tomismeta/spent/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tomismeta/spent/ci.yml?branch=main&label=CI&color=2563eb)](https://github.com/tomismeta/spent/actions/workflows/ci.yml)
[![Rust: 1.96+](https://img.shields.io/badge/Rust-1.96%2B-b7410e)](./Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6f42c1)](./LICENSE)

Local **API write boundary for agents**. Each write carries a `work_key` from your **tool harness** and goes out **at most once**, even on APIs with no native idempotency support. If the outcome is uncertain, the **attempt is spent** and blocked from retrying until resolved.

- **Retry without repeating a write:** Mutations commit to SQLite and a witness file before dispatch, even on APIs with no idempotency keys. Settled successes replay locally; altered intent under the same `work_key` is refused. Your tool harness owns and reuses the `work_key` (a fresh key is treated as new work).
- **Stop on uncertainty:** Crashes, dropped connections, and invalid or truncated responses settle as `unknown` across restarts. Re-dispatch stays blocked until lookup or an operator confirms the outcome, or confirms non-execution and authorizes a replacement.
- **Grant routes, not credentials:** Agents call only declared routes on one pinned HTTPS origin with typed parameters, rate limits, and circuit breakers. Two-UID mode isolates API keys and state from agents; single-UID mode is for local testing and enforces the write fence only.
- **Automate the next decision:** Operational commands return compact JSON with exit codes `0`–`4` and a closed `next` action: `done`, `inspect`, `retry_same_request`, `fix_input`, `operator_required`.

*Scope:* At most one physical HTTP write dispatch per authorized `(work_key, revision)` within one surviving local authority. Not exactly-once execution or upstream deduplication. Direct outbound HTTPS with WebPKI (no ambient HTTP proxy or TLS-MITM interception).

## Quick start

Linux or macOS (Rust 1.96+ and a C toolchain for Cargo builds):

```sh
cargo install spent --locked
```

From a local source checkout, run `cargo install --locked --path .`, or extract a release archive (which bundles `spent` and `examples/`) and place `spent` on your `PATH`.

### 1. Operator setup (Stripe test mode)

This Stripe test-mode walkthrough uses [examples/stripe.toml](examples/stripe.toml) with zero placeholder edits: it creates one unconfirmed PaymentIntent, replays the same request locally, and refuses a changed amount. Single-UID mode is for local testing and enforces the write fence only; see [SECURITY.md](SECURITY.md) for two-UID credential isolation.

Run from a source checkout or extracted release archive directory (if installed via `crates.io`, download the config first: `curl -fsSLo stripe.toml https://raw.githubusercontent.com/tomismeta/spent/v0.2.1/examples/stripe.toml` and pass `stripe.toml` below):

```sh
export SPENT_ROOT="$HOME/spent-stripe-test"
mkdir -m 0700 "$SPENT_ROOT"
install -m 0600 examples/stripe.toml "$SPENT_ROOT/target.toml"
```

Store a standard Stripe **test-mode** secret key (`sk_test_...`, required for `GET /v1/account`) with a trailing colon for HTTP Basic auth (a single trailing newline is also accepted). Keep separate target roots for test and live modes (`/v1/account` binds the account ID, not the mode):

```sh
(umask 077 && read -rs K && printf '%s:' "$K" > "$SPENT_ROOT/credential" && unset K)
chmod 0400 "$SPENT_ROOT/credential"
```

Review `$SPENT_ROOT/target.toml` and remove any route you do not intend to authorize. Validate offline and initialize the target authority once, then run the daemon in the foreground:

```sh
spent check && spent init
spent run
```

`check` is offline (verifies config, credential readability, canonical socket path `<= 100` bytes, and root permissions; a world-accessible directory such as `0755` fails with exit `1`). `init` creates `effects.sqlite3` and the external witness under `~/.spent-targets/` in `unbound` state without reading the credential. Keep `spent run` separate from `init` so restarting the daemon does not re-run `init`.

In a second terminal, verify the remote account binding and enable requests:

```sh
export SPENT_ROOT="$HOME/spent-stripe-test"
spent resume
```

### 2. Agent API calls

Export `SPENT_ROOT` (or pass `--root DIR`) in the caller's environment, then discover routes, schemas, and exit codes:

```sh
spent capabilities
```

Call a read route (no `--work-key`; returns the full validated JSON response in `data.body` without writing work rows to SQLite; Stripe accepts `limit` `1..=100`):

```sh
spent call list_payment_intents --json '{"limit":5}'
```

Call a mutation route (requires a durable `--work-key`; `2500` is `$25.00` USD in smallest currency unit and creates a PaymentIntent without charging or confirming; on `form_urlencoded` routes, bracketed keys like `metadata[order_id]` must stay scalar and nested objects are refused with `fix_input`):

```sh
spent call create_payment_intent \
  --work-key "stripe:acct-example:test:payment:order-42:g1" \
  --json '{"amount":2500,"currency":"usd","metadata[order_id]":"order-42"}'
```

Successful first call (sends one HTTP `POST` with a derived `Idempotency-Key`, extracts `receipt_pointer = "/id"`, and reports `dispatched_unverified` because the response passed route validation):

```json
{"exit_code":0,"ok":true,"status":"dispatched_unverified","next":"done","data":{"acceptance_id":null,"attempt_ref":"att-...","disposition":"dispatched_unverified","receipt":"pi_...","revision":0,"work_key":"stripe:acct-example:test:payment:order-42:g1"}}
```

Running the exact same command again replays the stored result without sending a second HTTP write (`"replayed":true`):

```json
{"exit_code":0,"ok":true,"status":"dispatched_unverified","next":"done","replayed":true,"data":{"acceptance_id":null,"attempt_ref":"att-...","disposition":"dispatched_unverified","receipt":"pi_...","revision":0,"work_key":"stripe:acct-example:test:payment:order-42:g1"}}
```

Re-sending the same `--work-key` with different parameters (such as a different `amount`) is refused with exit `3`, `status: "work_binding_conflict"`, and `next: "fix_input"`, sending nothing. Restore the original parameters if retrying the same operation; mint a new key only for a separately authorized business operation. To run the crash and recovery journey locally with no API account, see [Local crash test](#local-crash-test).

## Calls and work keys

- The trusted **tool harness** atomically persists one durable operation ID, target authority, route, and approved parameters **before first submission**, then passes that ID as `--work-key` (authority-wide, not scoped per UID, route, process, or agent): e.g. `stripe:acct-example:test:payment:order-42:g1` or `gh:repo-123:issue:ticket-481`.
- Reuse the exact same authority, route, `work_key`, and parameters across timeouts, restarts, retries, and replacement workers. Do not derive identity from LLM output, tool-call IDs, worker IDs, timestamps, or payload hashes.
- **Lost original identity? Stop.** Do not submit anything or invent a replacement key. Harness enforcement holds only if agents cannot bypass it via direct `agent.sock` or provider access.
- Mutations require `--work-key` (1–256 UTF-8 bytes containing non-whitespace characters); reads do not accept `--work-key`. Never mint a new key after exit `4`, and never embed secrets in keys.
- Pass one JSON object containing the declared path, query, and body parameters via `--json` or `--stdin`. `--wait SECS` defaults to `30` (`0..=120`); for newly admitted mutations, `--wait 0` (or wait expiry) returns exit `2`, `status: "in_flight"`, `next: "inspect"`. Re-calling an `in_flight` key attaches to the existing attempt without sending again.
- `--root DIR` (before or after the subcommand) overrides `SPENT_ROOT`; omitting both exits `1` with JSON. Use `spent capabilities` for live route schemas, `spent preview <route>` for offline request projection, and `spent <command> --help` for flags.

## Exit status and next

Operational commands (including exit-`1` argument and config errors) write one compact JSON object to stdout. `--help`, `--version`, and `service` templates write plain text; `spent run` writes `spent event=...` lifecycle lines to stderr.

Exit codes:

- `0` — command completed or a stored result was replayed.
- `1` — local configuration, argument, root custody, or input error (nothing submitted).
- `2` — pending or deferred; follow `next`.
- `3` — refused; inspect `status` and `error`.
- `4` — uncertain or disputed; execution may have occurred (do not resend the write).

Agent decision loop (follow the closed `next` field):

- `done` — return the recorded result; no further action.
- `inspect` — inspect the original key (`spent inspect -- "$key"` as the originating caller UID, or `spent inspect --admin -- "$key"` / `spent health` over `admin.sock`); do not resubmit merely because the caller timed out.
- `retry_same_request` — wait `retry_after` seconds if present, apply bounded backoff, and retry with the exact same authority, route, `work_key`, and parameters (`spent` never sleeps or auto-retries for you).
- `fix_input` — fix invalid arguments or restore the approved request; never escape a binding conflict by changing keys.
- `operator_required` — halt automation and escalate to an operator.

Framework retries and MCP cancellation (`notifications/cancelled`) are not evidence of non-execution.

Notes on interpreting responses:

- `retry_after`, when present, is a delay in seconds; it does not authorize retrying operator-gated states. `unbound`, `paused`, `max_unresolved_attempts_reached`, `max_work_keys_reached`, `insufficient_free_disk_reserve`, and `circuit_breaker_open` on a mutation-only target return `next: "operator_required"` without `retry_after` (transient limits such as `sender_limit`, `connection_limit`, and cooldowns on targets with safe read probes return `retry_same_request` with `retry_after`).
- `dispatched_unverified` means the HTTP response passed route validation; `accepted` requires a positive lookup or operator attestation; neither proves downstream business settlement; `replayed: true` means no new HTTP write was sent.
- IPC replies are bounded (`1.5 MiB`). Check `data.receipt_omitted`, `data.fields_omitted`, and `data.data_omitted` before assuming returned evidence is complete.

## Health

`spent health` queries `admin.sock`. Normal replies exit `0` even when unhealthy (daemon down exits `2` `daemon_unavailable`; storage errors exit `4`). Inspect `status` (`ok`, `waiting`, or `needs_operator`) and `directive` (example uses `jq`):

```sh
spent health | jq -e '.status == "ok" and .data.capacity.work_keys_remaining > 0'
```

`data` also reports `active_agent_connections`, `active_admin_connections`, `active_senders`, and `capacity` limits (`max_connections`, `max_admin_connections`, `unresolved_headroom`, `work_keys_remaining`, `free_disk_bytes`, `disk_reserve_ok`). The health query itself occupies one admin connection. `spent run` stderr events are operational diagnostics, not a substitute for `health` or durable evidence.

## Recovery

If a mutation returns exit `4` or its reply is lost, keep the original `work_key`. Do not change keys, routes, or providers to bypass the recorded attempt.

As the operator, inspect the target (using the affected `work_key` as `$key`):

```sh
key="stripe:acct-example:test:payment:order-42:g1"
spent health
spent list --admin --unresolved --limit 200
spent inspect --admin -- "$key"
```

`list --admin --unresolved` queries `admin.sock` and returns `unknown` and `disputed` works newest first (at most `200` per call, no cursor; narrow with `--route` or `--since <unix_seconds>`, or inspect known keys directly). Branch on `data.work.disposition`:

- **`dispatched_unverified` or `accepted`:** already settled; stop.
- **`in_flight`:** attempt is still active; wait and inspect again.
- **`eligible` (latest attempt `aborted_local`):** no wire bytes were sent; retry the original `spent call` reusing the same `work_key` and payload. Do **not** run `--not-executed` on an `aborted_local` attempt (that creates a permanent `disputed` contradiction).
- **`blocked_capacity` or `local_abort_limit`:** ordinary admission is refused; inspect `spent health` and resolve capacity or local failures before retrying.
- **`disputed`:** permanent contradiction; stop and reconcile externally.
- **`unknown`:** take the affected `attempt_ref` from `data.work.attempts[]` as `$ref` and record a short operator `$reason`:
  - **Positive lookup configured:** check `lookup_remaining`, run `spent resolve "$ref" --lookup`, then re-run `spent inspect --admin -- "$key"`. The frozen route snapshot must configure lookup (neither bundled example does); a positive match requires a 2xx GET with exact `attempt_ref` correlation, valid acceptance ID, and a non-null receipt when `lookup.receipt_pointer` is set. A 404, missing correlation, unreachable provider, or exhausted `lookup_remaining` never establishes non-execution.
  - **Execution confirmed externally:** `spent resolve "$ref" --accepted --reason "$reason" --confirm` (add `--acceptance-id ID` when available).
  - **Non-execution independently confirmed:** `spent resolve "$ref" --not-executed --reason "$reason" --confirm`. An HTTP error, inconclusive lookup, or eventually consistent search API (such as Stripe Search) does not establish non-execution.

After confirmed non-execution, inspect the work again. Only when its disposition is `replacement_required` may an operator authorize and immediately dispatch a new revision (`revision + 1`, with a new derived `Idempotency-Key` if `idempotency_key_header` is configured) by passing the complete parameter JSON object in `replacement.json`:

```sh
spent resolve "$ref" --replace --stdin --confirm < replacement.json
```

For storage faults, missing witnesses, or backup restoration, see [Authority recovery](SECURITY.md#authority-recovery). Do not run `init` again on an active authority (to tear down a throwaway test directory, stop the daemon and remove both `$SPENT_ROOT` and its matching witness/lock files under `~/.spent-targets/`).

## Target configuration

Bundled examples: [examples/stripe.toml](examples/stripe.toml) (optionally pin a tested `Stripe-Version` under `[target.headers]`) and [examples/github.toml](examples/github.toml) (replace `OWNER/REPO`, trim unused routes, and store the raw GitHub token without `Bearer `). Both are validated locally against schema and fixture contracts; local validation does not guarantee live third-party API compatibility.

- **Routes:** `GET`/`HEAD` reads (`body_encoding` defaults to `none`) and `POST`/`PUT`/`PATCH`/`DELETE` mutations (`body_encoding` defaults to `json`, also supports `form_urlencoded` and `none`). `path_params` supports `positive_integer`, `safe_segment`, and `workflow_filename`; `query_params` supports `positive_integer`, `safe_segment`, `boolean`, and `enum`.
- **Authentication:** `credential_file` or `systemd_credential` under `[target.auth]`, with `scheme` set to `header` (default, adds `Authorization: Bearer `), `basic` (for Stripe, store `sk_test_...:` with a trailing colon), or opt-in `query_param` (requires both `allow_query_secret = true` and `query_param_name`). `rotation_mode` defaults to `pause` (opt-in `verify_on_change` supports externally refreshed OAuth 2.0 Bearer tokens for the same pinned principal).
- **Mapping a new REST API:**
  - Set `target.origin` to the HTTPS origin only; put endpoint paths on individual routes.
  - Configure `[target.auth]` (for a raw API-key header, set `header` and `prefix = ""`; keep secrets out of TOML) and pair `identity_path` with `identity_pointer` when a safe identity GET exists.
  - Declare URL placeholders in `path_params`, caller query fields in `query_params`, and fixed query params in `static_query`.
  - Declare allowed body keys in `body_allowed` (`body_required` is a subset of `body_allowed`) and reserve fixed fields in `static_body` (disjoint from caller-controlled fields).
  - Choose `body_encoding`: `json` allows nested values under allowed keys; `form_urlencoded` accepts strings, numbers, and booleans only; `none` forbids body fields.
  - Declare `success_statuses`, `response`, optional `assert_json`, `receipt_pointer`, and `idempotency_key_header` (only when supported upstream). Add an `example`, run `spent check`, and inspect projected requests offline with `spent preview <route> --json '{...}'` (reads `target.toml` only, never loads credentials; only credential-derived values become placeholders while static headers, prefixes, parameters, and bodies print verbatim, and transport framing and admission are excluded).
- **Service templates:** `spent service --systemd` (hardened two-UID system unit), `spent service --systemd-user` (single-UID user unit, duplicate-write fence only; use `loginctl enable-linger` if persistence past logout is needed), and `spent service --launchd` require an existing root and print templates to stdout without installing or starting them. Systemd units use `Type=notify` (requires systemd `>= 242`) to signal socket readiness; check `spent health` (`status == "ok"` and remaining capacity) and handle admission-time responses for write availability.

See [SECURITY.md](SECURITY.md) for trust boundaries, two-UID isolation, service prerequisites, backup/recovery, and verification.

## Local crash test

From a source checkout, run the self-contained real-process crash and recovery test (requires no API credentials or external API access; runs offline once Cargo dependencies are fetched):

```sh
cargo test --locked --test crash_corpus \
  prove_at_most_once_crash_and_recovery_journey -- --nocapture
```

It spawns a real `spent run` process against a local provider with an `fsync`'d journal, sends `SIGKILL` after upstream commit and before local persistence, restarts the daemon, and verifies zero duplicate writes across retries, conflict refusal, lookup recovery, replay, and distinct authorized work.

## License

MIT. See [LICENSE](LICENSE).
