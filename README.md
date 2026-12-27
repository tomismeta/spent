# spent

[![Release](https://img.shields.io/github/v/release/tomismeta/spent?label=release&color=0284c7)](https://github.com/tomismeta/spent/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/tomismeta/spent/ci.yml?branch=main&label=CI&color=2563eb)](https://github.com/tomismeta/spent/actions/workflows/ci.yml)
[![Rust: 1.96+](https://img.shields.io/badge/Rust-1.96%2B-b7410e)](./Cargo.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-6f42c1)](./LICENSE)

**At-most-once API writes for agents.** Supply a durable `work_key` and reuse it on retry: within one surviving local authority, `spent` dispatches **at most one HTTP write per authorized `(work_key, revision)`**, even without upstream idempotency support. Optionally bound request fields, validate work keys, set finite allowances, or require operator approval. If the outcome is uncertain, **the attempt is spent**.

- **Retry without repeating a write:** Before dispatching a mutation, `spent` commits the admission to SQLite and updates a separate witness file. Settled successes replay locally, reusing a bound `work_key` with different parameters is refused, and optional `work_key_template` rules validate caller-supplied keys against required request fields (`spent` never generates keys).
- **Stop on uncertainty:** If execution cannot be established after a possible dispatch — such as a mid-send crash, dropped connection, or truncated response — the attempt remains `unknown` across restarts. Re-dispatch stays blocked until non-execution is confirmed and an operator authorizes a replacement revision.
- **Grant configured authority, not credentials:** Agents call only declared routes on one pinned HTTPS origin with optional strict scalar bounds (`min_int`, `max_int`, `max_bytes`, `enum`), rate limits, and circuit breakers. Two-UID custody isolates credentials, SQLite state, and `admin.sock` from agents; single-UID mode is for local testing and can be bypassed by a same-UID process.
- **Limit admissions and require approval:** Optional `[allowance]` limits cap admitted writes, the sum of an integer field, or both — debited at admission and never refunded or auto-renewed (including `unknown`, `aborted_local`, and upstream declines). Optional two-UID `approval` holds the frozen request for operator review; on `spent approve`, the daemon dispatches that verified request directly without issuing a transferable token.
- **Script the next step:** Operational commands write one compact JSON object, exit `0`–`4`, and return a `next` action (`done`, `inspect`, `retry_same_request`, `fix_input`, or `operator_required`). `spent` never automatically retries an HTTP write.

*Scope:* One CLI binary (Linux/macOS) with bundled SQLite, Unix domain sockets, and no listening TCP ports. One local authority is a target directory plus a separate witness file on one host; the guarantee covers physical HTTP dispatch, not exactly-once execution or upstream deduplication. Outbound requests use direct HTTPS by default (`aws-lc-rs` hybrid post-quantum `X25519MLKEM768` with classical fallback, WebPKI roots; ambient proxies ignored).

## Quick start

Linux or macOS (Rust 1.96+ and a C toolchain for Cargo builds):

```sh
cargo install spent --locked
```

From a local checkout, run `cargo install --locked --path .`, or extract a release archive and place `spent` on your `PATH` (archives also bundle `examples/`). Upgrading from `v0.2.x`? State, witness, and IPC formats are clean-break and not migrated; drain and reconcile first (see [CHANGELOG.md](CHANGELOG.md)).

### 1. Operator setup (Stripe test mode)

Use [examples/stripe.toml](examples/stripe.toml) without edits. If you installed via `crates.io`, fetch it first:

```sh
curl -fsSL --create-dirs -o examples/stripe.toml \
  https://raw.githubusercontent.com/tomismeta/spent/v0.3.0/examples/stripe.toml
```

Single-UID mode below is for local testing; see [SECURITY.md](SECURITY.md#two-uid-setup-linux) for two-UID credential isolation and operator approval setup:

```sh
export SPENT_ROOT="$HOME/spent-stripe-test"
mkdir -m 0700 "$SPENT_ROOT"
install -m 0600 examples/stripe.toml "$SPENT_ROOT/target.toml"
```

Store a Stripe **test-mode** secret key (`sk_test_...`) with a trailing colon for HTTP Basic auth (keep separate target roots for test and live modes — `/v1/account` binds the account ID, not the mode):

```sh
(umask 077 && read -rs K && printf '%s:' "$K" > "$SPENT_ROOT/credential" && unset K)
chmod 0400 "$SPENT_ROOT/credential"
```

Review `$SPENT_ROOT/target.toml` and trim unused routes. Preview a request offline (validates `body_bounds` and `work_key_template` and reports the proposed allowance debit without opening credentials, SQLite, or the network), check config and custody, initialize once, and run the daemon:

```sh
spent preview create_payment_intent \
  --work-key "stripe:acct-example:test:payment:order-42" \
  --json '{"amount":2500,"currency":"usd","metadata[order_id]":"order-42"}'
spent check && spent init
spent run
```

`check` validates config, credential readability, socket-path length (`<= 100` bytes), and custody offline; `init` creates `$SPENT_ROOT/effects.sqlite3` and a separate witness file under `~/.spent-targets/` in `unbound` state (run `init` only once). In a second terminal, verify the remote account binding and open admission:

```sh
export SPENT_ROOT="$HOME/spent-stripe-test"
spent resume
```

### 2. Agent API calls

Export `SPENT_ROOT` (or pass `--root DIR`), inspect declared routes, bounds, allowance limits, and exit-code categories, then issue a read and a mutation:

```sh
spent capabilities
spent call list_payment_intents --json '{"limit":5}'
spent call create_payment_intent \
  --work-key "stripe:acct-example:test:payment:order-42" \
  --json '{"amount":2500,"currency":"usd","metadata[order_id]":"order-42"}'
```

First mutation call (sends one HTTP `POST` with a derived `Idempotency-Key`, debits `1` admission and `2500` USD cents, and extracts `receipt_pointer = "/id"`):

```json
{"exit_code":0,"ok":true,"status":"dispatched_unverified","next":"done","data":{"acceptance_id":null,"attempt_ref":"att-...","disposition":"dispatched_unverified","receipt":"pi_...","revision":0,"work_key":"stripe:acct-example:test:payment:order-42"}}
```

Repeating the exact command returns the stored result locally with `"replayed":true`, without another write or allowance debit. Changing parameters under that bound `--work-key` returns exit `3` (`work_binding_conflict`, `next: "fix_input"`) before current route bounds are evaluated. For a new, unbound key, an out-of-bounds value (such as `amount: 50000`) or template mismatch returns exit `1` (`body_bound_violation` or `work_key_mismatch`) before admission. To exercise crash recovery offline with no API account, see [Local crash test](#local-crash-test).

## Calls and work keys

- The trusted **tool harness** atomically persists one durable operation ID, target authority, route, and approved parameters **before first submission**, then passes that ID as `--work-key` (unique across the authority, not per route, agent, or UID).
- Reuse the exact same authority, caller UID, route, `work_key`, and parameters across timeouts, restarts, retries, and replacement workers (a different caller UID cannot take over existing work). Do not derive identity from LLM output, tool-call IDs, worker IDs, timestamps, or payload hashes.
- **Lost original identity? Stop.** Do not submit anything or invent a replacement key. Harness enforcement holds only if agents cannot bypass it via direct `agent.sock` or provider access.
- Mutations require `--work-key` (1–256 UTF-8 bytes containing non-whitespace characters); reads forbid `--work-key`. Never mint a new key after exit `4`, and never embed secrets in keys.
- Pass declared path, query, and body parameters as one JSON object via `--json` or `--stdin` (default `{}`). For mutations, `--wait SECS` controls settlement waiting (`0..=120`, default `30`); after admission, `--wait 0` or wait expiry returns exit `2` (`in_flight`, `next: "inspect"`), and re-calling an `in_flight` key attaches without sending again.
- `--root DIR` (before or after the subcommand) overrides `SPENT_ROOT`; omitting both exits `1` with JSON. Use `spent <command> --help` for flags.

## Optional admission controls

Enable these controls independently by declaring values in `target.toml` (no separate enable flags):

- **`[routes.<name>.body_bounds]`:** Bound caller-supplied mutation body fields declared in `body_allowed`. `min_int` and `max_int` are inclusive signed 64-bit integer bounds (floats, scientific notation, numeric strings, and out-of-range integers are rejected); `max_bytes` limits UTF-8 string bytes; `enum` accepts a non-empty set of distinct strings, integers, or booleans of one type. Bounded fields reject `null`, arrays, and objects; bounds do not recursively validate nested JSON.
- **`work_key_template` (per mutation route):** Validate — never generate — `--work-key` against required path parameters, `query_required` fields, or `body_required` fields with explicit `body_bounds` (e.g. `"stripe:acct-example:test:payment:{metadata[order_id]}"`). Placeholders must be distinct, separated by ASCII punctuation, and bounded to 256 UTF-8 bytes; mismatches or invalid values return exit `1` (`work_key_mismatch` / `work_key_invalid_value`).
- **`[allowance]` (per authority):** Set a finite, non-renewing admission count (`[allowance.admissions]`), cumulative integer sum (`[allowance.sum]`), or both. For a sum, every mutation route must allow and require both `field` (`min_int >= 0`, finite `max_int`) and `unit_field` (singleton string `enum` matching `unit_value`).
  - **Allowance counts admissions, not upstream effects.** `aborted_local`, `not_executed`, `unknown`, and upstream declines debit allowance permanently and never refund or auto-renew (retrying after `aborted_local` debits again). Reads, settled replays, pending approvals, and denied approvals consume zero allowance.
  - **Choose the sum domain before first admission.** Once `admission_seq > 0`, `[allowance.sum]` cannot be added, removed, or have its `field`/`unit_field`/`unit_value` changed. Usage persists in SQLite while limits live in `target.toml`: edit `limit` and restart to adjust the ceiling against cumulative usage without invalidating pending approvals. Exceeding either cap returns exit `3` (`admission_limit_exceeded` / `sum_limit_exceeded`, `next: "operator_required"`).
- **`[routes.<name>.approval]` (two-UID custody required):** Require approval on every call to the route, or only when `above = { field, value }` is strictly exceeded (`min_int <= value < max_int`), with `ttl_secs` (`1..=86400`), non-zero `target.operator_uid`, and `0710` [two-UID custody](SECURITY.md#approval-separation-and-peer-authentication) (enforced by `check`, `init`, and `run`).
  - On any authority declaring an approval route, neither the controller UID nor `operator_uid` may submit agent mutations over `agent.sock` (exit `3`, `unauthorized`), even below a threshold or on another route.
  - A triggered call freezes the credential-free request without sending HTTP bytes or reserving allowance, emits a best-effort `spent event=approval_pending approval_ref=apr-... route=... expires_at_unix=...` stderr line on creation, and returns exit `2` (`approval_pending`, `next: "inspect"`). Identical repeat calls reuse the pending approval; the agent polls `spent inspect -- "$key"`. Operators manage the queue directly over `admin.sock`:

```sh
spent list --pending-approvals --limit 200
spent inspect --approval-ref apr-...
spent approve apr-... --confirm --wait 30
spent deny apr-... --reason "exceeds authorized invoice"
```

  `approve` re-checks the frozen request, current policy, credential, account binding, and allowance headroom before admission; policy, credential, or binding changes (or `resume` after a clock discontinuity) invalidate pending approvals, while editing only `[allowance]` `limit` does not. Denial blocks the key for another `ttl_secs` from the decision; expiry permits a fresh request, never automatic dispatch.

## Exit status and next

Operational commands (including argument and validation errors) write one compact JSON object to stdout. `--help`, `--version`, and service templates write plain text; `spent run` writes lifecycle events and startup errors to stderr.

Exit codes (`spent capabilities` lists exit categories, `next` actions, routes, and limits):

- `0` — completed or replayed (check `status` and `next`: `deny` returns `status: "ok"` with `data.state: "denied"`; `init` returns `status: "unbound"`).
- `1` — local configuration, argument, custody, bound, or template error; no HTTP write admitted.
- `2` — pending or deferred (`approval_pending`, `in_flight`, `aborted_local`, `unbound`, `paused`, `daemon_unavailable`, or transient deferral); follow `next`.
- `3` — refused (binding conflicts, exhausted allowances, denied/expired/consumed approvals, clock discontinuity, or unauthorized); inspect `status` and `error`.
- `4` — uncertain, disputed, or local storage fault; execution may have occurred (do not resend the write).

Agent decision loop (follow the closed `next` field):

- `done` — return the recorded result; no further action.
- `inspect` — inspect the original key (`spent inspect -- "$key"` as the caller UID, or `spent inspect --admin -- "$key"` / `spent inspect --approval-ref "$ref"` / `spent health` on `admin.sock`); do not resubmit merely because the caller timed out.
- `retry_same_request` — wait `retry_after` seconds if present, apply bounded backoff, and retry with the exact same authority, caller UID, route, `work_key`, and parameters.
- `fix_input` — fix invalid arguments, bounds, or template mismatches; on a binding conflict, resend the original parameters for that key rather than changing keys.
- `operator_required` — halt automation and escalate to an operator.

Client timeouts, cancellation, and lost replies do not establish non-execution.

Notes on interpreting responses:

- Follow `next`, not the presence or absence of `retry_after`. Operator-gated deferrals never include `retry_after`; an open circuit breaker without a safe probe route requires `spent resume`.
- `dispatched_unverified` means the HTTP response passed route validation; `accepted` requires a positive lookup or operator attestation; neither proves downstream business settlement; `replayed: true` means no new HTTP write was sent.
- `spent inspect <work_key>` returns `data.work` and `data.approval` (either may be `null`), omitting private operator denial reasons on `agent.sock`; operators can inspect retained approvals via `spent inspect --approval-ref "$ref"`.
- IPC replies are bounded (`1.5 MiB`). Check `data.receipt_omitted`, `data.fields_omitted`, and `data.data_omitted` before assuming returned evidence is complete.

## Health

`spent health` queries `admin.sock` and exits `0` even when unhealthy, including a latched storage fault (daemon down exits `2`; authority read failures can exit `4`). Inspect `status` (`ok`, `waiting`, or `needs_operator`) and `directive`:

```sh
spent health | jq -e '.status == "ok" and .data.capacity.work_keys_remaining > 0'
```

`data` reports `admission_seq`, `allowance`, `approvals`, `clock_discontinuity`, `custody`, `active_senders`, active connections, and `capacity`. Exhausted allowances, saturated approvals, and latched clock discontinuities surface `needs_operator`; settled work stays replayable while reads remain subject to lifecycle, traffic, and clock checks. Use `spent pause --reason "maintenance"` to stop new admissions (check `data.active_senders` before maintenance) and `spent resume` to verify binding and reopen admission (clearing a clock discontinuity invalidates pending approvals).

## Recovery

If a mutation returns exit `4` or its reply is lost, keep the original `work_key`. Do not change keys, routes, or providers to bypass the recorded attempt.

As the operator, inspect the target:

```sh
key="stripe:acct-example:test:payment:order-42"
spent health
spent list --admin --unresolved --limit 200
spent inspect --admin -- "$key"
```

Check `data.approval` first (`pending` or `denied` may exist while `data.work` is `null`). Otherwise branch on `data.work.disposition`:

- **`dispatched_unverified` or `accepted`:** already settled; stop.
- **`in_flight`:** attempt is still active; wait and inspect again.
- **`eligible` (latest attempt `aborted_local`):** no mutation HTTP bytes were sent; retry the original `spent call` reusing the same key and payload (consumes fresh allowance and triggers approval if the current rule applies; if `work_intent_mismatch` occurs after a route change, restore compatible config or reconcile externally). Do **not** run `--not-executed` on an `aborted_local` attempt (that creates a permanent `disputed` contradiction).
- **`blocked_capacity` or `local_abort_limit`:** ordinary admission is refused; inspect `spent health` and resolve capacity or local failures before retrying.
- **`disputed`:** permanent contradiction; stop and reconcile externally.
- **`unknown`:** take the affected `attempt_ref` from `data.work.attempts[]` as `$ref` and record a short operator `$reason`:
  - **Positive lookup configured:** check `lookup_remaining`, run `spent resolve "$ref" --lookup`, then re-run `spent inspect --admin -- "$key"`. A 404, missing correlation, unreachable provider, or exhausted `lookup_remaining` never establishes non-execution.
  - **Execution confirmed externally:** `spent resolve "$ref" --accepted --reason "$reason" --confirm` (add `--acceptance-id ID` when available).
  - **Non-execution independently confirmed:** `spent resolve "$ref" --not-executed --reason "$reason" --confirm`. An HTTP error, inconclusive lookup, or eventually consistent search API (such as Stripe Search) does not establish non-execution.

After confirmed non-execution, inspect the work again. Only when its disposition is `replacement_required` may an operator authorize and dispatch a new revision (`revision + 1`, with a new derived `Idempotency-Key` if configured) by passing the complete parameter JSON object in `replacement.json`. Replacement re-validates `body_bounds`, `work_key_template`, and `[allowance]` (debiting a new admission) on all routes; on any route declaring `approval`, it also requires the configured `operator_uid` distinct from the original caller (even below a threshold) and dispatches directly without creating another pending approval:

```sh
spent resolve "$ref" --replace --stdin --confirm < replacement.json
```

For clock faults, see [Clock and discontinuity safety](SECURITY.md#clock-and-discontinuity-safety). For storage faults, missing witnesses, or backup restoration, see [Authority recovery](SECURITY.md#authority-recovery). Never bypass a continuity error by deleting the witness — restoring an older matching database and witness silently erases knowledge of later writes, allowance usage, and denials.

## Target configuration

Bundled examples: [examples/stripe.toml](examples/stripe.toml) (finite allowance `50` admissions / `50000` USD cents; optionally pin `Stripe-Version` under `[target.headers]`) and [examples/github.toml](examples/github.toml) (`100` admissions; replace `OWNER/REPO`, trim unused routes, store raw token without `Bearer `). Both ship single-UID-ready with commented two-UID `[routes.*.approval]` opt-ins and are CI-validated against fixture contracts (local validation does not guarantee live third-party API compatibility).

- **Routes & encodings:** Reads require `GET`/`HEAD`, explicit `safe_read = true`, and no body. Mutations support `POST`/`PUT`/`PATCH`/`DELETE` with `body_encoding` `"json"` (default), `"form_urlencoded"` (scalars only), or `"none"`. Declare placeholders in `path_params`, caller query fields in `query_params`/`query_required`, fixed fields in `static_query`/`static_body`, and caller body keys in `body_allowed`/`body_required`.
- **Authentication & network:** Configure `credential_file` or `systemd_credential` under `[target.auth]` (`scheme` `"header"` default `Authorization: Bearer `, `"basic"`, or opt-in `"query_param"` with `allow_query_secret = true` + `query_param_name`). `rotation_mode` defaults to `"pause"`; opt-in `"verify_on_change"` requires a credential source, `identity_path`, and `identity_pointer` to verify the same pinned principal before activating a rotated secret. Direct HTTPS blocks private/loopback IPs; explicit `target.loopback_relay` allows a local `127.0.0.1`/`[::1]` relay with an explicit port but forbids daemon-held credentials.
- **Lookup, traffic & capacity:** Enable positive lookup via `[routes.<name>.lookup]` (`path`, `correlation_header`, `match_attempt_ref_pointer`, `acceptance_id_pointer`, `max_lookups` default `3`). `[target.limits]` controls deadlines, spacing, connection/frame caps, disk reserve, unresolved attempts, and work-key/retry ceilings; `target.traffic = "github"` enables GitHub rate-limit handling. Validate new targets with `spent check` and `spent preview`.
- **Service templates & integration:** `spent service --systemd`, `--systemd-user` (single-UID only), and `--launchd` print unit templates without installing them (both systemd templates use `Type=notify` and require systemd `>= 242`). `spent` includes no MCP server, webhook sender, or approval UI: preserve `--work-key` in your tool harness, watch `spent run` stderr (or `journalctl`) for `spent event=approval_pending`, and reconcile against `spent list --pending-approvals --limit 200`.

## Boundaries

Use `spent` when a duplicate write costs more than a missed write. Provider `Idempotency-Key` headers may expire and depend on callers reusing the same key, while scoped credentials restrict accessible endpoints without limiting cumulative admissions or spend. If provider controls already meet your needs, you may not need `spent`.

`spent` does **not** generate business identity, guarantee eventual execution or auto-retry uncertain writes, coordinate across multiple hosts, survive simultaneous loss of both state directory and witness file, detect restoration of an older matching state/witness pair, or enforce prompt/content policy.

## Local crash test

Run the self-contained real-process crash and recovery test offline from a source checkout (no API credentials or network access once Cargo dependencies are fetched):

```sh
cargo test --locked --test crash_corpus \
  prove_at_most_once_crash_and_recovery_journey -- --nocapture
```

It spawns a real `spent run` process against a wire-only local mock with an `fsync`'d journal, sends `SIGKILL` after upstream commit and before `spent` records the outcome, restarts the daemon, and verifies zero duplicate dispatches across retries, conflict refusal, positive lookup recovery, local replay, and distinct authorized work.

See [SECURITY.md](SECURITY.md) for trust boundaries, two-UID isolation setup, backup/recovery, and verification.

## License

MIT. See [LICENSE](LICENSE).
