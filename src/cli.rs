#![forbid(unsafe_code)]

use crate::binding::load_credential;
use crate::daemon::{ReadyNotifier, TargetDaemon, inspect_custody_mode, verify_approval_custody};
use crate::ipc::{
    AdminListScope, AdminRequest, AgentListScope, AgentRequest, ClientCallError,
    DEFAULT_IPC_TIMEOUT_SECS, DEFAULT_WAIT_SECS, IpcCallKind, IpcResponse, MAX_LIST_LIMIT,
    MAX_PROTOCOL_FRAME_BYTES, MAX_WAIT_SECS, MIN_LIST_LIMIT, NextAction, send_ipc_request,
};
use crate::os::{
    StopSignals, canonicalize_root_and_check_sockets, euid, open_dir_nofollow, signal_name,
    write_stderr_event_nonblocking,
};
use crate::route::{
    AuthScheme, ConfigError, MAX_WORK_KEY_BYTES, ResolveError, RouteKind, TargetConfig,
    WorkKeyValidation, read_target_config_from_dir,
};
use crate::service::{
    DEFAULT_SYSTEMD_WITNESS_DIR, render_launchd_plist, render_systemd_unit,
    render_systemd_user_unit,
};
use crate::storage::{AuthorityStore, MAX_APPROVAL_REASON_BYTES};
use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

fn emit_json(resp: &IpcResponse) -> u8 {
    println!("{}", serde_json::to_string(resp).unwrap_or_default());
    resp.exit_code
}

fn emit_local_error(status: &str, error: impl Into<String>) -> u8 {
    emit_json(&IpcResponse::local_error(status, error))
}

fn emit_config_error(err: ConfigError) -> u8 {
    emit_json(&IpcResponse::local_error_with_data(
        "config_error",
        err.message,
        Some(json!({ "field": err.field, "reason": err.reason })),
    ))
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedInvocation {
    Help(Option<String>),
    Version,
    Command {
        root: Option<PathBuf>,
        cmd: String,
        args: Vec<String>,
    },
}

fn is_value_taking_flag(s: &str) -> bool {
    matches!(
        s,
        "--work-key"
            | "--wait"
            | "--json"
            | "--route"
            | "--since"
            | "--limit"
            | "--reason"
            | "--acceptance-id"
            | "--approval-ref"
    )
}

fn parse_top_level(args: &[String]) -> Result<ParsedInvocation, String> {
    if args.is_empty() {
        return Ok(ParsedInvocation::Help(None));
    }
    if matches!(args[0].as_str(), "-h" | "--help") {
        return Ok(ParsedInvocation::Help(None));
    }
    if args[0] == "help" {
        if args.len() > 2 {
            return Err("usage: spent help [command]".into());
        }
        return Ok(ParsedInvocation::Help(args.get(1).cloned()));
    }
    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        if args.len() > 1 {
            return Err("version takes no extra arguments".into());
        }
        return Ok(ParsedInvocation::Version);
    }

    let mut root: Option<PathBuf> = None;
    let mut cmd: Option<String> = None;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut i = 0;
    let mut prev_was_value_flag = false;
    let mut after_double_dash = false;

    while i < args.len() {
        let a = args[i].as_str();
        if cmd.is_some() && !after_double_dash && !prev_was_value_flag && a == "--" {
            after_double_dash = true;
            cmd_args.push(a.to_owned());
            i += 1;
            continue;
        }
        if !after_double_dash && !prev_was_value_flag && a == "--root" {
            if root.is_some() {
                return Err("duplicate --root flag".into());
            }
            let Some(val) = args.get(i + 1) else {
                return Err("--root requires a directory path".into());
            };
            if val.is_empty() || val.starts_with('-') {
                return Err("--root requires a directory path".into());
            }
            root = Some(PathBuf::from(val));
            i += 2;
            continue;
        }
        if !after_double_dash
            && !prev_was_value_flag
            && let Some(val) = a.strip_prefix("--root=")
        {
            if root.is_some() {
                return Err("duplicate --root flag".into());
            }
            if val.is_empty() {
                return Err("--root requires a directory path".into());
            }
            root = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if cmd.is_none() {
            if a.starts_with('-') {
                return Err(format!("unknown global option '{a}'"));
            }
            cmd = Some(a.to_owned());
            i += 1;
            continue;
        }
        prev_was_value_flag = !after_double_dash && !prev_was_value_flag && is_value_taking_flag(a);
        cmd_args.push(a.to_owned());
        i += 1;
    }

    let Some(cmd) = cmd else {
        return Err("missing command; run `spent --help`".into());
    };
    let mut help_requested = false;
    let mut skip_next = false;
    for a in &cmd_args {
        if a == "--" {
            break;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "-h" || a == "--help" {
            help_requested = true;
            break;
        }
        if is_value_taking_flag(a) {
            skip_next = true;
        }
    }
    if help_requested {
        return Ok(ParsedInvocation::Help(Some(cmd)));
    }
    Ok(ParsedInvocation::Command {
        root,
        cmd,
        args: cmd_args,
    })
}

pub fn run_cli(args: &[String]) -> u8 {
    let parsed = match parse_top_level(args) {
        Ok(p) => p,
        Err(msg) => return emit_local_error("invalid_arguments", msg),
    };

    match parsed {
        ParsedInvocation::Help(sub) => match sub.as_deref() {
            None => {
                print_help();
                0
            }
            Some(name) => match command_help(name) {
                Some(text) => {
                    print!("{text}");
                    0
                }
                None => emit_local_error(
                    "unknown_command",
                    format!("unknown command '{name}'; run `spent --help`"),
                ),
            },
        },
        ParsedInvocation::Version => {
            println!("spent {}", crate::VERSION);
            0
        }
        ParsedInvocation::Command { root, cmd, args } => {
            if command_help(&cmd).is_none() {
                return emit_local_error(
                    "unknown_command",
                    format!("unknown command '{cmd}'; run `spent --help`"),
                );
            }
            let root_path = match resolve_root(root) {
                Ok(p) => p,
                Err(msg) => return emit_local_error("missing_root", msg),
            };
            match cmd.as_str() {
                "init" => {
                    if let Err(e) = expect_no_args(&args, "init") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_init(&root_path)
                }
                "check" => {
                    if let Err(e) = expect_no_args(&args, "check") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_check(&root_path)
                }
                "preview" => cmd_preview(&root_path, &args),
                "run" => {
                    if let Err(e) = expect_no_args(&args, "run") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_run(&root_path)
                }
                "service" => cmd_service(&root_path, &args),
                "health" => {
                    if let Err(e) = expect_no_args(&args, "health") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_admin_request(
                        &root_path,
                        AdminRequest::Health,
                        IpcCallKind::ReadOnly,
                        DEFAULT_IPC_TIMEOUT_SECS,
                    )
                }
                "pause" => cmd_pause(&root_path, &args),
                "resume" => {
                    if let Err(e) = expect_no_args(&args, "resume") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_admin_request(
                        &root_path,
                        AdminRequest::Resume,
                        IpcCallKind::AdminStateChange,
                        DEFAULT_IPC_TIMEOUT_SECS,
                    )
                }
                "resolve" => cmd_resolve(&root_path, &args),
                "approve" => cmd_approve(&root_path, &args),
                "deny" => cmd_deny(&root_path, &args),
                "capabilities" => {
                    if let Err(e) = expect_no_args(&args, "capabilities") {
                        return emit_local_error("invalid_arguments", e);
                    }
                    cmd_agent_simple(
                        &root_path,
                        AgentRequest::Capabilities,
                        IpcCallKind::ReadOnly,
                        DEFAULT_IPC_TIMEOUT_SECS,
                    )
                }
                "call" => cmd_call(&root_path, &args),
                "inspect" => cmd_inspect(&root_path, &args),
                "list" => cmd_list(&root_path, &args),
                _ => unreachable!(),
            }
        }
    }
}

fn expect_no_args(args: &[String], cmd: &str) -> Result<(), String> {
    if let Some(first) = args.first() {
        return Err(format!("unexpected argument '{first}' for '{cmd}'"));
    }
    Ok(())
}

fn resolve_root(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Ok(env_root) = env::var("SPENT_ROOT")
        && !env_root.trim().is_empty()
    {
        return Ok(PathBuf::from(env_root));
    }
    Err("missing target directory; pass --root DIR or set SPENT_ROOT".into())
}

fn take_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    slot: &mut Option<String>,
) -> Result<bool, String> {
    let cur = args[*idx].as_str();
    let eq = format!("{flag}=");
    if cur == flag {
        if slot.is_some() {
            return Err(format!("duplicate {flag} flag"));
        }
        let Some(v) = args.get(*idx + 1) else {
            return Err(format!("{flag} requires a value"));
        };
        if v.is_empty() || v.starts_with("--") || v == "-h" {
            return Err(format!("{flag} requires a non-flag value"));
        }
        *slot = Some(v.clone());
        *idx += 2;
        return Ok(true);
    }
    if let Some(rest) = cur.strip_prefix(&eq) {
        if slot.is_some() {
            return Err(format!("duplicate {flag} flag"));
        }
        if rest.is_empty() || rest.starts_with("--") {
            return Err(format!("{flag} requires a non-flag value"));
        }
        *slot = Some(rest.to_owned());
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

fn take_bool_flag(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    slot: &mut bool,
) -> Result<bool, String> {
    if args[*idx] == flag {
        if *slot {
            return Err(format!("duplicate {flag} flag"));
        }
        *slot = true;
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

fn parse_wait_secs(raw: Option<String>) -> Result<u64, String> {
    match raw {
        None => Ok(DEFAULT_WAIT_SECS),
        Some(s) => {
            let v = s
                .parse::<u64>()
                .map_err(|_| "--wait expects an integer in 0..=120".to_owned())?;
            if v > MAX_WAIT_SECS {
                return Err(format!("--wait must be in 0..={MAX_WAIT_SECS}, got {v}"));
            }
            Ok(v)
        }
    }
}

fn read_bounded_stdin() -> Result<String, String> {
    let mut buf = Vec::new();
    let cap = (MAX_PROTOCOL_FRAME_BYTES as u64).saturating_add(1);
    std::io::stdin()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading stdin: {e}"))?;
    if buf.len() > MAX_PROTOCOL_FRAME_BYTES {
        return Err(format!(
            "stdin input exceeds maximum frame size ({MAX_PROTOCOL_FRAME_BYTES} bytes)"
        ));
    }
    String::from_utf8(buf).map_err(|_| "stdin input must be valid UTF-8".to_owned())
}

fn cmd_init(root: &Path) -> u8 {
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_root", e.to_string()),
    };
    let root_dir = match open_dir_nofollow(&canonical.path) {
        Ok(d) => d,
        Err(e) => return emit_local_error("invalid_root", format!("cannot open root dir: {e}")),
    };
    let raw_cfg = match read_target_config_from_dir(&root_dir) {
        Ok(s) => s,
        Err(e) => return emit_local_error("config_error", e),
    };
    let cfg = match TargetConfig::parse_str_structured(&raw_cfg) {
        Ok(c) => c,
        Err(e) => return emit_config_error(e),
    };
    if let Err(e) = verify_approval_custody(&canonical.path, &cfg, None) {
        return emit_config_error(e);
    }
    let policy_digest = match cfg.policy_digest() {
        Ok(d) => d,
        Err(e) => return emit_local_error("config_error", e),
    };
    let store = match AuthorityStore::init(
        &canonical.path,
        &cfg.target.origin,
        "unbound",
        &policy_digest,
        cfg.sum_domain_tuple(),
        None,
    ) {
        Ok(s) => s,
        Err(e) => return emit_local_error("init_failed", format!("init failed: {e}")),
    };
    let auth = match store.load_authority() {
        Ok(a) => a,
        Err(e) => return emit_local_error("init_failed", e),
    };
    drop(store);

    emit_json(&IpcResponse::ok_with_next(
        "unbound",
        NextAction::OperatorRequired,
        json!({
            "ready": false,
            "authority_uuid": auth.authority_uuid,
            "canonical_root": canonical.path.display().to_string(),
            "lifecycle": auth.lifecycle.as_str(),
            "note": "Start `spent run`, then run `spent resume` to verify binding and enable admission."
        }),
    ))
}

fn cmd_check(root: &Path) -> u8 {
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_root", e.to_string()),
    };
    let root_dir = match open_dir_nofollow(&canonical.path) {
        Ok(d) => d,
        Err(e) => return emit_local_error("invalid_root", format!("cannot open root dir: {e}")),
    };
    let raw_cfg = match read_target_config_from_dir(&root_dir) {
        Ok(s) => s,
        Err(e) => return emit_local_error("config_error", e),
    };
    let allow_retired_allowance =
        AuthorityStore::peek_existing_admission_seq_readonly(&canonical.path)
            .ok()
            .flatten()
            .is_some_and(|seq| seq > 0);
    let cfg = match TargetConfig::parse_str_with_options(&raw_cfg, allow_retired_allowance) {
        Ok(c) => c,
        Err(e) => return emit_config_error(e),
    };
    if let Err(e) = verify_approval_custody(&canonical.path, &cfg, None) {
        return emit_config_error(e);
    }
    let (cred_status, loaded_source) = if let Some(ref sc) = cfg.target.auth.systemd_credential {
        match load_credential(&root_dir, &cfg) {
            Ok(Some(c)) => (
                json!({ "present": true, "source": c.source_kind().as_str(), "name": sc }),
                Some(c.source_kind()),
            ),
            Ok(None) => (
                json!({ "present": false, "source": "systemd_credential", "name": sc }),
                None,
            ),
            Err(_) if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() => (
                json!({
                    "present": false,
                    "source": "systemd_credential",
                    "name": sc,
                    "status": "unavailable_outside_service",
                    "note": "CREDENTIALS_DIRECTORY is not set in this shell; daemon loads it under systemd."
                }),
                None,
            ),
            Err(e) => {
                return emit_local_error(
                    "credential_error",
                    format!("credential check failed: {e}"),
                );
            }
        }
    } else {
        match load_credential(&root_dir, &cfg) {
            Ok(Some(c)) => (
                json!({ "present": true, "source": c.source_kind().as_str() }),
                Some(c.source_kind()),
            ),
            Ok(None) => (
                json!({ "present": false, "source": if cfg.target.loopback_relay.is_some() { "loopback_relay_passthrough" } else { "unauthenticated" } }),
                None,
            ),
            Err(e) => {
                return emit_local_error(
                    "credential_error",
                    format!("credential check failed: {e}"),
                );
            }
        }
    };
    let proj = cfg.credential_transport_projection(loaded_source);
    let custody = inspect_custody_mode(
        &canonical.path,
        cfg.target.operator_uid,
        cfg.target.auth.credential_file.as_deref(),
    );
    let routes: Vec<_> = cfg
        .routes
        .iter()
        .map(|(n, r)| json!({ "route": n, "kind": r.kind, "guarantee": r.guarantee_sentence() }))
        .collect();

    let mut data = json!({
        "canonical_root": canonical.path.display().to_string(),
        "controller_uid": euid(),
        "origin": cfg.target.origin,
        "credential_source": proj.credential_source,
        "credential_transport": proj.credential_transport,
        "rotation_mode": proj.rotation_mode,
        "guarantees": {
            "duplicate_fence": custody.duplicate_fence,
            "credential_custody": custody.credential_custody,
            "credential_custody_status": custody.credential_custody_status,
            "operator_separation": custody.operator_separation,
            "operator_separation_status": custody.operator_separation_status,
        },
        "custody": custody,
        "notes": custody.notes,
        "credential": cred_status,
        "routes": routes,
    });
    if let Some(note) = proj.credential_transport_note {
        data["credential_transport_note"] = json!(note);
    }
    if custody.duplicate_fence {
        emit_json(&IpcResponse::ok("ok", data))
    } else {
        let mut resp = IpcResponse::local_error(
            "invalid_root",
            "Target root fails custody checks; use controller-owned 0700 or configured 0710.",
        );
        resp.data = Some(data);
        emit_json(&resp)
    }
}

enum RunShutdownSlot {
    EarlyStop,
    Running {
        daemon: std::sync::Weak<TargetDaemon>,
        grace_ms: u64,
    },
}

fn cmd_run(root: &Path) -> u8 {
    let notifier = match ReadyNotifier::from_env() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let signals = match StopSignals::block_for_run() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: signal setup failed: {e}");
            return 1;
        }
    };
    let slot = std::sync::Arc::new(std::sync::OnceLock::<RunShutdownSlot>::new());
    let slot_sig = std::sync::Arc::clone(&slot);
    if let Err(e) = std::thread::Builder::new()
        .name("spent-signal".into())
        .spawn(move || {
            if let Ok(signo) = signals.wait() {
                let sig_name = signal_name(signo);
                if slot_sig.set(RunShutdownSlot::EarlyStop).is_ok() {
                    write_stderr_event_nonblocking(&format!(
                        "spent event=draining signal={sig_name} grace_ms=0\n"
                    ));
                    std::process::exit(0);
                }
                let Some(RunShutdownSlot::Running { daemon, grace_ms }) = slot_sig.get() else {
                    std::process::exit(0);
                };
                let grace_ms = *grace_ms;
                let hard_deadline = if let Some(d) = daemon.upgrade() {
                    let deadline = d.begin_shutdown_with_signal(sig_name);
                    let _ = std::thread::Builder::new()
                        .name("spent-shutdown-barrier".into())
                        .spawn(move || {
                            d.complete_shutdown_barrier();
                            d.emit_draining_event_once();
                        });
                    deadline
                } else {
                    std::time::Instant::now() + Duration::from_millis(grace_ms)
                };
                let watchdog = hard_deadline + Duration::from_millis(500);
                let now = std::time::Instant::now();
                if watchdog > now {
                    std::thread::sleep(watchdog - now);
                }
                std::process::exit(0);
            }
        })
    {
        eprintln!("error: signal waiter spawn failed: {e}");
        return 1;
    }
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    write_stderr_event_nonblocking("spent event=starting\n");
    let daemon = match TargetDaemon::open_local(canonical, None) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: daemon startup failed: {e}");
            return 1;
        }
    };
    let grace_ms = daemon.config.target.limits.effective_shutdown_grace_ms();
    if slot
        .set(RunShutdownSlot::Running {
            daemon: std::sync::Arc::downgrade(&daemon),
            grace_ms,
        })
        .is_err()
    {
        return 0;
    }
    daemon.run_startup_binding_verify();
    if daemon.is_draining() {
        daemon.emit_draining_event_once();
        write_stderr_event_nonblocking("spent event=stopped drain=complete\n");
        return 0;
    }
    if let Err(e) = daemon.serve_with_notifier(notifier) {
        eprintln!("error: daemon exited with error: {e}");
        return 1;
    }
    0
}

fn parse_service_mode(args: &[String]) -> Result<&'static str, String> {
    let (mut systemd, mut systemd_user, mut launchd, mut i) = (false, false, false, 0);
    while i < args.len() {
        if take_bool_flag(args, &mut i, "--systemd", &mut systemd)?
            || take_bool_flag(args, &mut i, "--systemd-user", &mut systemd_user)?
            || take_bool_flag(args, &mut i, "--launchd", &mut launchd)?
        {
            continue;
        }
        return Err(format!("unexpected argument '{}' for 'service'", args[i]));
    }
    match (systemd, systemd_user, launchd) {
        (true, false, false) => Ok("systemd"),
        (false, true, false) => Ok("systemd-user"),
        (false, false, true) => Ok("launchd"),
        _ => Err("specify exactly one of --systemd, --systemd-user, or --launchd".into()),
    }
}

fn cmd_service(root: &Path, args: &[String]) -> u8 {
    let mode = match parse_service_mode(args) {
        Ok(m) => m,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_root", e.to_string()),
    };
    if mode == "launchd" {
        let bin = env::current_exe().unwrap_or_else(|_| PathBuf::from("spent"));
        let name = canonical
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("target");
        print!(
            "{}",
            render_launchd_plist(
                &format!("com.tomismeta.spent.{name}"),
                &bin,
                &canonical.path
            )
        );
        return 0;
    }
    let rendered = env::current_exe()
        .map_err(|e| format!("cannot resolve spent executable path: {e}"))
        .and_then(|bin| {
            if mode == "systemd" {
                render_systemd_unit(
                    &bin,
                    &canonical.path,
                    Path::new(DEFAULT_SYSTEMD_WITNESS_DIR),
                )
            } else {
                render_systemd_user_unit(&bin, &canonical.path)
            }
        });
    match rendered {
        Ok(unit) => {
            print!("{unit}");
            0
        }
        Err(e) => emit_local_error("invalid_root", e),
    }
}

fn cmd_pause(root: &Path, args: &[String]) -> u8 {
    let mut reason: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match take_flag_value(args, &mut i, "--reason", &mut reason) {
            Ok(true) => continue,
            Err(e) => return emit_local_error("invalid_arguments", e),
            Ok(false) => {}
        }
        return emit_local_error(
            "invalid_arguments",
            format!("unexpected argument '{}' for 'pause'", args[i]),
        );
    }
    cmd_admin_request(
        root,
        AdminRequest::Pause { reason },
        IpcCallKind::AdminStateChange,
        DEFAULT_IPC_TIMEOUT_SECS,
    )
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedCall {
    route: String,
    work_key: Option<String>,
    json_arg: Option<String>,
    use_stdin: bool,
    wait_secs: u64,
}

fn parse_call_args(args: &[String]) -> Result<ParsedCall, String> {
    parse_call_args_mode(args, true)
}

fn parse_call_args_mode(args: &[String], allow_call_only: bool) -> Result<ParsedCall, String> {
    let cmd = if allow_call_only { "call" } else { "preview" };
    let mut route: Option<String> = None;
    let mut work_key: Option<String> = None;
    let mut wait_raw: Option<String> = None;
    let mut json_arg: Option<String> = None;
    let mut use_stdin = false;

    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        if !after_double_dash && args[i] == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash
            && (take_flag_value(args, &mut i, "--work-key", &mut work_key)?
                || (allow_call_only && take_flag_value(args, &mut i, "--wait", &mut wait_raw)?)
                || take_flag_value(args, &mut i, "--json", &mut json_arg)?
                || take_bool_flag(args, &mut i, "--stdin", &mut use_stdin)?)
        {
            continue;
        }
        let a = args[i].as_str();
        if !after_double_dash && a.starts_with('-') {
            return Err(format!("unknown option '{a}'; run `spent {cmd} --help`"));
        }
        if route.is_some() {
            return Err(format!("unexpected positional argument '{a}' for '{cmd}'"));
        }
        route = Some(a.to_owned());
        i += 1;
    }

    let Some(route) = route else {
        let usage = if allow_call_only {
            "missing <route>; usage: spent call <route> [--work-key KEY] [--json '{...}' | --stdin] [--wait N]"
        } else {
            "missing <route>; usage: spent preview <route> [--work-key KEY] [--json '{...}' | --stdin]"
        };
        return Err(usage.into());
    };
    if json_arg.is_some() && use_stdin {
        return Err("pass either --json or --stdin, not both".into());
    }
    let wait_secs = if allow_call_only {
        parse_wait_secs(wait_raw)?
    } else {
        0
    };
    Ok(ParsedCall {
        route,
        work_key,
        json_arg,
        use_stdin,
        wait_secs,
    })
}

fn read_params_json(json_arg: Option<String>, use_stdin: bool) -> Result<String, String> {
    if let Some(j) = json_arg {
        Ok(j)
    } else if use_stdin {
        read_bounded_stdin()
    } else {
        Ok("{}".to_owned())
    }
}

enum PreviewConfigErr {
    Local(&'static str, String),
    Config(ConfigError),
}

fn load_preview_config(root: &Path) -> Result<TargetConfig, PreviewConfigErr> {
    let canonical = fs::canonicalize(root).map_err(|e| {
        PreviewConfigErr::Local("invalid_root", format!("cannot resolve root: {e}"))
    })?;
    let dir = open_dir_nofollow(&canonical).map_err(|e| {
        PreviewConfigErr::Local("invalid_root", format!("cannot open root dir: {e}"))
    })?;
    let raw = read_target_config_from_dir(&dir)
        .map_err(|e| PreviewConfigErr::Local("config_error", e))?;
    let allow_retired_allowance = AuthorityStore::peek_existing_admission_seq_readonly(&canonical)
        .ok()
        .flatten()
        .is_some_and(|seq| seq > 0);
    TargetConfig::parse_str_with_options(&raw, allow_retired_allowance)
        .map_err(PreviewConfigErr::Config)
}

fn emit_preview_resolve_error(err: ResolveError) -> u8 {
    match err {
        ResolveError::InvalidRequest(e) => emit_local_error(
            "invalid_request",
            e.replace("`spent capabilities`", "target.toml"),
        ),
        ResolveError::BodyBoundViolation(e) => emit_local_error("body_bound_violation", e),
        ResolveError::WorkKeyInvalidValue(e) => emit_local_error("work_key_invalid_value", e),
        ResolveError::WorkKeyMismatch { route } => emit_json(&IpcResponse::local_error_with_data(
            "work_key_mismatch",
            format!("work_key does not match work_key_template for route '{route}'"),
            Some(json!({ "route": route })),
        )),
    }
}

fn client_call_error_message(err: &ClientCallError) -> &str {
    match err {
        ClientCallError::DaemonUnavailable(m)
        | ClientCallError::PreSubmission(m)
        | ClientCallError::ProtocolError(m)
        | ClientCallError::AdminReplyLost(m)
        | ClientCallError::PostSubmissionUncertain(m) => m.as_str(),
    }
}

fn cmd_preview(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_call_args_mode(args, false) {
        Ok(p) => p,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    let params_json = match read_params_json(parsed.json_arg, parsed.use_stdin) {
        Ok(s) => s,
        Err(e) => return emit_local_error("invalid_input", e),
    };
    let cfg = match load_preview_config(root) {
        Ok(c) => c,
        Err(PreviewConfigErr::Local(status, msg)) => return emit_local_error(status, msg),
        Err(PreviewConfigErr::Config(err)) => return emit_config_error(err),
    };
    let Some(route) = cfg.routes.get(&parsed.route) else {
        return emit_local_error(
            "unknown_route",
            format!(
                "unknown route '{}'; check routes in target.toml",
                parsed.route
            ),
        );
    };
    if route.kind == RouteKind::Read && parsed.work_key.is_some() {
        return emit_local_error(
            "invalid_arguments",
            "--work-key is not accepted on read routes",
        );
    }
    if let Some(ref wk) = parsed.work_key
        && (wk.trim().is_empty() || wk.len() > MAX_WORK_KEY_BYTES)
    {
        return emit_local_error(
            "invalid_arguments",
            "work_key must be 1..=256 non-blank UTF-8 bytes",
        );
    }
    let resolved = match route.resolve_request_typed(params_json.as_bytes()) {
        Ok(r) => r,
        Err(e) => return emit_preview_resolve_error(e),
    };
    let work_key_validation = if route.kind == RouteKind::Mutation {
        if let Some(ref wk) = parsed.work_key {
            match route.validate_work_key(&parsed.route, wk, &resolved) {
                Ok(v) => v,
                Err(e) => return emit_preview_resolve_error(e),
            }
        } else if route.work_key_template.is_some() {
            if let Err(e) = route.render_work_key_template(&resolved) {
                return emit_preview_resolve_error(e);
            }
            WorkKeyValidation::NotSupplied
        } else {
            WorkKeyValidation::NotConfigured
        }
    } else {
        WorkKeyValidation::NotConfigured
    };

    let allowance_preview = if route.kind == RouteKind::Mutation {
        let sum_preview = if let Some(sum) = cfg.allowance.as_ref().and_then(|a| a.sum.as_ref()) {
            let debit = match cfg.extract_sum_debit(route, &resolved) {
                Ok(d) => d,
                Err(e) => return emit_preview_resolve_error(e),
            };
            json!({
                "debit": debit,
                "unit_value": sum.unit_value,
            })
        } else {
            Value::Null
        };
        json!({
            "admissions": { "debit": 1 },
            "sum": sum_preview,
        })
    } else {
        Value::Null
    };

    let approval_preview = if route.kind == RouteKind::Mutation {
        match route.evaluate_approval(&resolved) {
            Ok(Some((ttl_secs, _))) => json!({ "required": true, "ttl_secs": ttl_secs }),
            Ok(None) => json!({ "required": false, "ttl_secs": null }),
            Err(e) => return emit_preview_resolve_error(e),
        }
    } else {
        json!({ "required": false, "ttl_secs": null })
    };

    let projection = cfg.project_request(route, &resolved, None);
    let mut url = format!("{}{}", cfg.effective_base_url(), projection.resolved_path);
    let mut headers = cfg.target.headers.clone();
    if cfg.target.auth.has_credential_source() {
        match cfg.target.auth.scheme {
            AuthScheme::Header => {
                if let Some(h) = cfg.target.auth.effective_header() {
                    headers.insert(
                        h.to_owned(),
                        format!("{}<redacted>", cfg.target.auth.effective_prefix()),
                    );
                }
            }
            AuthScheme::Basic => {
                headers.insert("Authorization".into(), "Basic <redacted>".into());
            }
            AuthScheme::QueryParam => {
                if let Some(ref qn) = cfg.target.auth.query_param_name {
                    url.push(if projection.resolved_path.contains('?') {
                        '&'
                    } else {
                        '?'
                    });
                    url.push_str(&format!("{qn}=<redacted>"));
                }
            }
        }
    }
    if let Some(ct) = projection.headers.get("content-type") {
        headers.insert("Content-Type".into(), ct.clone());
    }
    if let Some(ref idem) = route.idempotency_key_header {
        headers.insert(idem.clone(), "<derived-at-dispatch>".into());
    }
    if let Some(ref lk) = route.lookup {
        headers.insert(
            lk.correlation_header.clone(),
            "<attempt-ref-at-dispatch>".into(),
        );
    }
    let body = projection
        .wire_body
        .map(Value::String)
        .unwrap_or(Value::Null);
    let mut data = json!({
        "dry_run": true,
        "route": parsed.route,
        "method": projection.method,
        "url": url,
        "headers": headers,
        "body_encoding": projection.body_encoding,
        "body": body,
        "work_key_validation": work_key_validation.as_str(),
        "approval": approval_preview,
        "allowance": allowance_preview,
    });
    if let Some(note) = cfg
        .credential_transport_projection(None)
        .credential_transport_note
    {
        data["credential_transport_note"] = json!(note);
    }
    emit_json(&IpcResponse::ok("ok", data))
}

fn cmd_call(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_call_args(args) {
        Ok(p) => p,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    let params_json = match read_params_json(parsed.json_arg, parsed.use_stdin) {
        Ok(s) => s,
        Err(e) => return emit_local_error("invalid_input", e),
    };

    let call_kind = if parsed.work_key.is_some() {
        IpcCallKind::WriteSubmission
    } else {
        IpcCallKind::ReadOnly
    };
    let timeout_secs = parsed.wait_secs.saturating_add(DEFAULT_IPC_TIMEOUT_SECS);
    cmd_agent_simple(
        root,
        AgentRequest::Call {
            route: parsed.route,
            work_key: parsed.work_key,
            params_json,
            wait_secs: parsed.wait_secs,
        },
        call_kind,
        timeout_secs,
    )
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedInspectTarget {
    WorkKey { work_key: String, admin: bool },
    ApprovalRef { approval_ref: String },
}

fn parse_inspect_args(args: &[String]) -> Result<ParsedInspectTarget, String> {
    let mut work_key: Option<String> = None;
    let mut approval_ref: Option<String> = None;
    let mut admin = false;
    let mut after_double_dash = false;
    let mut i = 0;
    while i < args.len() {
        if !after_double_dash && args[i] == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash
            && (take_bool_flag(args, &mut i, "--admin", &mut admin)?
                || take_flag_value(args, &mut i, "--approval-ref", &mut approval_ref)?)
        {
            continue;
        }
        let a = args[i].as_str();
        if !after_double_dash && a.starts_with('-') {
            return Err(format!("unknown option '{a}'; run `spent inspect --help`"));
        }
        if work_key.is_some() {
            return Err(format!(
                "unexpected positional argument '{a}' for 'inspect'"
            ));
        }
        work_key = Some(a.to_owned());
        i += 1;
    }
    match (work_key, approval_ref) {
        (Some(wk), None) => Ok(ParsedInspectTarget::WorkKey {
            work_key: wk,
            admin,
        }),
        (None, Some(aref)) => Ok(ParsedInspectTarget::ApprovalRef { approval_ref: aref }),
        (Some(_), Some(_)) => {
            Err("specify either <work_key> or --approval-ref, not both".into())
        }
        (None, None) => Err(
            "usage: spent inspect [--admin] [--] <work_key> | spent inspect [--admin] --approval-ref <ref>"
                .into(),
        ),
    }
}

fn cmd_inspect(root: &Path, args: &[String]) -> u8 {
    match parse_inspect_args(args) {
        Ok(ParsedInspectTarget::WorkKey { work_key, admin }) => {
            if admin {
                cmd_admin_request(
                    root,
                    AdminRequest::InspectWork { work_key },
                    IpcCallKind::ReadOnly,
                    DEFAULT_IPC_TIMEOUT_SECS,
                )
            } else {
                cmd_agent_simple(
                    root,
                    AgentRequest::InspectWork { work_key },
                    IpcCallKind::ReadOnly,
                    DEFAULT_IPC_TIMEOUT_SECS,
                )
            }
        }
        Ok(ParsedInspectTarget::ApprovalRef { approval_ref }) => cmd_admin_request(
            root,
            AdminRequest::InspectApproval { approval_ref },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        Err(e) => emit_local_error("invalid_arguments", e),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedListArgs {
    route: Option<String>,
    since_unix: Option<i64>,
    limit: Option<usize>,
    unresolved: bool,
    pending_approvals: bool,
    admin: bool,
}

fn parse_list_args(args: &[String]) -> Result<ParsedListArgs, String> {
    let mut route: Option<String> = None;
    let mut since_raw: Option<String> = None;
    let mut limit_raw: Option<String> = None;
    let mut unresolved = false;
    let mut pending_approvals = false;
    let mut admin = false;
    let mut i = 0;
    while i < args.len() {
        if take_bool_flag(args, &mut i, "--unresolved", &mut unresolved)?
            || take_bool_flag(args, &mut i, "--pending-approvals", &mut pending_approvals)?
            || take_bool_flag(args, &mut i, "--admin", &mut admin)?
            || take_flag_value(args, &mut i, "--route", &mut route)?
            || take_flag_value(args, &mut i, "--since", &mut since_raw)?
            || take_flag_value(args, &mut i, "--limit", &mut limit_raw)?
        {
            continue;
        }
        return Err(format!("unexpected argument '{}' for 'list'", args[i]));
    }
    if unresolved && pending_approvals {
        return Err("--unresolved and --pending-approvals cannot be combined".into());
    }

    let since_unix = match since_raw {
        Some(s) => match s.parse::<i64>() {
            Ok(v) => Some(v),
            Err(_) => return Err("--since expects an integer unix timestamp".into()),
        },
        None => None,
    };
    let limit = match limit_raw {
        Some(s) => match s.parse::<usize>() {
            Ok(v) if (MIN_LIST_LIMIT..=MAX_LIST_LIMIT).contains(&v) => Some(v),
            _ => {
                return Err(format!(
                    "--limit must be an integer in {MIN_LIST_LIMIT}..={MAX_LIST_LIMIT}"
                ));
            }
        },
        None => None,
    };
    Ok(ParsedListArgs {
        route,
        since_unix,
        limit,
        unresolved,
        pending_approvals,
        admin,
    })
}

fn cmd_list(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_list_args(args) {
        Ok(p) => p,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    if parsed.pending_approvals {
        return cmd_admin_request(
            root,
            AdminRequest::List {
                route: parsed.route,
                since_unix: parsed.since_unix,
                limit: parsed.limit,
                scope: AdminListScope::PendingApprovals,
            },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        );
    }
    if parsed.admin {
        let scope = if parsed.unresolved {
            AdminListScope::UnresolvedWorks
        } else {
            AdminListScope::Works
        };
        cmd_admin_request(
            root,
            AdminRequest::List {
                route: parsed.route,
                since_unix: parsed.since_unix,
                limit: parsed.limit,
                scope,
            },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        )
    } else {
        let scope = if parsed.unresolved {
            AgentListScope::UnresolvedWorks
        } else {
            AgentListScope::Works
        };
        cmd_agent_simple(
            root,
            AgentRequest::List {
                route: parsed.route,
                since_unix: parsed.since_unix,
                limit: parsed.limit,
                scope,
            },
            IpcCallKind::ReadOnly,
            DEFAULT_IPC_TIMEOUT_SECS,
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedApproveArgs {
    approval_ref: String,
    wait_secs: u64,
}

fn parse_approve_args(args: &[String]) -> Result<ParsedApproveArgs, String> {
    let mut approval_ref: Option<String> = None;
    let mut confirm = false;
    let mut wait_raw: Option<String> = None;
    let mut after_double_dash = false;
    let mut i = 0;
    while i < args.len() {
        if !after_double_dash && args[i] == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash
            && (take_bool_flag(args, &mut i, "--confirm", &mut confirm)?
                || take_flag_value(args, &mut i, "--wait", &mut wait_raw)?)
        {
            continue;
        }
        let a = args[i].as_str();
        if !after_double_dash && a.starts_with('-') {
            return Err(format!("unknown option '{a}'; run `spent approve --help`"));
        }
        if approval_ref.is_some() {
            return Err(format!(
                "unexpected positional argument '{a}' for 'approve'"
            ));
        }
        approval_ref = Some(a.to_owned());
        i += 1;
    }
    let Some(approval_ref) = approval_ref else {
        return Err(
            "missing <approval_ref>; usage: spent approve <approval_ref> --confirm [--wait SECS]"
                .into(),
        );
    };
    if !confirm {
        return Err("approve requires --confirm".into());
    }
    let wait_secs = parse_wait_secs(wait_raw)?;
    Ok(ParsedApproveArgs {
        approval_ref,
        wait_secs,
    })
}

fn cmd_approve(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_approve_args(args) {
        Ok(p) => p,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_root", e.to_string()),
    };
    let submit_res = send_ipc_request(
        &canonical.admin_socket,
        &AdminRequest::Approve {
            approval_ref: parsed.approval_ref.clone(),
            confirm: true,
        },
        MAX_PROTOCOL_FRAME_BYTES,
        Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS),
        IpcCallKind::WriteSubmission,
    );
    let initial = match submit_res {
        Ok(resp) => resp,
        Err(ClientCallError::DaemonUnavailable(msg)) => {
            let mut resp = IpcResponse::pending(
                "daemon_unavailable",
                2,
                "Daemon unavailable before admission; approval was not consumed.",
                None,
            );
            resp.error = Some(msg);
            return emit_json(&resp);
        }
        Err(ClientCallError::PreSubmission(msg)) => return emit_local_error("ipc_error", msg),
        Err(ClientCallError::ProtocolError(msg)) => {
            return emit_json(&IpcResponse::refused("protocol_mismatch", msg, None));
        }
        Err(ClientCallError::AdminReplyLost(msg))
        | Err(ClientCallError::PostSubmissionUncertain(msg)) => {
            let mut resp = IpcResponse::uncertain(
                "uncertain_after_submission",
                msg,
                Some(json!({ "approval_ref": parsed.approval_ref })),
            );
            resp.next = NextAction::Inspect;
            return emit_json(&resp);
        }
    };

    if initial.exit_code != 2 || initial.status != "in_flight" || parsed.wait_secs == 0 {
        return emit_json(&initial);
    }

    let Some(ref data) = initial.data else {
        return emit_json(&initial);
    };
    let Some(work_key) = data.get("work_key").and_then(Value::as_str) else {
        return emit_json(&initial);
    };
    let Some(attempt_ref) = data.get("attempt_ref").and_then(Value::as_str) else {
        return emit_json(&initial);
    };
    let revision = data.get("revision").and_then(Value::as_u64).unwrap_or(0);

    let deadline = Instant::now() + Duration::from_secs(parsed.wait_secs);
    loop {
        let now = Instant::now();
        if now >= deadline {
            return emit_json(&initial);
        }
        let poll_timeout = deadline
            .saturating_duration_since(now)
            .min(Duration::from_secs(DEFAULT_IPC_TIMEOUT_SECS))
            .max(Duration::from_secs(1));
        let poll = send_ipc_request(
            &canonical.admin_socket,
            &AdminRequest::InspectApproval {
                approval_ref: parsed.approval_ref.clone(),
            },
            MAX_PROTOCOL_FRAME_BYTES,
            poll_timeout,
            IpcCallKind::ReadOnly,
        );
        let poll_resp = match poll {
            Ok(r) if r.exit_code == 0 => r,
            Ok(r) => {
                let mut resp = IpcResponse::uncertain(
                    "admin_reply_lost",
                    r.error.unwrap_or_else(|| {
                        format!(
                            "unexpected inspect reply '{}' while waiting for approved attempt settlement",
                            r.status
                        )
                    }),
                    Some(json!({
                        "approval_ref": parsed.approval_ref,
                        "work_key": work_key,
                        "attempt_ref": attempt_ref,
                        "revision": revision,
                    })),
                );
                resp.next = NextAction::Inspect;
                resp.directive = Some(
                    "Approved write was admitted, but status polling failed. Inspect the approval or work; do not resubmit."
                        .into(),
                );
                return emit_json(&resp);
            }
            Err(e) => {
                let mut resp = IpcResponse::uncertain(
                    "admin_reply_lost",
                    client_call_error_message(&e),
                    Some(json!({
                        "approval_ref": parsed.approval_ref,
                        "work_key": work_key,
                        "attempt_ref": attempt_ref,
                        "revision": revision,
                    })),
                );
                resp.next = NextAction::Inspect;
                resp.directive = Some(
                    "Approved write was admitted, but status polling lost contact with the daemon. Inspect the approval or work; do not resubmit."
                        .into(),
                );
                return emit_json(&resp);
            }
        };

        if let Some(att) = poll_resp.data.as_ref().and_then(|d| d.get("attempt"))
            && att.get("attempt_ref").and_then(Value::as_str) == Some(attempt_ref)
            && let Some(state) = att.get("state").and_then(Value::as_str)
            && state != "admitted"
        {
            let disp = att
                .get("disposition")
                .and_then(Value::as_str)
                .unwrap_or(state);
            let receipt = att.get("receipt").cloned().unwrap_or(Value::Null);
            let receipt_omitted = att
                .get("receipt_omitted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let acceptance_id = att.get("acceptance_id").cloned().unwrap_or(Value::Null);
            let settled = match state {
                "accepted" | "dispatched_unverified" => {
                    let mut out = json!({
                        "approval_ref": parsed.approval_ref,
                        "work_key": work_key,
                        "attempt_ref": attempt_ref,
                        "revision": revision,
                        "disposition": state,
                        "acceptance_id": acceptance_id,
                    });
                    if receipt_omitted {
                        out["receipt_omitted"] = Value::Bool(true);
                        out["omission_reason"] = json!("ipc_reply_limit");
                    } else {
                        out["receipt"] = receipt;
                    }
                    IpcResponse::ok(state, out)
                }
                "aborted_local" => match disp {
                    "local_abort_limit" => IpcResponse::refused(
                        "local_abort_limit",
                        format!("attempt {attempt_ref} aborted locally and hit local_abort_limit"),
                        Some(json!({
                            "approval_ref": parsed.approval_ref,
                            "work_key": work_key,
                            "attempt_ref": attempt_ref,
                            "revision": revision,
                            "disposition": "local_abort_limit",
                        })),
                    ),
                    "blocked_capacity" => IpcResponse::refused(
                        "blocked_capacity",
                        format!("attempt {attempt_ref} aborted locally and hit blocked_capacity"),
                        Some(json!({
                            "approval_ref": parsed.approval_ref,
                            "work_key": work_key,
                            "attempt_ref": attempt_ref,
                            "revision": revision,
                            "disposition": "blocked_capacity",
                        })),
                    ),
                    _ => IpcResponse::deferred(
                        "aborted_local",
                        NextAction::Inspect,
                        None,
                        format!(
                            "Approved attempt aborted locally before dispatch; caller must resubmit reusing work_key '{work_key}' (which requires a new approval)."
                        ),
                        Some(json!({
                            "approval_ref": parsed.approval_ref,
                            "work_key": work_key,
                            "attempt_ref": attempt_ref,
                            "revision": revision,
                            "disposition": "aborted_local",
                        })),
                    ),
                },
                "not_executed" => IpcResponse::refused(
                    "not_executed",
                    format!("attempt {attempt_ref} confirmed not_executed"),
                    Some(json!({
                        "approval_ref": parsed.approval_ref,
                        "work_key": work_key,
                        "attempt_ref": attempt_ref,
                        "revision": revision,
                        "disposition": "replacement_required",
                    })),
                ),
                other => {
                    let mut resp = IpcResponse::uncertain(
                        other,
                        format!("attempt {attempt_ref} settled as {other}"),
                        Some(json!({
                            "approval_ref": parsed.approval_ref,
                            "work_key": work_key,
                            "attempt_ref": attempt_ref,
                            "revision": revision,
                            "disposition": other,
                        })),
                    );
                    if other == "unknown" {
                        resp.next = NextAction::Inspect;
                    }
                    resp
                }
            };
            return emit_json(&settled);
        }

        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return emit_json(&initial);
        }
        thread::sleep(rem.min(Duration::from_millis(50)));
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedDenyArgs {
    approval_ref: String,
    reason: String,
}

fn parse_deny_args(args: &[String]) -> Result<ParsedDenyArgs, String> {
    let mut approval_ref: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut after_double_dash = false;
    let mut i = 0;
    while i < args.len() {
        if !after_double_dash && args[i] == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && take_flag_value(args, &mut i, "--reason", &mut reason)? {
            continue;
        }
        let a = args[i].as_str();
        if !after_double_dash && a.starts_with('-') {
            return Err(format!("unknown option '{a}'; run `spent deny --help`"));
        }
        if approval_ref.is_some() {
            return Err(format!("unexpected positional argument '{a}' for 'deny'"));
        }
        approval_ref = Some(a.to_owned());
        i += 1;
    }
    let Some(approval_ref) = approval_ref else {
        return Err(
            "missing <approval_ref>; usage: spent deny <approval_ref> --reason TEXT".into(),
        );
    };
    let Some(reason) = reason else {
        return Err("deny requires --reason TEXT".into());
    };
    if reason.trim().is_empty()
        || reason.len() > MAX_APPROVAL_REASON_BYTES
        || reason.bytes().any(|b| b <= 0x1F || b == 0x7F)
    {
        return Err(format!(
            "--reason must be 1..={MAX_APPROVAL_REASON_BYTES} non-blank UTF-8 bytes without ASCII control characters"
        ));
    }
    Ok(ParsedDenyArgs {
        approval_ref,
        reason,
    })
}

fn cmd_deny(root: &Path, args: &[String]) -> u8 {
    let parsed = match parse_deny_args(args) {
        Ok(p) => p,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    cmd_admin_request(
        root,
        AdminRequest::Deny {
            approval_ref: parsed.approval_ref,
            reason: parsed.reason,
        },
        IpcCallKind::AdminStateChange,
        DEFAULT_IPC_TIMEOUT_SECS,
    )
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedResolveMode {
    Lookup,
    Accepted {
        reason: String,
        acceptance_id: Option<String>,
        confirm: bool,
    },
    NotExecuted {
        reason: String,
        confirm: bool,
    },
    Replace {
        json_arg: Option<String>,
        use_stdin: bool,
        confirm: bool,
        wait_secs: u64,
    },
}

fn parse_resolve_args(args: &[String]) -> Result<(String, ParsedResolveMode), String> {
    let mut attempt_ref: Option<String> = None;
    let mut lookup = false;
    let mut accepted = false;
    let mut not_executed = false;
    let mut replace = false;
    let mut confirm = false;
    let mut use_stdin = false;
    let mut reason: Option<String> = None;
    let mut acceptance_id: Option<String> = None;
    let mut json_arg: Option<String> = None;
    let mut wait_raw: Option<String> = None;

    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        if !after_double_dash && args[i] == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash
            && (take_bool_flag(args, &mut i, "--lookup", &mut lookup)?
                || take_bool_flag(args, &mut i, "--accepted", &mut accepted)?
                || take_bool_flag(args, &mut i, "--not-executed", &mut not_executed)?
                || take_bool_flag(args, &mut i, "--replace", &mut replace)?
                || take_bool_flag(args, &mut i, "--confirm", &mut confirm)?
                || take_bool_flag(args, &mut i, "--stdin", &mut use_stdin)?
                || take_flag_value(args, &mut i, "--reason", &mut reason)?
                || take_flag_value(args, &mut i, "--acceptance-id", &mut acceptance_id)?
                || take_flag_value(args, &mut i, "--json", &mut json_arg)?
                || take_flag_value(args, &mut i, "--wait", &mut wait_raw)?)
        {
            continue;
        }
        let a = args[i].as_str();
        if !after_double_dash && a.starts_with('-') {
            return Err(format!("unknown option '{a}'; run `spent resolve --help`"));
        }
        if attempt_ref.is_some() {
            return Err(format!(
                "unexpected positional argument '{a}' for 'resolve'"
            ));
        }
        attempt_ref = Some(a.to_owned());
        i += 1;
    }

    let Some(attempt_ref) = attempt_ref else {
        return Err(
            "missing <attempt_ref>; usage: spent resolve <attempt_ref> (--lookup | --accepted | --not-executed | --replace) [options]"
                .into(),
        );
    };
    let mode_count = usize::from(lookup)
        + usize::from(accepted)
        + usize::from(not_executed)
        + usize::from(replace);
    if mode_count != 1 {
        return Err(
            "specify exactly one of --lookup, --accepted, --not-executed, or --replace".into(),
        );
    }

    if lookup {
        if confirm
            || use_stdin
            || reason.is_some()
            || acceptance_id.is_some()
            || json_arg.is_some()
            || wait_raw.is_some()
        {
            return Err("--lookup does not accept additional options".into());
        }
        return Ok((attempt_ref, ParsedResolveMode::Lookup));
    }

    if accepted {
        if use_stdin || json_arg.is_some() || wait_raw.is_some() {
            return Err("--accepted does not accept --json, --stdin, or --wait".into());
        }
        let Some(reason) = reason else {
            return Err("--accepted requires --reason \"...\" and --confirm".into());
        };
        if !confirm {
            return Err("--accepted requires --confirm".into());
        }
        return Ok((
            attempt_ref,
            ParsedResolveMode::Accepted {
                reason,
                acceptance_id,
                confirm,
            },
        ));
    }

    if not_executed {
        if use_stdin || acceptance_id.is_some() || json_arg.is_some() || wait_raw.is_some() {
            return Err(
                "--not-executed does not accept --acceptance-id, --json, --stdin, or --wait".into(),
            );
        }
        let Some(reason) = reason else {
            return Err("--not-executed requires --reason \"...\" and --confirm".into());
        };
        if !confirm {
            return Err(
                "--not-executed requires --confirm to attest independently verified non-execution"
                    .into(),
            );
        }
        return Ok((
            attempt_ref,
            ParsedResolveMode::NotExecuted { reason, confirm },
        ));
    }

    if reason.is_some() || acceptance_id.is_some() {
        return Err("--replace does not accept --reason or --acceptance-id".into());
    }
    if !confirm {
        return Err("--replace requires --confirm".into());
    }
    if json_arg.is_some() == use_stdin {
        return Err("--replace requires exactly one of --json '{...}' or --stdin".into());
    }
    let wait_secs = parse_wait_secs(wait_raw)?;
    Ok((
        attempt_ref,
        ParsedResolveMode::Replace {
            json_arg,
            use_stdin,
            confirm,
            wait_secs,
        },
    ))
}

fn cmd_resolve(root: &Path, args: &[String]) -> u8 {
    let (attempt_ref, mode) = match parse_resolve_args(args) {
        Ok(v) => v,
        Err(e) => return emit_local_error("invalid_arguments", e),
    };
    match mode {
        ParsedResolveMode::Lookup => cmd_admin_request(
            root,
            AdminRequest::ResolveLookup { attempt_ref },
            IpcCallKind::AdminStateChange,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        ParsedResolveMode::Accepted {
            reason,
            acceptance_id,
            confirm,
        } => cmd_admin_request(
            root,
            AdminRequest::ResolveAccepted {
                attempt_ref,
                reason,
                acceptance_id,
                confirm,
            },
            IpcCallKind::AdminStateChange,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        ParsedResolveMode::NotExecuted { reason, confirm } => cmd_admin_request(
            root,
            AdminRequest::ResolveNotExecuted {
                attempt_ref,
                reason,
                confirm,
            },
            IpcCallKind::AdminStateChange,
            DEFAULT_IPC_TIMEOUT_SECS,
        ),
        ParsedResolveMode::Replace {
            json_arg,
            use_stdin,
            confirm,
            wait_secs,
        } => {
            let params_json = if let Some(j) = json_arg {
                j
            } else if use_stdin {
                match read_bounded_stdin() {
                    Ok(s) => s,
                    Err(e) => return emit_local_error("invalid_input", e),
                }
            } else {
                unreachable!()
            };
            cmd_admin_request(
                root,
                AdminRequest::ResolveReplace {
                    attempt_ref,
                    params_json,
                    confirm,
                    wait_secs,
                },
                IpcCallKind::WriteSubmission,
                wait_secs.saturating_add(DEFAULT_IPC_TIMEOUT_SECS),
            )
        }
    }
}

fn cmd_agent_simple(
    root: &Path,
    req: AgentRequest,
    call_kind: IpcCallKind,
    timeout_secs: u64,
) -> u8 {
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_root", e.to_string()),
    };
    dispatch_ipc(
        &canonical.agent_socket,
        &req,
        call_kind,
        Duration::from_secs(timeout_secs),
    )
}

fn cmd_admin_request(
    root: &Path,
    req: AdminRequest,
    call_kind: IpcCallKind,
    timeout_secs: u64,
) -> u8 {
    let canonical = match canonicalize_root_and_check_sockets(root) {
        Ok(c) => c,
        Err(e) => return emit_local_error("invalid_root", e.to_string()),
    };
    dispatch_ipc(
        &canonical.admin_socket,
        &req,
        call_kind,
        Duration::from_secs(timeout_secs),
    )
}

fn dispatch_ipc<Req: serde::Serialize>(
    socket_path: &Path,
    req: &Req,
    call_kind: IpcCallKind,
    read_timeout: Duration,
) -> u8 {
    match send_ipc_request(
        socket_path,
        req,
        MAX_PROTOCOL_FRAME_BYTES,
        read_timeout,
        call_kind,
    ) {
        Ok(resp) => emit_json(&resp),
        Err(ClientCallError::DaemonUnavailable(msg)) => {
            let mut resp = IpcResponse::pending(
                "daemon_unavailable",
                2,
                match call_kind {
                    IpcCallKind::ReadOnly => {
                        "Read-only request unavailable; check the target root and daemon, then retry."
                    }
                    IpcCallKind::AdminStateChange => {
                        "Daemon unavailable before submission; no operator command was sent."
                    }
                    IpcCallKind::WriteSubmission => {
                        "Daemon unavailable before admission; nothing sent. Reuse the same work_key."
                    }
                },
                None,
            );
            resp.error = Some(msg);
            emit_json(&resp)
        }
        Err(ClientCallError::PreSubmission(msg)) => emit_local_error("ipc_error", msg),
        Err(ClientCallError::ProtocolError(msg)) => {
            emit_json(&IpcResponse::refused("protocol_mismatch", msg, None))
        }
        Err(ClientCallError::AdminReplyLost(msg)) => {
            let mut resp = IpcResponse::uncertain("admin_reply_lost", msg, None);
            resp.next = NextAction::Inspect;
            resp.directive = Some(
                "Daemon connection lost after submitting operator command; check health or inspect before repeating."
                    .into(),
            );
            emit_json(&resp)
        }
        Err(ClientCallError::PostSubmissionUncertain(msg)) => emit_json(&IpcResponse::uncertain(
            "uncertain_after_submission",
            msg,
            None,
        )),
    }
}

fn command_help(cmd: &str) -> Option<&'static str> {
    match cmd {
        "capabilities" => Some(
            "Usage: spent [--root DIR] capabilities\n\nList configured routes, limits, exit codes, and work_key rules.\n",
        ),
        "call" => Some(
            "Usage: spent [--root DIR] call <route> [--work-key KEY] [--json JSON | --stdin] [--wait SECS]\n\n\
Invoke a declared read or mutation route.\n\
Options:\n\
  --work-key KEY    Required for mutation routes (1..=256 non-blank UTF-8 bytes);\n\
                    persist and reuse the exact same key across retries\n\
  --json JSON       JSON object of declared path, query, and body parameters (default '{}')\n\
  --stdin           Read JSON parameters from stdin (bounded to max frame size)\n\
  --wait SECS       Seconds to wait for settlement (0..=120, default 30;\n\
                    0 returns immediately after admission as in_flight)\n",
        ),
        "inspect" => Some(
            "Usage:\n\
  spent [--root DIR] inspect [--admin] [--] <work_key>\n\
  spent [--root DIR] inspect [--admin] --approval-ref <approval_ref>\n\n\
Inspect work disposition, attempts, and active approval state, or review an approval record.\n\
Options:\n\
  --admin               Query via admin.sock with evidence log and lookup_remaining budget\n\
                        (subject to IPC reply size bounds)\n\
  --approval-ref REF    Inspect a frozen approval record via admin.sock (--admin optional)\n",
        ),
        "list" => Some(
            "Usage: spent [--root DIR] list [--admin] [--unresolved | --pending-approvals] [--route NAME] [--since UNIX] [--limit N]\n\n\
List works newest first (caller-scoped for agents; authority-wide for authorized admins),\n\
or list pending approvals via admin.sock.\n\
Options:\n\
  --admin               Query via admin.sock\n\
  --unresolved          Only list works in unknown or disputed state\n\
  --pending-approvals   List unexpired pending approvals via admin.sock (--admin optional)\n\
  --route NAME          Filter by route name\n\
  --since UNIX          Filter by timestamp (updated_at_unix for works; created_at_unix for approvals)\n\
  --limit N             Number of items to return (1..=200, default 50)\n",
        ),
        "approve" => Some(
            "Usage: spent [--root DIR] approve <approval_ref> --confirm [--wait SECS]\n\n\
Approve a pending request via admin.sock and dispatch the verified frozen request directly.\n\
Requires two-UID custody and peer UID equal to target.operator_uid (distinct from the caller).\n\
Options:\n\
  --confirm             Explicitly confirm admission and dispatch of the frozen request\n\
  --wait SECS           Seconds to poll for settlement (0..=120, default 30;\n\
                        0 returns immediately after admission as in_flight)\n",
        ),
        "deny" => Some(
            "Usage: spent [--root DIR] deny <approval_ref> --reason TEXT\n\n\
Deny a pending request via admin.sock without dispatching or consuming allowance.\n\
Requires two-UID custody and peer UID equal to target.operator_uid (distinct from the caller).\n\
Options:\n\
  --reason TEXT         Non-blank denial reason (1..=512 UTF-8 bytes, no control characters;\n\
                        visible on admin.sock only, never leaked to agent.sock)\n",
        ),
        "preview" => Some(
            "Usage: spent [--root DIR] preview <route> [--work-key KEY] [--json JSON | --stdin]\n\n\
Offline dry-run: project effective destination, spent-managed application headers, and encoded body from target.toml.\n\
Only credential-derived values are replaced with placeholders; static headers, prefixes, parameters, and bodies print verbatim (treat output as sensitive).\n\
Does not read credentials, check credential echoes, inspect transport framing/admission, modify SQLite, witnesses, or sockets, or touch the network.\n\
Options:\n\
  --work-key KEY    Optional mutation work key to validate against work_key_template\n\
  --json JSON       JSON object of declared path, query, and body parameters (default '{}')\n\
  --stdin           Read JSON parameters from stdin (bounded to max frame size)\n",
        ),
        "init" => Some(
            "Usage: spent [--root DIR] init\n\n\
Initialize unbound target authority (effects.sqlite3 and external witness) without reading credentials.\n\
Refuses to overwrite an existing authority.\n",
        ),
        "check" => Some(
            "Usage: spent [--root DIR] check\n\n\
Offline preflight: validate target.toml, credential availability, socket bounds, and custody mode.\n\
Does not contact the daemon or upstream. Exits 1 if root custody checks fail.\n",
        ),
        "run" => Some(
            "Usage: spent [--root DIR] run\n\n\
Run the target daemon in the foreground.\n\
Emits concise lifecycle events on stderr; SIGTERM and SIGINT drain admitted work.\n",
        ),
        "health" => Some(
            "Usage: spent [--root DIR] health\n\n\
Query live authority continuity and health (ok | waiting | needs_operator) via admin.sock.\n\
Normal health replies exit 0; inspect `status` and `directive` for health state.\n",
        ),
        "pause" => Some(
            "Usage: spent [--root DIR] pause [--reason TEXT]\n\nDurably pause mutation admission via admin.sock.\n",
        ),
        "resume" => Some(
            "Usage: spent [--root DIR] resume\n\nVerify binding (and reload rotated credential if changed) and resume admission via admin.sock.\n",
        ),
        "resolve" => Some(
            "Usage: spent [--root DIR] resolve <attempt_ref> MODE [options]\n\n\
Reconcile an unresolved attempt via admin.sock.\n\
Modes (specify exactly one):\n\
  --lookup\n\
      Attempt bounded positive-only upstream verification.\n\
  --accepted --reason TEXT [--acceptance-id ID] --confirm\n\
      Attest that upstream execution occurred.\n\
  --not-executed --reason TEXT --confirm\n\
      Attest independently established non-execution.\n\
  --replace (--json JSON | --stdin) --confirm [--wait SECS]\n\
      Authorize and dispatch a new revision after confirmed non-execution.\n\n\
An HTTP error or inconclusive lookup does not establish non-execution.\n\
Contradictory evidence settles as disputed and is permanent.\n",
        ),
        "service" => Some(
            "Usage: spent [--root DIR] service (--systemd | --systemd-user | --launchd)\n\nPrint a systemd system unit, single-UID systemd user unit, or launchd plist template to stdout (does not install or start it).\n",
        ),
        _ => None,
    }
}

fn print_help() {
    println!(
        "spent {} — local consumable HTTP write authority\n\n\
USAGE:\n\
  spent [--root DIR] <command> [options]\n\
  spent <command> [--root DIR] [options]\n\n\
ROOT:\n\
  --root DIR overrides SPENT_ROOT.\n\n\
AGENT COMMANDS (via agent.sock):\n\
  capabilities                          List configured routes, limits, and exit codes\n\
  call <route> [--work-key K] [--json J | --stdin] [--wait 0..=120]\n\
  inspect <work_key> [--admin]          Inspect work disposition, attempts, and active approval\n\
  list [--admin] [--unresolved] [--route R] [--since UNIX] [--limit 1..=200]\n\n\
OPERATOR COMMANDS:\n\
  init                                  Initialize unbound target authority\n\
  check                                 Offline preflight for config, socket bounds, and custody\n\
  preview <route> [--work-key K] [--json J | --stdin]  Offline dry-run of resolved request and checks\n\
  run                                   Run foreground target daemon (SIGTERM/SIGINT drain)\n\
  health                                Report ok | waiting | needs_operator (inspect status)\n\
  pause [--reason R]                    Durably pause mutation admission\n\
  resume                                Verify binding and resume admission\n\
  list --pending-approvals [--route R] [--since UNIX] [--limit 1..=200]\n\
  inspect --approval-ref <ref>          Review a frozen approval record via admin.sock\n\
  approve <approval_ref> --confirm [--wait 0..=120]  Approve and dispatch a pending request\n\
  deny <approval_ref> --reason TEXT     Deny a pending request without consuming allowance\n\
  resolve <attempt_ref> --lookup | --accepted | --not-executed | --replace\n\
  service --systemd | --systemd-user | --launchd  Print native service template (does not install)\n\n\
OUTPUT:\n\
  Operational commands emit one compact JSON object on stdout.\n\
  Follow \"next\" for caller action.\n\n\
EXIT:\n\
  0 completed    1 local error    2 pending/deferred\n\
  3 refused      4 uncertain — do not resend the write\n\n\
Run `spent <command> --help` for command-specific options.",
        crate::VERSION
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parser_accepts_root_before_or_after_command_and_rejects_duplicates() {
        let a = parse_top_level(&s(&["--root", "/tmp/x", "health"])).unwrap();
        let b = parse_top_level(&s(&["health", "--root", "/tmp/x"])).unwrap();
        let c = parse_top_level(&s(&["call", "create", "--root=/tmp/x", "--json", "{}"])).unwrap();
        assert_eq!(a, b);
        assert_eq!(
            c,
            ParsedInvocation::Command {
                root: Some(PathBuf::from("/tmp/x")),
                cmd: "call".into(),
                args: s(&["create", "--json", "{}"]),
            }
        );
        assert!(parse_top_level(&s(&["--root", "/a", "health", "--root", "/b"])).is_err());
        assert!(parse_top_level(&s(&["--bogus", "health"])).is_err());
    }

    #[test]
    fn parser_enforces_call_and_resolve_strict_bounds_and_defaults() {
        let default_call = parse_call_args(&s(&["create", "--work-key", "k1"])).unwrap();
        assert_eq!(default_call.wait_secs, DEFAULT_WAIT_SECS);
        let zero_wait =
            parse_call_args(&s(&["create", "--work-key", "k1", "--wait", "0"])).unwrap();
        assert_eq!(zero_wait.wait_secs, 0);
        assert!(parse_call_args(&s(&["create", "--wait", "121"])).is_err());
        assert!(parse_call_args(&s(&["create", "--unknown-flag"])).is_err());
        assert!(parse_call_args(&s(&["create", "--json", "{}", "--stdin"])).is_err());
        assert!(parse_call_args(&s(&["create", "extra"])).is_err());
        assert!(parse_call_args(&s(&["create", "--work-key", "a", "--work-key", "b"])).is_err());

        let rep =
            parse_resolve_args(&s(&["att-1", "--replace", "--json", "{}", "--confirm"])).unwrap();
        assert_eq!(
            rep.1,
            ParsedResolveMode::Replace {
                json_arg: Some("{}".into()),
                use_stdin: false,
                confirm: true,
                wait_secs: DEFAULT_WAIT_SECS,
            }
        );
        assert!(parse_resolve_args(&s(&["att-1", "--retry", "--confirm"])).is_err());
        assert!(parse_resolve_args(&s(&["att-1", "--lookup", "--confirm"])).is_err());
        assert!(
            parse_resolve_args(&s(&[
                "att-1",
                "--replace",
                "--json",
                "{}",
                "--confirm",
                "--wait",
                "121"
            ]))
            .is_err()
        );
    }

    #[test]
    fn per_command_help_never_requires_root() {
        assert_eq!(
            parse_top_level(&s(&["resolve", "--help"])).unwrap(),
            ParsedInvocation::Help(Some("resolve".into()))
        );
        assert_eq!(
            parse_top_level(&s(&["help", "call"])).unwrap(),
            ParsedInvocation::Help(Some("call".into()))
        );
        assert_eq!(
            parse_inspect_args(&s(&["--", "-ticket"])).unwrap(),
            ParsedInspectTarget::WorkKey {
                work_key: "-ticket".into(),
                admin: false,
            }
        );
        assert_eq!(
            parse_inspect_args(&s(&["--admin", "--", "-ticket"])).unwrap(),
            ParsedInspectTarget::WorkKey {
                work_key: "-ticket".into(),
                admin: true,
            }
        );
        assert_eq!(
            parse_inspect_args(&s(&["--approval-ref", "apr-1"])).unwrap(),
            ParsedInspectTarget::ApprovalRef {
                approval_ref: "apr-1".into(),
            }
        );
        assert_eq!(
            parse_inspect_args(&s(&["--admin", "--approval-ref", "apr-1"])).unwrap(),
            ParsedInspectTarget::ApprovalRef {
                approval_ref: "apr-1".into(),
            }
        );
        assert!(parse_inspect_args(&s(&["wk-1", "--approval-ref", "apr-1"])).is_err());
        assert!(parse_inspect_args(&s(&["--admin"])).is_err());
        assert_eq!(
            parse_top_level(&s(&["inspect", "--root", "/tmp/x", "--", "-ticket"])).unwrap(),
            ParsedInvocation::Command {
                root: Some(PathBuf::from("/tmp/x")),
                cmd: "inspect".into(),
                args: s(&["--", "-ticket"]),
            }
        );
        assert_eq!(
            parse_top_level(&s(&["call", "create", "--work-key", "-h"])).unwrap(),
            ParsedInvocation::Command {
                root: None,
                cmd: "call".into(),
                args: s(&["create", "--work-key", "-h"]),
            }
        );
        assert_eq!(
            parse_top_level(&s(&["call", "create", "--work-key", "--help"])).unwrap(),
            ParsedInvocation::Command {
                root: None,
                cmd: "call".into(),
                args: s(&["create", "--work-key", "--help"]),
            }
        );
        assert_eq!(
            parse_top_level(&s(&["call", "create", "--work-key", "--", "--help"])).unwrap(),
            ParsedInvocation::Command {
                root: None,
                cmd: "call".into(),
                args: s(&["create", "--work-key", "--", "--help"]),
            }
        );
        assert!(parse_call_args(&s(&["create", "--work-key", "--", "--help"])).is_err());
        assert_eq!(
            parse_top_level(&s(&["call", "create", "-h"])).unwrap(),
            ParsedInvocation::Help(Some("call".into()))
        );
        assert_eq!(
            parse_top_level(&s(&["inspect", "--", "-h"])).unwrap(),
            ParsedInvocation::Command {
                root: None,
                cmd: "inspect".into(),
                args: s(&["--", "-h"]),
            }
        );
        assert_eq!(
            parse_inspect_args(&s(&["--", "-h"])).unwrap(),
            ParsedInspectTarget::WorkKey {
                work_key: "-h".into(),
                admin: false,
            }
        );
        assert!(parse_call_args(&s(&["create", "--work-key", "-h"])).is_err());
        assert!(parse_call_args(&s(&["create", "--work-key", "--help"])).is_err());
        assert_eq!(
            parse_call_args(&s(&["create", "--work-key=-h"]))
                .unwrap()
                .work_key
                .as_deref(),
            Some("-h")
        );
        let bad_opt = parse_call_args(&s(&["create", "--workkey", "k1"])).unwrap_err();
        assert!(bad_opt.contains("spent call --help"));
        let bad_ne =
            parse_resolve_args(&s(&["att-1", "--not-executed", "--reason", "x"])).unwrap_err();
        assert!(bad_ne.contains("--confirm") && bad_ne.contains("independently verified"));

        let list_unres = parse_list_args(&s(&[
            "--unresolved",
            "--route",
            "create_issue",
            "--since",
            "100",
            "--limit",
            "25",
        ]))
        .unwrap();
        assert_eq!(
            list_unres,
            ParsedListArgs {
                route: Some("create_issue".into()),
                since_unix: Some(100),
                limit: Some(25),
                unresolved: true,
                pending_approvals: false,
                admin: false,
            }
        );
        let list_admin = parse_list_args(&s(&[
            "--admin",
            "--unresolved",
            "--route",
            "create_issue",
            "--limit",
            "10",
        ]))
        .unwrap();
        assert_eq!(
            list_admin,
            ParsedListArgs {
                route: Some("create_issue".into()),
                since_unix: None,
                limit: Some(10),
                unresolved: true,
                pending_approvals: false,
                admin: true,
            }
        );
        let list_pending = parse_list_args(&s(&["--pending-approvals", "--limit", "5"])).unwrap();
        assert_eq!(
            list_pending,
            ParsedListArgs {
                route: None,
                since_unix: None,
                limit: Some(5),
                unresolved: false,
                pending_approvals: true,
                admin: false,
            }
        );
        assert!(parse_list_args(&s(&["--unresolved", "--pending-approvals"])).is_err());
        assert_eq!(
            parse_approve_args(&s(&["apr-1", "--confirm"])).unwrap(),
            ParsedApproveArgs {
                approval_ref: "apr-1".into(),
                wait_secs: DEFAULT_WAIT_SECS,
            }
        );
        assert_eq!(
            parse_approve_args(&s(&["apr-1", "--confirm", "--wait", "0"])).unwrap(),
            ParsedApproveArgs {
                approval_ref: "apr-1".into(),
                wait_secs: 0,
            }
        );
        assert!(parse_approve_args(&s(&["apr-1"])).is_err());
        assert!(parse_approve_args(&s(&["apr-1", "--confirm", "--json", "{}"])).is_err());
        assert!(parse_approve_args(&s(&["apr-1", "--confirm", "--wait", "121"])).is_err());
        assert_eq!(
            parse_deny_args(&s(&["apr-1", "--reason", "too high"])).unwrap(),
            ParsedDenyArgs {
                approval_ref: "apr-1".into(),
                reason: "too high".into(),
            }
        );
        assert!(parse_deny_args(&s(&["apr-1"])).is_err());
        assert!(parse_deny_args(&s(&["apr-1", "--reason", "   "])).is_err());
        assert!(parse_deny_args(&s(&["apr-1", "--reason", "bad\nline"])).is_err());
        assert!(parse_deny_args(&s(&["apr-1", "--reason", "ok", "--confirm"])).is_err());
        assert!(parse_deny_args(&s(&["apr-1", "--reason", "ok", "--wait", "5"])).is_err());
        assert!(parse_list_args(&s(&["--admin", "--admin"])).is_err());
        assert!(parse_list_args(&s(&["--unresolved", "--unresolved"])).is_err());
        assert!(parse_list_args(&s(&["--bogus"])).is_err());

        let prev = parse_call_args_mode(&s(&["--json", "{}", "--", "-route"]), false).unwrap();
        assert_eq!(prev.route, "-route");
        assert_eq!(prev.json_arg.as_deref(), Some("{}"));
        assert!(parse_call_args_mode(&s(&["r", "--json={}"]), false).is_ok());
        assert!(parse_call_args_mode(&s(&["r", "--json", "{}", "--json", "{}"]), false).is_err());
        assert!(parse_call_args_mode(&s(&["r", "--stdin", "--stdin"]), false).is_err());
        assert!(parse_call_args_mode(&s(&["r", "--wait", "30"]), false).is_err());
        assert!(parse_call_args_mode(&s(&["r", "--wait=0"]), false).is_err());
        assert_eq!(
            parse_call_args_mode(&s(&["r", "--work-key=k1"]), false)
                .unwrap()
                .work_key
                .as_deref(),
            Some("k1")
        );
        assert!(parse_call_args_mode(&s(&["r", "extra"]), false).is_err());
        assert_eq!(
            parse_top_level(&s(&["preview", "r", "--root", "/tmp/x"])).unwrap(),
            parse_top_level(&s(&["--root", "/tmp/x", "preview", "r"])).unwrap()
        );

        let slot = std::sync::OnceLock::<RunShutdownSlot>::new();
        assert!(slot.set(RunShutdownSlot::EarlyStop).is_ok());
        assert!(
            slot.set(RunShutdownSlot::Running {
                daemon: std::sync::Weak::new(),
                grace_ms: 500,
            })
            .is_err()
        );
    }
}
