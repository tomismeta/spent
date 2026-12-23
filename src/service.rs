#![forbid(unsafe_code)]

use std::path::Path;

pub const DEFAULT_SYSTEMD_WITNESS_DIR: &str = "/var/lib/spent/.spent-targets";

fn validate_systemd_path(p: &Path, is_executable: bool) -> Result<&str, String> {
    if !p.is_absolute() {
        return Err("systemd service path must be absolute".into());
    }
    let raw = p
        .to_str()
        .ok_or_else(|| "systemd service path must be valid UTF-8".to_owned())?;
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("systemd service path contains invalid control characters".into());
    }
    if is_executable && raw.bytes().any(|b| matches!(b, b'\'' | b'"' | b'\\')) {
        return Err("systemd executable path cannot contain quotes or backslashes".into());
    }
    Ok(raw)
}

fn quote_systemd_exec(p: &Path) -> Result<String, String> {
    let raw = validate_systemd_path(p, true)?;
    let escaped = raw.replace('%', "%%");
    Ok(format!("\":{escaped}\""))
}

fn quote_systemd_arg(p: &Path) -> Result<String, String> {
    let raw = validate_systemd_path(p, false)?;
    let escaped = raw
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    Ok(format!("\"{escaped}\""))
}

fn systemd_service_core(bin: &str, root: &str) -> String {
    format!(
        "Type=notify\n\
NotifyAccess=main\n\
ExecStart={bin} --root {root} run\n\
Restart=on-failure\n\
RestartSec=5s\n\
KillSignal=SIGTERM\n\
TimeoutStopSec=35s\n\
UMask=0077\n\
LimitCORE=0\n\
NoNewPrivileges=yes\n"
    )
}

pub fn render_systemd_unit(
    binary_path: &Path,
    canonical_root: &Path,
    anchor_dir: &Path,
) -> Result<String, String> {
    let bin = quote_systemd_exec(binary_path)?;
    let root = quote_systemd_arg(canonical_root)?;
    let anchor = quote_systemd_arg(anchor_dir)?;
    let core = systemd_service_core(&bin, &root);
    Ok(format!(
        "[Unit]\n\
Description=spent target authority\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
# Requires systemd >= 242.\n\
User=spent\n\
Group=spent-ops\n\
SupplementaryGroups=spent-clients\n\
{core}\
CapabilityBoundingSet=\n\
AmbientCapabilities=\n\
PrivateTmp=yes\n\
PrivateDevices=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
ProtectKernelTunables=yes\n\
ProtectKernelModules=yes\n\
ProtectKernelLogs=yes\n\
ProtectControlGroups=yes\n\
RestrictSUIDSGID=yes\n\
RestrictRealtime=yes\n\
LockPersonality=yes\n\
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\
# Ensure User=spent has a persistent passwd home directory matching this ReadWritePaths witness directory:\n\
ReadWritePaths={root} {anchor}\n\
# Optional encrypted credential delivery (pair with [target.auth] systemd_credential):\n\
# LoadCredentialEncrypted=target-token:/etc/credstore.encrypted/spent-target\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    ))
}

pub fn render_systemd_user_unit(
    binary_path: &Path,
    canonical_root: &Path,
) -> Result<String, String> {
    let bin = quote_systemd_exec(binary_path)?;
    let root = quote_systemd_arg(canonical_root)?;
    let core = systemd_service_core(&bin, &root);
    Ok(format!(
        "[Unit]\n\
Description=spent target authority\n\
\n\
[Service]\n\
# Single-UID user service: enforces the duplicate-write fence only; does not isolate credentials or admin.sock from same-UID processes.\n\
# Requires systemd >= 242. For persistence across logout, enable user lingering (`loginctl enable-linger`) if required.\n\
{core}\n\
[Install]\n\
WantedBy=default.target\n"
    ))
}

pub fn render_launchd_plist(label: &str, binary_path: &Path, canonical_root: &Path) -> String {
    let bin = xml_escape(&binary_path.to_string_lossy());
    let root = xml_escape(&canonical_root.to_string_lossy());
    let lbl = xml_escape(label);
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<!-- Install under /Library/LaunchDaemons/ with UserName=_spent and GroupName=spent-ops for multi-UID custody. -->\n",
            "<plist version=\"1.0\">\n",
            "<dict>\n",
            "  <key>Label</key>\n",
            "  <string>{lbl}</string>\n",
            "  <key>ProgramArguments</key>\n",
            "  <array>\n",
            "    <string>{bin}</string>\n",
            "    <string>--root</string>\n",
            "    <string>{root}</string>\n",
            "    <string>run</string>\n",
            "  </array>\n",
            "  <key>Umask</key>\n",
            "  <integer>63</integer>\n",
            "  <key>SoftResourceLimits</key>\n",
            "  <dict>\n",
            "    <key>Core</key>\n",
            "    <integer>0</integer>\n",
            "  </dict>\n",
            "  <key>HardResourceLimits</key>\n",
            "  <dict>\n",
            "    <key>Core</key>\n",
            "    <integer>0</integer>\n",
            "  </dict>\n",
            "  <key>KeepAlive</key>\n",
            "  <true/>\n",
            "  <key>RunAtLoad</key>\n",
            "  <true/>\n",
            "  <key>ExitTimeOut</key>\n",
            "  <integer>35</integer>\n",
            "</dict>\n",
            "</plist>\n",
        ),
        lbl = lbl,
        bin = bin,
        root = root,
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_and_launchd_plist_include_hardening_directives() {
        let u = render_systemd_unit(
            Path::new("/usr/local/bin/spent"),
            Path::new("/srv/spent/my target"),
            Path::new("/var/lib/spent/.spent-targets"),
        )
        .unwrap();
        assert!(
            u.contains("ExecStart=\":/usr/local/bin/spent\" --root \"/srv/spent/my target\" run")
        );
        assert!(
            u.contains("ReadWritePaths=\"/srv/spent/my target\" \"/var/lib/spent/.spent-targets\"")
        );
        assert!(u.contains("Type=notify"));
        assert!(u.contains("NotifyAccess=main"));
        assert!(u.contains("Description=spent target authority\n"));
        assert!(u.contains("User=spent"));
        assert!(u.contains("Group=spent-ops"));
        assert!(u.contains("SupplementaryGroups=spent-clients"));
        assert!(u.contains("UMask=0077"));
        assert!(u.contains("CapabilityBoundingSet="));
        assert!(u.contains("KillSignal=SIGTERM"));
        assert!(u.contains("TimeoutStopSec=35s"));
        assert!(u.contains("ProtectHome=yes"));
        assert!(u.contains("LoadCredentialEncrypted="));

        let user = render_systemd_user_unit(
            Path::new("/home/dev/.local/bin/spent"),
            Path::new("/home/dev/spent-target"),
        )
        .unwrap();
        assert!(user.contains("Type=notify"));
        assert!(user.contains("NotifyAccess=main"));
        assert!(user.contains("WantedBy=default.target"));
        assert!(user.contains("NoNewPrivileges=yes"));
        assert!(user.contains("UMask=0077"));
        assert!(user.contains("LimitCORE=0"));
        assert!(user.contains("Single-UID user service"));
        assert!(!user.contains("User=spent"));
        assert!(!user.contains("ProtectHome="));
        assert!(!user.contains("network-online.target"));

        let p = render_launchd_plist(
            "com.tomismeta.spent.github",
            Path::new("/usr/local/bin/spent"),
            Path::new("/srv/spent/github"),
        );
        assert!(p.contains("<key>Umask</key>\n  <integer>63</integer>"));
        assert!(p.contains("<key>Core</key>\n    <integer>0</integer>"));
        assert!(p.contains("<key>ExitTimeOut</key>\n  <integer>35</integer>"));
    }

    #[test]
    fn systemd_path_escaping_and_validation_reject_unsafe_inputs() {
        let u = render_systemd_unit(
            Path::new("/opt/100%bin/$HOME/spent"),
            Path::new("/srv/%h/\"q\"\\$HOME/${FOO}"),
            Path::new("/var/lib/%i/.spent-targets"),
        )
        .unwrap();
        assert!(u.contains("ExecStart=\":/opt/100%%bin/$HOME/spent\" --root \"/srv/%%h/\\\"q\\\"\\\\$HOME/${FOO}\" run"));
        assert!(u.contains(
            "ReadWritePaths=\"/srv/%%h/\\\"q\\\"\\\\$HOME/${FOO}\" \"/var/lib/%%i/.spent-targets\""
        ));

        assert!(
            render_systemd_unit(Path::new("spent"), Path::new("/srv/a"), Path::new("/var/b"))
                .is_err()
        );
        for bad_exec in [
            "/bin/sp\"ent",
            "/bin/sp'ent",
            "/bin/sp\\ent",
            "/bin/sp\rent",
        ] {
            assert!(render_systemd_user_unit(Path::new(bad_exec), Path::new("/srv/a")).is_err());
        }
        for bad_root in [
            "/srv/a\nb",
            "/srv/a\rb",
            "/srv/a\x07b",
            "/srv/a\x7fb",
            "relative/root",
        ] {
            assert!(
                render_systemd_user_unit(Path::new("/bin/spent"), Path::new(bad_root)).is_err()
            );
        }
    }
}
