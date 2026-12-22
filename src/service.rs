#![forbid(unsafe_code)]

use std::path::Path;

pub const DEFAULT_SYSTEMD_WITNESS_DIR: &str = "/var/lib/spent/.spent-targets";

fn quote_systemd(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

pub fn render_systemd_unit(binary_path: &Path, canonical_root: &Path, anchor_dir: &Path) -> String {
    let bin = quote_systemd(binary_path);
    let root = quote_systemd(canonical_root);
    let anchor = quote_systemd(anchor_dir);
    format!(
        "[Unit]\n\
Description=spent target authority ({})\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
User=spent\n\
Group=spent-ops\n\
SupplementaryGroups=spent-clients\n\
ExecStart={bin} --root {root} run\n\
Restart=on-failure\n\
RestartSec=5\n\
KillSignal=SIGTERM\n\
TimeoutStopSec=35s\n\
UMask=0077\n\
LimitCORE=0\n\
NoNewPrivileges=yes\n\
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
WantedBy=multi-user.target\n",
        canonical_root.display()
    )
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
        );
        assert!(
            u.contains("ExecStart=\"/usr/local/bin/spent\" --root \"/srv/spent/my target\" run")
        );
        assert!(
            u.contains("ReadWritePaths=\"/srv/spent/my target\" \"/var/lib/spent/.spent-targets\"")
        );
        assert!(u.contains("User=spent"));
        assert!(u.contains("Group=spent-ops"));
        assert!(u.contains("SupplementaryGroups=spent-clients"));
        assert!(u.contains("UMask=0077"));
        assert!(u.contains("CapabilityBoundingSet="));
        assert!(u.contains("KillSignal=SIGTERM"));
        assert!(u.contains("TimeoutStopSec=35s"));
        assert!(u.contains("ProtectHome=yes"));
        assert!(u.contains("LoadCredentialEncrypted="));

        let p = render_launchd_plist(
            "com.tomismeta.spent.github",
            Path::new("/usr/local/bin/spent"),
            Path::new("/srv/spent/github"),
        );
        assert!(p.contains("<key>Umask</key>\n  <integer>63</integer>"));
        assert!(p.contains("<key>Core</key>\n    <integer>0</integer>"));
        assert!(p.contains("<key>ExitTimeOut</key>\n  <integer>35</integer>"));
    }
}
