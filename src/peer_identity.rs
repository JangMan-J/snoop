//! Out-of-band harness identity from the connecting process (Linux `/proc`).
//!
//! The hook can only tag requests that pass through `globalThis.fetch` or
//! `https.request`; pi (bundled undici), codex (Rust) and opencode (Bun) never
//! do. The kernel, however, always knows which process holds the client end of
//! a loopback connection: peer port → socket inode → pid → cmdline. This is
//! transport-blind and needs no cooperation from the harness.

use std::fs;

/// Harness name for the local process behind `peer_port`, walking up the
/// parent chain a few levels (SDK helpers, wrappers). `None` when the platform
/// has no `/proc`, the socket is gone already, or no ancestor is a known
/// harness. Names match the harness registry (`pi`, `claude`, `codex`,
/// `opencode`, `agy`, `grok`).
pub fn identify_peer(peer_port: u16) -> Option<String> {
    let inode = socket_inode(peer_port)?;
    let mut pid = pid_for_inode(&inode)?;
    for _ in 0..4 {
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let args: Vec<&str> = cmdline
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| std::str::from_utf8(s).unwrap_or(""))
            .collect();
        if let Some(name) = identify_cmdline(&args) {
            return Some(name);
        }
        pid = parent_pid(pid)?;
        if pid <= 1 {
            return None;
        }
    }
    None
}

/// Inode of the ESTABLISHED socket whose *local* port is `port`, from
/// `/proc/net/tcp{,6}`.
fn socket_inode(port: u16) -> Option<String> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|t| fs::read_to_string(t).ok())
        .find_map(|table| socket_inode_in(&table, port))
}

fn socket_inode_in(table: &str, port: u16) -> Option<String> {
    let suffix = format!(":{port:04X}");
    table.lines().skip(1).find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // sl local_address rem_address st ... inode(9)
        (cols.len() > 9 && cols[1].ends_with(&suffix) && cols[3] == "01")
            .then(|| cols[9].to_string())
    })
}

fn pid_for_inode(inode: &str) -> Option<u32> {
    let target = format!("socket:[{inode}]");
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = fs::read_link(fd.path()) {
                if link.to_str() == Some(target.as_str()) {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn parent_pid(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Same vocabulary as the hook's `deriveChannel()` and `HarnessRegistry`.
/// Looks at the executable and the script argument (`node <script>`).
pub fn identify_cmdline(args: &[&str]) -> Option<String> {
    for arg in args.iter().take(2) {
        let lower = arg.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower);
        let name = match base {
            "pi" => "pi",
            "claude" | "claude-cli" => "claude",
            "codex" | "codex-cli" => "codex",
            "opencode" => "opencode",
            "antigravity" | "agy" => "agy",
            "kimi" | "kimi-code" | "kimi-cli" => "kimi",
            "grok" => "grok",
            _ if base.starts_with("grok-") => "grok",
            "cli-proxy-api" => "cpa",
            // The `muse` wrapper script execs `muse-bin-<version>`.
            "muse" => "muse",
            _ if base.starts_with("muse-bin") => "muse",
            _ if lower.contains("pi-coding-agent") => "pi",
            _ if lower.contains("claude-code") => "claude",
            _ if lower.contains("kimi-code") => "kimi",
            _ if lower.contains("/.grok/") => "grok",
            _ => continue,
        };
        return Some(name.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socket_inode_parses_proc_net_tcp() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000000000000000 100 0 0 10 0\n\
   1: 0100007F:D431 0100007F:270F 01 00000000:00000000 00:00000000 00000000  1000        0 22222 1 0000000000000000 20 4 30 10 -1\n";
        assert_eq!(socket_inode_in(table, 0xD431).as_deref(), Some("22222"));
        // Listening socket (st 0A) on 9999 is not a peer.
        assert_eq!(socket_inode_in(table, 0x270F), None);
        assert_eq!(socket_inode_in(table, 1), None);
    }

    #[test]
    fn test_identify_cmdline_vocabulary() {
        let node = "/home/u/.nvm/versions/node/v26.8.1/bin/node";
        assert_eq!(
            identify_cmdline(&[node, "/home/u/.nvm/versions/node/v26.8.1/bin/pi", "-p"]).as_deref(),
            Some("pi")
        );
        assert_eq!(
            identify_cmdline(&[
                node,
                "/x/@earendil-works/pi-coding-agent/dist/bundle/cli.js"
            ])
            .as_deref(),
            Some("pi")
        );
        assert_eq!(
            identify_cmdline(&[node, "/x/@anthropic-ai/claude-code/cli.js"]).as_deref(),
            Some("claude")
        );
        assert_eq!(
            identify_cmdline(&["/home/u/.local/bin/codex", "exec"]).as_deref(),
            Some("codex")
        );
        assert_eq!(
            identify_cmdline(&["opencode", "run"]).as_deref(),
            Some("opencode")
        );
        assert_eq!(identify_cmdline(&["antigravity"]).as_deref(), Some("agy"));
        assert_eq!(
            identify_cmdline(&["/home/u/.grok/downloads/grok-1.0.89-linux-x86_64", "-p"])
                .as_deref(),
            Some("grok")
        );
        assert_eq!(
            identify_cmdline(&["/usr/bin/cli-proxy-api", "--config"]).as_deref(),
            Some("cpa")
        );
        assert_eq!(
            identify_cmdline(&["/home/u/.local/bin/muse-bin-1.4.0-R4302.1", "exec"]).as_deref(),
            Some("muse")
        );
        // Script arg beyond position 1 is never consulted; unknown → None.
        assert_eq!(identify_cmdline(&[node, "/x/qmd.js", "pi"]), None);
        assert_eq!(identify_cmdline(&["curl", "http://x"]), None);
        assert_eq!(identify_cmdline(&[]), None);
    }
}
