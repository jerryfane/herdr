//! Linux loopback TCP listener discovery for `site.*` (`herdr#1056`).
//!
//! Reads `/proc/net/tcp` and `/proc/net/tcp6` once per scan, maps `LISTEN`
//! loopback (`127.0.0.1` / `::1`) socket inodes to same-user processes via
//! `/proc/<pid>/fd`, and matches each listener against either:
//! 1. The pane's process tree (`pane_root_pid` and its descendants), OR
//! 2. A same-user process whose `/proc/<pid>/environ` carries BOTH this pane's
//!    random `HERDR_PANE_SITE_TOKEN` and this server's `HERDR_SOCKET_PATH`
//!    (`HERDR_PANE_ID` alone never counts).
//!
//! `/proc/<pid>/environ` is read ONLY for same-user processes that ALREADY hold
//! a loopback `LISTEN` socket. Herdr's own PID is always excluded.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::api::schema::SiteSource;
use crate::integration::HERDR_PANE_SITE_TOKEN_ENV_VAR;
use crate::platform::{LoopbackListener, PaneSiteQuery};

const TCP_LISTEN_STATE: &str = "0A";
const MAX_PARENT_HOPS: usize = 64;
const MAX_ENVIRON_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct ProcStatMeta {
    comm: String,
    ppid: u32,
    start_time_ticks: u64,
}

#[allow(dead_code)] // Kept for direct single-pane callers and tests.
pub(crate) fn discover_pane_loopback_listeners(query: &PaneSiteQuery<'_>) -> Vec<LoopbackListener> {
    discover_panes_loopback_listeners(std::slice::from_ref(query))
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Discovers loopback TCP listeners for all `queries` using a single `/proc`
/// and `/proc/net/tcp*` snapshot (avoiding O(panes × procs × fds) scanning).
pub(crate) fn discover_panes_loopback_listeners(
    queries: &[PaneSiteQuery<'_>],
) -> Vec<Vec<LoopbackListener>> {
    if queries.is_empty() {
        return Vec::new();
    }
    let my_pid = std::process::id();
    let my_uid = unsafe { libc::geteuid() };
    let inode_map = collect_loopback_listen_inodes();
    if inode_map.is_empty() {
        return vec![Vec::new(); queries.len()];
    }

    let mut results: Vec<Vec<LoopbackListener>> = vec![Vec::new(); queries.len()];
    let mut seen: Vec<HashSet<(u32, IpAddr, u16)>> = vec![HashSet::new(); queries.len()];
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return results;
    };

    let mut parent_cache: HashMap<u32, Option<u32>> = HashMap::new();

    for entry in proc_entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == 0 || pid == my_pid {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.uid() != my_uid {
            continue;
        }

        let listeners = process_matching_sockets(pid, &inode_map);
        if listeners.is_empty() {
            continue;
        }

        let Some(stat) = read_proc_stat(pid) else {
            continue;
        };
        parent_cache.insert(pid, Some(stat.ppid));

        let mut env_bytes_cache: Option<Option<Vec<u8>>> = None;

        for (idx, query) in queries.iter().enumerate() {
            let source = if query.pane_root_pid.is_some_and(|root| {
                root != my_pid && is_in_process_tree(pid, root, my_pid, &mut parent_cache)
            }) {
                Some(SiteSource::ProcessTree)
            } else if let (Some(token), Some(sock)) = (
                query.site_token.filter(|s| !s.is_empty()),
                query.socket_path.filter(|s| !s.is_empty()),
            ) {
                let bytes_opt = env_bytes_cache.get_or_insert_with(|| {
                    let path = format!("/proc/{pid}/environ");
                    read_limited_file(Path::new(&path), MAX_ENVIRON_BYTES).ok()
                });
                bytes_opt
                    .as_deref()
                    .is_some_and(|b| environ_matches_pane(b, token, sock))
                    .then_some(SiteSource::PaneEnv)
            } else {
                None
            };

            let Some(source) = source else {
                continue;
            };

            for &(addr, port) in &listeners {
                if seen[idx].insert((pid, addr, port)) {
                    results[idx].push(LoopbackListener {
                        pid,
                        start_time_token: stat.start_time_ticks,
                        addr,
                        port,
                        process_name: Some(stat.comm.clone()),
                        source,
                    });
                }
            }
        }
    }

    for out in &mut results {
        out.sort_by_key(|l| (l.port, l.pid, l.addr));
    }
    results
}

pub(crate) fn verify_loopback_listener(
    query: &PaneSiteQuery<'_>,
    pid: u32,
    start_time_token: u64,
    addr: IpAddr,
    port: u16,
) -> bool {
    if !addr.is_loopback() || port == 0 {
        return false;
    }
    let my_pid = std::process::id();
    if pid == 0 || pid == my_pid {
        return false;
    }
    let my_uid = unsafe { libc::geteuid() };
    let proc_path = format!("/proc/{pid}");
    let Ok(meta) = fs::metadata(&proc_path) else {
        return false;
    };
    if meta.uid() != my_uid {
        return false;
    }
    let Some(stat) = read_proc_stat(pid) else {
        return false;
    };
    if stat.start_time_ticks != start_time_token {
        return false;
    }

    let inode_map = collect_loopback_listen_inodes();
    let listeners = process_matching_sockets(pid, &inode_map);
    if !listeners.iter().any(|(a, p)| *a == addr && *p == port) {
        return false;
    }

    let mut parent_cache: HashMap<u32, Option<u32>> = HashMap::new();
    parent_cache.insert(pid, Some(stat.ppid));
    if query.pane_root_pid.is_some_and(|root| {
        root != my_pid && is_in_process_tree(pid, root, my_pid, &mut parent_cache)
    }) {
        return true;
    }
    matches_pane_env(pid, query.site_token, query.socket_path)
}

pub(crate) fn own_listening_ports() -> HashSet<u16> {
    let mut all_listen_inodes: HashMap<u64, Vec<u16>> = HashMap::new();
    for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(text) = fs::read_to_string(path) {
            for (inode, _addr, port) in parse_proc_net_tcp_listen(&text, is_v6, false) {
                all_listen_inodes.entry(inode).or_default().push(port);
            }
        }
    }
    let mut ports = HashSet::new();
    let Ok(fds) = fs::read_dir("/proc/self/fd") else {
        return ports;
    };
    for entry in fds.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(inode) = parse_socket_inode(target.to_string_lossy().as_ref()) {
            if let Some(found) = all_listen_inodes.get(&inode) {
                ports.extend(found.iter().copied());
            }
        }
    }
    ports
}

fn collect_loopback_listen_inodes() -> HashMap<u64, Vec<(IpAddr, u16)>> {
    let mut map: HashMap<u64, Vec<(IpAddr, u16)>> = HashMap::new();
    for (path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(text) = fs::read_to_string(path) {
            for (inode, addr, port) in parse_proc_net_tcp_listen(&text, is_v6, true) {
                map.entry(inode).or_default().push((addr, port));
            }
        }
    }
    map
}

fn parse_proc_net_tcp_listen(
    content: &str,
    is_v6: bool,
    loopback_only: bool,
) -> Vec<(u64, IpAddr, u16)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _slot = fields.next();
        let Some(local) = fields.next() else { continue };
        let _remote = fields.next();
        let Some(state) = fields.next() else { continue };
        if state != TCP_LISTEN_STATE {
            continue;
        }
        // Fields 4..8: tx/rx, tr/tm, retrnsmt, uid, timeout; field 9 is inode.
        let Some(inode_str) = fields.nth(5) else {
            continue;
        };
        let Ok(inode) = inode_str.parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let Some((ip_hex, port_hex)) = local.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let Some(addr) = parse_proc_hex_ip(ip_hex, is_v6) else {
            continue;
        };
        if loopback_only && !addr.is_loopback() {
            continue;
        }
        out.push((inode, addr, port));
    }
    out
}

fn parse_proc_hex_ip(hex: &str, is_v6: bool) -> Option<IpAddr> {
    if !is_v6 {
        if hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(hex, 16).ok()?;
        let bytes = raw.to_ne_bytes();
        return Some(IpAddr::V4(Ipv4Addr::from(bytes)));
    }
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (idx, chunk) in bytes.chunks_exact_mut(4).enumerate() {
        let word = u32::from_str_radix(&hex[idx * 8..(idx + 1) * 8], 16).ok()?;
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    Some(IpAddr::V6(Ipv6Addr::from(bytes)))
}

fn parse_socket_inode(link_target: &str) -> Option<u64> {
    link_target
        .strip_prefix("socket:[")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|num| num.parse::<u64>().ok())
}

fn process_matching_sockets(
    pid: u32,
    inode_map: &HashMap<u64, Vec<(IpAddr, u16)>>,
) -> Vec<(IpAddr, u16)> {
    let mut out = Vec::new();
    let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return out;
    };
    for entry in fds.flatten() {
        let Ok(target) = fs::read_link(entry.path()) else {
            continue;
        };
        if let Some(inode) = parse_socket_inode(target.to_string_lossy().as_ref()) {
            if let Some(endpoints) = inode_map.get(&inode) {
                out.extend(endpoints.iter().copied());
            }
        }
    }
    out
}

fn read_proc_stat(pid: u32) -> Option<ProcStatMeta> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(&text)
}

fn parse_proc_stat(text: &str) -> Option<ProcStatMeta> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = text[open + 1..close].to_string();
    let rest = text.get(close + 2..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?; // field 3
    let ppid = fields.next()?.parse::<u32>().ok()?; // field 4
                                                    // Field 22 (starttime) is 18 fields after field 4 (0-indexed nth(17)).
    let start_time_ticks = fields.nth(17)?.parse::<u64>().ok()?;
    Some(ProcStatMeta {
        comm,
        ppid,
        start_time_ticks,
    })
}

fn is_in_process_tree(
    pid: u32,
    root_pid: u32,
    exclude_pid: u32,
    parent_cache: &mut HashMap<u32, Option<u32>>,
) -> bool {
    let mut current = pid;
    for _ in 0..MAX_PARENT_HOPS {
        if current == root_pid {
            return true;
        }
        if current <= 1 || current == exclude_pid {
            return false;
        }
        let parent = *parent_cache
            .entry(current)
            .or_insert_with(|| read_proc_stat(current).map(|s| s.ppid));
        match parent {
            Some(p) if p != current && p != 0 => current = p,
            _ => return false,
        }
    }
    false
}

fn matches_pane_env(pid: u32, site_token: Option<&str>, socket_path: Option<&str>) -> bool {
    let (Some(token), Some(sock)) = (
        site_token.filter(|s| !s.is_empty()),
        socket_path.filter(|s| !s.is_empty()),
    ) else {
        return false;
    };
    let path = format!("/proc/{pid}/environ");
    let Ok(bytes) = read_limited_file(Path::new(&path), MAX_ENVIRON_BYTES) else {
        return false;
    };
    environ_matches_pane(&bytes, token, sock)
}

fn read_limited_file(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut out = Vec::new();
    file.take(limit as u64).read_to_end(&mut out)?;
    Ok(out)
}

/// Checks whether a NUL-separated `KEY=VALUE` environment block carries BOTH
/// `HERDR_PANE_SITE_TOKEN=<token>` and `HERDR_SOCKET_PATH=<socket_path>`.
/// `HERDR_PANE_ID` alone is never sufficient.
pub(crate) fn environ_matches_pane(environ_bytes: &[u8], token: &str, socket_path: &str) -> bool {
    if token.is_empty() || socket_path.is_empty() {
        return false;
    }
    let mut has_token = false;
    let mut has_socket = false;
    for entry in environ_bytes.split(|b| *b == 0) {
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        let Some((key, value)) = text.split_once('=') else {
            continue;
        };
        if key == HERDR_PANE_SITE_TOKEN_ENV_VAR && value == token {
            has_token = true;
        } else if key == crate::api::SOCKET_PATH_ENV_VAR && value == socket_path {
            has_socket = true;
        }
        if has_token && has_socket {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_loopback_listen_only() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 00000000 100 0 0 10 0
   1: 00000000:1436 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346 1 00000000 100 0 0 10 0
   2: 0100007F:1437 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 12347 1 00000000 100 0 0 10 0
   3: FEA9FEA9:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12348 1 00000000 100 0 0 10 0
";
        let rows = parse_proc_net_tcp_listen(sample, false, true);
        assert_eq!(rows, vec![(12345, IpAddr::V4(Ipv4Addr::LOCALHOST), 0x1435)]);
    }

    #[test]
    fn environ_requires_both_random_token_and_socket_path() {
        let pane_id_only = b"HERDR_PANE_ID=w1:p1\0HERDR_SOCKET_PATH=/tmp/herdr.sock\0";
        assert!(!environ_matches_pane(
            pane_id_only,
            "tok123",
            "/tmp/herdr.sock"
        ));

        let token_only = b"HERDR_PANE_SITE_TOKEN=tok123\0";
        assert!(!environ_matches_pane(
            token_only,
            "tok123",
            "/tmp/herdr.sock"
        ));

        let wrong_socket = b"HERDR_PANE_SITE_TOKEN=tok123\0HERDR_SOCKET_PATH=/tmp/other.sock\0";
        assert!(!environ_matches_pane(
            wrong_socket,
            "tok123",
            "/tmp/herdr.sock"
        ));

        let both = b"HERDR_PANE_ID=w1:p1\0HERDR_PANE_SITE_TOKEN=tok123\0HERDR_SOCKET_PATH=/tmp/herdr.sock\0";
        assert!(environ_matches_pane(both, "tok123", "/tmp/herdr.sock"));
    }

    #[test]
    fn parses_proc_stat_with_spaces_and_parens_in_comm() {
        let stat =
            "4242 (my (dev) srv) S 100 4242 100 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 0 0";
        let parsed = parse_proc_stat(stat).expect("valid stat");
        assert_eq!(parsed.comm, "my (dev) srv");
        assert_eq!(parsed.ppid, 100);
        assert_eq!(parsed.start_time_ticks, 987654);
    }

    #[test]
    fn own_listening_ports_detects_bound_loopback_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        let own = own_listening_ports();
        assert!(
            own.contains(&port),
            "own_listening_ports must detect herdr's own listening port {port}"
        );
    }
}
