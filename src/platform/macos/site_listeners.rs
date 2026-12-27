//! macOS loopback TCP listener discovery for `site.*` (`herdr#1056`).
//!
//! Uses `proc_listallpids`, `proc_pidinfo(PROC_PIDTBSDINFO / PROC_PIDLISTFDS)`,
//! `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`, and `sysctl(KERN_PROCARGS2)` (only
//! for same-user processes already listening on loopback).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::api::schema::SiteSource;
use crate::integration::HERDR_PANE_SITE_TOKEN_ENV_VAR;
use crate::platform::{LoopbackListener, PaneSiteQuery};

const MAX_PARENT_HOPS: usize = 64;
const PROX_FDTYPE_SOCKET: u32 = 2;
const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;
const TSI_S_LISTEN: i32 = 1;
const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
const SOCKINFO_TCP: i32 = 2;

/// `struct in_sockinfo` of `<sys/proc_info.h>`, which `libc` does not have.
/// Ports and addresses are in network order; an IPv4 address fills the last
/// four bytes of its field.
#[allow(dead_code)] // Most fields only keep the layout.
#[repr(C)]
struct InSockInfo {
    fport: i32,
    lport: i32,
    gencnt: u64,
    flags: u32,
    flow: u32,
    vflag: u8,
    ip_ttl: u8,
    rfu: u32,
    faddr: [u8; 16],
    laddr: [u8; 16],
    v4_v6: [u32; 4],
}

/// `struct socket_fdinfo` of `<sys/proc_info.h>`, read as a TCP socket: its
/// protocol part is a union, and `kind` says which member it holds.
#[allow(dead_code)] // Most fields only keep the layout.
#[repr(C)]
struct SocketFdInfo {
    file: [u64; 3],
    socket: [u64; 29],
    kind: i32,
    rfu: u32,
    tcp: InSockInfo,
    tcp_state: i32,
    rest: [u32; 111],
}

const _: () = assert!(std::mem::size_of::<InSockInfo>() == 80);
const _: () = assert!(std::mem::size_of::<SocketFdInfo>() == 792);

/// Discovers loopback TCP listeners for all `queries` using a single PID and
/// socket snapshot (avoiding O(panes × procs × fds) scanning).
pub(crate) fn discover_panes_loopback_listeners(
    queries: &[PaneSiteQuery<'_>],
) -> Vec<Vec<LoopbackListener>> {
    if queries.is_empty() {
        return Vec::new();
    }
    let my_pid = std::process::id();
    let my_uid = unsafe { libc::geteuid() };
    let pids = super::all_pids();
    let mut results: Vec<Vec<LoopbackListener>> = vec![Vec::new(); queries.len()];
    let mut seen: Vec<HashSet<(u32, IpAddr, u16)>> = vec![HashSet::new(); queries.len()];
    let mut parent_cache: HashMap<u32, Option<u32>> = HashMap::new();

    for pid in pids {
        if pid == 0 || pid == my_pid {
            continue;
        }
        let Some(bsd) = read_bsd_info(pid) else {
            continue;
        };
        if bsd.pbi_uid != my_uid {
            continue;
        }
        let listeners = process_loopback_listen_sockets(pid, true);
        if listeners.is_empty() {
            continue;
        }
        parent_cache.insert(pid, Some(bsd.pbi_ppid));

        let start_time_token = start_time_from_bsd(&bsd);
        let process_name = comm_from_bsd(&bsd);
        let mut procargs_cache: Option<Option<Vec<u8>>> = None;

        for (idx, query) in queries.iter().enumerate() {
            let source = if query.pane_root_pid.is_some_and(|root| {
                root != my_pid && is_in_process_tree(pid, root, my_pid, &mut parent_cache)
            }) {
                Some(SiteSource::ProcessTree)
            } else if let (Some(token), Some(sock)) = (
                query.site_token.filter(|s| !s.is_empty()),
                query.socket_path.filter(|s| !s.is_empty()),
            ) {
                let buf_opt = procargs_cache.get_or_insert_with(|| read_procargs2(pid));
                buf_opt
                    .as_deref()
                    .is_some_and(|buf| procargs2_env_matches(buf, token, sock))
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
                        start_time_token,
                        addr,
                        port,
                        process_name: process_name.clone(),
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
    let my_uid = unsafe { libc::geteuid() };
    if pid == 0 || pid == my_pid {
        return false;
    }
    let Some(bsd) = read_bsd_info(pid) else {
        return false;
    };
    if bsd.pbi_uid != my_uid || start_time_from_bsd(&bsd) != start_time_token {
        return false;
    }
    let listeners = process_loopback_listen_sockets(pid, true);
    if !listeners.iter().any(|(a, p)| *a == addr && *p == port) {
        return false;
    }
    let mut parent_cache: HashMap<u32, Option<u32>> = HashMap::new();
    parent_cache.insert(pid, Some(bsd.pbi_ppid));
    if query.pane_root_pid.is_some_and(|root| {
        root != my_pid && is_in_process_tree(pid, root, my_pid, &mut parent_cache)
    }) {
        return true;
    }
    matches_pane_env(pid, query.site_token, query.socket_path)
}

pub(crate) fn own_listening_ports() -> HashSet<u16> {
    process_loopback_listen_sockets(std::process::id(), false)
        .into_iter()
        .map(|(_, port)| port)
        .collect()
}

fn read_bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (ret == size).then_some(info)
}

fn start_time_from_bsd(bsd: &libc::proc_bsdinfo) -> u64 {
    bsd.pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(bsd.pbi_start_tvusec)
}

fn comm_from_bsd(bsd: &libc::proc_bsdinfo) -> Option<String> {
    let bytes: Vec<u8> = bsd
        .pbi_comm
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    let name = String::from_utf8_lossy(&bytes).trim().to_string();
    (!name.is_empty()).then_some(name)
}

fn process_loopback_listen_sockets(pid: u32, loopback_only: bool) -> Vec<(IpAddr, u16)> {
    let needed = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDLISTFDS,
            0,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return Vec::new();
    }
    let fd_size = std::mem::size_of::<libc::proc_fdinfo>();
    let count = (needed as usize / fd_size).saturating_add(16);
    let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; count];
    let filled = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            (fds.len() * fd_size) as libc::c_int,
        )
    };
    if filled <= 0 {
        return Vec::new();
    }
    let actual = filled as usize / fd_size;
    let mut out = Vec::new();

    for fd in &fds[..actual] {
        if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
            continue;
        }
        // SAFETY: every field is a plain number, for which zero is valid.
        let mut sock: SocketFdInfo = unsafe { std::mem::zeroed() };
        let sock_size = std::mem::size_of::<SocketFdInfo>() as libc::c_int;
        let got = unsafe {
            libc::proc_pidfdinfo(
                pid as libc::c_int,
                fd.proc_fd,
                PROC_PIDFDSOCKETINFO,
                (&mut sock as *mut SocketFdInfo).cast(),
                sock_size,
            )
        };
        if got != sock_size || sock.kind != SOCKINFO_TCP || sock.tcp_state != TSI_S_LISTEN {
            continue;
        }
        let port = u16::from_be(sock.tcp.lport as u16);
        if port == 0 {
            continue;
        }
        let laddr = sock.tcp.laddr;
        let addr = if sock.tcp.vflag & INI_IPV4 != 0 {
            IpAddr::V4(Ipv4Addr::new(laddr[12], laddr[13], laddr[14], laddr[15]))
        } else if sock.tcp.vflag & INI_IPV6 != 0 {
            IpAddr::V6(Ipv6Addr::from(laddr))
        } else {
            continue;
        };
        if loopback_only && !addr.is_loopback() {
            continue;
        }
        out.push((addr, port));
    }

    out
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
            .or_insert_with(|| read_bsd_info(current).map(|b| b.pbi_ppid));
        match parent {
            Some(p) if p != current && p != 0 => current = p,
            _ => return false,
        }
    }
    false
}

fn read_procargs2(pid: u32) -> Option<Vec<u8>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mut size: libc::size_t = 0;
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size < 4
        || size > 512 * 1024
    {
        return None;
    }
    let mut buf = vec![0u8; size];
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buf.truncate(size);
    Some(buf)
}

fn matches_pane_env(pid: u32, site_token: Option<&str>, socket_path: Option<&str>) -> bool {
    let (Some(token), Some(sock)) = (
        site_token.filter(|s| !s.is_empty()),
        socket_path.filter(|s| !s.is_empty()),
    ) else {
        return false;
    };
    let Some(buf) = read_procargs2(pid) else {
        return false;
    };
    procargs2_env_matches(&buf, token, sock)
}

fn procargs2_env_matches(buf: &[u8], token: &str, socket_path: &str) -> bool {
    if buf.len() < 4 {
        return false;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc < 0 {
        return false;
    }
    let mut pos = 4;
    // Skip exec_path and trailing NUL padding.
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    // Skip argc argument strings.
    for _ in 0..argc {
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos < buf.len() {
            pos += 1;
        }
    }
    let mut has_token = false;
    let mut has_socket = false;
    for entry in buf[pos..].split(|b| *b == 0) {
        if entry.is_empty() {
            break;
        }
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
    fn a_listening_socket_shows_its_address_and_port() {
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let v6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let sockets = process_loopback_listen_sockets(std::process::id(), true);
        for listener in [v4, v6] {
            let address = listener.local_addr().unwrap();
            assert!(
                sockets.contains(&(address.ip(), address.port())),
                "{address} not in {sockets:?}"
            );
        }
    }
}
