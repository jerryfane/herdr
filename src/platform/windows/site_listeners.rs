//! Windows loopback TCP listener discovery for `site.*` (`herdr#1056`).
//!
//! Uses `GetExtendedTcpTable` (`iphlpapi.dll`) for IPv4 & IPv6 `LISTEN`
//! sockets, `CreateToolhelp32Snapshot` for the process tree, and
//! `GetProcessTimes` for PID creation time to defeat PID/port reuse.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::api::schema::SiteSource;
use crate::platform::{LoopbackListener, PaneSiteQuery};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_LISTENER: u32 = 3;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MAX_PARENT_HOPS: usize = 64;

#[repr(C)]
struct MibTcpRowOwnerPid {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
    owning_pid: u32,
}

#[repr(C)]
struct MibTcp6RowOwnerPid {
    local_addr: [u8; 16],
    local_scope_id: u32,
    local_port: u32,
    remote_addr: [u8; 16],
    remote_scope_id: u32,
    remote_port: u32,
    state: u32,
    owning_pid: u32,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        p_tcp_table: *mut std::ffi::c_void,
        pdw_size: *mut u32,
        b_order: i32,
        ul_af: u32,
        table_class: u32,
        reserved: u32,
    ) -> u32;
}

pub(crate) fn discover_pane_loopback_listeners(query: &PaneSiteQuery<'_>) -> Vec<LoopbackListener> {
    let my_pid = std::process::id();
    let Some(root_pid) = query.pane_root_pid.filter(|p| *p != 0 && *p != my_pid) else {
        return Vec::new();
    };
    let sockets = enumerate_tcp_listeners(true);
    if sockets.is_empty() {
        return Vec::new();
    }
    let proc_map = snapshot_processes();
    let mut out = Vec::new();
    let mut seen: HashSet<(u32, IpAddr, u16)> = HashSet::new();

    for (pid, addr, port) in sockets {
        if pid == 0 || pid == my_pid {
            continue;
        }
        if !is_in_process_tree(pid, root_pid, my_pid, &proc_map) {
            continue;
        }
        let Some(start_time_token) = process_creation_time(pid) else {
            continue;
        };
        let process_name = proc_map.get(&pid).map(|(_, name)| name.clone());
        if seen.insert((pid, addr, port)) {
            out.push(LoopbackListener {
                pid,
                start_time_token,
                addr,
                port,
                process_name,
                source: SiteSource::ProcessTree,
            });
        }
    }

    out.sort_by_key(|l| (l.port, l.pid, l.addr));
    out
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
    let Some(root_pid) = query.pane_root_pid.filter(|p| *p != 0 && *p != my_pid) else {
        return false;
    };
    if pid == 0 || pid == my_pid {
        return false;
    }
    if process_creation_time(pid) != Some(start_time_token) {
        return false;
    }
    let proc_map = snapshot_processes();
    if !is_in_process_tree(pid, root_pid, my_pid, &proc_map) {
        return false;
    }
    enumerate_tcp_listeners(true)
        .into_iter()
        .any(|(p, a, pt)| p == pid && a == addr && pt == port)
}

pub(crate) fn own_listening_ports() -> HashSet<u16> {
    let my_pid = std::process::id();
    enumerate_tcp_listeners(false)
        .into_iter()
        .filter(|(pid, _, _)| *pid == my_pid)
        .map(|(_, _, port)| port)
        .collect()
}

fn enumerate_tcp_listeners(loopback_only: bool) -> Vec<(u32, IpAddr, u16)> {
    let mut out = Vec::new();
    enumerate_tcp_v4(&mut out, loopback_only);
    enumerate_tcp_v6(&mut out, loopback_only);
    out
}

fn enumerate_tcp_v4(out: &mut Vec<(u32, IpAddr, u16)>, loopback_only: bool) {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != 0 || (size as usize) < 4 {
        return;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
    let avail = (buf.len().saturating_sub(4)) / row_size;
    for i in 0..count.min(avail) {
        let ptr = unsafe {
            buf.as_ptr()
                .add(4 + i * row_size)
                .cast::<MibTcpRowOwnerPid>()
        };
        let row = unsafe { ptr.read_unaligned() };
        let port = u16::from_be(row.local_port as u16);
        if port == 0 {
            continue;
        }
        let addr = IpAddr::V4(Ipv4Addr::from(row.local_addr.to_ne_bytes()));
        if loopback_only && !addr.is_loopback() {
            continue;
        }
        out.push((row.owning_pid, addr, port));
    }
}

fn enumerate_tcp_v6(out: &mut Vec<(u32, IpAddr, u16)>, loopback_only: bool) {
    let mut size: u32 = 0;
    let first = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if rc != 0 || (size as usize) < 4 {
        return;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
    let avail = (buf.len().saturating_sub(4)) / row_size;
    for i in 0..count.min(avail) {
        let ptr = unsafe {
            buf.as_ptr()
                .add(4 + i * row_size)
                .cast::<MibTcp6RowOwnerPid>()
        };
        let row = unsafe { ptr.read_unaligned() };
        let port = u16::from_be(row.local_port as u16);
        if port == 0 {
            continue;
        }
        let addr = IpAddr::V6(Ipv6Addr::from(row.local_addr));
        if loopback_only && !addr.is_loopback() {
            continue;
        }
        out.push((row.owning_pid, addr, port));
    }
}

fn snapshot_processes() -> HashMap<u32, (u32, String)> {
    let mut map = HashMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return map;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        map.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe {
        CloseHandle(snap);
    }
    map
}

fn is_in_process_tree(
    pid: u32,
    root_pid: u32,
    exclude_pid: u32,
    proc_map: &HashMap<u32, (u32, String)>,
) -> bool {
    let mut current = pid;
    for _ in 0..MAX_PARENT_HOPS {
        if current == root_pid {
            return true;
        }
        if current == 0 || current == exclude_pid {
            return false;
        }
        match proc_map.get(&current) {
            Some(&(ppid, _)) if ppid != current && ppid != 0 => current = ppid,
            _ => return false,
        }
    }
    false
}

fn process_creation_time(pid: u32) -> Option<u64> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
}
