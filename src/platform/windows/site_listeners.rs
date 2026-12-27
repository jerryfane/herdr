//! Windows loopback TCP listener discovery for `site.*` (`herdr#1056`).
//!
//! Uses `GetExtendedTcpTable` (`iphlpapi.dll`) for IPv4 & IPv6 `LISTEN`
//! sockets, `CreateToolhelp32Snapshot` for the process tree, and
//! `GetProcessTimes` for PID creation time to defeat PID/port reuse.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;

use widestring::U16CStr;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::api::schema::SiteSource;
use crate::platform::{walk_process_tree_checked, LoopbackListener, PaneSiteQuery};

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

#[allow(dead_code)] // Kept for direct single-pane callers and tests.
pub(crate) fn discover_pane_loopback_listeners(query: &PaneSiteQuery<'_>) -> Vec<LoopbackListener> {
    discover_panes_loopback_listeners(std::slice::from_ref(query))
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Discovers loopback TCP listeners for all `queries` using a single TCP table
/// and process snapshot, verifying both user SID and parent creation-time
/// ordering to defeat PID reuse.
pub(crate) fn discover_panes_loopback_listeners(
    queries: &[PaneSiteQuery<'_>],
) -> Vec<Vec<LoopbackListener>> {
    if queries.is_empty() {
        return Vec::new();
    }
    let my_pid = std::process::id();
    let Some(my_sid) = current_user_sid() else {
        return vec![Vec::new(); queries.len()];
    };
    let sockets = enumerate_tcp_listeners(true);
    if sockets.is_empty() {
        return vec![Vec::new(); queries.len()];
    }
    let proc_map = snapshot_processes();
    let mut time_cache: HashMap<u32, Option<u64>> = HashMap::new();
    let mut sid_match_cache: HashMap<u32, bool> = HashMap::new();
    let mut results: Vec<Vec<LoopbackListener>> = vec![Vec::new(); queries.len()];
    let mut seen: Vec<HashSet<(u32, IpAddr, u16)>> = vec![HashSet::new(); queries.len()];

    for (pid, addr, port) in sockets {
        if pid == 0 || pid == my_pid {
            continue;
        }
        let same_user = *sid_match_cache
            .entry(pid)
            .or_insert_with(|| process_user_sid_matches(pid, &my_sid));
        if !same_user {
            continue;
        }
        let Some(start_time_token) = process_creation_time_cached(pid, &mut time_cache) else {
            continue;
        };
        let process_name = proc_map.get(&pid).map(|(_, name)| name.clone());

        for (idx, query) in queries.iter().enumerate() {
            let Some(root_pid) = query.pane_root_pid.filter(|p| *p != 0 && *p != my_pid) else {
                continue;
            };
            if !is_in_process_tree(pid, root_pid, my_pid, &proc_map, &mut time_cache) {
                continue;
            }
            if seen[idx].insert((pid, addr, port)) {
                results[idx].push(LoopbackListener {
                    pid,
                    start_time_token,
                    addr,
                    port,
                    process_name: process_name.clone(),
                    source: SiteSource::ProcessTree,
                });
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
    let Some(root_pid) = query.pane_root_pid.filter(|p| *p != 0 && *p != my_pid) else {
        return false;
    };
    if pid == 0 || pid == my_pid {
        return false;
    }
    let Some(my_sid) = current_user_sid() else {
        return false;
    };
    if !process_user_sid_matches(pid, &my_sid) {
        return false;
    }
    let mut time_cache: HashMap<u32, Option<u64>> = HashMap::new();
    if process_creation_time_cached(pid, &mut time_cache) != Some(start_time_token) {
        return false;
    }
    let proc_map = snapshot_processes();
    if !is_in_process_tree(pid, root_pid, my_pid, &proc_map, &mut time_cache) {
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
    time_cache: &mut HashMap<u32, Option<u64>>,
) -> bool {
    walk_process_tree_checked(
        pid,
        root_pid,
        exclude_pid,
        MAX_PARENT_HOPS,
        |p| proc_map.get(&p).map(|&(ppid, _)| ppid),
        |p| process_creation_time_cached(p, time_cache),
    )
}

fn process_creation_time_cached(
    pid: u32,
    time_cache: &mut HashMap<u32, Option<u64>>,
) -> Option<u64> {
    *time_cache
        .entry(pid)
        .or_insert_with(|| process_creation_time(pid))
}

fn current_user_sid() -> Option<String> {
    process_user_sid_from_handle(unsafe { GetCurrentProcess() })
}

fn process_user_sid_matches(pid: u32, expected_sid: &str) -> bool {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let sid = process_user_sid_from_handle(handle);
    unsafe {
        CloseHandle(handle);
    }
    sid.as_deref() == Some(expected_sid)
}

fn process_user_sid_from_handle(process_handle: HANDLE) -> Option<String> {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut token) } == 0 || token.is_null()
    {
        return None;
    }
    let mut needed: u32 = 0;
    unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if needed == 0 {
        unsafe {
            CloseHandle(token);
        }
        return None;
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        return None;
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid_ptr = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
        return None;
    }
    let sid_text = unsafe { U16CStr::from_ptr_str(sid_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe {
        LocalFree(sid_ptr.cast());
    }
    (!sid_text.is_empty()).then_some(sid_text)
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
