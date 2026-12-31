//! What an address passed to `pane.show_tool` points at.

use std::net::Ipv6Addr;

/// What stands between `://` and the path: login, host and port.
pub(crate) fn authority(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    rest.split(['/', '?', '#']).next()
}

/// The host of an http or https address, `None` when it is not one. An IPv6
/// host keeps its brackets.
pub(crate) fn host(url: &str) -> Option<&str> {
    let (scheme, _) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = authority(url)?;
    // Browsers read a backslash as a slash, so the host would be another one.
    // Joiners are part of words in a path, but nobody sees them in a host.
    if authority.contains(['\\', '\u{200c}', '\u{200d}']) {
        return None;
    }
    let host_port = authority.rsplit('@').next()?;
    let (host, port) = if host_port.starts_with('[') {
        let (host, port) = host_port.split_at(host_port.find(']')? + 1);
        host[1..host.len() - 1].parse::<Ipv6Addr>().ok()?;
        (host, port)
    } else {
        host_port.split_at(host_port.find(':').unwrap_or(host_port.len()))
    };
    if host.trim_matches('.').is_empty() {
        return None;
    }
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if !digits.bytes().all(|b| b.is_ascii_digit())
            || (!digits.is_empty() && !digits.parse::<u16>().is_ok_and(|p| p != 0))
        {
            return None;
        }
    }
    Some(host)
}
