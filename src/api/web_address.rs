//! What an address passed to `pane.show_tool` points at.

#[cfg(any(unix, test))]
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

/// The host of an http or https address, `None` when it is not one. An IPv6
/// host keeps its brackets.
pub(crate) fn host(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    // Browsers read a backslash as a slash, so the host would be another one.
    if authority.contains('\\') {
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

/// Whether the address is a site on the pane's own computer and carries no login.
/// Only guest access asks, and that is not built on Windows.
#[cfg(any(unix, test))]
pub(crate) fn is_local_site(url: &str) -> bool {
    let Some(host) = host(url) else {
        return false;
    };
    let has_login = url
        .split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| authority.contains('@'));
    if has_login {
        return false;
    }
    if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return v6.parse::<Ipv6Addr>().is_ok_and(|addr| {
            addr.is_loopback()
                || addr.is_unspecified()
                || addr.to_ipv4_mapped().is_some_and(is_local_v4)
        });
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<Ipv4Addr>().is_ok_and(is_local_v4)
}

#[cfg(any(unix, test))]
fn is_local_v4(addr: Ipv4Addr) -> bool {
    addr.is_loopback() || addr.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_sites_are_only_those_on_the_same_computer() {
        for url in [
            "http://localhost:5173/shop?id=1",
            "HTTP://LOCALHOST.",
            "http://shop.localhost:3000",
            "http://127.0.0.1:8080/@user",
            "https://0.0.0.0:8443",
            "http://[::1]:5173/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            assert!(is_local_site(url), "{url}");
        }
        for url in [
            "http://10.0.0.5:8080/?token=PROBE",
            "http://localhost.example.com",
            "http://localhost@example.com/",
            "http://example.com/localhost",
            "http://me:secret@localhost:5173/",
            "http://localhost\\@example.com",
            "http://[2001:db8::1]/",
            "http://notlocalhost/",
        ] {
            assert!(!is_local_site(url), "{url}");
        }
    }
}
