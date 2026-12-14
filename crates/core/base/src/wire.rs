// SPDX-License-Identifier: AGPL-3.0-only

//! What the server and its command line client agree on outside the
//! JSON: the API's own headers, sizes in words, the console address
//! the install script and a CI token's audience name. Here so that a
//! client built without the server has them.

/// The header that says a list was cut at its limit: there are more.
pub const MORE: &str = "x-pkgpod-more";

/// The header naming the number of the version an export holds.
pub const VERSION_HEADER: &str = "x-pkgpod-version";

/// A size in bytes for a person: `512 B`, `1.5 MiB`.
pub fn human(n: u64) -> String {
    const U: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// A console address as set: http(s), a host, no path, query or user;
/// in its normal form (`https://pkg.example.org:8443`). As the install
/// script names it, the host is a plain one ([`plain_host`]). Why not,
/// in words.
pub fn check_console_url(v: &str) -> Result<String, String> {
    let v = v.trim().trim_end_matches('/');
    let u = url::Url::parse(v).map_err(|e| format!("console_url {v:?}: {e}"))?;
    let host = u.host_str().map(|h| match u.port() {
        Some(p) => format!("{h}:{p}"),
        None => h.to_string(),
    });
    match host {
        Some(host)
            if matches!(u.scheme(), "http" | "https")
                && u.path() == "/"
                && u.query().is_none()
                && u.fragment().is_none()
                && u.username().is_empty()
                && u.password().is_none()
                && plain_host(&host) =>
        {
            Ok(format!("{}://{host}", u.scheme()))
        }
        _ => Err(format!(
            "console_url {v:?}: an http(s) address without a path (https://pkg.example.org)"
        )),
    }
}

/// A host as it may go into a shell script: a name of letters, digits,
/// '.', '-' and '_' (a container's name), or a bracketed IPv6 address;
/// then perhaps `:port`.
pub fn plain_host(h: &str) -> bool {
    let rest = match h.strip_prefix('[') {
        Some(r) => match r.split_once(']') {
            Some((ip, rest)) if ip.parse::<std::net::Ipv6Addr>().is_ok() => rest,
            _ => return false,
        },
        None => {
            let end = h.find(':').unwrap_or(h.len());
            let name = &h[..end];
            if name.is_empty()
                || name.starts_with(['-', '.'])
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return false;
            }
            &h[end..]
        }
    };
    rest.is_empty()
        || rest
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_in_words() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(5 << 30), "5.0 GiB");
    }

    #[test]
    fn console_address_plain_only() {
        assert_eq!(
            check_console_url("https://Pkg.Example.org:8443/").unwrap(),
            "https://pkg.example.org:8443"
        );
        assert_eq!(
            check_console_url("http://[::1]:8090").unwrap(),
            "http://[::1]:8090"
        );
        for bad in [
            "https://a$(id).example",
            "https://a'b.example",
            "https://x#y",
            "https://:pw@x.example",
            "https://x.example/path",
            "ftp://x.example",
        ] {
            assert!(check_console_url(bad).is_err(), "{bad:?}");
        }
        for ok in ["pkg.example.org", "127.0.0.1:8090", "[::1]:8090", "a_b:1"] {
            assert!(plain_host(ok), "{ok}");
        }
        for bad in ["x$(id)", "x:80/y", "x:port", "[::1", "-x", ""] {
            assert!(!plain_host(bad), "{bad:?}");
        }
    }
}
