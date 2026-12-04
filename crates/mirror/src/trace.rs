// SPDX-License-Identifier: AGPL-3.0-only

//! Debian-style trace files, which mirror checkers and the mirrors that
//! sync from this one read: after a sync that went well (and was
//! checked), `project/trace/<host>` says when it ran and of what
//! archive serial, in the fields ftpsync writes, and
//! `project/trace/_hierarchy` names the chain of mirrors this one
//! comes down (the upstream's lines, then its own).

use std::path::Path;

use crate::Error;

/// What a mirror's trace names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The mirror's host: the trace file's name and `Running on host:`.
    pub host: String,
    /// The upstream's host name alone (`Upstream-mirror:`): the file is
    /// public, so no path, port or user.
    pub upstream: String,
}

/// Where traces are, under a mirror's tree.
pub const DIR: &str = "project/trace";
/// The chain of mirrors, beside the traces.
pub const HIERARCHY: &str = "_hierarchy";

impl Trace {
    /// Refuses a host that is no file name of the trace directory.
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |h: &str| {
            h.is_empty()
                || h.contains('/')
                || h.starts_with('.')
                || h == HIERARCHY
                || h.chars().any(|c| c.is_whitespace() || c.is_control())
        };
        if bad(&self.host) {
            return Err(Error::Config(format!("invalid trace host {:?}", self.host)));
        }
        if bad(&self.upstream) {
            return Err(Error::Config(format!(
                "invalid upstream host {:?}",
                self.upstream
            )));
        }
        Ok(())
    }

    /// Writes the trace and the hierarchy under `dest` (the mirror's
    /// tree): the sync started at `started` and ended now, of the
    /// upstream's archive serial `serial`, below the upstream's own
    /// hierarchy `upstream_hierarchy` (its text).
    pub fn write(
        &self,
        dest: &Path,
        started: time::OffsetDateTime,
        serial: Option<&str>,
        upstream_hierarchy: Option<&str>,
    ) -> Result<(), Error> {
        let dir = dest.join(DIR);
        std::fs::create_dir_all(&dir).map_err(|e| at(&dir, e))?;
        let text = self.text(time::OffsetDateTime::now_utc(), started, serial);
        replace(&dir.join(&self.host), &text)?;
        replace(
            &dir.join(HIERARCHY),
            &self.hierarchy(upstream_hierarchy.unwrap_or("")),
        )
    }

    /// The trace's text: the plain date line mirror checkers read first,
    /// then ftpsync's fields.
    pub fn text(
        &self,
        now: time::OffsetDateTime,
        started: time::OffsetDateTime,
        serial: Option<&str>,
    ) -> String {
        let plain = time::macros::format_description!(
            "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
        );
        let rfc = |t: time::OffsetDateTime| {
            t.to_offset(time::UtcOffset::UTC)
                .format(&time::format_description::well_known::Rfc2822)
                .expect("formats")
        };
        let mut s = format!(
            "{}\nDate: {}\nDate-Started: {}\n",
            now.to_offset(time::UtcOffset::UTC)
                .format(plain)
                .expect("formats"),
            rfc(now),
            rfc(started)
        );
        if let Some(serial) = serial {
            s.push_str(&format!("Archive serial: {serial}\n"));
        }
        s.push_str(&format!(
            "Creator: pkgpod {}\nRunning on host: {}\nUpstream-mirror: {}\n",
            pkgpod_base::version(),
            self.host,
            self.upstream
        ));
        s
    }

    /// The hierarchy: the upstream's lines (but any of this mirror's,
    /// in a loop or left from before), then this mirror's:
    /// `<trace file> <mirror> <host> <upstream>`.
    pub fn hierarchy(&self, upstream: &str) -> String {
        let mut s = String::new();
        for line in upstream.lines().map(str::trim_end) {
            let theirs = line.split_whitespace().next() != Some(self.host.as_str());
            if !line.trim().is_empty() && theirs {
                s.push_str(line);
                s.push('\n');
            }
        }
        let h = &self.host;
        s.push_str(&format!("{h} {h} {h} {}\n", self.upstream));
        s
    }
}

/// The `Archive serial:` a trace file's text gives.
pub fn serial_of(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let v = l.strip_prefix("Archive serial:")?.trim();
        (!v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)))
        .then(|| v.to_string())
    })
}

/// The traces whose `Archive serial:` is the upstream's: its archive's
/// master trace, else the one its host wrote.
pub fn serial_names(upstream: &str) -> [String; 2] {
    [format!("{DIR}/master"), format!("{DIR}/{upstream}")]
}

/// The upstream's archive serial in a tree received from it.
pub fn tree_serial(dest: &Path, upstream: &str) -> Option<String> {
    serial_names(upstream).iter().find_map(|p| {
        let text = std::fs::read_to_string(dest.join(p)).ok()?;
        serial_of(&text)
    })
}

fn at(p: &Path, e: std::io::Error) -> Error {
    Error::Io(std::io::Error::new(
        e.kind(),
        format!("{}: {e}", p.display()),
    ))
}

/// Puts `text` at `path` as a new file renamed into place: the old inode
/// is never rewritten (it may be shared, a hard link of another tree),
/// and no reader sees half a file.
fn replace(path: &Path, text: &str) -> Result<(), Error> {
    let name = path.file_name().expect("a file").to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.pkgpod-tmp-{}", std::process::id()));
    std::fs::write(&tmp, text)
        .and_then(|()| {
            std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644))
        })
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            at(path, e)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Trace {
        Trace {
            host: "mirror.example.org".into(),
            upstream: "deb.example.org".into(),
        }
    }

    /// A trace has the plain date first, then ftpsync's fields; the
    /// serial only where the upstream gave one.
    #[test]
    fn mirror_trace_fields() {
        let started = time::macros::datetime!(2026-12-04 09:00:00 UTC);
        let now = time::macros::datetime!(2026-12-04 10:05:07 +09:00);
        let text = t().text(now, started, Some("2026120401"));
        let want = format!(
            "Fri Dec  4 01:05:07 2026\n\
             Date: Fri, 04 Dec 2026 01:05:07 +0000\n\
             Date-Started: Fri, 04 Dec 2026 09:00:00 +0000\n\
             Archive serial: 2026120401\n\
             Creator: pkgpod {}\n\
             Running on host: mirror.example.org\n\
             Upstream-mirror: deb.example.org\n",
            pkgpod_base::version()
        );
        assert_eq!(text, want);
        assert!(!t().text(now, started, None).contains("Archive serial"));
        assert_eq!(serial_of(&text).as_deref(), Some("2026120401"));
        assert_eq!(serial_of("Archive serial: \n"), None);
        assert_eq!(serial_of("Archive serial: a b\n"), None);
    }

    /// The hierarchy is the upstream's, then this mirror's line; a line
    /// of its own the upstream had (a loop) is not repeated.
    #[test]
    fn mirror_trace_hierarchy() {
        let up = "deb.example.org deb.example.org deb.example.org ftp-master\n\
                  mirror.example.org mirror.example.org mirror.example.org x\n\n";
        assert_eq!(
            t().hierarchy(up),
            "deb.example.org deb.example.org deb.example.org ftp-master\n\
             mirror.example.org mirror.example.org mirror.example.org deb.example.org\n"
        );
        let d = tempfile::tempdir().unwrap();
        let started = time::OffsetDateTime::now_utc();
        t().write(d.path(), started, None, None).unwrap();
        let read = |n: &str| std::fs::read_to_string(d.path().join(DIR).join(n)).unwrap();
        assert!(read("mirror.example.org").contains("Upstream-mirror: deb.example.org"));
        assert_eq!(
            read(HIERARCHY),
            "mirror.example.org mirror.example.org mirror.example.org deb.example.org\n"
        );
        for host in ["", "a/b", ".x", "_hierarchy", "a b"] {
            let bad = Trace {
                host: host.into(),
                upstream: "u".into(),
            };
            assert!(bad.validate().is_err(), "{host:?}");
        }
        assert!(t().validate().is_ok());
    }
}
