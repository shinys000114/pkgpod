// SPDX-License-Identifier: AGPL-3.0-only

//! The scriptlets of an rpm, as its header holds them: what rpm runs
//! when the package is installed, upgraded or removed. Read from the
//! stored package when someone looks, never kept.

use crate::header::{self, Header};
use pkgpod_engine::Result;

/// A scriptlet ([`scripts`]): what it is called, what it is run with,
/// its text as far as it is read, its whole size, whether it was cut
/// at the cap, and the sha256 of its whole text (two told apart past
/// the cap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub name: String,
    /// The interpreter (`/bin/sh`), and its arguments where rpm keeps
    /// them; a scriptlet of an interpreter alone (`-p /sbin/ldconfig`)
    /// has no text.
    pub prog: String,
    pub text: String,
    pub size: u64,
    pub cut: bool,
    pub sha256: pkgpod_base::Digest,
}

/// The header's script tags, and their interpreters' (rpm's rpmtag.h),
/// in the order rpm runs them on an upgrade.
const TAGS: [(&str, u32, u32); 9] = [
    ("pretrans", 1151, 1153),
    ("pre", 1023, 1085),
    ("post", 1024, 1086),
    ("preun", 1025, 1087),
    ("postun", 1026, 1088),
    ("posttrans", 1152, 1154),
    ("preuntrans", 5103, 5105),
    ("postuntrans", 5104, 5106),
    ("verifyscript", 1079, 1091),
];
const TRIGGERSCRIPTS: u32 = 1065;
const TRIGGERNAME: u32 = 1066;
const TRIGGERFLAGS: u32 = 1068;
const TRIGGERINDEX: u32 = 1069;
const TRIGGERSCRIPTPROG: u32 = 1092;
/// Most triggers read, and names they are on, and arguments of an
/// interpreter: a header's counts are the file's word, and a header of
/// a few megabytes may claim millions of each (an rpm has a few).
const MOST_TRIGGERS: usize = 1024;
const MOST_TRIGGER_NAMES: usize = 8192;
const MOST_PROG_ARGS: usize = 64;

/// What a trigger's flags say it runs on (rpmds.h's RPMSENSE_TRIGGER*).
fn trigger_kind(flags: u64) -> &'static str {
    if flags & (1 << 25) != 0 {
        "triggerprein"
    } else if flags & (1 << 16) != 0 {
        "triggerin"
    } else if flags & (1 << 17) != 0 {
        "triggerun"
    } else if flags & (1 << 18) != 0 {
        "triggerpostun"
    } else {
        "trigger"
    }
}

fn capped(name: String, prog: String, text: &str, cap: usize) -> Script {
    let size = text.len() as u64;
    let mut end = text.len().min(cap);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Script {
        name,
        prog,
        text: text[..end].to_string(),
        size,
        cut: end < text.len(),
        sha256: pkgpod_base::Digest::of(text.as_bytes()),
    }
}

/// The interpreter of a scriptlet: a string, or (rpm 4.4 on, where it
/// has arguments) an array of them.
fn prog_of(h: &Header<'_>, tag: u32) -> String {
    h.strings_upto(tag, MOST_PROG_ARGS).join(" ")
}

/// The names each of `scripts` triggers is on: name `n` is on the
/// trigger its `index` says. One pass, whatever their numbers.
fn names_by_trigger(index: &[u64], names: usize, scripts: usize) -> Vec<Vec<usize>> {
    let mut on = vec![Vec::new(); scripts];
    for (n, &i) in index.iter().take(names).enumerate() {
        if let Some(v) = usize::try_from(i).ok().and_then(|i| on.get_mut(i)) {
            v.push(n);
        }
    }
    on
}

/// The scriptlets of the rpm whose first bytes are `data` (at least its
/// headers), each cut at `cap` bytes: the install and erase ones in the
/// order rpm runs them, then each trigger with the packages it is on
/// (the first [`MOST_TRIGGERS`]).
pub fn scripts(data: &[u8], cap: usize) -> Result<Vec<Script>> {
    let r = header::read(data)?;
    let h = &r.header;
    let mut out = Vec::new();
    for (name, tag, prog) in TAGS {
        let (text, prog) = (h.string(tag), prog_of(h, prog));
        if h.has(tag) || !prog.is_empty() {
            out.push(capped(name.to_string(), prog, &text, cap));
        }
    }
    let texts = h.strings_upto(TRIGGERSCRIPTS, MOST_TRIGGERS);
    let progs = h.strings_upto(TRIGGERSCRIPTPROG, MOST_TRIGGERS);
    let (names, flags, index) = (
        h.strings_upto(TRIGGERNAME, MOST_TRIGGER_NAMES),
        h.numbers_upto(TRIGGERFLAGS, MOST_TRIGGER_NAMES),
        h.numbers_upto(TRIGGERINDEX, MOST_TRIGGER_NAMES),
    );
    let by_trigger = names_by_trigger(&index, names.len(), texts.len());
    for ((i, text), on) in texts.iter().enumerate().zip(by_trigger) {
        let kind = on
            .first()
            .map(|&n| trigger_kind(flags.get(n).copied().unwrap_or(0)))
            .unwrap_or("trigger");
        let pkgs: Vec<&str> = on.iter().map(|&n| names[n].as_str()).collect();
        let name = match pkgs.is_empty() {
            true => kind.to_string(),
            false => format!("{kind} on {}", pkgs.join(", ")),
        };
        let prog = progs.get(i).cloned().unwrap_or_default();
        out.push(capped(name, prog, text, cap));
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One header of `tags` (tag, type, data), as rpm lays it out:
    /// magic, version, index, store.
    fn header_of(tags: &[(u32, u32, Vec<u8>, u32)]) -> Vec<u8> {
        let mut index = Vec::new();
        let mut store = Vec::new();
        for (tag, ty, data, count) in tags {
            if *ty == 4 {
                while store.len() % 4 != 0 {
                    store.push(0);
                }
            }
            for x in [*tag, *ty, store.len() as u32, *count] {
                index.extend(x.to_be_bytes());
            }
            store.extend(data);
        }
        let mut out = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
        out.extend((tags.len() as u32).to_be_bytes());
        out.extend((store.len() as u32).to_be_bytes());
        out.extend(index);
        out.extend(store);
        out
    }

    fn s(t: &str) -> Vec<u8> {
        format!("{t}\0").into_bytes()
    }

    /// An rpm of a lead, an empty signature header and a header of
    /// `tags` (no payload: only the headers are read).
    pub(crate) fn rpm_of(tags: &[(u32, u32, Vec<u8>, u32)]) -> Vec<u8> {
        let mut out = vec![0xed, 0xab, 0xee, 0xdb];
        out.resize(96, 0);
        out.extend(header_of(&[]));
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out.extend(header_of(tags));
        out
    }

    #[test]
    fn scriptlets_and_triggers_in_order_capped() {
        let arr = |xs: &[&str]| xs.iter().flat_map(|x| s(x)).collect::<Vec<u8>>();
        let rpm = rpm_of(&[
            (1000, 6, s("hello"), 1),
            (1024, 6, s("echo hello installed"), 1),
            (1086, 6, s("/bin/sh"), 1),
            (1023, 6, s("echo before"), 1),
            (1085, 6, s("/bin/sh"), 1),
            // An interpreter alone: -p /sbin/ldconfig.
            (1088, 6, s("/sbin/ldconfig"), 1),
            (1065, 8, arr(&["echo acme changed"]), 1),
            (1066, 8, arr(&["acme", "acme-data"]), 2),
            (
                1068,
                4,
                [1u32 << 16, 1 << 16]
                    .iter()
                    .flat_map(|x| x.to_be_bytes())
                    .collect(),
                2,
            ),
            (
                1069,
                4,
                [0u32, 0].iter().flat_map(|x| x.to_be_bytes()).collect(),
                2,
            ),
            (1092, 8, arr(&["/bin/sh"]), 1),
        ]);
        let got = scripts(&rpm, 1024).unwrap();
        let names: Vec<&str> = got.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            ["pre", "post", "postun", "triggerin on acme, acme-data"]
        );
        assert_eq!(got[1].text, "echo hello installed");
        assert_eq!(
            (got[1].prog.as_str(), got[1].size, got[1].cut),
            ("/bin/sh", 20, false)
        );
        assert_eq!(
            (got[2].prog.as_str(), got[2].text.as_str()),
            ("/sbin/ldconfig", "")
        );
        assert_eq!(got[3].text, "echo acme changed");
        let cut = scripts(&rpm, 4).unwrap();
        assert_eq!((cut[1].text.as_str(), cut[1].cut), ("echo", true));
        // The fixtures were built without scriptlets.
        let data = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/hello-rpm-1.0-1.noarch.rpm"
        ))
        .unwrap();
        assert_eq!(scripts(&data, 1024).unwrap(), []);
        assert!(scripts(b"not an rpm", 1024).is_err());
        // The whole text's sha256, cut or not.
        let whole = pkgpod_base::Digest::of(b"echo hello installed");
        assert_eq!((got[1].sha256, cut[1].sha256), (whole, whole));
    }

    /// A header may claim 200,000 triggers, each on 200,000 names, in a
    /// store of NULs: what is read of them is bounded, and the names are
    /// matched to their triggers in one pass, not each trigger looking
    /// through every name (a time of their product).
    #[test]
    fn many_triggers_read_at_once() {
        let n = 200_000u32;
        let nuls = vec![0u8; n as usize];
        let rpm = rpm_of(&[
            (1000, 6, s("hello"), 1),
            (1065, 8, nuls.clone(), n),
            (1066, 8, nuls.clone(), n),
            (1069, 4, vec![0u8; 4 * n as usize], n),
            (1092, 8, nuls, n),
        ]);
        let t = std::time::Instant::now();
        let got = scripts(&rpm, 1024).unwrap();
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        assert_eq!(got.len(), MOST_TRIGGERS);
        // Every name read is on the first trigger (index 0).
        let on = got[0].name.matches(", ").count() + 1;
        assert_eq!(on, MOST_TRIGGER_NAMES);
        assert_eq!(got[1].name, "trigger");
        assert_eq!(
            names_by_trigger(&[1, 0, 1, 7, u64::MAX], 5, 2),
            [vec![1], vec![0, 2]]
        );
    }
}
