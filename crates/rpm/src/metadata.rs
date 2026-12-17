// SPDX-License-Identifier: AGPL-3.0-only
//! RPM header tags and their rpm-md representation. Package locations are
//! assigned by the repository, not reconstructed from package identity.

use crate::{
    Package, Result, bad,
    header::{Header, Rpm},
};
use quick_xml::escape::escape as xml;
use std::{
    collections::HashSet,
    fmt::{self, Write},
};

#[derive(Default)]
struct Xml(String);
impl Write for Xml {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.0.len() + s.len() > 16 << 20 {
            return Err(fmt::Error);
        }
        self.0.push_str(s);
        Ok(())
    }
}

fn href(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~+".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").expect("writing to String");
        }
    }
    out
}

fn relation(out: &mut Xml, flags: u64, evr: &str) -> Result<()> {
    let op = match flags & 14 {
        0 => return Ok(()),
        2 => "LT",
        4 => "GT",
        8 => "EQ",
        10 => "LE",
        12 => "GE",
        _ => return Err(bad("invalid version comparison")),
    };
    let (epoch, rest) = evr.split_once(':').unwrap_or(("0", evr));
    let (version, release) = rest
        .rsplit_once('-')
        .map_or((rest, None), |(v, r)| (v, Some(r)));
    if version.is_empty() || epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("invalid dependency version"));
    }
    write!(
        out,
        " flags=\"{op}\" epoch=\"{epoch}\" ver=\"{}\"",
        xml(version)
    )?;
    if let Some(rel) = release {
        write!(out, " rel=\"{}\"", xml(rel))?;
    }
    Ok(())
}

fn dependencies(out: &mut Xml, h: &Header) -> Result<()> {
    let mut provides = HashSet::new();
    for (group, n, f, v) in [
        ("provides", 1047, 1112, 1113),
        ("requires", 1049, 1048, 1050),
        ("conflicts", 1054, 1053, 1055),
        ("obsoletes", 1090, 1114, 1115),
        ("suggests", 5049, 5051, 5050),
        ("enhances", 5055, 5057, 5056),
        ("recommends", 5046, 5048, 5047),
        ("supplements", 5052, 5054, 5053),
    ] {
        let names = h.strings(n)?;
        let flags = h.numbers(f)?;
        let versions = h.strings(v)?;
        if (!flags.is_empty() && flags.len() != names.len())
            || (!versions.is_empty() && versions.len() != names.len())
        {
            return Err(bad(format!("inconsistent {group} arrays")));
        }
        let mut emitted = HashSet::new();
        for (i, name) in names.into_iter().enumerate() {
            let bits = flags.get(i).copied().unwrap_or(0);
            let evr = versions.get(i).copied().unwrap_or("");
            let key = (name, bits & 14, evr);
            if group == "requires" && (name.starts_with("rpmlib(") || provides.contains(&key)) {
                continue;
            }
            if group == "provides" {
                provides.insert(key);
            }
            let pre = group == "requires" && bits & (64 | 512 | 1024) != 0;
            if !emitted.insert((key, pre)) {
                continue;
            }
            if emitted.len() == 1 {
                writeln!(out, "    <rpm:{group}>")?;
            }
            write!(out, "      <rpm:entry name=\"{}\"", xml(name))?;
            relation(out, bits, evr)?;
            if pre {
                out.write_str(" pre=\"1\"")?;
            }
            out.write_str("/>\n")?;
        }
        if !emitted.is_empty() {
            writeln!(out, "    </rpm:{group}>")?;
        }
    }
    Ok(())
}

fn files(primary: &mut Xml, all: &mut Xml, h: &Header) -> Result<()> {
    let dirs = h.strings(1118)?;
    let basenames = h.strings(1117)?;
    let indexes = h.numbers(1116)?;
    let modes = h.numbers(1030)?;
    let flags = h.numbers(1037)?;
    if basenames.len() != indexes.len()
        || [modes.len(), flags.len()]
            .iter()
            .any(|n| *n != 0 && *n != basenames.len())
    {
        return Err(bad("inconsistent file arrays"));
    }
    for (i, base) in basenames.into_iter().enumerate() {
        let dir = dirs
            .get(indexes[i] as usize)
            .ok_or_else(|| bad("unknown file directory"))?;
        if dir.len() + base.len() > 4096 {
            return Err(bad("file name too long"));
        }
        let path = format!("{dir}{base}");
        let kind = if modes.get(i).is_some_and(|m| m & 0o170000 == 0o040000) {
            " type=\"dir\""
        } else if flags.get(i).is_some_and(|f| f & 64 != 0) {
            " type=\"ghost\""
        } else {
            ""
        };
        let escaped = xml(&path);
        writeln!(all, "  <file{kind}>{escaped}</file>")?;
        if path.starts_with("/etc/") || path.contains("bin/") || path == "/usr/lib/sendmail" {
            writeln!(primary, "    <file{kind}>{escaped}</file>")?;
        }
    }
    Ok(())
}

fn changelog(other: &mut Xml, h: &Header) -> Result<()> {
    let times = h.numbers(1080)?;
    let authors = h.strings(1081)?;
    let texts = h.strings(1082)?;
    if times.len() != authors.len() || times.len() != texts.len() {
        return Err(bad("inconsistent changelog arrays"));
    }
    for i in (0..times.len().min(10)).rev() {
        writeln!(
            other,
            "  <changelog author=\"{}\" date=\"{}\">{}</changelog>",
            xml(authors[i]),
            times[i],
            xml(texts[i])
        )?;
    }
    Ok(())
}

pub(crate) fn package(rpm: Rpm, path: &str) -> Result<Package> {
    let h = &rpm.header;
    let name = h.string(1000)?;
    let version = h.string(1001)?;
    let release = h.string(1002)?;
    let epoch = h.number(1003)?.unwrap_or(0);
    let architecture = if rpm.source { "src" } else { h.string(1022)? };
    for field in [name, version, release, architecture] {
        if field.is_empty() || field.len() > 255 || field.contains(['/', ' ', '\r', '\t', '\n']) {
            return Err(bad("invalid package identity"));
        }
    }

    let digest = &rpm.sha256;
    let version_xml = format!(
        "<version epoch=\"{epoch}\" ver=\"{}\" rel=\"{}\"/>",
        xml(version),
        xml(release)
    );
    let mut primary = Xml::default();
    let mut filelists = Xml::default();
    let mut other = Xml::default();
    for part in [&mut filelists, &mut other] {
        writeln!(
            part,
            "<package pkgid=\"{digest}\" name=\"{}\" arch=\"{}\">\n  {version_xml}",
            xml(name),
            xml(architecture)
        )?;
    }

    writeln!(
        primary,
        "<package type=\"rpm\">\n  <name>{}</name>\n  <arch>{}</arch>\n  {version_xml}",
        xml(name),
        xml(architecture)
    )?;
    writeln!(
        primary,
        "  <checksum type=\"sha256\" pkgid=\"YES\">{digest}</checksum>"
    )?;
    for (key, tag) in [
        ("summary", 1004),
        ("description", 1005),
        ("packager", 1015),
        ("url", 1020),
    ] {
        writeln!(primary, "  <{key}>{}</{key}>", xml(h.string(tag)?))?;
    }
    let build_time = h.number(1006)?.unwrap_or(0);
    let installed = h.number(5009)?.or(h.number(1009)?).unwrap_or(0);
    let archive = rpm
        .signature
        .number(271)?
        .or(rpm.signature.number(1007)?)
        .unwrap_or(0);
    writeln!(
        primary,
        "  <time file=\"{build_time}\" build=\"{build_time}\"/>"
    )?;
    writeln!(
        primary,
        "  <size package=\"{}\" installed=\"{installed}\" archive=\"{archive}\"/>",
        rpm.size
    )?;
    writeln!(primary, "  <location href=\"{}\"/>\n  <format>", href(path))?;
    for (key, tag) in [
        ("license", 1014),
        ("vendor", 1011),
        ("group", 1016),
        ("buildhost", 1007),
        ("sourcerpm", 1044),
    ] {
        writeln!(
            primary,
            "    <rpm:{key}>{}</rpm:{key}>",
            xml(h.string(tag)?)
        )?;
    }
    writeln!(
        primary,
        "    <rpm:header-range start=\"{}\" end=\"{}\"/>",
        rpm.start, rpm.end
    )?;
    dependencies(&mut primary, h)?;
    files(&mut primary, &mut filelists, h)?;
    changelog(&mut other, h)?;
    primary.write_str("  </format>\n</package>\n")?;
    filelists.write_str("</package>\n")?;
    other.write_str("</package>\n")?;
    Ok(Package {
        name: name.to_owned(),
        epoch,
        version: version.to_owned(),
        release: release.to_owned(),
        architecture: architecture.to_owned(),
        sha256: rpm.sha256,
        size: rpm.size,
        path: path.to_owned(),
        parts: [primary.0, filelists.0, other.0],
    })
}
