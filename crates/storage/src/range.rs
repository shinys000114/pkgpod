// SPDX-License-Identifier: AGPL-3.0-only

use super::Error;

/// One HTTP bytes range, represented as an offset and a count.
pub(super) fn parse(header: &str, total: u64) -> Result<(u64, u64), Error> {
    let (unit, value) = header
        .trim_matches([' ', '\t'])
        .split_once('=')
        .ok_or(Error::Range)?;
    if !unit.eq_ignore_ascii_case("bytes") || total == 0 {
        return Err(Error::Range);
    }
    let (first, last) = value.split_once('-').ok_or(Error::Range)?;
    if first.is_empty() {
        let len = decimal(last)?.min(total);
        return (len > 0).then_some((total - len, len)).ok_or(Error::Range);
    }
    let start = decimal(first)?;
    if start >= total {
        return Err(Error::Range);
    }
    let end = if last.is_empty() {
        total - 1
    } else {
        decimal(last)?.min(total - 1)
    };
    if end < start {
        return Err(Error::Range);
    }
    Ok((start, end - start + 1))
}

// An arbitrarily large integer is still valid decimal syntax. Saturation
// lets an oversized end or suffix select the whole remaining representation.
fn decimal(s: &str) -> Result<u64, Error> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::Range);
    }
    Ok(s.parse().unwrap_or(u64::MAX))
}
