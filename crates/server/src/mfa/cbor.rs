// SPDX-License-Identifier: AGPL-3.0-only

//! A CBOR (RFC 8949) reader, enough for WebAuthn's attestation objects
//! and COSE keys: integers (unsigned and negative), byte and text
//! strings, arrays, maps, the simple values true, false and null. A tag
//! is skipped (the item it tags is read in its place). Definite lengths
//! only; floats, other simple values and indefinite lengths are refused.
//!
//! Input comes from the browser, so it is read with limits: nesting at
//! most [`MAX_DEPTH`] deep, at most [`MAX_ITEMS`] items in all, no
//! length or count believed beyond what the input still holds, no key
//! twice in a map.

/// The deepest nesting read: the item read is at depth 1.
pub const MAX_DEPTH: usize = 16;
/// The most items read (each key, value, element and tag counts).
pub const MAX_ITEMS: usize = 1024;

/// One CBOR item, borrowing its strings from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value<'a> {
    /// An integer, unsigned (major type 0) or negative (1): any of
    /// -2^64 ..= 2^64-1.
    Int(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    /// Pairs in the order the input has them.
    Map(Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

impl<'a> Value<'a> {
    /// In a map, the value of `key`.
    pub fn get(&self, key: &Value<'_>) -> Option<&Value<'a>> {
        match self {
            Value::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&'a str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
}

/// The first item of `input`, and what follows it (authenticator data
/// holds CBOR between and before fixed fields).
pub fn read(input: &[u8]) -> Result<(Value<'_>, &[u8]), String> {
    let mut r = Reader {
        buf: input,
        pos: 0,
        items: 0,
    };
    let v = r.item(1)?;
    Ok((v, &input[r.pos..]))
}

/// `input` as one item, with nothing after it.
pub fn read_all(input: &[u8]) -> Result<Value<'_>, String> {
    match read(input)? {
        (v, []) => Ok(v),
        (_, rest) => Err(format!("{} bytes after the item", rest.len())),
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    items: usize,
}

impl<'a> Reader<'a> {
    fn left(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], String> {
        let n = usize::try_from(n)
            .ok()
            .filter(|&n| n <= self.left())
            .ok_or("truncated")?;
        let b = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(b)
    }

    /// An item's initial byte and argument: (major type, additional
    /// information, argument).
    fn head(&mut self) -> Result<(u8, u8, u64), String> {
        let b = self.take(1)?[0];
        let (major, ai) = (b >> 5, b & 0x1f);
        let arg = match ai {
            0..=23 => u64::from(ai),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?.try_into().unwrap_or_default(),
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?.try_into().unwrap_or_default(),
            )),
            27 => u64::from_be_bytes(self.take(8)?.try_into().unwrap_or_default()),
            31 => return Err("an indefinite length".into()),
            _ => return Err(format!("reserved additional information {ai}")),
        };
        Ok((major, ai, arg))
    }

    /// Counts one more item against the limit.
    fn count(&mut self) -> Result<(), String> {
        if self.items == MAX_ITEMS {
            return Err(format!("more than {MAX_ITEMS} items"));
        }
        self.items += 1;
        Ok(())
    }

    fn item(&mut self, depth: usize) -> Result<Value<'a>, String> {
        if depth > MAX_DEPTH {
            return Err(format!("nested more than {MAX_DEPTH} deep"));
        }
        loop {
            self.count()?;
            let (major, ai, arg) = self.head()?;
            return Ok(match major {
                0 => Value::Int(i128::from(arg)),
                1 => Value::Int(-1 - i128::from(arg)),
                2 => Value::Bytes(self.take(arg)?),
                3 => Value::Text(
                    std::str::from_utf8(self.take(arg)?)
                        .map_err(|_| "a text string not in UTF-8")?,
                ),
                4 => {
                    // Each element takes a byte at least: a count beyond
                    // the input is refused before anything is reserved.
                    if arg > self.left() as u64 {
                        return Err("truncated".into());
                    }
                    let mut v = Vec::new();
                    for _ in 0..arg {
                        v.push(self.item(depth + 1)?);
                    }
                    Value::Array(v)
                }
                5 => {
                    if arg > (self.left() / 2) as u64 {
                        return Err("truncated".into());
                    }
                    let mut pairs: Vec<(Value<'a>, Value<'a>)> = Vec::new();
                    for _ in 0..arg {
                        let k = self.item(depth + 1)?;
                        if pairs.iter().any(|(seen, _)| *seen == k) {
                            return Err("a key twice in a map".into());
                        }
                        let v = self.item(depth + 1)?;
                        pairs.push((k, v));
                    }
                    Value::Map(pairs)
                }
                // A tag: the item it tags stands in its place.
                6 => continue,
                _ => match ai {
                    20 => Value::Bool(false),
                    21 => Value::Bool(true),
                    22 => Value::Null,
                    25..=27 => return Err("a float".into()),
                    _ => return Err(format!("simple value {arg}")),
                },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_DEPTH, MAX_ITEMS, Value, read, read_all};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn one(s: &str) -> Value<'static> {
        let b: &'static [u8] = Vec::leak(hex(s));
        read_all(b).unwrap()
    }

    /// Examples of RFC 8949, appendix A.
    #[test]
    fn cbor_reads_the_rfc_examples() {
        assert_eq!(one("00"), Value::Int(0));
        assert_eq!(one("17"), Value::Int(23));
        assert_eq!(one("1818"), Value::Int(24));
        assert_eq!(one("1903e8"), Value::Int(1000));
        assert_eq!(one("1a000f4240"), Value::Int(1000000));
        assert_eq!(one("1bffffffffffffffff"), Value::Int(18446744073709551615));
        assert_eq!(one("20"), Value::Int(-1));
        assert_eq!(one("3863"), Value::Int(-100));
        assert_eq!(one("3bffffffffffffffff"), Value::Int(-18446744073709551616));
        assert_eq!(one("40"), Value::Bytes(b""));
        assert_eq!(one("4401020304"), Value::Bytes(&[1, 2, 3, 4]));
        assert_eq!(one("6449455446"), Value::Text("IETF"));
        assert_eq!(one("62c3bc"), Value::Text("\u{fc}"));
        assert_eq!(one("f4"), Value::Bool(false));
        assert_eq!(one("f5"), Value::Bool(true));
        assert_eq!(one("f6"), Value::Null);
        assert_eq!(
            one("8301820203820405"),
            Value::Array(vec![
                Value::Int(1),
                Value::Array(vec![Value::Int(2), Value::Int(3)]),
                Value::Array(vec![Value::Int(4), Value::Int(5)]),
            ])
        );
        let m = one("a26161016162820203");
        assert_eq!(m.get(&Value::Text("a")), Some(&Value::Int(1)));
        assert_eq!(
            m.get(&Value::Text("b")),
            Some(&Value::Array(vec![Value::Int(2), Value::Int(3)]))
        );
        assert_eq!(m.get(&Value::Text("c")), None);
        // Tags are skipped: 0("2013-03-21T20:04:00Z"), 1(1363896240).
        assert_eq!(
            one("c074323031332d30332d32315432303a30343a30305a"),
            Value::Text("2013-03-21T20:04:00Z")
        );
        assert_eq!(one("c11a514b67b0"), Value::Int(1363896240));
    }

    /// One item is read; what follows is the caller's.
    #[test]
    fn cbor_returns_the_rest() {
        let b = hex("a101020a0b");
        let (v, rest) = read(&b).unwrap();
        assert_eq!(v.get(&Value::Int(1)), Some(&Value::Int(2)));
        assert_eq!(rest, &[0x0a, 0x0b]);
        assert!(read_all(&b).unwrap_err().contains("2 bytes after"));
    }

    #[test]
    fn cbor_refuses_truncated_input() {
        for s in [
            "",
            "18",
            "19e8",
            "1a000f42",
            "1bffffffffffffff",
            "44010203",
            "64494554",
            "830102",
            "a2616101",
            "a20102",
            "c0",
            "a1",
        ] {
            assert!(read(&hex(s)).is_err(), "{s}");
        }
    }

    /// Lengths and counts are not believed beyond the input: nothing
    /// is reserved for them.
    #[test]
    fn cbor_refuses_oversized_lengths() {
        for s in [
            "5bffffffffffffffff00",
            "7b7fffffffffffffff00",
            "9bffffffffffffffff00",
            "bbffffffffffffffff00",
            "9a0001000000",
            "ba00010000000102",
        ] {
            assert_eq!(read(&hex(s)).unwrap_err(), "truncated", "{s}");
        }
    }

    #[test]
    fn cbor_limits_depth_and_items() {
        let deep = |n: usize| {
            let mut b = vec![0x81; n - 1];
            b.push(0x80);
            b
        };
        assert!(read_all(&deep(MAX_DEPTH)).is_ok());
        assert!(
            read_all(&deep(MAX_DEPTH + 1))
                .unwrap_err()
                .contains("nested")
        );
        // An array of MAX_ITEMS - 1 zeros is MAX_ITEMS items; one more is
        // too many. Tags count too.
        let many = |n: u16| {
            let mut b = vec![0x99];
            b.extend_from_slice(&n.to_be_bytes());
            b.extend(std::iter::repeat_n(0u8, usize::from(n)));
            b
        };
        let max = MAX_ITEMS as u16;
        assert!(read_all(&many(max - 1)).is_ok());
        assert!(read_all(&many(max)).unwrap_err().contains("items"));
        let mut tags = vec![0xc0; MAX_ITEMS];
        tags.push(0x00);
        assert!(read_all(&tags).unwrap_err().contains("items"));
    }

    #[test]
    fn cbor_refuses_what_webauthn_never_sends() {
        for (s, why) in [
            ("5f42010243030405ff", "indefinite"),
            ("9fff", "indefinite"),
            ("1c", "reserved"),
            ("f90000", "float"),
            ("fb3ff199999999999a", "float"),
            ("f7", "simple"),
            ("f818", "simple"),
            // False, true and null only in one byte.
            ("f814", "simple"),
            ("62c328", "UTF-8"),
            ("a201020103", "twice"),
            ("a2616101616101", "twice"),
        ] {
            let e = read_all(&hex(s)).unwrap_err();
            assert!(e.contains(why), "{s}: {e}");
        }
    }
}
