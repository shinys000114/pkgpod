// SPDX-License-Identifier: AGPL-3.0-only

//! What an upload is checked against besides its format's rules, at the
//! API's upload and a PUT to a repository's address alike:
//!
//! - the sha256 its client computed of each file (`sha256`, a list in
//!   the order of the files for an upload of several, or the
//!   `X-Checksum-Sha256` header): what arrived must be that, else the
//!   upload is refused (400) and the repository is not changed;
//! - its conditions, as S3 takes a conditional PUT: `If-None-Match: *`
//!   stores only where no file is at the path, `If-Match` only where the
//!   file there is one it names. They are passed to the format as its
//!   `if_absent` and `if_match` parameters, which it checks as it takes
//!   the upload in, under its repository's lock (412 when one does not
//!   hold); only a files repository takes them.

use axum::http::{HeaderMap, HeaderName, header};
use pkgpod_base::Digest;
use serde_json::{Value, json};

use crate::Error;

/// The header a client says a file's sha256 in.
pub(crate) const CHECKSUM: HeaderName = HeaderName::from_static("x-checksum-sha256");

/// The sha256 each file of an upload must have, as its client said it
/// (taken out of `params`); none where it said none. The parameter and
/// the header, both given, must say the same.
pub(crate) fn sums(h: &HeaderMap, params: &mut Value) -> Result<Option<Vec<Digest>>, Error> {
    let param = match params.as_object_mut().and_then(|m| m.remove("sha256")) {
        Some(Value::String(s)) => Some(s),
        Some(v) => Some(v.to_string()),
        None => None,
    };
    let lines: Vec<&str> = h
        .get_all(CHECKSUM)
        .iter()
        .map(|v| {
            v.to_str()
                .map_err(|_| Error::Invalid("X-Checksum-Sha256 is not text".into()))
        })
        .collect::<Result<_, _>>()?;
    let header = (!lines.is_empty()).then(|| lines.join(","));
    let read = |what: &str, s: &str| -> Result<Vec<Digest>, Error> {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(|x| {
                x.parse::<Digest>().map_err(|_| {
                    Error::Invalid(format!(
                        "{what} {x:?}: a sha256 is 64 hex digits, one for each file"
                    ))
                })
            })
            .collect()
    };
    let p = param.as_deref().map(|s| read("sha256", s)).transpose()?;
    let hd = header
        .as_deref()
        .map(|s| read("X-Checksum-Sha256", s))
        .transpose()?;
    match (p, hd) {
        (Some(a), Some(b)) if a != b => Err(Error::Invalid(
            "sha256 and X-Checksum-Sha256 say different sums".into(),
        )),
        (Some(a), _) | (None, Some(a)) if !a.is_empty() => Ok(Some(a)),
        _ => Ok(None),
    }
}

/// Whether the files that arrived (`got`, in their order) are those the
/// client said (`want`): as many, each with its sum.
pub(crate) fn check_sums(want: Option<&[Digest]>, got: &[Digest]) -> Result<(), Error> {
    let Some(want) = want else {
        return Ok(());
    };
    if want.len() != got.len() {
        return Err(Error::Invalid(format!(
            "sha256 names {} sum(s) for {} file(s): one for each, in their order",
            want.len(),
            got.len()
        )));
    }
    for (i, (w, g)) in want.iter().zip(got).enumerate() {
        if w != g {
            let which = if got.len() == 1 {
                "the file".to_string()
            } else {
                format!("file {}", i + 1)
            };
            return Err(Error::Invalid(format!(
                "{which} arrived with sha256 {g}, not {w} as sent: nothing is stored"
            )));
        }
    }
    Ok(())
}

/// The conditions of an upload (its If-None-Match and If-Match) as the
/// parameters of a files repository's upload (`plain`: its tree is
/// one), put into `params`; refused where it is not one, or where they
/// do not read.
pub(crate) fn conditions(h: &HeaderMap, plain: bool, params: &mut Value) -> Result<(), Error> {
    let list = |n: HeaderName| -> Result<Option<String>, Error> {
        let lines: Vec<&str> = h
            .get_all(&n)
            .iter()
            .map(|v| {
                v.to_str()
                    .map_err(|_| Error::Invalid(format!("{n} is not text")))
            })
            .collect::<Result<_, _>>()?;
        Ok((!lines.is_empty()).then(|| lines.join(", ")))
    };
    let inm = list(header::IF_NONE_MATCH)?;
    let im = list(header::IF_MATCH)?;
    if inm.is_none() && im.is_none() {
        return Ok(());
    }
    if !plain {
        return Err(Error::Invalid(
            "If-Match and If-None-Match are taken on uploads to files repositories only".into(),
        ));
    }
    if let Some(v) = inm {
        if v.trim() != "*" {
            return Err(Error::Invalid(format!(
                "If-None-Match {v:?}: an upload takes * alone (store only where no file is)"
            )));
        }
        params["if_absent"] = json!("true");
    }
    if let Some(v) = im {
        params["if_match"] = json!(v);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(list: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in list {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn meta_sums_are_read_from_the_param_or_the_header() {
        let (a, b) = (Digest::of(b"a"), Digest::of(b"b"));
        let mut p = json!({"path": "x", "sha256": format!("{a}, {}", b.hex().to_uppercase())});
        assert_eq!(sums(&headers(&[]), &mut p).unwrap(), Some(vec![a, b]));
        assert_eq!(p, json!({"path": "x"}));
        let h = headers(&[("x-checksum-sha256", &a.hex())]);
        assert_eq!(sums(&h, &mut json!({})).unwrap(), Some(vec![a]));
        assert_eq!(
            sums(&h, &mut json!({"sha256": a.hex()})).unwrap(),
            Some(vec![a])
        );
        assert!(sums(&h, &mut json!({"sha256": b.hex()})).is_err());
        assert!(sums(&headers(&[]), &mut json!({"sha256": "abc"})).is_err());
        assert_eq!(
            sums(&headers(&[]), &mut json!({"sha256": ""})).unwrap(),
            None
        );
        assert_eq!(sums(&headers(&[]), &mut json!({})).unwrap(), None);

        check_sums(None, &[a]).unwrap();
        check_sums(Some(&[a, b]), &[a, b]).unwrap();
        let e = check_sums(Some(&[a]), &[b]).unwrap_err().to_string();
        assert!(e.starts_with("the file arrived with sha256"), "{e}");
        let e = check_sums(Some(&[a, a]), &[a, b]).unwrap_err().to_string();
        assert!(e.starts_with("file 2 arrived"), "{e}");
        assert!(check_sums(Some(&[a]), &[a, b]).is_err());
    }

    #[test]
    fn meta_conditions_become_a_files_upload_s_params() {
        let mut p = json!({});
        conditions(&headers(&[]), false, &mut p).unwrap();
        assert_eq!(p, json!({}));
        let h = headers(&[
            ("if-none-match", "*"),
            ("if-match", "\"ab\""),
            ("if-match", "cd"),
        ]);
        conditions(&h, true, &mut p).unwrap();
        assert_eq!(p, json!({"if_absent": "true", "if_match": "\"ab\", cd"}));
        assert!(conditions(&h, false, &mut json!({})).is_err());
        let h = headers(&[("if-none-match", "\"ab\"")]);
        assert!(conditions(&h, true, &mut json!({})).is_err());
    }
}
