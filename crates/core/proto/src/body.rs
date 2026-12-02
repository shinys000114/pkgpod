// SPDX-License-Identifier: AGPL-3.0-only

//! Bodies of requests and replies: bytes as they come, from any source
//! (a buffer, a file, a connection), boxed into one type.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, Full};

/// An error of a body: whatever its source's is.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Uploads are limited to this size.
pub const MAX_UPLOAD: u64 = 8 << 30;
/// A body.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;
pub type Request = http::Request<Body>;
pub type Response = http::Response<Body>;

/// No bytes.
pub fn empty() -> Body {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync()
}

/// These bytes, their length known.
pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|e| match e {}).boxed_unsync()
}

/// The bytes of `body`, at most `limit` of them: past that an error, as
/// for an error of the body itself.
pub async fn to_bytes(body: Body, limit: usize) -> Result<Bytes, BoxError> {
    use futures_util::StreamExt;
    let mut stream = body.into_data_stream();
    let mut out = bytes::BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if out.len() + chunk.len() > limit {
            return Err("length limit exceeded".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out.freeze())
}

/// Any body of bytes, boxed (its size hint kept).
pub fn boxed<B>(b: B) -> Body
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    b.map_err(Into::into).boxed_unsync()
}

/// What a handler left of a body lent to it ([`lend`]), once it dropped
/// it.
pub struct Left {
    /// The rest of the body.
    pub body: Body,
    /// The bytes the handler read of it.
    pub read: u64,
    /// Whether the handler asked for any of it: a client that waits to
    /// be asked for its body (`Expect: 100-continue`) is then told to
    /// send it.
    pub asked: bool,
}

/// Tells what a handler left of a body lent to it.
pub struct Lent(Arc<Mutex<Option<Left>>>);

impl Lent {
    /// What the handler left of the body, once it dropped it; none while
    /// it still holds it (a task of its own reads it).
    pub fn left(self) -> Option<Left> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// `body` as it is lent to a handler (its size and end as `body`'s), and
/// what tells what the handler left of it.
pub fn lend(body: Body) -> (Body, Lent) {
    let back = Arc::new(Mutex::new(None));
    let lending = Lending {
        body: Some(body),
        read: 0,
        asked: false,
        back: back.clone(),
    };
    (lending.boxed_unsync(), Lent(back))
}

/// A lent body: what is left of it goes back when it is dropped.
struct Lending {
    body: Option<Body>,
    read: u64,
    asked: bool,
    back: Arc<Mutex<Option<Left>>>,
}

impl http_body::Body for Lending {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        this.asked = true;
        let Some(body) = this.body.as_mut() else {
            return Poll::Ready(None);
        };
        let frame = Pin::new(body).poll_frame(cx);
        if let Poll::Ready(Some(Ok(f))) = &frame
            && let Some(d) = f.data_ref()
        {
            this.read += d.len() as u64;
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(|b| b.is_end_stream())
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body
            .as_ref()
            .map_or_else(|| http_body::SizeHint::with_exact(0), |b| b.size_hint())
    }
}

impl Drop for Lending {
    fn drop(&mut self) {
        if let Some(body) = self.body.take() {
            *self.back.lock().unwrap_or_else(|e| e.into_inner()) = Some(Left {
                body,
                read: self.read,
                asked: self.asked,
            });
        }
    }
}

/// The chunks `s` gives, as a body (its length not known); an error of
/// `s` ends it in that error.
pub fn from_stream<S, D, E>(s: S) -> Body
where
    S: futures_util::Stream<Item = Result<D, E>> + Send + 'static,
    D: Into<Bytes>,
    E: Into<BoxError>,
{
    use futures_util::StreamExt;
    let frames = s.map(|c| c.map(|d| http_body::Frame::data(d.into())));
    boxed(http_body_util::StreamBody::new(frames))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body::Body as _;

    #[test]
    fn bytes_to_a_limit_and_sizes_kept() {
        let rt = |f| futures_util::FutureExt::now_or_never(f).expect("ready");
        assert_eq!(rt(to_bytes(full("abcd"), 4)).unwrap(), "abcd");
        assert!(rt(to_bytes(full("abcde"), 4)).is_err());
        assert_eq!(rt(to_bytes(empty(), 0)).unwrap(), "");
        // Whose length is known says so (a reply then has a
        // Content-Length, not chunks).
        assert_eq!(full("abcd").size_hint().exact(), Some(4));
        assert_eq!(empty().size_hint().exact(), Some(0));
        assert_eq!(boxed(full("ab")).size_hint().exact(), Some(2));
    }

    #[test]
    fn a_stream_s_chunks_and_its_error() {
        let rt = |f| futures_util::FutureExt::now_or_never(f).expect("ready");
        let chunks =
            |c: Vec<Result<&'static str, &'static str>>| from_stream(futures_util::stream::iter(c));
        let b = chunks(vec![Ok("ab"), Ok(""), Ok("cd")]);
        assert_eq!(b.size_hint().exact(), None);
        assert_eq!(rt(to_bytes(b, 4)).unwrap(), "abcd");
        let b = chunks(vec![Ok("ab"), Err("cut short"), Ok("cd")]);
        assert_eq!(rt(to_bytes(b, 10)).unwrap_err().to_string(), "cut short");
        assert_eq!(rt(to_bytes(chunks(vec![]), 0)).unwrap(), "");
    }

    /// A lent body is the body, its size and end too; what its holder
    /// left of it comes back once it is dropped, not before: the rest,
    /// how much was read and whether any was asked for.
    #[test]
    fn a_lent_body_s_rest_comes_back() {
        use futures_util::StreamExt;
        fn rt<F: std::future::Future>(f: F) -> F::Output {
            futures_util::FutureExt::now_or_never(f).expect("ready")
        }
        let (b, lent) = lend(full("abcd"));
        assert_eq!(b.size_hint().exact(), Some(4));
        drop(b);
        let left = lent.left().unwrap();
        assert_eq!((left.read, left.asked), (0, false));
        assert_eq!(rt(to_bytes(left.body, 4)).unwrap(), "abcd");

        let parts = futures_util::stream::iter(["ab", "cd"]).map(Ok::<_, BoxError>);
        let (b, lent) = lend(from_stream(parts));
        let mut s = b.into_data_stream();
        assert_eq!(rt(s.next()).unwrap().unwrap(), "ab");
        assert!(lent.0.lock().unwrap().is_none(), "still held");
        drop(s);
        let left = lent.left().unwrap();
        assert_eq!((left.read, left.asked), (2, true));
        assert_eq!(rt(to_bytes(left.body, 4)).unwrap(), "cd");

        let (b, lent) = lend(empty());
        assert!(b.is_end_stream());
        drop(b);
        assert!(lent.left().is_some_and(|l| l.body.is_end_stream()));
    }
}
