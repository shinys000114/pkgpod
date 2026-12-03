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

/// A wait, made each time a body cut when idle ([`cut_idle`]) has
/// nothing: the body is cut once it is over.
pub type Wait = Box<dyn FnMut() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// `body` (its size and end as `body`'s), cut in error `why` when its
/// source sends nothing while a wait `wait` makes passes. A wait starts
/// when the body is read and has nothing ready, and ends with the next
/// bytes: a reader that takes a while between reads is not its source
/// sending nothing.
pub fn cut_idle(body: Body, wait: Wait, why: &'static str) -> Body {
    Idle {
        body,
        wait,
        waiting: None,
        why,
        cut: false,
    }
    .boxed_unsync()
}

/// A body cut when idle ([`cut_idle`]).
struct Idle {
    body: Body,
    wait: Wait,
    waiting: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    why: &'static str,
    cut: bool,
}

impl http_body::Body for Idle {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if this.cut {
            return Poll::Ready(Some(Err(this.why.into())));
        }
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Pending => {}
            ready => {
                this.waiting = None;
                return ready;
            }
        }
        let waiting = this.waiting.get_or_insert_with(&mut this.wait);
        if waiting.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        this.waiting = None;
        this.cut = true;
        Poll::Ready(Some(Err(this.why.into())))
    }

    fn is_end_stream(&self) -> bool {
        !self.cut && self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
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

    /// A body cut when idle is the body while its source sends: no wait
    /// begins while bytes are ready. Once nothing comes, a wait begins,
    /// and the body is cut in its words when it is over; the bytes that
    /// came first stay read.
    #[test]
    fn limit_a_body_is_cut_when_its_source_sends_nothing() {
        use futures_util::StreamExt;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let waits = Arc::new(AtomicUsize::new(0));
        let over = Arc::new(AtomicBool::new(false));
        let wait = || -> Wait {
            let (waits, over) = (waits.clone(), over.clone());
            Box::new(move || {
                waits.fetch_add(1, Ordering::Relaxed);
                let over = over.clone();
                Box::pin(futures_util::future::poll_fn(move |_| {
                    if over.load(Ordering::Relaxed) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }))
            })
        };
        let rt = |f| futures_util::FutureExt::now_or_never(f).expect("ready");
        let b = cut_idle(full("abcd"), wait(), "idle");
        assert_eq!(b.size_hint().exact(), Some(4));
        assert_eq!(rt(to_bytes(b, 4)).unwrap(), "abcd");
        assert!(cut_idle(empty(), wait(), "idle").is_end_stream());
        assert_eq!(waits.load(Ordering::Relaxed), 0);

        // "ab", then nothing: a wait, then the cut.
        let parts = futures_util::stream::iter(["ab"])
            .map(Ok::<_, BoxError>)
            .chain(futures_util::stream::pending());
        let mut s = cut_idle(from_stream(parts), wait(), "idle").into_data_stream();
        assert_eq!(
            futures_util::FutureExt::now_or_never(s.next())
                .unwrap()
                .unwrap()
                .unwrap(),
            "ab"
        );
        assert!(futures_util::FutureExt::now_or_never(s.next()).is_none());
        assert_eq!(waits.load(Ordering::Relaxed), 1);
        over.store(true, Ordering::Relaxed);
        for _ in 0..2 {
            let e = futures_util::FutureExt::now_or_never(s.next()).unwrap();
            assert_eq!(e.unwrap().unwrap_err().to_string(), "idle");
        }
        assert_eq!(waits.load(Ordering::Relaxed), 1);
    }
}
