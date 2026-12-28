//! Record entity bytes before the size limit / policy checks consume them.
//! Keep Hyper's length hints, trailers, and backpressure. Only one frame can
//! be pending, and no request headers or injected credentials reach the sink.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use axum::body::Bytes;
use futures_util::future::BoxFuture;
use hyper::body::{Body, Frame, SizeHint};

type Writing<'a> = BoxFuture<'a, Result<(), &'static str>>;
type Record<'a> = Box<dyn FnMut(Bytes) -> Writing<'a> + Send + 'a>;

pub(super) struct RecordedUpload<'a, B> {
    body: B,
    record: Option<Record<'a>>,
    started: bool,
    pending: Option<(Option<Frame<Bytes>>, Writing<'a>)>,
}

impl<'a, B> RecordedUpload<'a, B>
where
    B: Body<Data = Bytes>,
{
    pub(super) async fn new(
        body: B,
        enabled: bool,
        mut record: Record<'a>,
    ) -> Result<Self, &'static str> {
        // Hyper may never poll an upload whose length is already known to
        // be zero. A chunked empty upload becomes known only at its EOF.
        let started = body.is_end_stream();
        if enabled && started {
            record(Bytes::new()).await?;
        }
        Ok(Self {
            body,
            record: enabled.then_some(record),
            started,
            pending: None,
        })
    }
}

impl<B> Body for RecordedUpload<'_, B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.pending.is_none() {
            let frame = ready!(Pin::new(&mut this.body).poll_frame(cx))
                .transpose()
                .map_err(Into::into)?;
            let Some(record) = &mut this.record else {
                return Poll::Ready(frame.map(Ok));
            };
            let bytes = match frame.as_ref().and_then(Frame::data_ref) {
                Some(bytes) if !bytes.is_empty() => bytes.clone(),
                None if !this.started => Bytes::new(),
                _ => return Poll::Ready(frame.map(Ok)),
            };
            this.started = true;
            this.pending = Some((frame, record(bytes)));
        }
        let (frame, writing) = this.pending.as_mut().expect("pending data frame");
        let result = ready!(writing.as_mut().poll(cx));
        let frame = frame.take();
        this.pending = None;
        result.map_err(io::Error::other)?;
        Poll::Ready(frame.map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_none() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.body.size_hint();
        if let Some((Some(frame), _)) = &self.pending
            && let Some(bytes) = frame.data_ref()
        {
            let n = bytes.len() as u64;
            if let Some(upper) = hint.upper() {
                hint.set_upper(upper.saturating_add(n));
            }
            hint.set_lower(hint.lower().saturating_add(n));
        }
        hint
    }
}
