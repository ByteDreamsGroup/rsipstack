use crate::platform::sync::Mutex as SyncMutex;
use crate::sip::prelude::HeadersExt;
use crate::sip::SipMessage;
use crate::{
    transport::{
        connection::{TransportSender, KEEPALIVE_REQUEST, KEEPALIVE_RESPONSE},
        SipAddr, SipConnection, TransportEvent,
    },
    Result,
};
use alloc::collections::VecDeque;
use bytes::{Buf, BytesMut};
use core::time::Duration;
use core::{
    future::{poll_fn, Future},
    task::{Context, Poll},
};
use futures::{task::AtomicWaker, FutureExt};
use memchr::memmem;
use tokio::task::unconstrained;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::Mutex,
};
use tokio_util::codec::{Decoder, Encoder};
use tracing::{debug, error, info, warn};

const MAX_WRITE_QUEUE_SIZE: usize = 4 * 1024 * 1024;

pub(super) const MAX_SIP_MESSAGE_SIZE: usize = 65535;

pub struct SipCodec {}

impl SipCodec {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for SipCodec {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub enum SipCodecType {
    Message(SipMessage),
    KeepaliveRequest,
    KeepaliveResponse,
}

impl std::fmt::Display for SipCodecType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SipCodecType::Message(msg) => write!(f, "{}", msg),
            SipCodecType::KeepaliveRequest => write!(f, "Keepalive Request"),
            SipCodecType::KeepaliveResponse => write!(f, "Keepalive Response"),
        }
    }
}

impl Decoder for SipCodec {
    type Item = SipCodecType;
    type Error = crate::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>> {
        loop {
            if src.len() >= 4 && &src[0..4] == KEEPALIVE_REQUEST {
                src.advance(4);
                return Ok(Some(SipCodecType::KeepaliveRequest));
            }

            if src.len() >= 2 && &src[0..2] == KEEPALIVE_RESPONSE {
                src.advance(2);
                return Ok(Some(SipCodecType::KeepaliveResponse));
            }

            let Some(headers_end) = memmem::find(src, b"\r\n\r\n") else {
                if src.len() > MAX_SIP_MESSAGE_SIZE {
                    return Err(crate::Error::Error("SIP message too large".to_string()));
                }
                return Ok(None);
            };
            let body_start = headers_end + 4;
            let content_length = crate::sip::parser::stream_content_length(&src[..body_start])?;
            let total_len = body_start
                .checked_add(content_length)
                .filter(|len| *len <= MAX_SIP_MESSAGE_SIZE)
                .ok_or_else(|| crate::Error::Error("SIP message too large".into()))?;
            if src.len() < total_len {
                return Ok(None);
            }
            let frame = src.split_to(total_len);
            match crate::sip::parser::parse_message(&frame) {
                Ok(message) => return Ok(Some(SipCodecType::Message(message))),
                Err(e) => {
                    warn!("Skipping refused SIP message");
                    debug!(error = ?e, "Error parsing SIP message");
                }
            }
        }
    }
}

impl Encoder<SipMessage> for SipCodec {
    type Error = crate::Error;

    fn encode(&mut self, item: SipMessage, dst: &mut BytesMut) -> Result<()> {
        // Use to_bytes() (not to_string()) so binary bodies are preserved
        // byte-for-byte; a SIP body is opaque octets (RFC 3261 §7.4).
        dst.extend_from_slice(&item.to_bytes());
        Ok(())
    }
}

/// The write side of a stream.
enum WriteHalf<W> {
    /// The writer, and the bytes that it has not taken yet.
    Open {
        writer: W,
        queue: VecDeque<u8>,
    },
    /// A write failed. The requests that have arrived are still read.
    Failed,
    Closed,
}

async fn write_queued<W: AsyncWrite + Unpin>(
    writer: &mut W,
    queue: &mut VecDeque<u8>,
) -> std::io::Result<()> {
    writer.write_all_buf(queue).await?;
    *queue = VecDeque::new();
    writer.flush().await
}

pub struct StreamConnectionInner<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    pub local_addr: SipAddr,
    pub remote_addr: SipAddr,
    pub read_half: Mutex<Option<R>>,
    write_half: SyncMutex<WriteHalf<W>>,
    serve_task: AtomicWaker,
}

impl<R, W> StreamConnectionInner<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    pub fn new(local_addr: SipAddr, remote_addr: SipAddr, read_half: R, write_half: W) -> Self {
        Self {
            local_addr,
            remote_addr,
            read_half: Mutex::new(Some(read_half)),
            write_half: SyncMutex::new(WriteHalf::Open {
                writer: write_half,
                queue: VecDeque::new(),
            }),
            serve_task: AtomicWaker::new(),
        }
    }

    pub async fn send_message(&self, msg: SipMessage) -> Result<()> {
        let cseq = msg
            .cseq_header()
            .map(|c| c.value().to_string())
            .unwrap_or_default();
        info!(
            src = %self.local_addr,
            dest = %self.remote_addr,
            cseq = %cseq,
            raw_message = ?msg.to_string(),
            "stream send"
        );
        self.send_raw(&msg.to_bytes()).await
    }

    /// Hands `data` to the connection. `serve_loop` writes what the socket does not take now.
    /// Data that no longer fits in the write queue ends the connection.
    pub async fn send_raw(&self, data: &[u8]) -> Result<()> {
        let mut write_half = self.write_half.lock();
        let WriteHalf::Open { writer, queue } = &mut *write_half else {
            return Err(crate::Error::Error("Connection closed".into()));
        };
        if !queue.is_empty() {
            if queue.len() + data.len() > MAX_WRITE_QUEUE_SIZE {
                *write_half = WriteHalf::Closed;
                self.stop_reading();
                error!(remote = %self.remote_addr, "Closing connection: write queue full");
                return Err(crate::Error::Error("Write queue full".into()));
            }
            // Doubling a non-power-of-two capacity could exceed the limit.
            if queue.len() + data.len() > queue.capacity()
                && queue.capacity() > MAX_WRITE_QUEUE_SIZE / 2
            {
                queue.reserve_exact(MAX_WRITE_QUEUE_SIZE - queue.len());
            }
            queue.extend(data);
            return Ok(());
        }
        queue.extend(data);
        match unconstrained(write_queued(writer, queue)).now_or_never() {
            Some(Ok(())) => return Ok(()),
            Some(Err(e)) => {
                warn!(remote = %self.remote_addr, error = %e, "Error writing to stream");
                *write_half = WriteHalf::Failed;
                self.serve_task.wake();
                return Err(e.into());
            }
            None => self.serve_task.wake(),
        }
        Ok(())
    }

    /// Ends `serve_loop`, or drops the read half if no loop has taken it.
    fn stop_reading(&self) {
        self.serve_task.wake();
        if let Ok(mut read) = self.read_half.try_lock() {
            read.take();
        }
    }

    fn poll_writes(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.serve_task.register(cx.waker());
        let mut half = self.write_half.lock();
        if let WriteHalf::Open { writer, queue } = &mut *half {
            let write = unconstrained(write_queued(writer, queue));
            let Poll::Ready(Err(err)) = core::pin::pin!(write).poll(cx) else {
                return Poll::Pending;
            };
            warn!(remote = %self.remote_addr, error = %err, "Error writing to stream");
            *half = WriteHalf::Failed;
        }
        Poll::Ready(())
    }

    pub async fn serve_loop(
        &self,
        sender: TransportSender,
        connection: SipConnection,
        idle_timeout: Duration,
    ) -> Result<()> {
        let mut read_half = match self.read_half.lock().await.take() {
            Some(read_half) => read_half,
            None => {
                warn!(local = %self.local_addr, "Connection already closed");
                return Ok(());
            }
        };

        let remote_addr = self.remote_addr.clone();

        let decode_span = tracing::warn_span!("decode", src = %remote_addr);
        let mut codec = SipCodec::new();
        let mut buffer = BytesMut::with_capacity(MAX_SIP_MESSAGE_SIZE);
        let mut read_buf = BytesMut::with_capacity(MAX_SIP_MESSAGE_SIZE);
        read_buf.resize(MAX_SIP_MESSAGE_SIZE, 0);
        loop {
            let (chunk, is_last) = tokio::select! {
                chunk = read_stream_chunk(&mut read_half, &mut read_buf, idle_timeout) => {
                    (chunk, matches!(*self.write_half.lock(), WriteHalf::Failed))
                }
                _ = poll_fn(|cx| self.poll_writes(cx)) => {
                    if matches!(*self.write_half.lock(), WriteHalf::Closed) {
                        break;
                    }
                    // After a write error, one last read delivers input that is already available.
                    let read = read_stream_chunk(&mut read_half, &mut read_buf, Duration::ZERO);
                    let Some(chunk) = unconstrained(read).now_or_never() else {
                        break;
                    };
                    (chunk, true)
                }
            };
            match chunk {
                StreamRead::Idle => {
                    warn!(
                        local = %self.local_addr,
                        remote = %remote_addr,
                        idle_secs = idle_timeout.as_secs(),
                        "stream idle timeout, closing connection"
                    );
                    break;
                }
                StreamRead::Data(Ok(0)) => {
                    debug!(local = %self.local_addr, remote = %remote_addr, "Connection closed");
                    break;
                }
                StreamRead::Data(Ok(n)) => {
                    buffer.extend_from_slice(&read_buf[0..n]);

                    while let Some(msg) = decode_span.in_scope(|| codec.decode(&mut buffer))? {
                        if matches!(*self.write_half.lock(), WriteHalf::Closed) {
                            return Ok(());
                        }
                        match msg {
                            SipCodecType::Message(sip_msg) => {
                                info!(src = %remote_addr, raw_message = ?sip_msg.to_string(), "received message");
                                let remote_socket_addr = remote_addr.get_socketaddr()?;
                                let sip_msg = match SipConnection::update_msg_received(
                                    sip_msg,
                                    remote_socket_addr,
                                    remote_addr.r#type.unwrap_or_default(),
                                ) {
                                    Ok(msg) => msg,
                                    Err(e) => {
                                        warn!(error = ?e, src = %remote_addr, "Error updating received SIP message");
                                        continue;
                                    }
                                };

                                if let Err(e) = sender.send(TransportEvent::Incoming(
                                    sip_msg,
                                    connection.clone(),
                                    remote_addr.clone(),
                                )) {
                                    warn!(error = ?e, "Error sending incoming message");
                                    return Err(e.into());
                                }
                            }
                            SipCodecType::KeepaliveRequest => {
                                let _ = self.send_raw(KEEPALIVE_RESPONSE).await;
                            }
                            SipCodecType::KeepaliveResponse => {}
                        }
                    }
                }
                StreamRead::Data(Err(e)) => {
                    warn!(error = %e, src = %remote_addr, "Error reading from stream");
                    break;
                }
            }
            if is_last {
                break;
            }
        }
        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        let half = core::mem::replace(&mut *self.write_half.lock(), WriteHalf::Closed);
        self.stop_reading();
        if let WriteHalf::Open {
            mut writer,
            mut queue,
        } = half
        {
            let shutdown = async {
                write_queued(&mut writer, &mut queue).await?;
                writer.shutdown().await
            };
            if let Some(result) = unconstrained(shutdown).now_or_never() {
                result?;
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
pub trait StreamConnection: Send + Sync + 'static {
    fn get_addr(&self) -> &SipAddr;
    fn get_remote_addr(&self) -> &SipAddr;
    async fn send_message(&self, msg: SipMessage) -> Result<()>;
    async fn send_raw(&self, data: &[u8]) -> Result<()>;
    /// Read requests and write what the socket did not take at once, until
    /// the peer closes, `close` is called, the write queue is full, an error
    /// occurs, or no bytes arrive for `idle_timeout` (`Duration::ZERO` = wait
    /// forever).
    async fn serve_loop(&self, sender: TransportSender, idle_timeout: Duration) -> Result<()>;
    async fn close(&self) -> Result<()>;
}

/// Outcome of one stream read attempt.
pub enum StreamRead {
    /// Bytes read, EOF, or an I/O error — mirrors `AsyncReadExt::read`.
    Data(std::io::Result<usize>),
    /// No bytes arrived within the configured idle timeout.
    Idle,
}

/// Read one chunk from a stream, bounding the wait by `idle_timeout`.
/// `Duration::ZERO` disables the timeout (blocking read, legacy behavior).
async fn read_stream_chunk<R: AsyncRead + Unpin>(
    read_half: &mut R,
    buf: &mut [u8],
    idle_timeout: Duration,
) -> StreamRead {
    use tokio::io::AsyncReadExt;
    if idle_timeout.is_zero() {
        return StreamRead::Data(read_half.read(buf).await);
    }
    match tokio::time::timeout(idle_timeout, read_half.read(buf)).await {
        Ok(res) => StreamRead::Data(res),
        Err(_) => StreamRead::Idle,
    }
}

pub async fn send_to_stream<W>(write_half: &Mutex<W>, msg: SipMessage) -> Result<()>
where
    W: AsyncWrite + Unpin + Send,
{
    send_raw_to_stream(write_half, &msg.to_bytes()).await
}

pub async fn send_raw_to_stream<W>(write_half: &Mutex<W>, data: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin + Send,
{
    let mut lock = write_half.lock().await;
    lock.write_all(data).await?;
    lock.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::connection::{KEEPALIVE_REQUEST, KEEPALIVE_RESPONSE};
    use bytes::BytesMut;
    use tokio_util::codec::Decoder;

    struct NoMoreReads;

    impl AsyncRead for NoMoreReads {
        fn poll_read(
            self: core::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            panic!("read again after the last read")
        }
    }

    #[tokio::test]
    async fn write_error_delivers_pending_request_then_stops() -> Result<()> {
        use tokio::{io::AsyncReadExt, sync::mpsc::unbounded_channel};
        let (addr, conn) = crate::transport::tests::test_stream_write::test_connection().await?;
        let pending = [KEEPALIVE_REQUEST, &invite_bytes("")].concat();
        let (write, receiver) = tokio::io::duplex(1);
        let read = AsyncReadExt::chain(std::io::Cursor::new(pending), NoMoreReads);
        let stream = StreamConnectionInner::new(addr.clone(), addr, read, write);
        stream.send_raw(b"ab").await?;
        drop(receiver);
        poll_fn(|cx| stream.poll_writes(cx)).await;
        assert!(stream.send_raw(b"late").await.is_err());

        let (sender, mut events) = unbounded_channel();
        stream
            .serve_loop(sender, conn, Duration::ZERO)
            .now_or_never()
            .expect("waited for more input")?;
        assert!(matches!(
            events.try_recv(),
            Ok(TransportEvent::Incoming(SipMessage::Request(_), ..))
        ));
        Ok(())
    }

    fn make_codec() -> SipCodec {
        SipCodec::new()
    }

    // Minimal valid INVITE with the given body.
    fn invite_bytes(body: &str) -> Vec<u8> {
        let msg = format!(
            concat!(
                "INVITE sip:bob@biloxi.com SIP/2.0\r\n",
                "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776\r\n",
                "To: Bob <sip:bob@biloxi.com>\r\n",
                "From: Alice <sip:alice@atlanta.com>;tag=123\r\n",
                "Call-ID: abc@test\r\n",
                "CSeq: 1 INVITE\r\n",
                "Content-Type: application/sdp\r\n",
                "Content-Length: {}\r\n",
                "\r\n",
                "{}"
            ),
            body.len(),
            body
        );
        msg.into_bytes()
    }

    fn register_bytes() -> Vec<u8> {
        concat!(
            "REGISTER sip:registrar.example.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP bob:5060;branch=z9hG4bKnashds8\r\n",
            "To: Bob <sip:bob@example.com>\r\n",
            "From: Bob <sip:bob@example.com>;tag=456\r\n",
            "Call-ID: 843817637@998sdasdh09\r\n",
            "CSeq: 1 REGISTER\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .as_bytes()
        .to_vec()
    }

    // ── binary body ──────────────────────────────────────────────────────────

    #[test]
    fn encode_preserves_binary_body() {
        use crate::sip::{Request, SipMessage};
        // A SIP body is opaque octets (RFC 3261 §7.4); the stream codec must
        // emit it byte-for-byte, including bytes that are invalid as UTF-8.
        let mut req: Request = invite_bytes("").as_slice().try_into().unwrap();
        let binary_body: Vec<u8> = vec![0x00, 0x80, 0xFF, 0xC0, 0xC1, 0xFE, 0x01, 0x7F];
        req.body = binary_body.clone();

        let mut codec = make_codec();
        let mut dst = BytesMut::new();
        codec
            .encode(SipMessage::Request(req), &mut dst)
            .expect("encode");

        assert!(
            dst.ends_with(&binary_body),
            "stream codec corrupted binary body"
        );
    }

    // ── basic decoding ─────────────────────────────────────────────────────────

    #[test]
    fn decode_complete_message_no_body() {
        let mut codec = make_codec();
        let mut buf = BytesMut::from(register_bytes().as_slice());
        let result = codec.decode(&mut buf).unwrap();
        assert!(matches!(result, Some(SipCodecType::Message(_))));
        assert_eq!(buf.len(), 0, "buffer should be fully consumed");
    }

    #[test]
    fn decode_complete_message_with_body() {
        let body = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n";
        let mut codec = make_codec();
        let mut buf = BytesMut::from(invite_bytes(body).as_slice());
        let result = codec.decode(&mut buf).unwrap();
        assert!(matches!(result, Some(SipCodecType::Message(_))));
        assert_eq!(buf.len(), 0);
    }

    // ── partial packet: header incomplete ──────────────────────────────────

    #[test]
    fn decode_returns_none_when_headers_incomplete() {
        let mut codec = make_codec();
        let full = register_bytes();
        // Feed only the first half of the message.
        let half = &full[..full.len() / 2];
        let mut buf = BytesMut::from(half);
        let result = codec.decode(&mut buf).unwrap();
        assert!(result.is_none(), "should wait for more data");
        // Buffer must be untouched.
        assert_eq!(buf.as_ref(), half);
    }

    // ── partial packet: body incomplete ────────────────────────────────────

    #[test]
    fn decode_returns_none_when_body_incomplete() {
        let body = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n";
        let mut codec = make_codec();
        let full = invite_bytes(body);
        // Feed headers + CRLFCRLF but only half the body.
        let headers_end = memmem::find(&full, b"\r\n\r\n").unwrap() + 4;
        let partial_body = body.len() / 2;
        let partial = &full[..headers_end + partial_body];
        let mut buf = BytesMut::from(partial);
        let result = codec.decode(&mut buf).unwrap();
        assert!(result.is_none());
        assert_eq!(buf.len(), partial.len());
    }

    // ── coalesced: two messages in one read ────────────────────────────────

    #[test]
    fn decode_two_back_to_back_messages() {
        let mut codec = make_codec();
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&register_bytes());
        buf.extend_from_slice(&register_bytes());

        let first = codec.decode(&mut buf).unwrap();
        assert!(matches!(first, Some(SipCodecType::Message(_))));

        let second = codec.decode(&mut buf).unwrap();
        assert!(matches!(second, Some(SipCodecType::Message(_))));

        assert_eq!(buf.len(), 0);
    }

    // ── short-form Content-Length ('l') ───────────────────────────────────

    #[test]
    fn decode_short_content_length_header() {
        let body = "hello";
        let raw = format!(
            concat!(
                "INVITE sip:bob@example.com SIP/2.0\r\n",
                "Via: SIP/2.0/UDP pc;branch=z9hG4bK1\r\n",
                "To: <sip:bob@example.com>\r\n",
                "From: <sip:alice@example.com>;tag=1\r\n",
                "Call-ID: x@y\r\n",
                "CSeq: 1 INVITE\r\n",
                "l: {}\r\n",
                "\r\n",
                "{}"
            ),
            body.len(),
            body
        );
        let mut codec = make_codec();
        let mut buf = BytesMut::from(raw.as_bytes());
        let result = codec.decode(&mut buf).unwrap();
        assert!(matches!(result, Some(SipCodecType::Message(_))));
    }

    // ── keepalive frame ───────────────────────────────────────────────────────

    #[test]
    fn decode_keepalive_request() {
        let mut codec = make_codec();
        let mut buf = BytesMut::from(KEEPALIVE_REQUEST.as_ref());
        let result = codec.decode(&mut buf).unwrap();
        assert!(matches!(result, Some(SipCodecType::KeepaliveRequest)));
        assert_eq!(buf.len(), 0);
    }

    #[test]
    fn decode_keepalive_response() {
        let mut codec = make_codec();
        let mut buf = BytesMut::from(KEEPALIVE_RESPONSE.as_ref());
        let result = codec.decode(&mut buf).unwrap();
        assert!(matches!(result, Some(SipCodecType::KeepaliveResponse)));
        assert_eq!(buf.len(), 0);
    }

    // ── message too large ─────────────────────────────────────────────────

    #[test]
    fn decode_rejects_oversized_buffer() {
        let mut codec = make_codec();
        let mut buf = BytesMut::from(vec![b'X'; MAX_SIP_MESSAGE_SIZE + 1].as_slice());
        let result = codec.decode(&mut buf);
        assert!(result.is_err());
    }
}
