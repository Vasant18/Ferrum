//! A buffered connection that reads message heads and streams bodies by their framing.
//!
//! TCP has no message boundaries: one read can hold half a head, a head plus body,
//! or two pipelined requests. Over-read bytes stay buffered for the next reader.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::http::{self, BodyFraming, MAX_HEAD_BYTES};

/// Window per direction. Bodies stream through it, so memory stays flat for any size.
const BUF_SIZE: usize = 16 * 1024;

pub struct Conn<S> {
    stream: S,
    buf: Vec<u8>,
    /// `buf[..filled]` is read but not yet consumed.
    filled: usize,
}

/// How a capped body copy ended. Too large is a 413, not an I/O error.
#[derive(Debug, PartialEq, Eq)]
pub enum BodyCopy {
    /// `reusable` is false for until-close framing, which consumes the connection.
    Done { reusable: bool },
    /// Over the cap. For chunked bodies part was already forwarded, so both legs must close.
    TooLarge,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn eof(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, msg.to_string())
}

fn parse_chunk_size(size_line: &str) -> io::Result<(&str, u64)> {
    // Chunk extensions (";ext=val") are dropped, not forwarded.
    let size_hex = size_line.split(';').next().unwrap_or("").trim();
    let size = u64::from_str_radix(size_hex, 16).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid chunk size: {size_line:?}"),
        )
    })?;
    Ok((size_hex, size))
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    pub fn new(stream: S) -> Self {
        Conn {
            stream,
            buf: vec![0; BUF_SIZE],
            filled: 0,
        }
    }

    /// The raw head through `\r\n\r\n`. `None` on clean EOF before any byte (idle keep-alive close).
    pub async fn read_head(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(end) = http::find_head_end(&self.buf[..self.filled]) {
                let head = self.buf[..end].to_vec();
                self.consume(end);
                return Ok(Some(head));
            }
            if self.filled >= MAX_HEAD_BYTES {
                return Err(invalid("request head exceeds limit"));
            }
            if self.filled == self.buf.len() {
                self.buf.resize((self.buf.len() * 2).min(MAX_HEAD_BYTES), 0);
            }
            let n = self.stream.read(&mut self.buf[self.filled..]).await?;
            if n == 0 {
                if self.filled == 0 {
                    return Ok(None);
                }
                return Err(eof("connection closed mid-head"));
            }
            self.filled += n;
        }
    }

    /// Drop `n` consumed bytes and shift the rest (body start, pipelined request) to the front.
    fn consume(&mut self, n: usize) {
        self.buf.copy_within(n..self.filled, 0);
        self.filled -= n;
    }

    /// Stream a body into `dst`. Returns whether the connection is reusable afterwards.
    pub async fn copy_body_to<W>(&mut self, dst: &mut W, framing: BodyFraming) -> io::Result<bool>
    where
        W: AsyncWrite + Unpin,
    {
        match self.copy_body_limited(dst, framing, None).await? {
            BodyCopy::Done { reusable } => Ok(reusable),
            // Cannot happen without a cap; an error, not a panic, if a future caller adds one.
            BodyCopy::TooLarge => Err(invalid("body exceeded limit")),
        }
    }

    /// Stream a body, stopping once more than `max` decoded bytes would pass.
    /// The cap is checked during the copy, never by buffering first.
    pub async fn copy_body_limited<W>(
        &mut self,
        dst: &mut W,
        framing: BodyFraming,
        max: Option<u64>,
    ) -> io::Result<BodyCopy>
    where
        W: AsyncWrite + Unpin,
    {
        match framing {
            BodyFraming::None => Ok(BodyCopy::Done { reusable: true }),
            BodyFraming::Length(len) => {
                if max.is_some_and(|m| len > m) {
                    return Ok(BodyCopy::TooLarge);
                }
                self.copy_exact(dst, len).await?;
                Ok(BodyCopy::Done { reusable: true })
            }
            BodyFraming::Chunked => self.copy_chunked(dst, max).await,
            BodyFraming::UntilClose => {
                if self.filled > 0 {
                    dst.write_all(&self.buf[..self.filled]).await?;
                    self.filled = 0;
                }
                // Checked only after the copy; fine because only responses use until-close, uncapped.
                let n = tokio::io::copy(&mut self.stream, dst).await?;
                if max.is_some_and(|m| n > m) {
                    return Ok(BodyCopy::TooLarge);
                }
                Ok(BodyCopy::Done { reusable: false })
            }
        }
    }

    /// Copy exactly `len` bytes, one window at a time.
    async fn copy_exact<W>(&mut self, dst: &mut W, mut len: u64) -> io::Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        while len > 0 {
            if self.filled == 0 {
                let n = self.stream.read(&mut self.buf).await?;
                if n == 0 {
                    return Err(eof("connection closed mid-body"));
                }
                self.filled = n;
            }
            // Anything past this body may be the next pipelined request: leave it buffered.
            let take = (self.filled as u64).min(len) as usize;
            dst.write_all(&self.buf[..take]).await?;
            self.consume(take);
            len -= take as u64;
        }
        Ok(())
    }

    /// One CRLF-terminated line, which must fit in the buffer.
    async fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(pos) = self.buf[..self.filled]
                .windows(2)
                .position(|w| w == b"\r\n")
            {
                let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                self.consume(pos + 2);
                return Ok(line);
            }
            if self.filled == self.buf.len() {
                return Err(invalid("chunk line too long"));
            }
            let n = self.stream.read(&mut self.buf[self.filled..]).await?;
            if n == 0 {
                return Err(eof("connection closed mid-chunk"));
            }
            self.filled += n;
        }
    }

    async fn expect_chunk_crlf(&mut self) -> io::Result<()> {
        if !self.read_line().await?.is_empty() {
            return Err(invalid("missing CRLF after chunk data"));
        }
        Ok(())
    }

    /// Relay a chunked body, re-encoding the framing. `max` caps the decoded payload,
    /// not wire bytes: chunk overhead is attacker-controlled.
    async fn copy_chunked<W>(&mut self, dst: &mut W, max: Option<u64>) -> io::Result<BodyCopy>
    where
        W: AsyncWrite + Unpin,
    {
        let mut decoded: u64 = 0;
        loop {
            let size_line = self.read_line().await?;
            let (size_hex, size) = parse_chunk_size(&size_line)?;

            // Before this chunk's size line is sent, so the stop is on a chunk boundary.
            // Saturating: both values are attacker-controlled.
            if max.is_some_and(|m| decoded.saturating_add(size) > m) {
                return Ok(BodyCopy::TooLarge);
            }

            dst.write_all(format!("{size_hex}\r\n").as_bytes()).await?;

            if size == 0 {
                // Forward trailers up to and including the blank line.
                loop {
                    let trailer = self.read_line().await?;
                    dst.write_all(trailer.as_bytes()).await?;
                    dst.write_all(b"\r\n").await?;
                    if trailer.is_empty() {
                        return Ok(BodyCopy::Done { reusable: true });
                    }
                }
            }

            self.copy_exact(dst, size).await?;
            decoded = decoded.saturating_add(size);
            self.expect_chunk_crlf().await?;
            dst.write_all(b"\r\n").await?;
        }
    }

    /// Discard up to `cap` bytes of a request body we will not forward. `true` if it fit
    /// (the connection is reusable). Unread bytes at close make the kernel send RST,
    /// which can destroy the response we just wrote.
    pub async fn drain_body(&mut self, framing: BodyFraming, cap: u64) -> io::Result<bool> {
        let mut sink = tokio::io::sink();
        match framing {
            BodyFraming::None => Ok(true),
            BodyFraming::Length(n) if n <= cap => {
                self.copy_exact(&mut sink, n).await?;
                Ok(true)
            }
            // Too big to bother reading; the caller closes instead.
            BodyFraming::Length(_) => Ok(false),
            BodyFraming::Chunked => self.drain_chunked(cap).await,
            // Requests never use until-close framing.
            BodyFraming::UntilClose => Ok(false),
        }
    }

    /// Drain a chunked body until its last chunk, or `false` once more than `cap` bytes pass.
    async fn drain_chunked(&mut self, cap: u64) -> io::Result<bool> {
        let mut sink = tokio::io::sink();
        let mut seen: u64 = 0;
        loop {
            let size_line = self.read_line().await?;
            let (_, size) = parse_chunk_size(&size_line)?;
            if size == 0 {
                while !self.read_line().await?.is_empty() {} // trailers
                return Ok(true);
            }
            seen = seen.saturating_add(size);
            if seen > cap {
                return Ok(false);
            }
            self.copy_exact(&mut sink, size).await?;
            self.expect_chunk_crlf().await?;
        }
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        self.stream.flush().await
    }

    /// True when no read bytes are left over. A pooled backend connection must be empty.
    pub fn buffer_is_empty(&self) -> bool {
        self.filled == 0
    }

    /// The raw stream, as a write target while another `Conn` drives the reads.
    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::duplex;

    /// A `Conn` that reads `data` and then EOF.
    async fn conn_with(data: &[u8]) -> Conn<tokio::io::DuplexStream> {
        let (mut tx, rx) = duplex(64 * 1024);
        tx.write_all(data).await.unwrap();
        drop(tx);
        Conn::new(rx)
    }

    #[tokio::test]
    async fn length_body_over_cap_is_refused_without_copying() {
        let mut conn = conn_with(b"0123456789").await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::Length(10), Some(4))
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::TooLarge);
        assert!(
            out.is_empty(),
            "no body byte may be forwarded when over cap"
        );
    }

    #[tokio::test]
    async fn length_body_at_the_cap_is_allowed() {
        let mut conn = conn_with(b"01234").await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::Length(5), Some(5))
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::Done { reusable: true });
        assert_eq!(out, b"01234");
    }

    #[tokio::test]
    async fn chunked_body_over_cap_stops_mid_stream() {
        // Three 4-byte chunks against a cap of 10.
        let body = b"4\r\naaaa\r\n4\r\nbbbb\r\n4\r\ncccc\r\n0\r\n\r\n";
        let mut conn = conn_with(body).await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::Chunked, Some(10))
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::TooLarge);
        let sent = String::from_utf8_lossy(&out);
        assert!(
            sent.contains("aaaa") && sent.contains("bbbb"),
            "got {sent:?}"
        );
        assert!(
            !sent.contains("cccc"),
            "chunk crossing the cap leaked: {sent:?}"
        );
    }

    #[tokio::test]
    async fn single_oversized_chunk_is_caught_before_its_header() {
        let body = b"20\r\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n0\r\n\r\n";
        let mut conn = conn_with(body).await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::Chunked, Some(10))
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::TooLarge);
        assert!(out.is_empty(), "oversized chunk emitted framing: {out:?}");
    }

    #[tokio::test]
    async fn chunked_body_under_cap_passes_through_whole() {
        let body = b"4\r\naaaa\r\n4\r\nbbbb\r\n0\r\n\r\n";
        let mut conn = conn_with(body).await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::Chunked, Some(1024))
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::Done { reusable: true });
        assert_eq!(
            String::from_utf8_lossy(&out),
            "4\r\naaaa\r\n4\r\nbbbb\r\n0\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn no_cap_allows_any_size() {
        // Two full windows, but under the 64 KiB duplex buffer `conn_with` fills up front.
        let big = vec![b'x'; 32 * 1024];
        let mut conn = conn_with(&big).await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::Length(big.len() as u64), None)
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::Done { reusable: true });
        assert_eq!(out.len(), big.len());
    }

    #[tokio::test]
    async fn empty_body_passes_any_cap() {
        let mut conn = conn_with(b"").await;
        let mut out = Vec::new();
        let r = conn
            .copy_body_limited(&mut out, BodyFraming::None, Some(0))
            .await
            .unwrap();
        assert_eq!(r, BodyCopy::Done { reusable: true });
    }

    #[tokio::test]
    async fn read_head_can_be_timed_out() {
        let (_tx, rx) = duplex(64);
        let mut conn = Conn::new(rx);
        let result = tokio::time::timeout(Duration::from_millis(50), conn.read_head()).await;
        assert!(
            result.is_err(),
            "read_head must not resolve before data arrives"
        );
    }

    #[tokio::test]
    async fn reads_head_across_fragmented_input() {
        let (mut tx, rx) = duplex(1024);
        let mut conn = Conn::new(rx);
        tokio::spawn(async move {
            for frag in [&b"GET / HT"[..], b"TP/1.1\r\nHost:", b" x\r\n\r\n"] {
                tx.write_all(frag).await.unwrap();
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let head = conn.read_head().await.unwrap().unwrap();
        assert!(head.ends_with(b"\r\n\r\n"));
        assert!(head.starts_with(b"GET / HTTP/1.1"));
    }

    #[tokio::test]
    async fn clean_eof_returns_none() {
        let mut conn = conn_with(b"").await;
        assert!(conn.read_head().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn eof_mid_head_is_error() {
        let mut conn = conn_with(b"GET / HTTP/1.1\r\nHos").await;
        assert!(conn.read_head().await.is_err());
    }

    #[tokio::test]
    async fn preserves_pipelined_bytes_after_head() {
        let mut conn = conn_with(
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloGET /next HTTP/1.1\r\n\r\n",
        )
        .await;
        let _head = conn.read_head().await.unwrap().unwrap();
        let mut body = Vec::new();
        conn.copy_body_to(&mut body, BodyFraming::Length(5))
            .await
            .unwrap();
        assert_eq!(body, b"hello");
        let head2 = conn.read_head().await.unwrap().unwrap();
        assert!(head2.starts_with(b"GET /next"));
    }

    #[tokio::test]
    async fn copies_chunked_body_verbatim() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut conn = conn_with(raw).await;
        let mut out = Vec::new();
        conn.copy_body_to(&mut out, BodyFraming::Chunked)
            .await
            .unwrap();
        assert_eq!(out, raw);
    }

    #[tokio::test]
    async fn chunked_with_extension_is_normalized() {
        let raw = b"5;ext=1\r\nhello\r\n0\r\n\r\n";
        let mut conn = conn_with(raw).await;
        let mut out = Vec::new();
        conn.copy_body_to(&mut out, BodyFraming::Chunked)
            .await
            .unwrap();
        assert_eq!(out, b"5\r\nhello\r\n0\r\n\r\n");
    }

    #[tokio::test]
    async fn rejects_garbage_chunk_size() {
        let mut conn = conn_with(b"zzz\r\nhello\r\n0\r\n\r\n").await;
        let mut out = Vec::new();
        assert!(
            conn.copy_body_to(&mut out, BodyFraming::Chunked)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn drain_length_body_within_cap_keeps_alive() {
        let mut conn = conn_with(b"hello").await;
        let usable = conn
            .drain_body(BodyFraming::Length(5), 64 * 1024)
            .await
            .unwrap();
        assert!(usable);
    }

    #[tokio::test]
    async fn drain_oversized_length_signals_close() {
        let mut conn = conn_with(&vec![b'x'; 1024]).await;
        let usable = conn
            .drain_body(BodyFraming::Length(100 * 1024), 1024)
            .await
            .unwrap();
        assert!(!usable);
    }

    #[tokio::test]
    async fn drain_chunked_within_cap_keeps_alive_and_next_request_parses() {
        let mut conn =
            conn_with(b"5\r\nhello\r\n0\r\nX-T: 1\r\n\r\nGET /next HTTP/1.1\r\n\r\n").await;
        let usable = conn
            .drain_body(BodyFraming::Chunked, 64 * 1024)
            .await
            .unwrap();
        assert!(usable);
        let head = conn.read_head().await.unwrap().unwrap();
        assert!(head.starts_with(b"GET /next"));
    }

    #[tokio::test]
    async fn drain_chunked_over_cap_signals_close() {
        let mut conn = conn_with(b"8\r\naaaaaaaa\r\n0\r\n\r\n").await;
        let usable = conn.drain_body(BodyFraming::Chunked, 4).await.unwrap();
        assert!(!usable);
    }

    #[tokio::test]
    async fn drain_then_next_request_parses() {
        let mut conn = conn_with(b"helloGET /next HTTP/1.1\r\n\r\n").await;
        let usable = conn
            .drain_body(BodyFraming::Length(5), 64 * 1024)
            .await
            .unwrap();
        assert!(usable);
        let head = conn.read_head().await.unwrap().unwrap();
        assert!(head.starts_with(b"GET /next"));
    }

    #[tokio::test]
    async fn until_close_copies_to_eof() {
        let mut conn = conn_with(b"raw bytes until eof").await;
        let mut out = Vec::new();
        let reusable = conn
            .copy_body_to(&mut out, BodyFraming::UntilClose)
            .await
            .unwrap();
        assert_eq!(out, b"raw bytes until eof");
        assert!(!reusable);
    }

    #[tokio::test]
    async fn conn_buffer_is_empty_true_when_fully_consumed() {
        let mut conn = conn_with(b"GET / HTTP/1.1\r\n\r\n").await;
        let _ = conn.read_head().await.unwrap();
        assert!(conn.buffer_is_empty());
    }

    #[tokio::test]
    async fn conn_buffer_is_empty_false_with_leftover_bytes() {
        let mut conn = conn_with(b"GET / HTTP/1.1\r\n\r\nGET /next HTTP/1.1\r\n\r\n").await;
        let _ = conn.read_head().await.unwrap();
        assert!(!conn.buffer_is_empty());
    }
}
