use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::Destination;

/// Largest request head the proxy reads, including the blank line.
pub const MAX_HEAD_BYTES: usize = 8_192;
/// Most header lines a request may carry. Their values are never used.
pub const MAX_HEADERS: usize = 64;

/// Why a request head was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HeadError {
    /// Not a `CONNECT` request: answered with 405.
    NotConnect,
    /// Oversized, not CRLF-framed, or not a valid `CONNECT` line: 400.
    Malformed,
}

/// Reads one CRLF-framed request head without reading past it, so tunnel
/// bytes that follow stay buffered in `reader`.
///
/// Returns `Ok(Err(_))` for a refused head and `Err(_)` when the stream
/// failed or closed first.
pub(crate) async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Result<Destination, HeadError>> {
    let mut budget = MAX_HEAD_BYTES;
    let mut request_line = None;
    let mut headers = 0_usize;
    loop {
        let mut line = Vec::new();
        let read = (&mut *reader)
            .take(budget as u64)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        budget -= read;
        let Some(content) = line.strip_suffix(b"\r\n") else {
            // A bare LF, or the budget ran out mid-line.
            return Ok(Err(HeadError::Malformed));
        };
        if content.is_empty() {
            break;
        }
        if request_line.is_none() {
            request_line = Some(content.to_vec());
        } else {
            headers += 1;
            let well_formed = content
                .iter()
                .position(|byte| *byte == b':')
                .is_some_and(|colon| colon > 0);
            if headers > MAX_HEADERS || !well_formed {
                return Ok(Err(HeadError::Malformed));
            }
        }
    }
    Ok(parse_request_line(
        request_line.as_deref().unwrap_or_default(),
    ))
}

fn parse_request_line(line: &[u8]) -> Result<Destination, HeadError> {
    let line = std::str::from_utf8(line).map_err(|_error| HeadError::Malformed)?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HeadError::Malformed);
    };
    if method != "CONNECT" {
        return Err(HeadError::NotConnect);
    }
    if version != "HTTP/1.1" {
        return Err(HeadError::Malformed);
    }
    Destination::parse(target).map_err(|_error| HeadError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::{HeadError, read_head};

    async fn parse(head: &[u8]) -> Result<String, HeadError> {
        let mut reader = tokio::io::BufReader::new(head);
        read_head(&mut reader)
            .await
            .expect("complete head")
            .map(|destination| destination.to_string())
    }

    #[tokio::test]
    async fn heads_are_crlf_framed_connect_requests() {
        assert_eq!(
            parse(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: x\r\n\r\n").await,
            Ok("192.0.2.1:443".to_owned())
        );
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\n\r\n").await,
            Err(HeadError::NotConnect)
        );
        for head in [
            &b"CONNECT a:1 HTTP/1.1\n\n"[..],
            b"CONNECT a:1 HTTP/1.1\r\nbad header\r\n\r\n",
            b"CONNECT a:1  HTTP/1.1\r\n\r\n",
            b"CONNECT a HTTP/1.1\r\n\r\n",
        ] {
            assert_eq!(parse(head).await, Err(HeadError::Malformed));
        }
    }

    #[tokio::test]
    async fn bytes_after_the_head_stay_buffered() {
        use tokio::io::AsyncReadExt;
        let mut reader =
            tokio::io::BufReader::new(&b"CONNECT a.test:1 HTTP/1.1\r\n\r\npayload"[..]);
        assert!(read_head(&mut reader).await.expect("head").is_ok());
        let mut rest = String::new();
        reader.read_to_string(&mut rest).await.expect("rest");
        assert_eq!(rest, "payload");
    }
}
