use bytes::{Buf as _, BytesMut};
use tahiti_azure::{AzureError, AzureErrorKind, ResponseStream};

/// One server-sent event: its name, `message` when none was given, and its
/// joined `data` lines.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Event {
    pub(crate) name: String,
    pub(crate) data: String,
}

/// Reads server-sent events from a response body, holding at most
/// `max_event` bytes of one event and reading at most `max_total` bytes in
/// all.
pub(crate) struct EventReader {
    stream: ResponseStream,
    buffer: BytesMut,
    name: Option<String>,
    data: Option<String>,
    max_event: usize,
    remaining: usize,
}

impl EventReader {
    pub(crate) fn new(stream: ResponseStream, max_event: usize, max_total: usize) -> Self {
        Self {
            stream,
            buffer: BytesMut::new(),
            name: None,
            data: None,
            max_event,
            remaining: max_total,
        }
    }

    /// Returns the next event.
    ///
    /// # Errors
    ///
    /// Returns `TooLarge` past either bound, `Malformed` for a line that is
    /// not UTF-8, and `Interrupted` when the stream ends or fails first.
    pub(crate) async fn next(&mut self) -> Result<Event, AzureError> {
        loop {
            while let Some(line) = self.line()? {
                if let Some(event) = self.field(&line)? {
                    return Ok(event);
                }
            }
            if self.buffer.len() > self.max_event {
                return Err(AzureError::of(AzureErrorKind::TooLarge));
            }
            let Some(chunk) = self.stream.chunk().await? else {
                return Err(AzureError::of(AzureErrorKind::Interrupted));
            };
            self.remaining = self
                .remaining
                .checked_sub(chunk.len())
                .ok_or_else(|| AzureError::of(AzureErrorKind::TooLarge))?;
            self.buffer.extend_from_slice(&chunk);
        }
    }

    /// Takes one line ending in LF or CRLF from the buffer.
    fn line(&mut self) -> Result<Option<String>, AzureError> {
        let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') else {
            return Ok(None);
        };
        let mut line = self.buffer.split_to(end).freeze();
        self.buffer.advance(1);
        if line.last() == Some(&b'\r') {
            line.truncate(line.len() - 1);
        }
        String::from_utf8(line.to_vec())
            .map(Some)
            .map_err(|_error| AzureError::of(AzureErrorKind::Malformed))
    }

    /// Applies one line, returning the event a blank line completes.
    fn field(&mut self, line: &str) -> Result<Option<Event>, AzureError> {
        if line.is_empty() {
            let data = self.data.take();
            let name = self.name.take();
            return Ok(data.map(|data| Event {
                name: name.unwrap_or_else(|| "message".to_owned()),
                data,
            }));
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.name = Some(value.to_owned()),
            "data" => {
                let data = self.data.get_or_insert_with(String::new);
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(value);
                let held = data.len() + self.name.as_ref().map_or(0, String::len);
                if held > self.max_event {
                    return Err(AzureError::of(AzureErrorKind::TooLarge));
                }
            }
            // Comments, `id`, `retry`, and unknown fields carry nothing the
            // transport uses.
            _other => {}
        }
        Ok(None)
    }
}
