use serde::{Deserialize, Serialize};
use tahiti_protocol::{ProtocolVersion, Validate, negotiate};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

use crate::GuestChannelError;

/// Maximum newline-terminated request or response frame, including the newline.
pub const MAX_FRAME_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GuestOperation {
    Health,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuestRequest {
    pub version: ProtocolVersion,
    pub operation: GuestOperation,
}

impl GuestRequest {
    pub(crate) const fn health() -> Self {
        Self {
            version: ProtocolVersion::current(),
            operation: GuestOperation::Health,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HealthStatus {
    Ok,
}

/// Guest liveness reply. It intentionally carries no identifiers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestHealth {
    version: ProtocolVersion,
    status: HealthStatus,
}

impl GuestHealth {
    pub(crate) const fn ok(version: ProtocolVersion) -> Self {
        Self {
            version,
            status: HealthStatus::Ok,
        }
    }

    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.status == HealthStatus::Ok
    }

    #[must_use]
    pub const fn version(&self) -> ProtocolVersion {
        self.version
    }
}

/// Encodes one frame terminated by a newline.
pub(crate) fn encode_frame(value: &impl Serialize) -> Result<Vec<u8>, GuestChannelError> {
    let mut frame = serde_json::to_vec(value).map_err(|_error| GuestChannelError::internal())?;
    frame.push(b'\n');
    if frame.len() > MAX_FRAME_BYTES {
        return Err(GuestChannelError::internal());
    }
    Ok(frame)
}

/// Strictly decodes a request and negotiates its protocol version.
pub(crate) fn decode_request(frame: &[u8]) -> Option<(GuestRequest, ProtocolVersion)> {
    let body = complete_frame(frame)?;
    let request: GuestRequest = serde_json::from_slice(body).ok()?;
    let version = negotiate(request.version).ok()?;
    Some((request, version))
}

/// Strictly decodes a health response from a guest.
pub(crate) fn decode_health(frame: &[u8]) -> Result<GuestHealth, GuestChannelError> {
    let body = complete_frame(frame).ok_or_else(GuestChannelError::invalid_response)?;
    let health: GuestHealth =
        serde_json::from_slice(body).map_err(|_error| GuestChannelError::invalid_response())?;
    health
        .version
        .validate()
        .map_err(|_error| GuestChannelError::invalid_response())?;
    Ok(health)
}

fn complete_frame(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() > MAX_FRAME_BYTES {
        return None;
    }
    let body = frame.strip_suffix(b"\n")?;
    (!body.contains(&b'\n')).then_some(body)
}

/// Reads at most [`MAX_FRAME_BYTES`] up to and including the first newline.
pub(crate) async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    BufReader::new(reader.take(MAX_FRAME_BYTES as u64))
        .read_until(b'\n', &mut frame)
        .await?;
    Ok(frame)
}
