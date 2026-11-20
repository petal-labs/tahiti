use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, Method, Request, StatusCode,
    header::{AUTHORIZATION, CONTENT_LENGTH, ETAG, HOST, IF_MATCH, IF_NONE_MATCH},
};
use http_body_util::Full;
use rustls_pki_types::CertificateDer;

use crate::{
    AzureError, AzureErrorKind, BlobName, TokenSource,
    endpoint::{Origin, validate_container},
    https,
};

/// The Blob service REST version every request names.
pub const BLOB_API_VERSION: &str = "2023-11-03";
/// The deadline of one Blob call, token included.
pub const BLOB_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ETAG_BYTES: usize = 256;
/// The largest block one append sends; Azure accepts up to 100 MiB, and
/// audit records are far smaller.
pub const MAX_APPEND_BLOCK_BYTES: usize = 4 << 20;
/// The bound on a refusal's body, which is read and discarded.
const MAX_ERROR_BYTES: usize = 16_384;

/// A blob's entity tag, as the service returned it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ETag(HeaderValue);

impl ETag {
    fn from_headers(headers: &HeaderMap) -> Result<Self, AzureError> {
        let value = headers.get(ETAG).ok_or_else(AzureError::malformed)?;
        let valid = value.len() <= MAX_ETAG_BYTES
            && value.to_str().is_ok_and(|text| {
                text.len() >= 2 && text.bytes().all(|byte| byte.is_ascii_graphic())
            });
        valid
            .then(|| Self(value.clone()))
            .ok_or_else(AzureError::malformed)
    }
}

/// A blob's content and the entity tag it was read at.
#[derive(Clone, Debug)]
pub struct StoredBlob {
    pub bytes: Bytes,
    pub etag: ETag,
}

/// The condition a write must meet.
#[derive(Clone, Debug)]
pub enum Precondition {
    /// The blob must not exist.
    Absent,
    /// The blob must still be at this entity tag.
    Matches(ETag),
}

/// What a conditional append did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendOutcome {
    /// The block now ends at `next`, and the blob holds `blocks` blocks.
    Appended { next: u64, blocks: u64 },
    /// The blob no longer ends at the given position: something else
    /// appended, or an earlier append whose reply was lost landed.
    PositionMismatch,
}

/// What a conditional write did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PutOutcome {
    Written,
    /// The condition no longer held, so nothing was written.
    PreconditionFailed,
}

/// One container of an Azure Storage account, reached over HTTPS with a
/// bearer token.
#[derive(Clone)]
pub struct BlobContainer {
    origin: Origin,
    container: String,
    tls: Arc<rustls::ClientConfig>,
    tokens: Arc<dyn TokenSource>,
    timeout: Duration,
}

impl BlobContainer {
    /// A container at `account_url`, an `https://` origin such as
    /// `https://account.blob.core.windows.net`, trusting only `roots`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for a non-HTTPS origin, an invalid
    /// container name, or no usable root.
    pub fn new(
        account_url: &str,
        container: &str,
        roots: &[CertificateDer<'static>],
        tokens: Arc<dyn TokenSource>,
    ) -> Result<Self, AzureError> {
        validate_container(container)?;
        Ok(Self {
            origin: Origin::parse(account_url)?,
            container: container.to_owned(),
            tls: https::tls_config(roots)?,
            tokens,
            timeout: BLOB_TIMEOUT,
        })
    }

    /// Replaces the per-call deadline.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads a blob of at most `limit` bytes. `None` means the container
    /// exists and holds no blob of that name.
    ///
    /// # Errors
    ///
    /// Returns `TooLarge` for a larger blob, `Unauthenticated` when the
    /// credential is refused, `Malformed` for a response without a valid
    /// entity tag, and `Unavailable` for every other failure, including a
    /// missing container.
    pub async fn get(
        &self,
        name: &BlobName,
        limit: usize,
    ) -> Result<Option<StoredBlob>, AzureError> {
        let request = self
            .request(Method::GET, name)
            .await?
            .body(Full::new(Bytes::new()))
            .map_err(|_error| AzureError::configuration())?;
        let (parts, bytes) = self.exchange(request, limit.max(MAX_ERROR_BYTES)).await?;
        match parts.status {
            StatusCode::OK if bytes.len() <= limit => Ok(Some(StoredBlob {
                etag: ETag::from_headers(&parts.headers)?,
                bytes,
            })),
            StatusCode::OK => Err(AzureError::of(AzureErrorKind::TooLarge)),
            StatusCode::NOT_FOUND if error_code(&parts.headers) == Some("BlobNotFound") => Ok(None),
            status => Err(refusal(status)),
        }
    }

    /// Writes `bytes` as the whole blob, only if `precondition` holds.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when the credential is refused, and
    /// `Unavailable` for every other failure. After `Unavailable` or
    /// `Timeout` the write may or may not have happened; read the blob
    /// again.
    pub async fn put(
        &self,
        name: &BlobName,
        bytes: &[u8],
        precondition: &Precondition,
    ) -> Result<PutOutcome, AzureError> {
        let builder = self
            .request(Method::PUT, name)
            .await?
            .header("x-ms-blob-type", "BlockBlob");
        let builder = match precondition {
            Precondition::Absent => builder.header(IF_NONE_MATCH, "*"),
            Precondition::Matches(etag) => builder.header(IF_MATCH, etag.0.clone()),
        };
        let request = builder
            .body(Full::new(Bytes::copy_from_slice(bytes)))
            .map_err(|_error| AzureError::configuration())?;
        let (parts, _body) = self.exchange(request, MAX_ERROR_BYTES).await?;
        match parts.status {
            StatusCode::CREATED => Ok(PutOutcome::Written),
            StatusCode::PRECONDITION_FAILED => Ok(PutOutcome::PreconditionFailed),
            StatusCode::CONFLICT if error_code(&parts.headers) == Some("BlobAlreadyExists") => {
                Ok(PutOutcome::PreconditionFailed)
            }
            status => Err(refusal(status)),
        }
    }

    /// Creates an empty append blob, only if no blob has the name.
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` when the credential is refused, and
    /// `Unavailable` for every other failure.
    pub async fn create_append_blob(&self, name: &BlobName) -> Result<PutOutcome, AzureError> {
        let request = self
            .request(Method::PUT, name)
            .await?
            .header("x-ms-blob-type", "AppendBlob")
            .header(IF_NONE_MATCH, "*")
            // Azure requires the length on every write, even an empty one.
            .header(CONTENT_LENGTH, 0)
            .body(Full::new(Bytes::new()))
            .map_err(|_error| AzureError::configuration())?;
        let (parts, _body) = self.exchange(request, MAX_ERROR_BYTES).await?;
        match parts.status {
            StatusCode::CREATED => Ok(PutOutcome::Written),
            StatusCode::PRECONDITION_FAILED => Ok(PutOutcome::PreconditionFailed),
            StatusCode::CONFLICT if error_code(&parts.headers) == Some("BlobAlreadyExists") => {
                Ok(PutOutcome::PreconditionFailed)
            }
            status => Err(refusal(status)),
        }
    }

    /// Appends `bytes` as one block, only if the blob still ends at
    /// `position`. A block is at most [`MAX_APPEND_BLOCK_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns `TooLarge` for a larger block before anything is sent,
    /// `Malformed` when the service reports an offset other than
    /// `position`, `Unauthenticated` when the credential is refused, and
    /// `Unavailable` for every other failure. After `Unavailable` or
    /// `Timeout` the block may or may not have been appended.
    pub async fn append_block(
        &self,
        name: &BlobName,
        bytes: &[u8],
        position: u64,
    ) -> Result<AppendOutcome, AzureError> {
        if bytes.is_empty() || bytes.len() > MAX_APPEND_BLOCK_BYTES {
            return Err(AzureError::of(AzureErrorKind::TooLarge));
        }
        let mut builder = self
            .request(Method::PUT, name)
            .await?
            .header("x-ms-blob-condition-appendpos", position);
        if let Some(uri) = builder.uri_ref() {
            let appended = format!("{}?comp=appendblock", uri.path());
            builder = builder.uri(appended);
        }
        let request = builder
            .body(Full::new(Bytes::copy_from_slice(bytes)))
            .map_err(|_error| AzureError::configuration())?;
        let (parts, _body) = self.exchange(request, MAX_ERROR_BYTES).await?;
        match parts.status {
            StatusCode::CREATED => {
                let number = |name: &str| {
                    parts
                        .headers
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|text| text.parse::<u64>().ok())
                        .ok_or_else(AzureError::malformed)
                };
                if number("x-ms-blob-append-offset")? != position {
                    return Err(AzureError::malformed());
                }
                Ok(AppendOutcome::Appended {
                    next: position + bytes.len() as u64,
                    blocks: number("x-ms-blob-committed-block-count")?,
                })
            }
            StatusCode::PRECONDITION_FAILED
                if error_code(&parts.headers) == Some("AppendPositionConditionNotMet") =>
            {
                Ok(AppendOutcome::PositionMismatch)
            }
            status => Err(refusal(status)),
        }
    }

    /// Reads a blob's index tags. A blob without tags has none.
    ///
    /// # Errors
    ///
    /// Returns `Malformed` for an answer that is not a bounded tag set,
    /// `Unauthenticated` when the credential is refused, and `Unavailable`
    /// for every other failure, including a missing blob.
    pub async fn get_tags(&self, name: &BlobName) -> Result<BTreeMap<String, String>, AzureError> {
        let mut builder = self.request(Method::GET, name).await?;
        if let Some(uri) = builder.uri_ref() {
            let tagged = format!("{}?comp=tags", uri.path());
            builder = builder.uri(tagged);
        }
        let request = builder
            .body(Full::new(Bytes::new()))
            .map_err(|_error| AzureError::configuration())?;
        let (parts, body) = self.exchange(request, MAX_ERROR_BYTES).await?;
        match parts.status {
            StatusCode::OK => parse_tags(&body),
            status => Err(refusal(status)),
        }
    }

    async fn request(
        &self,
        method: Method,
        name: &BlobName,
    ) -> Result<http::request::Builder, AzureError> {
        let token = tokio::time::timeout(self.timeout, self.tokens.token())
            .await
            .map_err(|_elapsed| AzureError::of(AzureErrorKind::Timeout))??;
        Ok(Request::builder()
            .method(method)
            .uri(format!("/{}/{}", self.container, name.as_str()))
            .header(HOST, self.origin.authority.as_str())
            .header(AUTHORIZATION, token.authorization()?)
            .header("x-ms-version", BLOB_API_VERSION)
            .header(
                "x-ms-date",
                httpdate::fmt_http_date(std::time::SystemTime::now()),
            ))
    }

    async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
        limit: usize,
    ) -> Result<(http::response::Parts, Bytes), AzureError> {
        https::exchange(&self.origin, &self.tls, request, limit, self.timeout).await
    }
}

impl fmt::Debug for BlobContainer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BlobContainer")
            .field("account", &self.origin.authority)
            .field("container", &self.container)
            .finish_non_exhaustive()
    }
}

/// Azure allows at most 10 tags per blob.
const MAX_TAGS: usize = 10;

/// Parses a `Tags` document: `<Tags><TagSet><Tag><Key>k</Key><Value>v</Value></Tag>...`.
/// Anything else, a duplicate key, or more than [`MAX_TAGS`] tags is
/// malformed.
fn parse_tags(body: &[u8]) -> Result<BTreeMap<String, String>, AzureError> {
    let text = std::str::from_utf8(body).map_err(|_error| AzureError::malformed())?;
    let set = between(text, "<TagSet>", "</TagSet>").unwrap_or("");
    if !text.contains("<Tags") {
        return Err(AzureError::malformed());
    }
    let mut tags = BTreeMap::new();
    let mut rest = set;
    while let Some(start) = rest.find("<Tag>") {
        let after = &rest[start + "<Tag>".len()..];
        let end = after.find("</Tag>").ok_or_else(AzureError::malformed)?;
        let tag = &after[..end];
        let key = between(tag, "<Key>", "</Key>").ok_or_else(AzureError::malformed)?;
        let value = between(tag, "<Value>", "</Value>").ok_or_else(AzureError::malformed)?;
        if tags.insert(unescape(key)?, unescape(value)?).is_some() || tags.len() > MAX_TAGS {
            return Err(AzureError::malformed());
        }
        rest = &after[end + "</Tag>".len()..];
    }
    Ok(tags)
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = text.find(open)? + open.len();
    let end = text[start..].find(close)? + start;
    Some(&text[start..end])
}

fn unescape(value: &str) -> Result<String, AzureError> {
    if value.contains('<') {
        return Err(AzureError::malformed());
    }
    let mut decoded = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('&') {
        decoded.push_str(&rest[..index]);
        let entity = &rest[index..];
        let (character, length) = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .iter()
        .find(|(name, _character)| entity.starts_with(name))
        .map(|(name, character)| (*character, name.len()))
        .ok_or_else(AzureError::malformed)?;
        decoded.push(character);
        rest = &entity[length..];
    }
    decoded.push_str(rest);
    Ok(decoded)
}

fn error_code(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-ms-error-code")
        .and_then(|value| value.to_str().ok())
}

fn refusal(status: StatusCode) -> AzureError {
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            AzureError::of(AzureErrorKind::Unauthenticated)
        }
        _other => AzureError::unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_tags;

    #[test]
    fn tag_sets_parse_as_azure_writes_them() {
        // Azure prefixes a byte-order mark, and an empty set is self-closing.
        let empty = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Tags><TagSet/></Tags>";
        assert!(parse_tags(empty.as_bytes()).expect("empty").is_empty());
        let verdict = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Tags><TagSet>\
            <Tag><Key>Malware Scanning scan result</Key><Value>No threats found</Value></Tag>\
            <Tag><Key>Malware Scanning scan time UTC</Key><Value>2026-11-20 18:09:34Z</Value></Tag>\
            </TagSet></Tags>";
        let tags = parse_tags(verdict.as_bytes()).expect("verdict");
        assert_eq!(
            tags.get("Malware Scanning scan result").map(String::as_str),
            Some("No threats found")
        );
        let escaped =
            "<Tags><TagSet><Tag><Key>a&amp;b</Key><Value>&lt;x&gt;</Value></Tag></TagSet></Tags>";
        assert_eq!(
            parse_tags(escaped.as_bytes())
                .expect("escaped")
                .get("a&b")
                .map(String::as_str),
            Some("<x>")
        );
        for malformed in [
            "not xml",
            "<Tags><TagSet><Tag><Key>k</Key></Tag></TagSet></Tags>",
            "<Tags><TagSet><Tag><Key>k</Key><Value>&bogus;</Value></Tag></TagSet></Tags>",
            "<Tags><TagSet><Tag><Key>k</Key><Value>1</Value></Tag><Tag><Key>k</Key><Value>2</Value></Tag></TagSet></Tags>",
        ] {
            assert!(parse_tags(malformed.as_bytes()).is_err(), "{malformed}");
        }
    }
}
