use std::{
    fmt,
    path::{Path, PathBuf},
};

use tahiti_azure::{
    AccessToken, AzureError, AzureErrorKind, MAX_TOKEN_BYTES, TokenFuture, TokenSource,
};
use tokio::io::AsyncReadExt as _;
use zeroize::Zeroizing;

/// The Cortex proxy's bearer credential, read from a mounted secret file on
/// every call, so a rotated secret takes effect without a restart. One
/// trailing newline is ignored.
pub struct CortexCredentialFile {
    path: PathBuf,
}

impl CortexCredentialFile {
    #[must_use]
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
        }
    }
}

impl TokenSource for CortexCredentialFile {
    fn token(&self) -> TokenFuture<'_> {
        Box::pin(async move {
            let file = tokio::fs::File::open(&self.path)
                .await
                .map_err(|_error| AzureError::of(AzureErrorKind::Unavailable))?;
            let mut contents = Zeroizing::new(Vec::new());
            // One byte more than a token and its newline shows an oversized
            // file without reading all of it.
            let limit = u64::try_from(MAX_TOKEN_BYTES + 2).unwrap_or(u64::MAX);
            file.take(limit)
                .read_to_end(&mut contents)
                .await
                .map_err(|_error| AzureError::of(AzureErrorKind::Unavailable))?;
            let text = std::str::from_utf8(&contents)
                .map_err(|_error| AzureError::of(AzureErrorKind::Malformed))?;
            let token = text
                .strip_suffix("\r\n")
                .or_else(|| text.strip_suffix('\n'))
                .unwrap_or(text);
            AccessToken::new(token)
        })
    }
}

impl fmt::Debug for CortexCredentialFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CortexCredentialFile")
            .field("path", &self.path)
            .finish()
    }
}
