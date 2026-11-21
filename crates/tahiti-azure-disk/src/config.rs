use std::{collections::BTreeSet, fmt, io::Read, path::Path, time::Duration};

use http::Uri;
use serde::Deserialize;
use tahiti_azure::{KeyVersion, key_reference};
use tahiti_workspace::KeyReference;
use zeroize::Zeroizing;

use crate::DiskError;

/// The CSI driver every claim's storage class and volume must name.
pub const AZURE_DISK_DRIVER: &str = "disk.csi.azure.com";
/// The pinned image the checksum reader runs: `BusyBox` 1.37.0, by its
/// multi-platform index digest.
pub const DEFAULT_READER_IMAGE: &str = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";
/// The largest catalog document read.
pub const MAX_DISK_CATALOG_BYTES: usize = 1_048_576;
/// The most key mappings one catalog holds. Each needs its own Disk
/// Encryption Set, which Azure limits per subscription and region.
pub const MAX_DISK_CLASSES: usize = 256;
/// The largest workspace disk, in GiB.
pub const MAX_DISK_SIZE_GIB: u32 = 4_096;
/// The shortest record key, in bytes.
pub const MIN_RECORD_KEY_BYTES: usize = 32;
/// The longest record key, in bytes.
pub const MAX_RECORD_KEY_BYTES: usize = 64;
/// The deadline of one Kubernetes API call.
pub const DISK_API_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a checksum job may take, attaching the disk included.
pub const DEFAULT_CHECKSUM_TIMEOUT: Duration = Duration::from_secs(300);
/// The longest a checksum job may be given.
pub const MAX_CHECKSUM_TIMEOUT: Duration = Duration::from_mins(30);

/// One key's disks: the storage class that provisions them, and the Disk
/// Encryption Set, holding that key, that class names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DiskClass {
    pub(crate) key_reference: KeyReference,
    pub(crate) storage_class: String,
    pub(crate) disk_encryption_set: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClass {
    key_id: String,
    storage_class: String,
    disk_encryption_set: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalog {
    version: u32,
    namespace: String,
    disk_size_gib: u32,
    classes: Vec<RawClass>,
}

/// The operator's mapping from workspace keys to the storage classes and
/// Disk Encryption Sets that encrypt their disks (ADR-056).
#[derive(Clone)]
pub struct DiskCatalog {
    pub(crate) namespace: String,
    pub(crate) disk_size_gib: u32,
    pub(crate) classes: Vec<DiskClass>,
}

impl DiskCatalog {
    /// Parses one closed catalog document: version 1, the claims'
    /// namespace, the disk size, and up to [`MAX_DISK_CLASSES`] mappings.
    /// Each mapping names a Key Vault key ID with its version, exactly as
    /// its Disk Encryption Set holds it, and the key reference is derived
    /// from it as `KeyVaultKeyProvider` derives it.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an oversized or malformed
    /// document, an unknown field, a namespace or storage class that is not
    /// a DNS label, a size outside `1..=MAX_DISK_SIZE_GIB`, a key ID that
    /// is not a versioned Key Vault key, a malformed Disk Encryption Set
    /// ID, or any key, storage class, or Disk Encryption Set named twice.
    pub fn from_json(document: &[u8]) -> Result<Self, DiskError> {
        if document.len() > MAX_DISK_CATALOG_BYTES {
            return Err(DiskError::configuration());
        }
        let raw: RawCatalog =
            serde_json::from_slice(document).map_err(|_error| DiskError::configuration())?;
        if raw.version != 1
            || !dns_label(&raw.namespace)
            || !(1..=MAX_DISK_SIZE_GIB).contains(&raw.disk_size_gib)
            || raw.classes.is_empty()
            || raw.classes.len() > MAX_DISK_CLASSES
        {
            return Err(DiskError::configuration());
        }
        let (mut keys, mut storage_classes, mut sets) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut classes = Vec::with_capacity(raw.classes.len());
        for class in raw.classes {
            let reference = reference_of(&class.key_id)?;
            let set = class.disk_encryption_set.to_ascii_lowercase();
            if !dns_label(&class.storage_class)
                || !disk_encryption_set(&class.disk_encryption_set)
                || !keys.insert(reference.clone())
                || !storage_classes.insert(class.storage_class.clone())
                || !sets.insert(set.clone())
            {
                return Err(DiskError::configuration());
            }
            classes.push(DiskClass {
                key_reference: KeyReference::new(&reference)
                    .map_err(|_error| DiskError::configuration())?,
                storage_class: class.storage_class,
                disk_encryption_set: set,
            });
        }
        Ok(Self {
            namespace: raw.namespace,
            disk_size_gib: raw.disk_size_gib,
            classes,
        })
    }

    /// The claims' namespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub(crate) fn for_key(&self, key: &KeyReference) -> Option<&DiskClass> {
        self.classes
            .iter()
            .find(|class| &class.key_reference == key)
    }
}

impl fmt::Debug for DiskCatalog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DiskCatalog")
            .field("namespace", &self.namespace)
            .field("disk_size_gib", &self.disk_size_gib)
            .field("classes", &self.classes.len())
            .finish()
    }
}

/// The secret that integrity-protects each claim's record. It never leaves
/// the process, and its memory is cleared when dropped.
pub struct RecordKey(pub(crate) Zeroizing<Vec<u8>>);

impl RecordKey {
    /// # Errors
    ///
    /// Returns a configuration error for a key outside
    /// `MIN_RECORD_KEY_BYTES..=MAX_RECORD_KEY_BYTES`, or one of a single
    /// repeated byte.
    pub fn new(bytes: &[u8]) -> Result<Self, DiskError> {
        let uniform = bytes.windows(2).all(|pair| pair[0] == pair[1]);
        if !(MIN_RECORD_KEY_BYTES..=MAX_RECORD_KEY_BYTES).contains(&bytes.len()) || uniform {
            return Err(DiskError::configuration());
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    /// Reads the key's raw bytes from `path`, such as a mounted secret.
    ///
    /// # Errors
    ///
    /// Returns a configuration error when the file cannot be read or holds
    /// an invalid key.
    pub fn from_file(path: &Path) -> Result<Self, DiskError> {
        let file = std::fs::File::open(path).map_err(|_error| DiskError::configuration())?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(u64::try_from(MAX_RECORD_KEY_BYTES).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut bytes)
            .map_err(|_error| DiskError::configuration())?;
        Self::new(&bytes)
    }
}

impl fmt::Debug for RecordKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecordKey { redacted: true }")
    }
}

/// How an [`AzureDiskVolumeBackend`](crate::AzureDiskVolumeBackend) runs.
pub struct AzureDiskConfig {
    pub(crate) catalog: DiskCatalog,
    pub(crate) record_key: RecordKey,
    pub(crate) reader_image: String,
    pub(crate) checksum_timeout: Duration,
    pub(crate) api_timeout: Duration,
}

impl AzureDiskConfig {
    #[must_use]
    pub fn new(catalog: DiskCatalog, record_key: RecordKey) -> Self {
        Self {
            catalog,
            record_key,
            reader_image: DEFAULT_READER_IMAGE.to_owned(),
            checksum_timeout: DEFAULT_CHECKSUM_TIMEOUT,
            api_timeout: DISK_API_TIMEOUT,
        }
    }

    /// Runs the checksum reader from `image` instead of
    /// [`DEFAULT_READER_IMAGE`], such as a mirror in the cluster's own
    /// registry. It must provide `BusyBox`'s `sh`, `find`, `sort`, `stat`,
    /// `od`, `readlink`, and `sha256sum`.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for an image not pinned by a `sha256`
    /// digest.
    pub fn with_reader_image(mut self, image: &str) -> Result<Self, DiskError> {
        let pinned = image.split_once("@sha256:").is_some_and(|(name, hex)| {
            !name.is_empty()
                && !name.contains(char::is_whitespace)
                && hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        if !pinned {
            return Err(DiskError::configuration());
        }
        image.clone_into(&mut self.reader_image);
        Ok(self)
    }

    /// # Errors
    ///
    /// Returns a configuration error for zero or more than
    /// [`MAX_CHECKSUM_TIMEOUT`].
    pub fn with_checksum_timeout(mut self, timeout: Duration) -> Result<Self, DiskError> {
        if timeout.is_zero() || timeout > MAX_CHECKSUM_TIMEOUT {
            return Err(DiskError::configuration());
        }
        self.checksum_timeout = timeout;
        Ok(self)
    }

    /// Bounds each Kubernetes API call by `timeout` instead of
    /// [`DISK_API_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns a configuration error for zero or more than a minute.
    pub fn with_api_timeout(mut self, timeout: Duration) -> Result<Self, DiskError> {
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(DiskError::configuration());
        }
        self.api_timeout = timeout;
        Ok(self)
    }
}

impl fmt::Debug for AzureDiskConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AzureDiskConfig")
            .field("catalog", &self.catalog)
            .field("reader_image", &self.reader_image)
            .field("checksum_timeout", &self.checksum_timeout)
            .finish_non_exhaustive()
    }
}

/// The key reference for a versioned Key Vault key ID,
/// `https://<vault>/keys/<name>/<version>`.
fn reference_of(key_id: &str) -> Result<String, DiskError> {
    let uri: Uri = key_id
        .parse()
        .map_err(|_error| DiskError::configuration())?;
    let authority = uri.authority().ok_or_else(DiskError::configuration)?;
    let segments: Vec<&str> = uri.path().split('/').collect();
    let ["", "keys", name, version] = segments.as_slice() else {
        return Err(DiskError::configuration());
    };
    if uri.scheme_str() != Some("https")
        || uri.query().is_some()
        || authority.as_str().contains('@')
    {
        return Err(DiskError::configuration());
    }
    let key = KeyVersion::new(name, version).map_err(|_error| DiskError::configuration())?;
    Ok(key_reference(&format!("https://{authority}"), &key))
}

/// A DNS-1123 label: 1 to 63 lowercase letters, digits, and inner hyphens.
pub(crate) fn dns_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// An Azure resource ID of a Disk Encryption Set:
/// `/subscriptions/<guid>/resourceGroups/<group>/providers/Microsoft.Compute/diskEncryptionSets/<name>`.
fn disk_encryption_set(id: &str) -> bool {
    let segments: Vec<&str> = id.split('/').collect();
    let [
        "",
        subscriptions,
        subscription,
        resource_groups,
        group,
        providers,
        provider,
        sets,
        name,
    ] = segments.as_slice()
    else {
        return false;
    };
    let name_like = |value: &str, max: usize| {
        (1..=max).contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.()".contains(&byte))
    };
    subscriptions.eq_ignore_ascii_case("subscriptions")
        && guid(subscription)
        && resource_groups.eq_ignore_ascii_case("resourceGroups")
        && name_like(group, 90)
        && providers.eq_ignore_ascii_case("providers")
        && provider.eq_ignore_ascii_case("Microsoft.Compute")
        && sets.eq_ignore_ascii_case("diskEncryptionSets")
        && name_like(name, 80)
}

fn guid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}
