//! The rollback anchor of the manager's state (#146).
//!
//! The state file cannot tell that it was rolled back: a restored snapshot
//! is a well-formed file. So every commit also records its generation and a
//! digest of the exact bytes saved in an anchor kept outside the state's
//! volume, by compare-and-swap. On open, a state older than the anchor is
//! refused. While running, a manager whose swap finds the anchor moved by
//! someone else is fenced and refuses every further operation.
//!
//! Order matters: the state is saved first, then the anchor moves, and only
//! then is the change acknowledged. A crash in between leaves the state
//! one unacknowledged write ahead of the anchor, which opens; an older
//! state never does.

use std::{
    fmt::{self, Write as _},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::ManagerError;

/// The largest anchor document read or written.
pub const MAX_ANCHOR_BYTES: usize = 1_024;
const ANCHOR_VERSION: u16 = 1;
const DIGEST_HEX_BYTES: usize = 64;

/// Where the rollback anchor lives: one small document, replaced only by
/// compare-and-swap. It must not be restored with the state it anchors.
pub trait StateAnchor: Send + Sync {
    /// Reads the anchor. `None` means none was ever written.
    ///
    /// # Errors
    ///
    /// Returns a sanitized persistence error when the answer is uncertain.
    fn load(&self) -> Result<Option<Vec<u8>>, ManagerError>;

    /// Replaces the anchor with `next` only while it still equals
    /// `expected` (`None`: only while there is none). `false` means it did
    /// not.
    ///
    /// # Errors
    ///
    /// Returns a sanitized persistence error when the outcome is uncertain:
    /// the swap may or may not have happened.
    fn compare_and_swap(&self, expected: Option<&[u8]>, next: &[u8]) -> Result<bool, ManagerError>;
}

const HEALTHY: u8 = 0;
const FAILING: u8 = 1;
const LOSING_REPLIES: u8 = 2;

/// An in-process anchor for tests. Clones share one anchor.
#[derive(Clone, Default)]
pub struct MemoryStateAnchor {
    anchor: Arc<Mutex<Option<Vec<u8>>>>,
    mode: Arc<AtomicU8>,
}

impl MemoryStateAnchor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every call fails, and nothing changes.
    pub fn fail(&self) {
        self.mode.store(FAILING, Ordering::Release);
    }

    /// Swaps still happen, but report failure, as when a reply is lost.
    pub fn lose_replies(&self) {
        self.mode.store(LOSING_REPLIES, Ordering::Release);
    }

    pub fn recover(&self) {
        self.mode.store(HEALTHY, Ordering::Release);
    }
}

impl StateAnchor for MemoryStateAnchor {
    fn load(&self) -> Result<Option<Vec<u8>>, ManagerError> {
        if self.mode.load(Ordering::Acquire) == FAILING {
            return Err(ManagerError::persistence());
        }
        self.anchor
            .lock()
            .map(|anchor| anchor.clone())
            .map_err(|_error| ManagerError::persistence())
    }

    fn compare_and_swap(&self, expected: Option<&[u8]>, next: &[u8]) -> Result<bool, ManagerError> {
        let mode = self.mode.load(Ordering::Acquire);
        if mode == FAILING {
            return Err(ManagerError::persistence());
        }
        let mut anchor = self
            .anchor
            .lock()
            .map_err(|_error| ManagerError::persistence())?;
        if anchor.as_deref() != expected {
            return Ok(false);
        }
        *anchor = Some(next.to_vec());
        if mode == LOSING_REPLIES {
            return Err(ManagerError::persistence());
        }
        Ok(true)
    }
}

impl fmt::Debug for MemoryStateAnchor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MemoryStateAnchor { redacted: true }")
    }
}

/// One committed snapshot: its generation and the SHA-256 of its bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mark {
    version: u16,
    generation: u64,
    digest: String,
}

impl Mark {
    pub fn of(generation: u64, state: &[u8]) -> Self {
        let digest = Sha256::digest(state).iter().fold(
            String::with_capacity(DIGEST_HEX_BYTES),
            |mut hex, byte| {
                let _infallible = write!(hex, "{byte:02x}");
                hex
            },
        );
        Self {
            version: ANCHOR_VERSION,
            generation,
            digest,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, ManagerError> {
        serde_json::to_vec(self).map_err(|_error| ManagerError::persistence())
    }

    /// Reads an anchor document. Anything but a version-1 mark with a
    /// lowercase hex SHA-256 is refused: a foreign document must never be
    /// read as "no anchor".
    fn decode(bytes: &[u8]) -> Result<Self, ManagerError> {
        if bytes.len() > MAX_ANCHOR_BYTES {
            return Err(ManagerError::persistence());
        }
        let mark: Self =
            serde_json::from_slice(bytes).map_err(|_error| ManagerError::persistence())?;
        let hex = mark.digest.len() == DIGEST_HEX_BYTES
            && mark
                .digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if mark.version != ANCHOR_VERSION || !hex {
            return Err(ManagerError::persistence());
        }
        Ok(mark)
    }
}

struct Head {
    /// What this manager last saw the anchor record.
    committed: Option<Mark>,
    /// A swap whose outcome is unknown: the anchor holds either
    /// `committed` or this.
    uncertain: Option<Mark>,
}

/// A manager's view of its anchor.
pub(crate) struct Anchoring {
    anchor: Arc<dyn StateAnchor>,
    head: Mutex<Head>,
    fenced: AtomicBool,
}

impl Anchoring {
    /// Checks the state found on open against the anchor, and moves the
    /// anchor to it when the state is the newest one.
    ///
    /// - No state and no anchor is a new installation.
    /// - State and no anchor adopts the state: the anchor is new.
    /// - An anchor and no state is the oldest rollback of all: refused.
    /// - The anchored state opens. A state with a higher generation is the
    ///   last write, which a crash kept from the anchor; it opens and the
    ///   anchor catches up. Anything else is older, or another manager's:
    ///   refused.
    pub fn open(
        anchor: Arc<dyn StateAnchor>,
        found: Option<(u64, &[u8])>,
    ) -> Result<Self, ManagerError> {
        let current = anchor.load()?.as_deref().map(Mark::decode).transpose()?;
        let found = found.map(|(generation, bytes)| Mark::of(generation, bytes));
        let committed = match (found, current) {
            (None, None) => None,
            (Some(found), None) => {
                if !anchor.compare_and_swap(None, &found.encode()?)? {
                    return Err(ManagerError::state_rolled_back());
                }
                Some(found)
            }
            (Some(found), Some(current)) if found == current => Some(current),
            (Some(found), Some(current)) if found.generation > current.generation => {
                if !anchor.compare_and_swap(Some(&current.encode()?), &found.encode()?)? {
                    return Err(ManagerError::state_rolled_back());
                }
                Some(found)
            }
            (None | Some(_), Some(_current)) => return Err(ManagerError::state_rolled_back()),
        };
        Ok(Self {
            anchor,
            head: Mutex::new(Head {
                committed,
                uncertain: None,
            }),
            fenced: AtomicBool::new(false),
        })
    }

    pub fn check(&self) -> Result<(), ManagerError> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(ManagerError::state_rolled_back());
        }
        Ok(())
    }

    /// The generation of the next commit. A swap whose outcome was unknown
    /// is resolved first, by reading the anchor.
    pub fn next_generation(&self) -> Result<u64, ManagerError> {
        self.check()?;
        let mut head = self.lock()?;
        if let Some(uncertain) = head.uncertain.clone() {
            let current = self
                .anchor
                .load()?
                .as_deref()
                .map(Mark::decode)
                .transpose()?;
            if current.as_ref() == Some(&uncertain) {
                head.committed = Some(uncertain);
            } else if current != head.committed {
                return Err(self.fence());
            }
            head.uncertain = None;
        }
        head.committed
            .as_ref()
            .map_or(Some(1), |mark| mark.generation.checked_add(1))
            .ok_or_else(ManagerError::persistence)
    }

    /// Moves the anchor to the snapshot just saved. Only after this
    /// succeeds is the commit acknowledged.
    pub fn record(&self, generation: u64, state: &[u8]) -> Result<(), ManagerError> {
        let next = Mark::of(generation, state);
        let mut head = self.lock()?;
        let expected = head.committed.as_ref().map(Mark::encode).transpose()?;
        match self
            .anchor
            .compare_and_swap(expected.as_deref(), &next.encode()?)
        {
            Ok(true) => {
                head.committed = Some(next);
                Ok(())
            }
            // Another manager moved the anchor: this one is stale.
            Ok(false) => Err(self.fence()),
            Err(_error) => {
                head.uncertain = Some(next);
                Err(ManagerError::persistence())
            }
        }
    }

    fn fence(&self) -> ManagerError {
        self.fenced.store(true, Ordering::Release);
        ManagerError::state_rolled_back()
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Head>, ManagerError> {
        self.head.lock().map_err(|_error| ManagerError::internal())
    }
}
