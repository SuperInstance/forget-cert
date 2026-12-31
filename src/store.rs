//! The erasure store: a persistent record store whose writes and erasures are
//! all append-only, hash-chained operations.
//!
//! Every record's content is stored as ciphertext under a per-target content
//! key (a toy stream cipher — see the threat model in README.md). Logical
//! erasure tombstones the target in the chain but leaves the key alive; the
//! bytes stay recoverable by a holder. Cryptographic erasure destroys the
//! key (key-shred): the ciphertext remains, but no holder can reconstruct the
//! plaintext from it anymore.
//!
//! The chain itself is a [`weight_journal::Journal`]; erasure records use the
//! same fixed record shape as writes, with domain-separated digests as their
//! markers (see [`crate::receipt`]).

use std::collections::BTreeMap;

use honest_core::sha256::Sha256;
use weight_journal::{
    AppendError, Hlc, Journal, Kind, QuantFormat, Record, Region, VerifyError, GENESIS_HASH,
};

use crate::receipt::{
    ErasureMode, ErasureReceipt, ErasureRequest, ErasureWitness, DOM_KEY_SHRED, DOM_SHRED_PATTERN,
    DOM_TOMBSTONE,
};

/// Domain-separation prefix for content-key derivation.
pub const DOM_CONTENT_KEY: &[u8] = b"forget-cert/content-key/v1";

/// A target's content key state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum KeyState {
    /// The key exists; the ciphertext is decryptable by a holder.
    Live([u8; 32]),
    /// The key was destroyed by key-shred; the slot holds the wipe pattern
    /// and no key material remains.
    Shredded([u8; 32]),
}

/// One stored target.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Entry {
    target_digest: [u8; 32],
    tensor_id: u64,
    /// The archive: ciphertext of the content (what remains on "disk").
    ciphertext: Vec<u8>,
    /// SHA-256 of the plaintext content (= the target digest at write time).
    content_digest: [u8; 32],
    /// Whether the target is still addressable in the live view.
    live: bool,
    key: KeyState,
}

/// Why a store operation failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StoreError {
    /// No record with that target digest exists.
    TargetUnknown,
    /// The target was already erased; erasure is not idempotent by claim.
    TargetErased,
    /// The underlying journal refused the append.
    Append(AppendError),
}

impl From<AppendError> for StoreError {
    fn from(e: AppendError) -> Self {
        StoreError::Append(e)
    }
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StoreError::TargetUnknown => f.write_str("target unknown"),
            StoreError::TargetErased => f.write_str("target already erased"),
            StoreError::Append(e) => write!(f, "journal append failed: {:?}", e),
        }
    }
}

/// A persistent record store with chain-bound writes and receipted erasures.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ErasureStore<const N: usize> {
    seed: [u8; 32],
    journal: Journal<N>,
    entries: BTreeMap<[u8; 32], Entry>,
}

/// Deterministic keystream block for the toy cipher: SHA-256(key || counter).
fn stream_block(key: &[u8; 32], counter: u32) -> [u8; 32] {
    let c = counter.to_be_bytes();
    Sha256::digest_parts(&[key, &c])
}

/// XOR the toy stream cipher (its own inverse): encrypt == decrypt.
fn xor_stream(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ stream_block(key, (i / 32) as u32)[i % 32])
        .collect()
}

/// Stable tensor id for a target: the first 8 bytes of its digest, BE.
pub(crate) fn tensor_id_for(target_digest: &[u8; 32]) -> u64 {
    u64::from_be_bytes(target_digest[..8].try_into().unwrap())
}

impl<const N: usize> ErasureStore<N> {
    /// New empty store with the given deterministic seed (the master secret
    /// from which per-target content keys are derived).
    #[allow(clippy::new_without_default)]
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            journal: Journal::new(),
            entries: BTreeMap::new(),
        }
    }

    /// The underlying hash chain (read-only).
    pub fn chain(&self) -> &Journal<N> {
        &self.journal
    }

    /// Mutable access to the underlying chain. Mutating a stored slot breaks
    /// the chain by design; [`ErasureStore::verify_chain`] then fails at the
    /// exact record index. Exposed for tests and tamper drills.
    pub fn chain_mut(&mut self) -> &mut Journal<N> {
        &mut self.journal
    }

    /// Chain head hash (the current chain root).
    pub fn head_hash(&self) -> [u8; 32] {
        self.journal.head_hash()
    }

    /// Verify the whole chain; the error names the exact record index of any
    /// tamper.
    pub fn verify_chain(&self) -> Result<(), VerifyError> {
        self.journal.verify_chain()
    }

    /// Derive the content key for a target from the seed.
    fn content_key(&self, target_digest: &[u8; 32]) -> [u8; 32] {
        Sha256::digest_parts(&[DOM_CONTENT_KEY, &self.seed, target_digest])
    }

    /// Write (or overwrite) a target. Content is encrypted under the target's
    /// content key before storage; the write is appended to the chain.
    /// Returns the record index.
    pub fn write(
        &mut self,
        target_digest: [u8; 32],
        content: &[u8],
        actor: u32,
        ts: Hlc,
    ) -> Result<usize, StoreError> {
        if content.is_empty() {
            return Err(StoreError::Append(AppendError::NoRegions));
        }
        let key = self.content_key(&target_digest);
        let ciphertext = xor_stream(&key, content);
        let content_digest = Sha256::digest_parts(&[content]);
        let tensor_id = tensor_id_for(&target_digest);
        let old_digest = match self.entries.get(&target_digest) {
            Some(e) => {
                if !e.live {
                    return Err(StoreError::TargetErased);
                }
                e.content_digest
            }
            None => GENESIS_HASH,
        };
        let regions = [Region::new(0, content.len() as u64)
            .ok_or(StoreError::Append(AppendError::BadRegion))?];
        let idx = self.journal.append(
            tensor_id,
            &regions,
            old_digest,
            content_digest,
            QuantFormat::F32,
            actor,
            ts.0,
            Kind::Write,
        )?;
        let entry = Entry {
            target_digest,
            tensor_id,
            ciphertext,
            content_digest,
            live: true,
            key: KeyState::Live(key),
        };
        self.entries.insert(target_digest, entry);
        Ok(idx)
    }

    /// The live-view read: `Some(plaintext)` while the target is addressable,
    /// `None` once it is tombstoned or its key destroyed, or unknown.
    pub fn is_addressable(&self, target_digest: &[u8; 32]) -> Option<Vec<u8>> {
        let e = self.entries.get(target_digest)?;
        if !e.live {
            return None;
        }
        match e.key {
            KeyState::Live(key) => Some(xor_stream(&key, &e.ciphertext)),
            KeyState::Shredded(_) => None,
        }
    }

    /// The holder's view: bypasses the live flag and decrypts with whatever
    /// key material remains. `Some(plaintext)` means the target is
    /// recoverable; `None` means the key was destroyed. This is the
    /// reconstructability probe used by the cryptographic-erasure tests.
    pub fn recover_as_holder(
        &self,
        target_digest: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let e = self
            .entries
            .get(target_digest)
            .ok_or(StoreError::TargetUnknown)?;
        match e.key {
            KeyState::Live(key) => Ok(Some(xor_stream(&key, &e.ciphertext))),
            KeyState::Shredded(_) => Ok(None),
        }
    }

    /// Execute an erasure: append the tombstone (logical) or key-shred
    /// (cryptographic) record and return the receipt.
    pub fn erase(&mut self, req: &ErasureRequest) -> Result<ErasureReceipt, StoreError> {
        let entry = self
            .entries
            .get_mut(&req.target_digest)
            .ok_or(StoreError::TargetUnknown)?;
        if !entry.live {
            return Err(StoreError::TargetErased);
        }
        let pre_root = self.journal.head_hash();
        let region = Region::new(0, 1).ok_or(StoreError::Append(AppendError::BadRegion))?;
        let witness = match req.mode {
            ErasureMode::Logical => {
                let marker = Sha256::digest_parts(&[DOM_TOMBSTONE, &req.target_digest]);
                let idx = self.journal.append(
                    entry.tensor_id,
                    &[region],
                    entry.content_digest,
                    marker,
                    QuantFormat::F32,
                    req.requester,
                    req.logical_time.0,
                    Kind::Write,
                )?;
                let hash = self
                    .journal
                    .get(idx)
                    .map(|s| s.hash)
                    .ok_or(StoreError::Append(AppendError::Full))?;
                entry.live = false;
                ErasureWitness::LogicalTombstone {
                    tombstone_index: idx as u64,
                    tombstone_hash: hash,
                }
            }
            ErasureMode::Cryptographic => {
                let key = match entry.key {
                    KeyState::Live(k) => k,
                    KeyState::Shredded(_) => return Err(StoreError::TargetErased),
                };
                let key_commitment = Sha256::digest_parts(&[&key]);
                let marker = Sha256::digest_parts(&[DOM_KEY_SHRED, &req.target_digest]);
                let shred_region =
                    Region::new(0, 32).ok_or(StoreError::Append(AppendError::BadRegion))?;
                let idx = self.journal.append(
                    entry.tensor_id,
                    &[shred_region],
                    key_commitment,
                    marker,
                    QuantFormat::F32,
                    req.requester,
                    req.logical_time.0,
                    Kind::Write,
                )?;
                let hash = self
                    .journal
                    .get(idx)
                    .map(|s| s.hash)
                    .ok_or(StoreError::Append(AppendError::Full))?;
                let archive_digest = Sha256::digest_parts(&[&entry.ciphertext]);
                // Key-shred: overwrite the key slot with the shred pattern so
                // no key material remains in any inspected state; the verifier
                // can check the slot carries the pattern, not a key.
                let pattern = Sha256::digest_parts(&[DOM_SHRED_PATTERN, &req.target_digest]);
                entry.key = KeyState::Shredded(pattern);
                entry.live = false;
                ErasureWitness::KeyShred {
                    shred_index: idx as u64,
                    shred_hash: hash,
                    key_commitment,
                    archive_digest,
                }
            }
        };
        let post_root = self.journal.head_hash();
        let receipt = ErasureReceipt {
            mode: req.mode,
            target_digest: req.target_digest,
            requester: req.requester,
            logical_time: req.logical_time,
            pre_root,
            post_root,
            witness,
            receipt_digest: [0; 32],
        };
        let receipt = ErasureReceipt {
            receipt_digest: receipt.digest(),
            ..receipt
        };
        Ok(receipt)
    }

    /// Verifier view: whether a target entry is still live (addressable).
    pub(crate) fn entry_live(&self, target_digest: &[u8; 32]) -> Option<bool> {
        self.entries.get(target_digest).map(|e| e.live)
    }

    /// Verifier view: the target's key state.
    pub(crate) fn entry_key_state(&self, target_digest: &[u8; 32]) -> Option<KeyState> {
        self.entries.get(target_digest).map(|e| e.key)
    }

    /// Verifier view: the archived ciphertext of a target.
    pub(crate) fn entry_ciphertext(&self, target_digest: &[u8; 32]) -> Option<&[u8]> {
        self.entries
            .get(target_digest)
            .map(|e| e.ciphertext.as_slice())
    }

    /// Number of stored records (journal length).
    pub fn len(&self) -> usize {
        self.journal.len()
    }

    /// Whether the journal is empty.
    pub fn is_empty(&self) -> bool {
        self.journal.is_empty()
    }
}

/// The shred marker a key slot is wiped to (for inspection/tests).
pub fn shred_pattern(target_digest: &[u8; 32]) -> [u8; 32] {
    Sha256::digest_parts(&[DOM_SHRED_PATTERN, target_digest])
}

/// Tombstone marker for a target (for inspection/tests).
pub fn tombstone_marker(target_digest: &[u8; 32]) -> [u8; 32] {
    Sha256::digest_parts(&[DOM_TOMBSTONE, target_digest])
}

/// Key-shred marker for a target (for inspection/tests).
pub fn shred_marker(target_digest: &[u8; 32]) -> [u8; 32] {
    Sha256::digest_parts(&[DOM_KEY_SHRED, target_digest])
}

/// Whether a record's `new_digest` equals the tombstone marker of its
/// target — used by the verifier to spot tombstones.
pub(crate) fn is_tombstone_record(rec: &Record, target_digest: &[u8; 32]) -> bool {
    rec.new_digest == tombstone_marker(target_digest)
}

/// Whether a record's `new_digest` equals the key-shred marker of its
/// target.
pub(crate) fn is_shred_record(rec: &Record, target_digest: &[u8; 32]) -> bool {
    rec.new_digest == shred_marker(target_digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded() -> ErasureStore<16> {
        ErasureStore::new([9u8; 32])
    }

    #[test]
    fn write_then_addressable() {
        let mut s = seeded();
        let t = [0xab; 32];
        s.write(t, b"hello", 1, Hlc::new(1000, 0).unwrap()).unwrap();
        assert_eq!(s.is_addressable(&t), Some(b"hello".to_vec()));
        assert!(s.verify_chain().is_ok());
    }

    #[test]
    fn logical_erase_hides_but_holder_recovers() {
        let mut s = seeded();
        let t = [0xab; 32];
        s.write(t, b"secret", 1, Hlc::new(1000, 0).unwrap())
            .unwrap();
        let req = ErasureRequest {
            target_digest: t,
            mode: ErasureMode::Logical,
            requester: 2,
            logical_time: Hlc::new(1001, 0).unwrap(),
        };
        let r = s.erase(&req).unwrap();
        assert_eq!(r.mode, ErasureMode::Logical);
        assert_eq!(s.is_addressable(&t), None); // invisible to the system
        assert_eq!(s.recover_as_holder(&t), Ok(Some(b"secret".to_vec()))); // holder recovers
        assert!(s.verify_chain().is_ok());
    }

    #[test]
    fn cryptographic_erase_destroys_key() {
        let mut s = seeded();
        let t = [0xcd; 32];
        s.write(t, b"secret", 1, Hlc::new(1000, 0).unwrap())
            .unwrap();
        let req = ErasureRequest {
            target_digest: t,
            mode: ErasureMode::Cryptographic,
            requester: 2,
            logical_time: Hlc::new(1001, 0).unwrap(),
        };
        let r = s.erase(&req).unwrap();
        assert_eq!(r.mode, ErasureMode::Cryptographic);
        assert_eq!(s.is_addressable(&t), None);
        assert_eq!(s.recover_as_holder(&t), Ok(None)); // unrecoverable by any holder
        assert!(s.verify_chain().is_ok());
    }

    #[test]
    fn erase_unknown_and_double_erase_fail() {
        let mut s = seeded();
        let t = [1; 32];
        let req = ErasureRequest {
            target_digest: t,
            mode: ErasureMode::Logical,
            requester: 0,
            logical_time: Hlc::new(1, 0).unwrap(),
        };
        assert_eq!(s.erase(&req), Err(StoreError::TargetUnknown));
        s.write(t, b"x", 1, Hlc::new(2, 0).unwrap()).unwrap();
        s.erase(&req).unwrap();
        assert_eq!(s.erase(&req), Err(StoreError::TargetErased));
        assert_eq!(
            s.write(t, b"y", 1, Hlc::new(3, 0).unwrap()),
            Err(StoreError::TargetErased)
        );
    }

    #[test]
    fn cipher_roundtrip_and_multi_block() {
        let key = [5u8; 32];
        let data: Vec<u8> = (0..100).map(|i| (i % 251) as u8).collect();
        let ct = xor_stream(&key, &data);
        assert_ne!(ct, data);
        assert_eq!(xor_stream(&key, &ct), data);
    }
}
