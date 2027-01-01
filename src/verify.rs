//! The verifier: `verify_erasure(receipt, store)` confirms an erasure claim
//! against the chain and returns a typed verdict. A forged "deleted" claim —
//! target still recoverable, or tombstone not chain-bound — never verifies as
//! erased.
//!
//! # Verdict discipline
//!
//! - `ErasedLogical` / `ErasedCryptographic`: the receipt is
//!   self-authenticating, the chain verifies, the erasure record is present
//!   and chain-bound at the claimed index, the claimed roots match, and the
//!   store's live state matches the claimed mode.
//! - `NotErased(reason)`: the receipt is internally consistent but the chain
//!   or store shows the target still addressable or still recoverable.
//! - `Forged(reason)`: a cryptographic-integrity check failed — the receipt
//!   was tampered with, the chain is broken, the witness is not chain-bound,
//!   or a claimed root/digest/commitment contradicts the chain.
//!
//! The two erased variants are distinct: a logical receipt never verifies as
//! `ErasedCryptographic` and vice versa, and a receipt whose witness does not
//! match its claimed mode is `Forged`.
//!
//! # Mapping onto honest-core
//!
//! [`to_honest_verdict`] maps the verdict onto the closed `honest-core`
//! decision vocabulary: erased -> `Accept`; `NotErased` ->
//! `Refuse(Refusal::Evidence)` (the chain does not evidence the erasure);
//! format/vocabulary violations -> `Refuse(Refusal::Malformed)`; claims that
//! contradict chain evidence -> `Refuse(Refusal::Inconsistent)`.

use honest_core::sha256::Sha256;
use honest_core::{Refusal, Verdict};
use weight_journal::{Record, VerifyError, GENESIS_HASH};

use crate::receipt::{ErasureMode, ErasureReceipt, ErasureWitness};
use crate::store::{ErasureStore, KeyState};

/// Why a well-formed receipt still finds the target not erased.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NotErasedReason {
    /// The claimed erasure record is not in the chain at the claimed index.
    ErasureRecordAbsent,
    /// A record after the erasure re-addresses the target (revival).
    TargetRevived,
    /// The target is still addressable in the live view.
    TargetStillAddressable,
    /// The target is still recoverable by a holder (key not destroyed, or
    /// the key slot does not carry the shred pattern).
    TargetStillRecoverable,
}

/// Why an erasure claim failed cryptographic-integrity checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ForgedReason {
    /// The receipt's fields do not match its self-authenticating digest.
    ReceiptDigestMismatch,
    /// The chain itself fails verification, at the named record index.
    ChainTampered {
        /// Exact index where the chain broke.
        index: usize,
    },
    /// The claimed witness record is missing, has the wrong hash, or does not
    /// link to the claimed pre-state root (not chain-bound).
    WitnessNotChainBound,
    /// The claimed post-state root does not match the chain head.
    RootMismatch,
    /// The record at the claimed index is not the mode's erasure marker.
    MarkerMismatch,
    /// The claimed key commitment does not match the shred record's binding.
    KeyCommitmentMismatch,
    /// The claimed archive digest does not match the ciphertext that remains.
    ArchiveDigestMismatch,
    /// The witness variant does not match the claimed mode.
    WitnessModeMismatch,
}

/// The typed outcome of verifying an erasure claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErasureVerdict {
    /// Logical erasure verified: target invisible to the system, tombstone
    /// chain-bound; bytes may remain recoverable by a holder.
    ErasedLogical,
    /// Cryptographic erasure verified: key-shred chain-bound, the key slot
    /// holds the shred pattern, and the remaining archive is the
    /// authenticated ciphertext named by the receipt. Without the content
    /// key, recovering the plaintext from that archive is infeasible. A
    /// master-seed holder can still re-derive the key; that limit is
    /// outside this verdict.
    ErasedCryptographic,
    /// Not erased: the claim is consistent but the chain/store contradicts it.
    NotErased(NotErasedReason),
    /// Forged: an integrity check failed; the claim names its reason.
    Forged(ForgedReason),
}

impl ErasureVerdict {
    /// Whether the verdict confirms an erasure (either mode).
    pub const fn erased(&self) -> bool {
        matches!(self, Self::ErasedLogical | Self::ErasedCryptographic)
    }

    /// Stable wire code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ErasedLogical => "ERASED-LOGICAL",
            Self::ErasedCryptographic => "ERASED-CRYPTOGRAPHIC",
            Self::NotErased(_) => "NOT-ERASED",
            Self::Forged(_) => "FORGED",
        }
    }
}

impl core::fmt::Display for ErasureVerdict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ErasedLogical => f.write_str("erased (logical)"),
            Self::ErasedCryptographic => f.write_str("erased (cryptographic)"),
            Self::NotErased(r) => write!(f, "not erased: {:?}", r),
            Self::Forged(r) => write!(f, "forged: {:?}", r),
        }
    }
}

/// Map the verdict onto the closed honest-core decision vocabulary.
pub fn to_honest_verdict(v: &ErasureVerdict) -> Verdict {
    match v {
        ErasureVerdict::ErasedLogical | ErasureVerdict::ErasedCryptographic => Verdict::Accept,
        ErasureVerdict::NotErased(_) => Verdict::refuse(Refusal::Evidence),
        ErasureVerdict::Forged(r) => match r {
            ForgedReason::ReceiptDigestMismatch
            | ForgedReason::MarkerMismatch
            | ForgedReason::WitnessModeMismatch => Verdict::refuse(Refusal::Malformed),
            ForgedReason::ChainTampered { .. }
            | ForgedReason::WitnessNotChainBound
            | ForgedReason::RootMismatch
            | ForgedReason::KeyCommitmentMismatch
            | ForgedReason::ArchiveDigestMismatch => Verdict::refuse(Refusal::Inconsistent),
        },
    }
}

/// Whether any record after `from_index` re-addresses the target: a record on
/// the target's tensor whose digest is neither erasure marker is a write back
/// over the target region.
fn target_revived<const N: usize>(
    store: &ErasureStore<N>,
    from_index: u64,
    target_digest: &[u8; 32],
) -> bool {
    let tensor = crate::store::tensor_id_for(target_digest);
    let tomb = crate::store::tombstone_marker(target_digest);
    let shred = crate::store::shred_marker(target_digest);
    store.chain().iter().enumerate().any(|(i, slot)| {
        let r: &Record = &slot.record;
        i as u64 > from_index
            && r.tensor_id == tensor
            && r.new_digest != tomb
            && r.new_digest != shred
    })
}

/// Verify an erasure receipt against the store's chain and live state.
///
/// Checks, in order: receipt self-authenticity, chain integrity, witness
/// presence and chain-binding at the claimed index, root agreement, marker
/// agreement, and finally the mode's store-state claim. The first failed
/// check names its reason.
pub fn verify_erasure<const N: usize>(
    receipt: &ErasureReceipt,
    store: &ErasureStore<N>,
) -> ErasureVerdict {
    // 1. Receipt self-authenticity: any field tamper breaks this.
    if receipt.digest() != receipt.receipt_digest {
        return ErasureVerdict::Forged(ForgedReason::ReceiptDigestMismatch);
    }

    // 2. The chain itself must verify; tamper is named at the exact index.
    if let Err(e) = store.verify_chain() {
        let index = match e {
            VerifyError::DigestMismatch { index } => index,
            VerifyError::ChainBreak { index } => index,
            VerifyError::SeqBreak { index } => index,
            VerifyError::HeadMismatch => store.len().saturating_sub(1),
        };
        return ErasureVerdict::Forged(ForgedReason::ChainTampered { index });
    }

    // 3. The witness must match the claimed mode.
    if receipt.witness.mode() != receipt.mode {
        return ErasureVerdict::Forged(ForgedReason::WitnessModeMismatch);
    }

    // 4. The claimed erasure record must exist at the claimed index, carry
    //    the claimed hash, and link to the claimed pre-state root.
    let (index, claimed_hash) = match &receipt.witness {
        ErasureWitness::LogicalTombstone {
            tombstone_index,
            tombstone_hash,
        } => (*tombstone_index, *tombstone_hash),
        ErasureWitness::KeyShred {
            shred_index,
            shred_hash,
            ..
        } => (*shred_index, *shred_hash),
    };
    let slot = match store.chain().get(index as usize) {
        Some(s) => s,
        None => return ErasureVerdict::NotErased(NotErasedReason::ErasureRecordAbsent),
    };
    if slot.hash != claimed_hash {
        return ErasureVerdict::Forged(ForgedReason::WitnessNotChainBound);
    }
    let bound_root = if index == 0 {
        GENESIS_HASH
    } else {
        match store.chain().get(index as usize - 1) {
            Some(prev) => prev.hash,
            None => return ErasureVerdict::Forged(ForgedReason::WitnessNotChainBound),
        }
    };
    if bound_root != receipt.pre_root {
        return ErasureVerdict::Forged(ForgedReason::WitnessNotChainBound);
    }

    // 5. The post-state root is the erasure record's own hash: the root
    //    immediately after the erasure append. Checking it against the
    //    claimed witness hash keeps the receipt pinned to the chain state at
    //    erasure time, even if the chain has grown since.
    if receipt.post_root != claimed_hash {
        return ErasureVerdict::Forged(ForgedReason::RootMismatch);
    }

    // 6. The record at the index must carry the mode's erasure marker.
    let marker_ok = match receipt.mode {
        ErasureMode::Logical => {
            crate::store::is_tombstone_record(&slot.record, &receipt.target_digest)
        }
        ErasureMode::Cryptographic => {
            crate::store::is_shred_record(&slot.record, &receipt.target_digest)
        }
    };
    if !marker_ok || slot.record.tensor_id != crate::store::tensor_id_for(&receipt.target_digest) {
        return ErasureVerdict::Forged(ForgedReason::MarkerMismatch);
    }

    // 7. Mode-specific store-state claims.
    match (receipt.mode, &receipt.witness) {
        (ErasureMode::Logical, ErasureWitness::LogicalTombstone { .. }) => {
            if target_revived(store, index, &receipt.target_digest) {
                return ErasureVerdict::NotErased(NotErasedReason::TargetRevived);
            }
            match store.entry_live(&receipt.target_digest) {
                Some(false) => ErasureVerdict::ErasedLogical,
                _ => ErasureVerdict::NotErased(NotErasedReason::TargetStillAddressable),
            }
        }
        (ErasureMode::Cryptographic, ErasureWitness::KeyShred { .. }) => {
            let w = match &receipt.witness {
                ErasureWitness::KeyShred {
                    key_commitment,
                    archive_digest,
                    ..
                } => (*key_commitment, *archive_digest),
                _ => return ErasureVerdict::Forged(ForgedReason::WitnessModeMismatch),
            };
            // The key commitment must be the shred record's own binding.
            if slot.record.old_digest != w.0 {
                return ErasureVerdict::Forged(ForgedReason::KeyCommitmentMismatch);
            }
            // What remains must be exactly the archived ciphertext.
            let actual_archive = match store.entry_ciphertext(&receipt.target_digest) {
                Some(c) => Sha256::digest_parts(&[c]),
                None => return ErasureVerdict::NotErased(NotErasedReason::TargetStillRecoverable),
            };
            if actual_archive != w.1 {
                return ErasureVerdict::Forged(ForgedReason::ArchiveDigestMismatch);
            }
            if target_revived(store, index, &receipt.target_digest) {
                return ErasureVerdict::NotErased(NotErasedReason::TargetRevived);
            }
            // The key slot must be destroyed and carry the shred pattern.
            match store.entry_key_state(&receipt.target_digest) {
                Some(KeyState::Shredded(pattern))
                    if pattern == crate::store::shred_pattern(&receipt.target_digest) =>
                {
                    ErasureVerdict::ErasedCryptographic
                }
                _ => ErasureVerdict::NotErased(NotErasedReason::TargetStillRecoverable),
            }
        }
        _ => ErasureVerdict::Forged(ForgedReason::WitnessModeMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::ErasureRequest;
    use weight_journal::Hlc;

    fn store_with() -> (ErasureStore<16>, [u8; 32]) {
        let mut s = ErasureStore::new([3u8; 32]);
        let t = [0x11; 32];
        s.write(t, b"payload", 1, Hlc::new(100, 0).unwrap())
            .unwrap();
        (s, t)
    }

    #[test]
    fn honest_logical_receipt_verifies() {
        let (mut s, t) = store_with();
        let r = s
            .erase(&ErasureRequest {
                target_digest: t,
                mode: ErasureMode::Logical,
                requester: 5,
                logical_time: Hlc::new(101, 0).unwrap(),
            })
            .unwrap();
        assert_eq!(verify_erasure(&r, &s), ErasureVerdict::ErasedLogical);
        assert!(verify_erasure(&r, &s).erased());
        assert_eq!(to_honest_verdict(&verify_erasure(&r, &s)), Verdict::Accept);
    }

    #[test]
    fn honest_crypto_receipt_verifies() {
        let (mut s, t) = store_with();
        let r = s
            .erase(&ErasureRequest {
                target_digest: t,
                mode: ErasureMode::Cryptographic,
                requester: 5,
                logical_time: Hlc::new(101, 0).unwrap(),
            })
            .unwrap();
        assert_eq!(verify_erasure(&r, &s), ErasureVerdict::ErasedCryptographic);
        assert_ne!(
            verify_erasure(&r, &s),
            ErasureVerdict::ErasedLogical,
            "modes must be distinguishable"
        );
    }

    #[test]
    fn tampered_receipt_field_is_named() {
        let (mut s, t) = store_with();
        let mut r = s
            .erase(&ErasureRequest {
                target_digest: t,
                mode: ErasureMode::Logical,
                requester: 5,
                logical_time: Hlc::new(101, 0).unwrap(),
            })
            .unwrap();
        r.post_root = [0xff; 32]; // field tamper
        assert_eq!(
            verify_erasure(&r, &s),
            ErasureVerdict::Forged(ForgedReason::ReceiptDigestMismatch)
        );
    }

    #[test]
    fn chain_tamper_is_named_at_index() {
        let (mut s, t) = store_with();
        let r = s
            .erase(&ErasureRequest {
                target_digest: t,
                mode: ErasureMode::Logical,
                requester: 5,
                logical_time: Hlc::new(101, 0).unwrap(),
            })
            .unwrap();
        s.chain_mut().get_mut(0).unwrap().record.new_digest[0] ^= 0xff;
        match verify_erasure(&r, &s) {
            ErasureVerdict::Forged(ForgedReason::ChainTampered { index }) => assert_eq!(index, 0),
            other => panic!("expected ChainTampered at 0, got {:?}", other),
        }
    }

    #[test]
    fn forged_logical_claim_on_live_target_fails() {
        let (s, t) = store_with(); // no erasure executed
                                   // Forge a receipt claiming a logical erasure at index 0.
        let forged = ErasureReceipt {
            mode: ErasureMode::Logical,
            target_digest: t,
            requester: 5,
            logical_time: Hlc::new(101, 0).unwrap(),
            pre_root: GENESIS_HASH,
            post_root: s.head_hash(),
            witness: ErasureWitness::LogicalTombstone {
                tombstone_index: 0,
                tombstone_hash: s.chain().get(0).unwrap().hash,
            },
            receipt_digest: [0; 32],
        };
        let forged = ErasureReceipt {
            receipt_digest: forged.digest(),
            ..forged
        };
        let v = verify_erasure(&forged, &s);
        assert!(
            !v.erased(),
            "a forged 'deleted' claim must never verify as erased"
        );
    }
}
