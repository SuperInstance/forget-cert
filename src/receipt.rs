//! Erasure requests and receipts: what was erased, how, and the proof that
//! binds the claim into the hash chain.
//!
//! A receipt is a fixed-layout, canonically encoded value. Its digest covers
//! every field, so any tampering — with the struct or with its bytes — is
//! detected at verification time.

use honest_core::sha256::Sha256;
use weight_journal::Hlc;

/// Canonical magic for a receipt byte string.
pub const RECEIPT_MAGIC: &[u8; 5] = b"FCERT";
/// Canonical receipt format version.
pub const RECEIPT_VERSION: u8 = 1;

/// Domain-separation prefixes for receipt-derived commitments. Every digest
/// in this crate that is not a plain content hash is tagged with one of these
/// so a receipt commitment can never be confused with another digest.
/// Tombstone marker domain: SHA-256 of this prefix || target digest marks a
/// record as a logical-erasure tombstone.
pub const DOM_TOMBSTONE: &[u8] = b"forget-cert/tombstone/v1";
/// Key-shred marker domain: SHA-256 of this prefix || target digest marks a
/// record as a cryptographic-erasure key-shred.
pub const DOM_KEY_SHRED: &[u8] = b"forget-cert/key-shred/v1";
/// Key-commitment domain (reserved; stage 2 still commits SHA-256 of the key).
pub const DOM_KEY_COMMIT: &[u8] = b"forget-cert/key-commitment/v1";
/// Shred-pattern domain: the value a key slot is wiped to on key-shred.
pub const DOM_SHRED_PATTERN: &[u8] = b"forget-cert/shred-pattern/v1";

/// How the target is erased. The two modes are different operations and the
/// verifier keeps them distinguishable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ErasureMode {
    /// Tombstone: the target becomes invisible to the system; the bytes may
    /// remain recoverable by a holder.
    Logical = 0,
    /// Key-shred: the target's content key is destroyed; the target becomes
    /// unrecoverable by any holder.
    Cryptographic = 1,
}

impl ErasureMode {
    /// Wire tag.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Parse a wire tag; `None` if unknown.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Logical),
            1 => Some(Self::Cryptographic),
            _ => None,
        }
    }

    /// Short canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Logical => "logical",
            Self::Cryptographic => "cryptographic",
        }
    }
}

/// An erasure ask: which record, by which mode, by whom, at what logical time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ErasureRequest {
    /// SHA-256 digest of the target record's content.
    pub target_digest: [u8; 32],
    /// Which erasure semantics the caller selects.
    pub mode: ErasureMode,
    /// Identifier of the party asking for erasure.
    pub requester: u32,
    /// Hybrid logical clock word of the request (join semantics: `max`).
    pub logical_time: Hlc,
}

/// The proof witness a receipt carries. Which witness appears is fixed by the
/// receipt's mode; the verifier rejects a witness that does not match the
/// claimed mode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErasureWitness {
    /// Logical erasure: the tombstone record appended to the chain.
    LogicalTombstone {
        /// Append index of the tombstone record.
        tombstone_index: u64,
        /// Chain digest of the tombstone record.
        tombstone_hash: [u8; 32],
    },
    /// Cryptographic erasure: the key-shred record and its commitments.
    KeyShred {
        /// Append index of the key-shred record.
        shred_index: u64,
        /// Chain digest of the key-shred record.
        shred_hash: [u8; 32],
        /// SHA-256 of the destroyed content key (one-way commitment; the key
        /// itself is never carried).
        key_commitment: [u8; 32],
        /// SHA-256 of the ciphertext that remains after the shred, proving
        /// what a holder is left with is unrecoverable bytes.
        archive_digest: [u8; 32],
    },
}

impl ErasureWitness {
    /// Wire tag of the witness.
    pub const fn tag(&self) -> u8 {
        match self {
            Self::LogicalTombstone { .. } => 0,
            Self::KeyShred { .. } => 1,
        }
    }

    /// The mode this witness belongs to.
    pub const fn mode(&self) -> ErasureMode {
        match self {
            Self::LogicalTombstone { .. } => ErasureMode::Logical,
            Self::KeyShred { .. } => ErasureMode::Cryptographic,
        }
    }
}

/// Length of the canonical receipt body for a given witness.
const fn witness_body_len(w: &ErasureWitness) -> usize {
    match w {
        ErasureWitness::LogicalTombstone { .. } => 8 + 32,
        ErasureWitness::KeyShred { .. } => 8 + 32 + 32 + 32,
    }
}

/// Why a receipt byte string failed to decode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// Too short for the declared witness.
    Truncated,
    /// More bytes than the canonical layout allows.
    Trailing,
    /// Bad magic.
    Magic,
    /// Unknown format version.
    Version,
    /// Unknown mode or witness tag.
    Tag,
    /// The trailing receipt digest does not match the body.
    DigestMismatch,
}

/// Stable wire code of a [`DecodeError`].
pub fn decode_error_kind(e: &DecodeError) -> &'static str {
    match e {
        DecodeError::Truncated => "FORGE-DECODE-TRUNCATED",
        DecodeError::Trailing => "FORGE-DECODE-TRAILING",
        DecodeError::Magic => "FORGE-DECODE-MAGIC",
        DecodeError::Version => "FORGE-DECODE-VERSION",
        DecodeError::Tag => "FORGE-DECODE-TAG",
        DecodeError::DigestMismatch => "FORGE-DECODE-DIGEST-MISMATCH",
    }
}

/// An erasure receipt: the record of an erasure operation, self-authenticating
/// and bound to the chain it was executed on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ErasureReceipt {
    /// Which erasure semantics was executed.
    pub mode: ErasureMode,
    /// SHA-256 digest of the erased target's content.
    pub target_digest: [u8; 32],
    /// Identifier of the party that asked for erasure.
    pub requester: u32,
    /// Logical time of the request.
    pub logical_time: Hlc,
    /// Chain head hash before the erasure record was appended.
    pub pre_root: [u8; 32],
    /// Chain head hash after the erasure record was appended.
    pub post_root: [u8; 32],
    /// The proof witness, fixed by the mode.
    pub witness: ErasureWitness,
    /// SHA-256 over the canonical body; any field tamper breaks it.
    pub receipt_digest: [u8; 32],
}

impl ErasureReceipt {
    /// Canonical body bytes (fixed layout, big-endian), without the trailing
    /// receipt digest.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body_len());
        out.extend_from_slice(RECEIPT_MAGIC);
        out.push(RECEIPT_VERSION);
        out.push(self.mode.tag());
        out.extend_from_slice(&self.target_digest);
        out.extend_from_slice(&self.requester.to_be_bytes());
        out.extend_from_slice(&self.logical_time.0.to_be_bytes());
        out.extend_from_slice(&self.pre_root);
        out.extend_from_slice(&self.post_root);
        out.push(self.witness.tag());
        match &self.witness {
            ErasureWitness::LogicalTombstone {
                tombstone_index,
                tombstone_hash,
            } => {
                out.extend_from_slice(&tombstone_index.to_be_bytes());
                out.extend_from_slice(tombstone_hash);
            }
            ErasureWitness::KeyShred {
                shred_index,
                shred_hash,
                key_commitment,
                archive_digest,
            } => {
                out.extend_from_slice(&shred_index.to_be_bytes());
                out.extend_from_slice(shred_hash);
                out.extend_from_slice(key_commitment);
                out.extend_from_slice(archive_digest);
            }
        }
        out
    }

    /// Canonical body length.
    pub fn body_len(&self) -> usize {
        5 + 1 + 1 + 32 + 4 + 8 + 32 + 32 + 1 + witness_body_len(&self.witness)
    }

    /// SHA-256 over the canonical body: the receipt's self-authenticating
    /// digest.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest_parts(&[&self.encode()])
    }

    /// Full canonical byte string: body followed by the receipt digest.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.encode();
        out.extend_from_slice(&self.digest());
        out
    }

    /// Decode a canonical byte string. Rejects length errors, bad magic,
    /// unknown tags, and a trailing digest that does not match the body.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < 5 + 1 + 1 + 32 + 4 + 8 + 32 + 32 + 1 + 8 + 32 + 32 {
            return Err(DecodeError::Truncated);
        }
        if &bytes[..5] != RECEIPT_MAGIC {
            return Err(DecodeError::Magic);
        }
        if bytes[5] != RECEIPT_VERSION {
            return Err(DecodeError::Version);
        }
        let mode = ErasureMode::from_tag(bytes[6]).ok_or(DecodeError::Tag)?;
        let mut p = 7usize;
        let take32 = |p: &mut usize| -> Result<[u8; 32], DecodeError> {
            if bytes.len() < *p + 32 {
                return Err(DecodeError::Truncated);
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(&bytes[*p..*p + 32]);
            *p += 32;
            Ok(d)
        };
        let target_digest = take32(&mut p)?;
        if bytes.len() < p + 4 {
            return Err(DecodeError::Truncated);
        }
        let requester = u32::from_be_bytes(bytes[p..p + 4].try_into().unwrap());
        p += 4;
        if bytes.len() < p + 8 {
            return Err(DecodeError::Truncated);
        }
        let logical_time = Hlc(u64::from_be_bytes(bytes[p..p + 8].try_into().unwrap()));
        p += 8;
        let pre_root = take32(&mut p)?;
        let post_root = take32(&mut p)?;
        if bytes.len() < p + 1 {
            return Err(DecodeError::Truncated);
        }
        let witness_tag = bytes[p];
        p += 1;
        let take64 = |p: &mut usize| -> Result<u64, DecodeError> {
            if bytes.len() < *p + 8 {
                return Err(DecodeError::Truncated);
            }
            let v = u64::from_be_bytes(bytes[*p..*p + 8].try_into().unwrap());
            *p += 8;
            Ok(v)
        };
        let witness = match (mode, witness_tag) {
            (ErasureMode::Logical, 0) => ErasureWitness::LogicalTombstone {
                tombstone_index: take64(&mut p)?,
                tombstone_hash: take32(&mut p)?,
            },
            (ErasureMode::Cryptographic, 1) => ErasureWitness::KeyShred {
                shred_index: take64(&mut p)?,
                shred_hash: take32(&mut p)?,
                key_commitment: take32(&mut p)?,
                archive_digest: take32(&mut p)?,
            },
            _ => return Err(DecodeError::Tag),
        };
        if bytes.len() < p + 32 {
            return Err(DecodeError::Truncated);
        }
        let mut trail = [0u8; 32];
        trail.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        if bytes.len() != p {
            return Err(DecodeError::Trailing);
        }
        let receipt = Self {
            mode,
            target_digest,
            requester,
            logical_time,
            pre_root,
            post_root,
            witness,
            receipt_digest: trail,
        };
        if receipt.digest() != trail {
            return Err(DecodeError::DigestMismatch);
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ErasureReceipt {
        ErasureReceipt {
            mode: ErasureMode::Logical,
            target_digest: [0xaa; 32],
            requester: 9,
            logical_time: Hlc::new(1234, 2).unwrap(),
            pre_root: [1; 32],
            post_root: [2; 32],
            witness: ErasureWitness::LogicalTombstone {
                tombstone_index: 3,
                tombstone_hash: [3; 32],
            },
            receipt_digest: [0; 32],
        }
    }

    #[test]
    fn mode_tags_roundtrip() {
        for m in [ErasureMode::Logical, ErasureMode::Cryptographic] {
            assert_eq!(ErasureMode::from_tag(m.tag()), Some(m));
        }
        assert_eq!(ErasureMode::from_tag(2), None);
    }

    #[test]
    fn witness_mode_is_fixed_by_variant() {
        let w = ErasureWitness::LogicalTombstone {
            tombstone_index: 0,
            tombstone_hash: [0; 32],
        };
        assert_eq!(w.mode(), ErasureMode::Logical);
        assert_eq!(w.tag(), 0);
        let w = ErasureWitness::KeyShred {
            shred_index: 0,
            shred_hash: [0; 32],
            key_commitment: [0; 32],
            archive_digest: [0; 32],
        };
        assert_eq!(w.mode(), ErasureMode::Cryptographic);
        assert_eq!(w.tag(), 1);
    }

    #[test]
    fn encode_digest_deterministic_and_roundtrip() {
        let mut r = sample();
        r.receipt_digest = r.digest();
        let b1 = r.to_bytes();
        let b2 = r.to_bytes();
        assert_eq!(b1, b2);
        let d = ErasureReceipt::from_bytes(&b1).unwrap();
        assert_eq!(d.receipt_digest, r.digest());
        assert_eq!(d.target_digest, r.target_digest);
        assert_eq!(d.logical_time, r.logical_time);
    }

    #[test]
    fn single_byte_tamper_fails_decode() {
        let mut r = sample();
        r.receipt_digest = r.digest();
        let mut b = r.to_bytes();
        let mid = b.len() / 2;
        b[mid] ^= 0x01;
        assert!(ErasureReceipt::from_bytes(&b).is_err());
    }

    #[test]
    fn witness_mode_mismatch_is_rejected_at_decode() {
        let mut r = sample();
        r.mode = ErasureMode::Cryptographic; // witness is still a tombstone
        r.receipt_digest = r.digest();
        let b = r.to_bytes();
        assert_eq!(ErasureReceipt::from_bytes(&b), Err(DecodeError::Tag));
    }

    #[test]
    fn truncated_and_trailing_rejected() {
        let mut r = sample();
        r.receipt_digest = r.digest();
        let b = r.to_bytes();
        assert_eq!(
            ErasureReceipt::from_bytes(&b[..b.len() - 1]),
            Err(DecodeError::Truncated)
        );
        let mut long = b.clone();
        long.push(0);
        assert_eq!(
            ErasureReceipt::from_bytes(&long),
            Err(DecodeError::Trailing)
        );
    }
}
