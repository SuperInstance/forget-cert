//! Replica erasure scope: which replicas were instructed to erase, and
//! which the operator recorded as confirmed.
//!
//! This crate does not contact replicas, disks, backups, or snapshots.
//! `Instructed` means the operator recorded that the replica was told to
//! erase. `Confirmed` means the operator recorded a confirmation. Neither
//! label is proof that replica media was erased. `all_confirmed` is not a
//! disk or backup erasure claim.

use honest_core::sha256::Sha256;

/// Canonical magic for a replica-scope byte string.
pub const REPLICA_SCOPE_MAGIC: &[u8; 5] = b"FREPL";
/// Canonical replica-scope format version.
pub const REPLICA_SCOPE_VERSION: u8 = 1;

/// Domain tag for the replica-scope digest.
pub const DOM_REPLICA_SCOPE: &[u8] = b"forget-cert/replica-scope/v1";

/// What the operator recorded for one named replica.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum ReplicaStatus {
    /// The replica was instructed to erase. This is not confirmation.
    Instructed = 0,
    /// The operator recorded a confirmation. This crate did not observe
    /// the replica, and this is not disk or backup erasure.
    Confirmed = 1,
}

impl ReplicaStatus {
    /// Wire tag.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Parse a wire tag.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Instructed),
            1 => Some(Self::Confirmed),
            _ => None,
        }
    }

    /// Stable label.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Instructed => "instructed",
            Self::Confirmed => "confirmed",
        }
    }
}

/// One named replica and the status the operator recorded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReplicaNote {
    /// Operator-chosen replica identifier (a digest, not a network address).
    pub replica_id: [u8; 32],
    /// Instructed or confirmed. The two are not interchangeable.
    pub status: ReplicaStatus,
}

/// Why a replica scope could not be built or decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReplicaScopeError {
    /// The same replica id appears twice.
    DuplicateReplica,
    /// Truncated bytes.
    Truncated,
    /// Trailing bytes.
    Trailing,
    /// Bad magic.
    Magic,
    /// Unknown version.
    Version,
    /// Unknown status tag.
    Tag,
    /// Trailing digest does not match the body.
    DigestMismatch,
}

/// A receipt naming replica instructions for one erasure.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReplicaEraseScope {
    /// Target whose erasure the replicas were asked about.
    pub target_digest: [u8; 32],
    /// Digest of the erasure receipt this scope accompanies.
    pub erasure_receipt_digest: [u8; 32],
    /// Named replicas, in the order recorded.
    pub replicas: Vec<ReplicaNote>,
    /// SHA-256 over the canonical body.
    pub scope_digest: [u8; 32],
}

impl ReplicaEraseScope {
    /// Build a scope. Duplicate replica ids are refused.
    pub fn new(
        target_digest: [u8; 32],
        erasure_receipt_digest: [u8; 32],
        replicas: Vec<ReplicaNote>,
    ) -> Result<Self, ReplicaScopeError> {
        for i in 0..replicas.len() {
            for j in (i + 1)..replicas.len() {
                if replicas[i].replica_id == replicas[j].replica_id {
                    return Err(ReplicaScopeError::DuplicateReplica);
                }
            }
        }
        let mut scope = Self {
            target_digest,
            erasure_receipt_digest,
            replicas,
            scope_digest: [0; 32],
        };
        scope.scope_digest = scope.digest();
        Ok(scope)
    }

    /// Canonical body bytes, without the trailing digest.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(REPLICA_SCOPE_MAGIC);
        out.push(REPLICA_SCOPE_VERSION);
        out.extend_from_slice(&self.target_digest);
        out.extend_from_slice(&self.erasure_receipt_digest);
        out.extend_from_slice(&(self.replicas.len() as u32).to_be_bytes());
        for note in &self.replicas {
            out.extend_from_slice(&note.replica_id);
            out.push(note.status.tag());
        }
        out
    }

    /// Domain-separated digest of the canonical body.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest_parts(&[DOM_REPLICA_SCOPE, &self.encode()])
    }

    /// Body followed by the scope digest.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.encode();
        out.extend_from_slice(&self.digest());
        out
    }

    /// Decode a canonical byte string.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ReplicaScopeError> {
        if bytes.len() < 5 + 1 + 32 + 32 + 4 + 32 {
            return Err(ReplicaScopeError::Truncated);
        }
        if &bytes[..5] != REPLICA_SCOPE_MAGIC {
            return Err(ReplicaScopeError::Magic);
        }
        if bytes[5] != REPLICA_SCOPE_VERSION {
            return Err(ReplicaScopeError::Version);
        }
        let mut target = [0u8; 32];
        target.copy_from_slice(&bytes[6..38]);
        let mut receipt = [0u8; 32];
        receipt.copy_from_slice(&bytes[38..70]);
        let count = u32::from_be_bytes(bytes[70..74].try_into().unwrap()) as usize;
        let mut p = 74usize;
        let mut replicas = Vec::with_capacity(count);
        for _ in 0..count {
            if bytes.len() < p + 33 {
                return Err(ReplicaScopeError::Truncated);
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&bytes[p..p + 32]);
            p += 32;
            let status = ReplicaStatus::from_tag(bytes[p]).ok_or(ReplicaScopeError::Tag)?;
            p += 1;
            replicas.push(ReplicaNote {
                replica_id: id,
                status,
            });
        }
        if bytes.len() < p + 32 {
            return Err(ReplicaScopeError::Truncated);
        }
        let mut trail = [0u8; 32];
        trail.copy_from_slice(&bytes[p..p + 32]);
        p += 32;
        if bytes.len() != p {
            return Err(ReplicaScopeError::Trailing);
        }
        let scope = Self::new(target, receipt, replicas)?;
        if scope.scope_digest != trail {
            return Err(ReplicaScopeError::DigestMismatch);
        }
        Ok(scope)
    }

    /// How many replicas are labelled instructed.
    pub fn instructed_count(&self) -> usize {
        self.replicas
            .iter()
            .filter(|n| n.status == ReplicaStatus::Instructed)
            .count()
    }

    /// How many replicas are labelled confirmed.
    pub fn confirmed_count(&self) -> usize {
        self.replicas
            .iter()
            .filter(|n| n.status == ReplicaStatus::Confirmed)
            .count()
    }

    /// True only when the list is non-empty and every replica is labelled
    /// `Confirmed`. This is not disk, backup, or snapshot erasure.
    pub fn all_confirmed(&self) -> bool {
        !self.replicas.is_empty()
            && self
                .replicas
                .iter()
                .all(|n| n.status == ReplicaStatus::Confirmed)
    }
}
