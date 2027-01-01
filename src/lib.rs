//! # forget-cert
//!
//! Verifiable deletion receipts for persistent records, with logical and
//! cryptographic erasure modes.
//!
//! Persistent systems forget in two different ways, and a bare `rm` proves
//! neither:
//!
//! - **Logical erasure** makes the targeted state *invisible to the system*
//!   (tombstoned), but the bytes may remain recoverable by a holder.
//! - **Cryptographic erasure** makes the targeted state *unrecoverable by any
//!   holder*: the content key is destroyed (key-shred), and the receipt
//!   carries a chain-bound commitment proving the key material is gone.
//!
//! Every erasure is a receipted operation on an append-only hash chain
//! (`weight-journal`): the receipt records the mode, the target digest, the
//! pre-state chain root, the post-state chain root, and a proof witness bound
//! into the chain. A regulator verifies the claim with `verify_erasure`,
//! which returns a typed verdict — never a bare pass/fail.
//!
//! # What the crate does
//!
//! - `ErasureRequest`: {target digest, mode, requester, logical time}.
//! - `ErasureReceipt`: mode, target, pre/post chain roots, proof witness,
//!   canonical encoding and a self-authenticating receipt digest.
//! - `ErasureStore`: a persistent record store whose writes are chain-bound
//!   and whose erasures append tombstone (logical) or key-shred
//!   (cryptographic) records.
//! - `verify_erasure`: confirms the receipt against the chain and returns
//!   `ErasureVerdict::ErasedLogical`, `ErasureVerdict::ErasedCryptographic`,
//!   `ErasureVerdict::NotErased` or `ErasureVerdict::Forged`, each negative
//!   verdict naming its reason.
//! - `to_honest_verdict`: maps the verdict onto the closed `honest-core`
//!   decision vocabulary.
//!
//! # What it does not do
//!
//! It does not erase from real disks, backups, replicas or crash logs; it
//! proves erasure *within the chain-bound state it owns*. Stage 2 stores
//! content under ChaCha20-Poly1305 (RFC 8439). Cryptographic erasure means
//! the content key is destroyed and the remaining archive is authenticated
//! ciphertext. A master-seed holder can still re-derive content keys: KMS
//! custody is not implemented. Replica receipts, when used, name instructed
//! versus confirmed and do not prove replica-media erasure. See README.md
//! and RESULTS.md.
//!
//! # Example
//!
//! ```
//! use forget_cert::{ErasureMode, ErasureRequest, ErasureStore, ErasureVerdict, verify_erasure};
//! use weight_journal::{Hlc};
//!
//! let seed = [7u8; 32];
//! let mut store = ErasureStore::<32>::new(seed);
//! let target = [0xab; 32];
//! store.write(target, b"patient note", 1, Hlc::new(1000, 0).unwrap()).unwrap();
//!
//! let req = ErasureRequest {
//!     target_digest: target,
//!     mode: ErasureMode::Logical,
//!     requester: 42,
//!     logical_time: Hlc::new(1001, 0).unwrap(),
//! };
//! let receipt = store.erase(&req).unwrap();
//!
//! assert_eq!(verify_erasure(&receipt, &store), ErasureVerdict::ErasedLogical);
//! assert!(store.is_addressable(&target).is_none()); // invisible to the system
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aead;
pub mod ledger;
pub mod receipt;
pub mod replica;
pub mod store;
pub mod verify;

pub use aead::{open as aead_open, seal as aead_seal, AeadError};
pub use ledger::{ledger_accepts, to_ledger_receipt, LEDGER_ACTOR};
pub use receipt::{
    decode_error_kind, DecodeError, ErasureMode, ErasureReceipt, ErasureRequest, ErasureWitness,
    RECEIPT_MAGIC, RECEIPT_VERSION,
};
pub use replica::{
    ReplicaEraseScope, ReplicaNote, ReplicaScopeError, ReplicaStatus, REPLICA_SCOPE_MAGIC,
    REPLICA_SCOPE_VERSION,
};
pub use store::{shred_marker, shred_pattern, tombstone_marker, ErasureStore, StoreError};
pub use verify::{
    to_honest_verdict, verify_erasure, ErasureVerdict, ForgedReason, NotErasedReason,
};
