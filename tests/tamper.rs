//! Tamper drills: altering the chain or the receipt makes verify name the
//! exact fault.

use forget_cert::{
    verify_erasure, ErasureMode, ErasureReceipt, ErasureRequest, ErasureStore, ErasureVerdict,
    ErasureWitness, ForgedReason,
};
use weight_journal::Hlc;

const SEED: [u8; 32] = [11; 32];
const TARGET: [u8; 32] = [0x33; 32];

fn erased_store() -> (ErasureStore<32>, ErasureReceipt) {
    let mut s = ErasureStore::<32>::new(SEED);
    s.write(TARGET, b"tamper me", 1, Hlc::new(1000, 0).unwrap())
        .unwrap();
    let r = s
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Logical,
            requester: 4,
            logical_time: Hlc::new(1001, 0).unwrap(),
        })
        .unwrap();
    (s, r)
}

#[test]
fn chain_tamper_is_localized_to_exact_record() {
    let (mut s, r) = erased_store();
    // Single-byte tamper with the tombstone record (index 1).
    s.chain_mut().get_mut(1).unwrap().record.new_digest[7] ^= 0x01;
    match verify_erasure(&r, &s) {
        ErasureVerdict::Forged(ForgedReason::ChainTampered { index }) => {
            assert_eq!(index, 1, "tamper must be named at the exact record");
        }
        other => panic!("expected ChainTampered{{1}}, got {:?}", other),
    }
}

#[test]
fn chain_tamper_on_write_record_is_localized() {
    let (mut s, r) = erased_store();
    s.chain_mut().get_mut(0).unwrap().record.old_digest[0] ^= 0xff;
    match verify_erasure(&r, &s) {
        ErasureVerdict::Forged(ForgedReason::ChainTampered { index }) => {
            assert_eq!(index, 0);
        }
        other => panic!("expected ChainTampered{{0}}, got {:?}", other),
    }
}

#[test]
fn receipt_field_tamper_is_named() {
    let (s, mut r) = erased_store();
    // Alter a receipt field without recomputing the digest.
    r.requester = 1234;
    assert_eq!(
        verify_erasure(&r, &s),
        ErasureVerdict::Forged(ForgedReason::ReceiptDigestMismatch)
    );

    // Alter the target digest.
    let (s2, mut r2) = erased_store();
    r2.target_digest = [0xee; 32];
    assert_eq!(
        verify_erasure(&r2, &s2),
        ErasureVerdict::Forged(ForgedReason::ReceiptDigestMismatch)
    );
}

#[test]
fn receipt_byte_tamper_fails_decode() {
    let (_, r) = erased_store();
    let bytes = r.to_bytes();
    for i in [0, 6, 12, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[i] ^= 0x01;
        assert!(
            ErasureReceipt::from_bytes(&bad).is_err(),
            "byte tamper at {} must fail decode",
            i
        );
    }
}

#[test]
fn witness_tamper_to_other_record_is_named() {
    let (s, r) = erased_store();
    // Point the witness at the write record (index 0) instead of the
    // tombstone (index 1), keeping the receipt self-consistent.
    let write_hash = s.chain().get(0).unwrap().hash;
    let forged = ErasureReceipt {
        pre_root: weight_journal::GENESIS_HASH,
        // Internally consistent: post_root equals the claimed witness hash.
        // Only the CLAIM is false — index 0 is a write record, not a
        // tombstone.
        post_root: write_hash,
        witness: ErasureWitness::LogicalTombstone {
            tombstone_index: 0,
            tombstone_hash: write_hash,
        },
        receipt_digest: [0; 32],
        ..r
    };
    let forged = ErasureReceipt {
        receipt_digest: forged.digest(),
        ..forged
    };
    let v = verify_erasure(&forged, &s);
    assert!(!v.erased());
    assert_eq!(v, ErasureVerdict::Forged(ForgedReason::MarkerMismatch));
}
