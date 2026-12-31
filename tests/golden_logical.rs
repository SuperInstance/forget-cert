//! Golden-pinned erasure receipt and logical-deletion invisibility.
//!
//! The golden values are pinned from a fixed seed and a fixed operation
//! sequence; any change to encoding, hashing or chain layout breaks them.

use forget_cert::{
    verify_erasure, ErasureMode, ErasureReceipt, ErasureRequest, ErasureStore, ErasureVerdict,
    ErasureWitness,
};
use weight_journal::Hlc;

/// Fixed seed for the golden run: bytes 1..=32.
const SEED: [u8; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];

/// Fixed target content digest.
const TARGET: [u8; 32] = [0xa1; 32];

fn golden_store() -> (ErasureStore<32>, ErasureReceipt) {
    let mut store = ErasureStore::<32>::new(SEED);
    store
        .write(
            TARGET,
            b"golden record",
            1,
            Hlc::new(1_700_000_000_000, 0).unwrap(),
        )
        .unwrap();
    let receipt = store
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Logical,
            requester: 42,
            logical_time: Hlc::new(1_700_000_000_001, 0).unwrap(),
        })
        .unwrap();
    (store, receipt)
}

#[test]
fn golden_receipt_is_pinned() {
    let (store, receipt) = golden_store();
    // Pinned golden values (hex) for the fixed seed above.
    const GOLDEN_PRE_ROOT: &str =
        "9147be5925a1a867f0683da0a53f886bce70d904270cb7c5776594fd453f1a87";
    const GOLDEN_POST_ROOT: &str =
        "0b19f86a29d5b2c49d9a672fc9b59150b845878e73f7eecfe804f6ead90366b9";
    const GOLDEN_RECEIPT_DIGEST: &str =
        "ae47d40f8046fe7a56329e3c64c6945c18d2b4d34a80b28983ac23db7cef5ac6";
    const GOLDEN_TOMBSTONE_HASH: &str =
        "0b19f86a29d5b2c49d9a672fc9b59150b845878e73f7eecfe804f6ead90366b9";

    let hex = |d: &[u8; 32]| -> String { d.iter().map(|b| format!("{:02x}", b)).collect() };
    let tomb_hash = match receipt.witness {
        ErasureWitness::LogicalTombstone { tombstone_hash, .. } => tombstone_hash,
        _ => panic!("wrong witness"),
    };
    assert_eq!(hex(&receipt.pre_root), GOLDEN_PRE_ROOT);
    assert_eq!(hex(&receipt.post_root), GOLDEN_POST_ROOT);
    assert_eq!(hex(&receipt.receipt_digest), GOLDEN_RECEIPT_DIGEST);
    assert_eq!(hex(&tomb_hash), GOLDEN_TOMBSTONE_HASH);
    assert_eq!(
        receipt.post_root, tomb_hash,
        "the tombstone is the last record: post-root equals its hash"
    );
    assert_eq!(
        verify_erasure(&receipt, &store),
        ErasureVerdict::ErasedLogical
    );
}

#[test]
fn golden_receipt_bytes_roundtrip() {
    let (_, receipt) = golden_store();
    let bytes = receipt.to_bytes();
    let decoded = ErasureReceipt::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, receipt);
}

#[test]
fn logical_deletion_is_invisible_but_holder_recoverable() {
    let (store, receipt) = golden_store();

    // Invisible to the system:
    assert!(store.is_addressable(&TARGET).is_none());

    // Still recoverable by a holder (logical erasure does not destroy bytes):
    assert_eq!(
        store.recover_as_holder(&TARGET),
        Ok(Some(b"golden record".to_vec()))
    );

    // The tombstone is chain-bound: the record at the claimed index carries
    // the tombstone marker and links to the pre-state root.
    let slot = store
        .chain()
        .get(receipt_witness_index(&receipt) as usize)
        .unwrap();
    assert_eq!(
        slot.record.new_digest,
        forget_cert::tombstone_marker(&TARGET)
    );
    assert_eq!(slot.record.prev_hash, receipt.pre_root);

    // Verdict is the logical one, and the honest-core mapping accepts.
    assert_eq!(
        verify_erasure(&receipt, &store),
        ErasureVerdict::ErasedLogical
    );
    let hv = forget_cert::to_honest_verdict(&verify_erasure(&receipt, &store));
    assert!(hv.accepted());
}

fn receipt_witness_index(receipt: &ErasureReceipt) -> u64 {
    match receipt.witness {
        ErasureWitness::LogicalTombstone {
            tombstone_index, ..
        } => tombstone_index,
        ErasureWitness::KeyShred { shred_index, .. } => shred_index,
    }
}
