//! Two-run replay determinism: the same seed and operation sequence produce
//! byte-identical receipts and chain roots across runs.

use forget_cert::{
    verify_erasure, ErasureMode, ErasureReceipt, ErasureRequest, ErasureStore, ErasureVerdict,
};
use weight_journal::Hlc;

const SEED: [u8; 8] = [0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89];
const TARGET: [u8; 32] = [0x55; 32];

fn run_once() -> (ErasureStore<32>, ErasureReceipt) {
    let seed: [u8; 32] = {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&SEED);
        s
    };
    let mut store = ErasureStore::<32>::new(seed);
    store
        .write(TARGET, b"replay determinism", 1, Hlc::new(5000, 0).unwrap())
        .unwrap();
    let receipt = store
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Cryptographic,
            requester: 13,
            logical_time: Hlc::new(5001, 1).unwrap(),
        })
        .unwrap();
    (store, receipt)
}

#[test]
fn two_runs_are_byte_identical() {
    let (store_a, receipt_a) = run_once();
    let (store_b, receipt_b) = run_once();

    assert_eq!(
        receipt_a, receipt_b,
        "receipts must be identical across runs"
    );
    assert_eq!(
        receipt_a.to_bytes(),
        receipt_b.to_bytes(),
        "receipt byte strings must be identical"
    );
    assert_eq!(
        store_a.head_hash(),
        store_b.head_hash(),
        "chain roots must be identical"
    );
    assert_eq!(
        receipt_a.pre_root,
        store_a.chain().get(0).unwrap().hash,
        "pre-root binds to the write record"
    );

    // Both runs verify identically.
    let va = verify_erasure(&receipt_a, &store_a);
    let vb = verify_erasure(&receipt_b, &store_b);
    assert_eq!(va, vb);
    assert_eq!(va, ErasureVerdict::ErasedCryptographic);
}

#[test]
fn receipt_bytes_decode_to_same_receipt() {
    let (_, receipt) = run_once();
    let bytes = receipt.to_bytes();
    let decoded: ErasureReceipt = ErasureReceipt::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, receipt);
}
