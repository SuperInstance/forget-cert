//! Cryptographic erasure: the key is destroyed and no holder can reconstruct
//! the plaintext from the remaining chain. Also pins mode distinguishability.

use forget_cert::{
    verify_erasure, ErasureMode, ErasureReceipt, ErasureRequest, ErasureStore, ErasureVerdict,
    ErasureWitness, ForgedReason,
};
use honest_core::sha256::Sha256;
use weight_journal::Hlc;

const SEED: [u8; 32] = [42; 32];
const TARGET: [u8; 32] = [0x77; 32];
const PLAINTEXT: &[u8] = b"confidential memory cell";

fn crypto_erased() -> (ErasureStore<32>, ErasureReceipt) {
    let mut store = ErasureStore::<32>::new(SEED);
    store
        .write(TARGET, PLAINTEXT, 1, Hlc::new(1000, 0).unwrap())
        .unwrap();
    let receipt = store
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Cryptographic,
            requester: 7,
            logical_time: Hlc::new(1001, 0).unwrap(),
        })
        .unwrap();
    (store, receipt)
}

#[test]
fn key_is_destroyed_and_plaintext_unrecoverable() {
    let (store, receipt) = crypto_erased();

    // Invisible to the system...
    assert!(store.is_addressable(&TARGET).is_none());
    // ...and unrecoverable by ANY holder: the key slot was shredded.
    assert_eq!(store.recover_as_holder(&TARGET), Ok(None));

    // The receipt carries the shred witness.
    let (key_commitment, archive_digest) = match receipt.witness {
        ErasureWitness::KeyShred {
            key_commitment,
            archive_digest,
            ..
        } => (key_commitment, archive_digest),
        _ => panic!("wrong witness for cryptographic mode"),
    };

    // What remains in the archive is ciphertext, not the plaintext: its
    // digest differs from the plaintext's digest.
    let plaintext_digest = Sha256::digest_parts(&[PLAINTEXT]);
    assert_ne!(archive_digest, plaintext_digest);
    // The key commitment is one-way: it is not the plaintext digest either.
    assert_ne!(key_commitment, plaintext_digest);

    // The chain verifies and the verdict is the cryptographic one.
    assert!(store.verify_chain().is_ok());
    assert_eq!(
        verify_erasure(&receipt, &store),
        ErasureVerdict::ErasedCryptographic
    );
}

#[test]
fn modes_are_distinguishable_by_the_verifier() {
    // A logical erasure verifies as ErasedLogical, never as ErasedCryptographic.
    let mut ls = ErasureStore::<32>::new(SEED);
    ls.write(TARGET, PLAINTEXT, 1, Hlc::new(1000, 0).unwrap())
        .unwrap();
    let lr = ls
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Logical,
            requester: 7,
            logical_time: Hlc::new(1001, 0).unwrap(),
        })
        .unwrap();
    let lv = verify_erasure(&lr, &ls);
    assert_eq!(lv, ErasureVerdict::ErasedLogical);
    assert_ne!(lv, ErasureVerdict::ErasedCryptographic);

    // A cryptographic erasure verifies as ErasedCryptographic, never logical.
    let (cs, cr) = crypto_erased();
    let cv = verify_erasure(&cr, &cs);
    assert_eq!(cv, ErasureVerdict::ErasedCryptographic);
    assert_ne!(cv, ErasureVerdict::ErasedLogical);

    // Cross-mode: a logical receipt presented on a crypto-erased chain must
    // not verify as erased at all.
    let (cs2, _) = crypto_erased();
    let cross = ErasureReceipt {
        mode: ErasureMode::Logical,
        target_digest: TARGET,
        requester: 7,
        logical_time: Hlc::new(1001, 0).unwrap(),
        pre_root: cs2.chain().get(0).unwrap().hash, // record before the shred
        post_root: cs2.head_hash(),
        witness: ErasureWitness::LogicalTombstone {
            tombstone_index: 1,
            tombstone_hash: cs2.chain().get(1).unwrap().hash,
        },
        receipt_digest: [0; 32],
    };
    let cross = ErasureReceipt {
        receipt_digest: cross.digest(),
        ..cross
    };
    let v = verify_erasure(&cross, &cs2);
    assert!(
        !v.erased(),
        "cross-mode forgery must not verify as erased, got {:?}",
        v
    );
    assert_eq!(v, ErasureVerdict::Forged(ForgedReason::MarkerMismatch));
}
