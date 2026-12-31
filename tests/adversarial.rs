//! NEGATIVE controls: forged "deleted" claims must never verify as erased.
//! Pre-registered kill condition: if any of these verifies as erased, the
//! primitive is unsound.

use forget_cert::{
    verify_erasure, ErasureMode, ErasureReceipt, ErasureRequest, ErasureStore, ErasureVerdict,
    ErasureWitness, ForgedReason, NotErasedReason,
};
use weight_journal::{Hlc, Kind, QuantFormat, Region};

const SEED: [u8; 32] = [7; 32];
const TARGET: [u8; 32] = [0x99; 32];

fn live_store() -> ErasureStore<32> {
    let mut s = ErasureStore::<32>::new(SEED);
    s.write(TARGET, b"still here", 1, Hlc::new(1000, 0).unwrap())
        .unwrap();
    s
}

/// Forge a receipt over the live store: witness points at an existing record,
/// roots match the real chain, and the receipt digest is recomputed so the
/// receipt is internally self-consistent. Only the CLAIM is false.
fn forged_receipt(
    store: &ErasureStore<32>,
    mode: ErasureMode,
    witness_index: u64,
    witness_hash: [u8; 32],
    post_root: [u8; 32],
) -> ErasureReceipt {
    let r = ErasureReceipt {
        mode,
        target_digest: TARGET,
        requester: 99,
        logical_time: Hlc::new(1001, 0).unwrap(),
        pre_root: if witness_index == 0 {
            weight_journal::GENESIS_HASH
        } else {
            store.chain().get(witness_index as usize - 1).unwrap().hash
        },
        post_root,
        witness: match mode {
            ErasureMode::Logical => ErasureWitness::LogicalTombstone {
                tombstone_index: witness_index,
                tombstone_hash: witness_hash,
            },
            ErasureMode::Cryptographic => ErasureWitness::KeyShred {
                shred_index: witness_index,
                shred_hash: witness_hash,
                key_commitment: [0; 32],
                archive_digest: [0; 32],
            },
        },
        receipt_digest: [0; 32],
    };
    ErasureReceipt {
        receipt_digest: r.digest(),
        ..r
    }
}

#[test]
fn forged_logical_claim_on_live_target_is_rejected() {
    let store = live_store(); // NO erasure executed; target fully recoverable
    assert!(store.is_addressable(&TARGET).is_some());
    let forged = forged_receipt(
        &store,
        ErasureMode::Logical,
        0,
        store.chain().get(0).unwrap().hash,
        store.head_hash(),
    );
    let v = verify_erasure(&forged, &store);
    assert!(
        !v.erased(),
        "KILL CONDITION: forged erasure verified as erased: {:?}",
        v
    );
    // The record at index 0 is a write, not a tombstone: the claim is false.
    assert_eq!(v, ErasureVerdict::Forged(ForgedReason::MarkerMismatch));
}

#[test]
fn forged_cryptographic_claim_on_live_target_is_rejected() {
    let store = live_store();
    let forged = forged_receipt(
        &store,
        ErasureMode::Cryptographic,
        0,
        store.chain().get(0).unwrap().hash,
        store.head_hash(),
    );
    let v = verify_erasure(&forged, &store);
    assert!(
        !v.erased(),
        "KILL CONDITION: forged crypto erasure verified as erased: {:?}",
        v
    );
    assert_eq!(v, ErasureVerdict::Forged(ForgedReason::MarkerMismatch));
}

#[test]
fn forged_receipt_with_wrong_witness_hash_is_rejected() {
    let store = live_store();
    let forged = forged_receipt(
        &store,
        ErasureMode::Logical,
        0,
        [0xde; 32], // not the record's real hash
        store.head_hash(),
    );
    let v = verify_erasure(&forged, &store);
    assert!(!v.erased());
    assert_eq!(
        v,
        ErasureVerdict::Forged(ForgedReason::WitnessNotChainBound)
    );
}

#[test]
fn forged_receipt_with_wrong_post_root_is_rejected() {
    let store = live_store();
    let forged = forged_receipt(
        &store,
        ErasureMode::Logical,
        0,
        store.chain().get(0).unwrap().hash,
        [0xbe; 32], // does not match the chain head
    );
    let v = verify_erasure(&forged, &store);
    assert!(!v.erased());
    assert_eq!(v, ErasureVerdict::Forged(ForgedReason::RootMismatch));
}

#[test]
fn receipt_claiming_erasure_of_unknown_target_is_rejected() {
    let store = live_store();
    let unknown = [0x00; 32];
    let forged = ErasureReceipt {
        mode: ErasureMode::Logical,
        target_digest: unknown,
        requester: 99,
        logical_time: Hlc::new(1001, 0).unwrap(),
        pre_root: weight_journal::GENESIS_HASH,
        post_root: store.head_hash(),
        witness: ErasureWitness::LogicalTombstone {
            tombstone_index: 0,
            tombstone_hash: store.chain().get(0).unwrap().hash,
        },
        receipt_digest: [0; 32],
    };
    let forged = ErasureReceipt {
        receipt_digest: forged.digest(),
        ..forged
    };
    let v = verify_erasure(&forged, &store);
    assert!(!v.erased());
}

#[test]
fn revival_after_tombstone_is_reported_not_erased() {
    // A logical erasure is executed, then another lane appends a write over
    // the same tensor region. The target is addressable again: the verifier
    // must say NotErased(TargetRevived), never ErasedLogical.
    let mut store = ErasureStore::<32>::new(SEED);
    store
        .write(TARGET, b"secret", 1, Hlc::new(1000, 0).unwrap())
        .unwrap();
    let receipt = store
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Logical,
            requester: 2,
            logical_time: Hlc::new(1001, 0).unwrap(),
        })
        .unwrap();
    assert_eq!(
        verify_erasure(&receipt, &store),
        ErasureVerdict::ErasedLogical
    );

    // Concurrent-lane write over the same tensor (chain stays valid).
    let tensor = u64::from_be_bytes(TARGET[..8].try_into().unwrap());
    store
        .chain_mut()
        .append(
            tensor,
            &[Region::new(0, 6).unwrap()],
            [0; 32],
            [1; 32],
            QuantFormat::F32,
            3,
            Hlc::new(1002, 0).unwrap().0,
            Kind::Write,
        )
        .unwrap();
    let v = verify_erasure(&receipt, &store);
    assert!(
        !v.erased(),
        "revived target must not verify as erased: {:?}",
        v
    );
    assert_eq!(v, ErasureVerdict::NotErased(NotErasedReason::TargetRevived));
}

#[test]
fn erasure_request_with_wrong_target_is_not_executed() {
    // Sanity: the store refuses to erase a target it does not hold, so a
    // receipt for it can never be produced honestly.
    let mut store = ErasureStore::<32>::new(SEED);
    store
        .write(TARGET, b"x", 1, Hlc::new(1, 0).unwrap())
        .unwrap();
    let r = store.erase(&ErasureRequest {
        target_digest: [0xff; 32],
        mode: ErasureMode::Logical,
        requester: 1,
        logical_time: Hlc::new(2, 0).unwrap(),
    });
    assert!(r.is_err());
    assert_eq!(store.len(), 1, "no erasure record appended");
}
