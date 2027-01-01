//! Additive replica scope and receipt-ledger mapping. Neither claims disk
//! or backup erasure.

use forget_cert::{
    ledger_accepts, to_honest_verdict, to_ledger_receipt, verify_erasure, ErasureMode,
    ErasureRequest, ErasureStore, ErasureVerdict, ReplicaEraseScope, ReplicaNote, ReplicaStatus,
};
use receipt_ledger::{Ledger, Outcome};
use weight_journal::Hlc;

const SEED: [u8; 32] = [8; 32];
const TARGET: [u8; 32] = [0x19; 32];

fn crypto_receipt() -> (ErasureStore<16>, forget_cert::ErasureReceipt) {
    let mut store = ErasureStore::<16>::new(SEED);
    store
        .write(TARGET, b"ledger note", 1, Hlc::new(50, 0).unwrap())
        .unwrap();
    let receipt = store
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Cryptographic,
            requester: 1,
            logical_time: Hlc::new(51, 0).unwrap(),
        })
        .unwrap();
    (store, receipt)
}

#[test]
fn k_aead_7_instructed_is_not_confirmed() {
    let (_store, receipt) = crypto_receipt();
    let instructed = ReplicaEraseScope::new(
        TARGET,
        receipt.receipt_digest,
        vec![
            ReplicaNote {
                replica_id: [1; 32],
                status: ReplicaStatus::Instructed,
            },
            ReplicaNote {
                replica_id: [2; 32],
                status: ReplicaStatus::Instructed,
            },
        ],
    )
    .unwrap();
    assert_eq!(instructed.instructed_count(), 2);
    assert_eq!(instructed.confirmed_count(), 0);
    assert!(
        !instructed.all_confirmed(),
        "Instructed must not count as Confirmed"
    );
    assert_eq!(ReplicaStatus::Instructed.name(), "instructed");
    assert_ne!(ReplicaStatus::Instructed, ReplicaStatus::Confirmed);

    let decoded = ReplicaEraseScope::from_bytes(&instructed.to_bytes()).unwrap();
    assert_eq!(decoded, instructed);

    let empty = ReplicaEraseScope::new(TARGET, receipt.receipt_digest, vec![]).unwrap();
    assert!(!empty.all_confirmed());

    let confirmed = ReplicaEraseScope::new(
        TARGET,
        receipt.receipt_digest,
        vec![ReplicaNote {
            replica_id: [1; 32],
            status: ReplicaStatus::Confirmed,
        }],
    )
    .unwrap();
    assert!(confirmed.all_confirmed());
    // Recorded confirmation is still not a disk or backup erasure claim.
    assert_eq!(confirmed.confirmed_count(), 1);
}

#[test]
fn k_aead_8_ledger_does_not_upgrade_negative_verdicts() {
    let (store, receipt) = crypto_receipt();
    let erased = verify_erasure(&receipt, &store);
    assert_eq!(erased, ErasureVerdict::ErasedCryptographic);
    let row = to_ledger_receipt(&receipt, &erased);
    assert_eq!(row.actor, "forget-cert");
    assert_eq!(row.action_kind, "ERASED-CRYPTOGRAPHIC");
    assert!(ledger_accepts(row.verdict));
    assert_eq!(row.payload_digest, receipt.receipt_digest);

    let mut ledger = Ledger::new();
    ledger.push(row).unwrap();
    match ledger.verify(None).unwrap() {
        Outcome::Unanchored { records } => assert_eq!(records, 1),
        other => panic!("unanchored verify must be Unanchored, got {:?}", other),
    }

    let not_erased =
        ErasureVerdict::NotErased(forget_cert::NotErasedReason::TargetStillRecoverable);
    let forged = ErasureVerdict::Forged(forget_cert::ForgedReason::MarkerMismatch);
    for verdict in [not_erased, forged] {
        let row = to_ledger_receipt(&receipt, &verdict);
        assert!(
            !ledger_accepts(row.verdict),
            "negative verdict upgraded to Accept: {:?}",
            verdict
        );
        assert_eq!(row.verdict, to_honest_verdict(&verdict));
        assert_ne!(row.action_kind, "ERASED-CRYPTOGRAPHIC");
    }
}
