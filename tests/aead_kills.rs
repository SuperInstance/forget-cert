//! Stage-2 AEAD kills. Tokens are frozen in PRE-REGISTRATION.md.

use forget_cert::aead::{open, seal, AeadError};
use forget_cert::{
    verify_erasure, ErasureMode, ErasureRequest, ErasureStore, ErasureVerdict, NotErasedReason,
    StoreError,
};
use weight_journal::Hlc;

const SEED: [u8; 32] = [21; 32];
const TARGET: [u8; 32] = [0x44; 32];
const PLAINTEXT: &[u8] = b"recoverable patient note";

fn live_store() -> ErasureStore<32> {
    let mut store = ErasureStore::<32>::new(SEED);
    store
        .write(TARGET, PLAINTEXT, 1, Hlc::new(1000, 0).unwrap())
        .unwrap();
    store
}

#[test]
fn k_aead_2_tampered_ciphertext_fails_authentication() {
    let mut store = live_store();
    assert_eq!(
        store.recover_as_holder(&TARGET),
        Ok(Some(PLAINTEXT.to_vec()))
    );
    let archive = store.archive_mut(&TARGET).unwrap();
    // Flip a ciphertext byte (after the 12-byte nonce).
    archive[12] ^= 0x01;
    assert_eq!(store.is_addressable(&TARGET), None);
    assert_eq!(
        store.recover_as_holder(&TARGET),
        Err(StoreError::AuthenticationFailed)
    );
}

#[test]
fn k_aead_3_key_not_destroyed_is_not_erased() {
    let mut store = live_store();
    let receipt = store
        .erase(&ErasureRequest {
            target_digest: TARGET,
            mode: ErasureMode::Cryptographic,
            requester: 3,
            logical_time: Hlc::new(1001, 0).unwrap(),
        })
        .unwrap();
    assert_eq!(
        verify_erasure(&receipt, &store),
        ErasureVerdict::ErasedCryptographic
    );
    assert_eq!(store.recover_as_holder(&TARGET), Ok(None));

    store.restore_key_drill(&TARGET).unwrap();
    let verdict = verify_erasure(&receipt, &store);
    assert!(
        !verdict.erased(),
        "KILL: key not destroyed verified as erased: {:?}",
        verdict
    );
    assert_eq!(
        verdict,
        ErasureVerdict::NotErased(NotErasedReason::TargetStillRecoverable)
    );
    assert_eq!(
        store.recover_as_holder(&TARGET),
        Ok(Some(PLAINTEXT.to_vec()))
    );
}

#[test]
fn k_aead_4_forged_erasure_on_live_recoverable_target_never_erased() {
    let store = live_store();
    assert_eq!(store.is_addressable(&TARGET), Some(PLAINTEXT.to_vec()));
    assert_eq!(
        store.recover_as_holder(&TARGET),
        Ok(Some(PLAINTEXT.to_vec()))
    );

    // The frozen adversarial controls already pin MarkerMismatch. This kill
    // additionally requires that a live recoverable target is not reported
    // erased under either mode when no erasure record exists.
    let live_hash = store.chain().get(0).unwrap().hash;
    for mode in [ErasureMode::Logical, ErasureMode::Cryptographic] {
        let forged = forget_cert::ErasureReceipt {
            mode,
            target_digest: TARGET,
            requester: 9,
            logical_time: Hlc::new(1001, 0).unwrap(),
            pre_root: weight_journal::GENESIS_HASH,
            post_root: live_hash,
            witness: match mode {
                ErasureMode::Logical => forget_cert::ErasureWitness::LogicalTombstone {
                    tombstone_index: 0,
                    tombstone_hash: live_hash,
                },
                ErasureMode::Cryptographic => forget_cert::ErasureWitness::KeyShred {
                    shred_index: 0,
                    shred_hash: live_hash,
                    key_commitment: [0; 32],
                    archive_digest: [0; 32],
                },
            },
            receipt_digest: [0; 32],
        };
        let forged = forget_cert::ErasureReceipt {
            receipt_digest: forged.digest(),
            ..forged
        };
        let verdict = verify_erasure(&forged, &store);
        assert!(
            !verdict.erased(),
            "KILL: forged erasure on live target verified as erased: {:?}",
            verdict
        );
    }
}

#[test]
fn k_aead_6_wrong_key_nonce_or_aad_fails_authentication() {
    let key = [3u8; 32];
    let nonce = [4u8; 12];
    let aad = b"target-a";
    let (ct, tag) = seal(&key, &nonce, aad, b"secret").unwrap();
    assert_eq!(open(&key, &nonce, aad, &ct, &tag).unwrap(), b"secret");

    let mut wrong_key = key;
    wrong_key[0] ^= 0x01;
    assert_eq!(
        open(&wrong_key, &nonce, aad, &ct, &tag),
        Err(AeadError::TagMismatch)
    );

    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 0x01;
    assert_eq!(
        open(&key, &wrong_nonce, aad, &ct, &tag),
        Err(AeadError::TagMismatch)
    );

    assert_eq!(
        open(&key, &nonce, b"target-b", &ct, &tag),
        Err(AeadError::TagMismatch)
    );
}

#[test]
fn overwrite_changes_nonce_and_still_opens() {
    let mut store = live_store();
    let first = store.archive_bytes(&TARGET).unwrap().to_vec();
    store
        .write(TARGET, b"second note", 1, Hlc::new(1002, 0).unwrap())
        .unwrap();
    let second = store.archive_bytes(&TARGET).unwrap();
    assert_ne!(
        &first[..12],
        &second[..12],
        "overwrite must not reuse the nonce"
    );
    assert_eq!(
        store.recover_as_holder(&TARGET),
        Ok(Some(b"second note".to_vec()))
    );
}
