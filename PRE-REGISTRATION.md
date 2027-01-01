# forget-cert 0.2.0 — PRE-REGISTRATION (stage 2)

Written before the first stage-2 test run. Stage-1 sources are the published
0.1.0 snapshot. No stage-2 AEAD test has been run. Kill tokens below are not
re-tuned after measurement.

## Frozen stage-1 kill tokens

These seven negative controls keep the verdicts recorded in RESULTS.md for
0.1.0. A different token is a failed freeze, even if the claim is still
rejected.

1. Forged logical claim on a live, fully recoverable target → `Forged(MarkerMismatch)`.
2. Forged cryptographic claim on a live target → `Forged(MarkerMismatch)`.
3. Forged witness hash (receipt self-consistent) → `Forged(WitnessNotChainBound)`.
4. Forged post-root (receipt self-consistent) → `Forged(RootMismatch)`.
5. Erasure claim for an unknown target → rejected, not erased (`!verdict.erased()`).
6. Concurrent-lane write reviving a tombstoned target → `NotErased(TargetRevived)`.
7. Witness redirected to the write record → `Forged(MarkerMismatch)`.

Kill condition 1 (stage 1): a forged erasure on a live or recoverable target
never verifies as `ErasedLogical` or `ErasedCryptographic`.

Kill condition 2 (stage 1): logical and cryptographic modes stay
distinguishable. A logical receipt never verifies as `ErasedCryptographic`,
and the reverse. Cross-mode presentation of a logical receipt on a
crypto-erased chain → `Forged(MarkerMismatch)`, never erased.

Golden logical pins (seed bytes 1..=32, target `0xa1*32`, content
`golden record`) stay:

- pre-root `9147be5925a1a867f0683da0a53f886bce70d904270cb7c5776594fd453f1a87`
- post-root `0b19f86a29d5b2c49d9a672fc9b59150b845878e73f7eecfe804f6ead90366b9`
- receipt digest `ae47d40f8046fe7a56329e3c64c6945c18d2b4d34a80b28983ac23db7cef5ac6`

## New stage-2 AEAD kills

K-AEAD-1. RFC 8439 vectors. The pure-Rust ChaCha20-Poly1305 implementation
must match the RFC 8439 fixtures included in this crate: §2.1.1 quarter
round, §2.2.1 state quarter round, §2.3.2 block, §2.4.2 ChaCha20 sunscreen,
§2.5.2 Poly1305, §2.6.2 Poly1305 key generation, §2.8.2 AEAD, and the
Appendix A vectors used as fixtures (ChaCha20 block/encrypt, Poly1305
including reduction cases #5–#11, Poly1305 key generation, AEAD decryption).
Any mismatch kills the AEAD claim.

K-AEAD-2. Tampered ciphertext fails authentication. On a live target, flip
one archive byte. `recover_as_holder` returns `Err(AuthenticationFailed)`.
`is_addressable` returns `None`. Neither path returns the original
plaintext.

K-AEAD-3. Key not destroyed → `NotErased`. After a cryptographic erase that
verifies `ErasedCryptographic`, restore the content key with the drill.
`verify_erasure` returns `NotErased(TargetStillRecoverable)`, never
`ErasedCryptographic` or `ErasedLogical`.

K-AEAD-4. Forged erasure on a live or recoverable target never verifies
`Erased`. Controls 1 and 2 above remain the named cases. The holder view of
that live target still recovers the plaintext.

K-AEAD-5. The seven frozen stage-1 controls still produce the tokens listed
above.

K-AEAD-6. Authentication binds key, nonce, and AAD. Opening with the wrong
key, a flipped nonce, or a different AAD fails. The open path does not
return plaintext on tag mismatch.

K-AEAD-7. Replica scope is instructed-versus-confirmed. A scope whose
replicas are only `Instructed` does not report `all_confirmed`. `Instructed`
is not `Confirmed`. `all_confirmed` is not a disk, backup, or snapshot
erasure claim. An empty replica list does not report `all_confirmed`.

K-AEAD-8. Receipt-ledger mapping does not upgrade a negative verdict.
`NotErased` and `Forged` map to a ledger receipt whose honest-core verdict
is not `Accept`. Ledger verify without an out-of-band anchor is
`Unanchored`, never reported as a plain OK.

## Verdict semantics, frozen

The four verdicts keep their stage-1 meanings:

- `ErasedLogical`: tombstone chain-bound; target invisible to the system;
  a holder may still recover the plaintext.
- `ErasedCryptographic`: key-shred chain-bound; the content key slot holds
  the shred pattern; the remaining archive is the authenticated ciphertext
  named by the receipt. Stage 2 rests this verdict on real AEAD plus key
  destruction inside the store.
- `NotErased(reason)`: the receipt is consistent, but the chain or store
  still shows the target addressable, revived, or recoverable.
- `Forged(reason)`: an integrity check failed.

Modes never cross-verify.

## Threat model frozen for the claim

Covered, if the kills hold: chain-bound erasure inside the store; real
ChaCha20-Poly1305 (RFC 8439) for stored content; key destruction on
cryptographic erase; authentication failure on tampered ciphertext;
replica receipts that name instructed versus confirmed without contacting
replicas; receipt-ledger rows for the verdict.

Not covered, and not claimed: KMS/HSM key custody; master-seed holders can
still re-derive content keys; disk, backup, snapshot, crash-log, and
replica-media erasure; confirmation that a replica actually erased;
constant-time certification of this pure-Rust AEAD; chain-protected live
index.

## Gates, frozen

`cargo test` on stable; `cargo +1.70.0 test` with `Cargo.lock` moved aside
and restored; `cargo +1.101.0 clippy --all-targets -- -D warnings`;
`cargo fmt --check`. `#![forbid(unsafe_code)]`. AEAD has zero third-party
crypto dependencies. This session does not publish.
