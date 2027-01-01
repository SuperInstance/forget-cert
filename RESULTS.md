# RESULTS — forget-cert 0.2.0, stage 2 (real AEAD)

Date: 2027-01-01. Built in worktree
`/home/proart/tmp/wt-grok9-forget` on branch
`grok/grok9-forget-refine-20270101`. This run did not publish
(publish=false at gate time); root gated and published 0.2.0 on crates.io
(2027-01-01). 0.2.1 is a prose-hygiene patch; no code change.

PRE-REGISTRATION.md sha256
`ad76469f8578efc6022db8fc00b084d4c0da79a3e24175d87354b048a88d0112`
(frozen before the first stage-2 test; unchanged after the run).

## [measured] Test counts

| Gate | Result |
|---|---|
| `cargo test` (stable 1.99.1) | **59 passed / 0 failed** — 19 unit + 7 adversarial + 5 AEAD kills + 2 cryptographic + 3 golden/logical + 2 replay + 2 replica/ledger + 13 RFC 8439 + 5 tamper + 1 doctest |
| `cargo +1.70.0 test` | **59 passed / 0 failed** |
| Cargo.lock aside/restore | **byte-identical** — sha256 `628a81e156e582878d3143f98cc831c19558392af1a86aa668c514641c236223` before and after |
| `cargo +1.101.0 clippy --all-targets -- -D warnings` | **clean** |
| `cargo clippy --all-targets -- -D warnings` (stable) | **clean** |
| `cargo fmt --check` | **clean** |
| Deps | `weight-journal 0.1.2` + `honest-core 0.1.2` + `receipt-ledger 0.1.0`; AEAD is in-crate |
| `#![forbid(unsafe_code)]`, MSRV 1.70 | set and verified |

## [measured] RFC 8439 vectors

`tests/rfc8439.rs`: **13/13** fixtures matched.

- §2.1.1 quarter round
- §2.2.1 state quarter round
- §2.3.2 ChaCha20 block
- §2.4.2 ChaCha20 sunscreen
- §2.5.2 Poly1305 (`Cryptographic Forum Research Group` → tag `a8061dc1…0127a9`)
- §2.6.2 Poly1305 key generation
- §2.8.2 AEAD sunscreen (ciphertext and tag `1ae10b59…600691`)
- Appendix A.1 block vectors, A.2 encrypt, A.3 Poly1305 including reduction cases #5–#11, A.4 key generation, A.5 AEAD decryption

## [measured] Golden-pinned logical receipt (unchanged from 0.1.0)

Seed bytes 1..=32, target `0xa1*32`, content `golden record`, logical mode.
Write records still commit the plaintext digest, so the logical pins held:

- pre-root: `9147be5925a1a867f0683da0a53f886bce70d904270cb7c5776594fd453f1a87`
- post-root (= tombstone record hash): `0b19f86a29d5b2c49d9a672fc9b59150b845878e73f7eecfe804f6ead90366b9`
- receipt digest: `ae47d40f8046fe7a56329e3c64c6945c18d2b4d34a80b28983ac23db7cef5ac6`
- Two-run replay: byte-identical receipts and roots (`tests/replay.rs`).

Cryptographic archive digests changed with the AEAD layout. Replay checks
two-run equality, not a pinned stage-1 ciphertext hash.

## [measured] Frozen stage-1 kills

**Kill condition 1 — forged erasure verifies as erased: NOT TRIGGERED.**
All 7 negative controls kept their frozen tokens (`tests/adversarial.rs`,
`tests/tamper.rs`):

1. forged logical claim on a live, fully recoverable target → `Forged(MarkerMismatch)`
2. forged cryptographic claim on a live target → `Forged(MarkerMismatch)`
3. forged witness hash (receipt self-consistent) → `Forged(WitnessNotChainBound)`
4. forged post-root (receipt self-consistent) → `Forged(RootMismatch)`
5. erasure claim for an unknown target → rejected, not erased
6. concurrent-lane write reviving a tombstoned target → `NotErased(TargetRevived)`
7. witness redirected to the write record → `Forged(MarkerMismatch)`

**Kill condition 2 — modes not distinguishable: NOT TRIGGERED.**
`tests/crypto_unrecoverable.rs`: logical erasure verifies as `ErasedLogical`
only; cryptographic erasure verifies as `ErasedCryptographic` only; a
logical receipt presented on a crypto-erased chain → `Forged(MarkerMismatch)`.
Cryptographic erasure leaves the holder unable to recover
(`recover_as_holder → None`); logical erasure leaves the target invisible
to the system but holder-recoverable.

## [measured] Stage-2 AEAD kills

| Kill | Result |
|---|---|
| K-AEAD-1 RFC 8439 vectors | **13/13** matched |
| K-AEAD-2 tampered ciphertext | `recover_as_holder` → `AuthenticationFailed`; `is_addressable` → `None` |
| K-AEAD-3 key not destroyed | restore-key drill → `NotErased(TargetStillRecoverable)`, never erased |
| K-AEAD-4 forged erasure on live recoverable target | never `Erased` |
| K-AEAD-5 seven frozen controls | tokens unchanged |
| K-AEAD-6 wrong key, nonce, or AAD | `TagMismatch`; no plaintext returned |
| K-AEAD-7 replica instructed vs confirmed | instructed-only scope `all_confirmed == false`; empty list `all_confirmed == false` |
| K-AEAD-8 ledger mapping | `NotErased` and `Forged` are not `Accept`; unanchored verify is `Unanchored` |

## Threat-model disclosure (honest)

**What stage 2 proves.** Within the chain-bound state the store owns:
(a) the erasure record is present at the claimed index, chain-bound, and
carries the mode's domain-separated marker; (b) the receipt is
self-authenticating; (c) the hash chain is tamper-evident with exact-index
fault localization; (d) stored content is RFC 8439 ChaCha20-Poly1305
ciphertext bound to the target digest as AAD; (e) for cryptographic mode
the key slot is wiped to a shred pattern, the chain carries only SHA-256 of
the destroyed key, and the remaining archive is the authenticated
ciphertext named by the receipt. Without that content key, recovering the
plaintext from the archive is infeasible under the usual AEAD assumptions.
A tampered archive fails authentication.

**What it does NOT guarantee.**

- No erasure from real disks, backups, replicas, snapshots or crash logs —
  only from the chain-bound state the store owns.
- Key derivation is still deterministic from a master seed held by the
  store. A holder of the master seed can re-derive content keys. Stage 2
  replaces the toy XOR with real AEAD; it is not KMS/HSM custody.
- Replica scope receipts name replicas the operator labelled `Instructed`
  or `Confirmed`. The crate does not contact replicas. `Instructed` is not
  confirmation. `Confirmed` is an operator record, not observed media
  erasure. `all_confirmed` is not disk or backup erasure.
- Receipt-ledger rows attest the erasure receipt digest and the honest-core
  mapping of the verdict. Without an out-of-band anchor, ledger verify is
  `OK-UNANCHORED`.
- The live-view index is still kept off-chain.
- Cryptographic erasure does not remove the ciphertext.
- The in-crate AEAD matches the RFC 8439 vectors. It is not a formally
  audited constant-time implementation.
- Tensor ids remain 64-bit truncations of target digests.

## What stage 3 still needs

1. External KMS/HSM-backed key derivation so no in-process master seed
   re-derives keys.
2. Chain-protected live view (index derivable from the chain, or itself
   chained).
3. Observed replica, disk, and backup erasure — not only instructed-versus-
   confirmed labels.
4. Key rotation and re-wrap.
5. honest-core `Chain`/`Verifier` row-level anchoring of receipts.
