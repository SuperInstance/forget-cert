# RESULTS — forget-cert 0.1.0, stage 1 (verifiable erasure)

Date: 2026-12-30. publish=false. Built only in `.research-cache/rnd/forget-cert/`.

## [measured] Test counts

| Gate | Result |
|---|---|
| `cargo test` (stable 1.99.1) | **36 passed / 0 failed** — 16 unit + 7 adversarial + 2 cryptographic + 3 golden/logical + 2 replay + 5 tamper + 1 doctest (7 binaries) |
| `cargo +1.70.0 test` | **36 passed / 0 failed** (7 binaries ok, 0 failures) |
| Cargo.lock aside/restore | **byte-identical** — sha256 `7eb7cae49a20b86af33e2b4a495206d7edc654f3adae83f355b3128c0c248ee3` before and after |
| `cargo clippy --all-targets -- -D warnings` | **clean** |
| `cargo fmt --check` | **clean** |
| Deps | `weight-journal 0.1.2` + `honest-core 0.1.2` only; zero new third-party deps |
| `#![forbid(unsafe_code)]`, MSRV 1.70 | set and verified |

## [measured] Golden-pinned receipt (fixed seed 1..=32, target `0xa1*32`, content "golden record", logical mode)

- pre-root (chain head after write): `9147be5925a1a867f0683da0a53f886bce70d904270cb7c5776594fd453f1a87`
- post-root (= tombstone record hash, last record): `0b19f86a29d5b2c49d9a672fc9b59150b845878e73f7eecfe804f6ead90366b9`
- receipt digest: `ae47d40f8046fe7a56329e3c64c6945c18d2b4d34a80b28983ac23db7cef5ac6`
- Two-run replay: byte-identical receipts and roots across independent runs (`tests/replay.rs`).

## [measured] Mode distinction + forgery rejection (pre-registered kill checks)

**Kill condition 1 — forged erasure verifies as erased: NOT TRIGGERED.** All 7 negative
controls rejected (`tests/adversarial.rs`, `tests/tamper.rs`):

1. forged logical claim on a live, fully recoverable target → `Forged(MarkerMismatch)`
2. forged cryptographic claim on a live target → `Forged(MarkerMismatch)`
3. forged witness hash (receipt self-consistent) → `Forged(WitnessNotChainBound)`
4. forged post-root (receipt self-consistent) → `Forged(RootMismatch)`
5. erasure claim for an unknown target → rejected, not erased
6. concurrent-lane write reviving a tombstoned target → `NotErased(TargetRevived)`
7. witness redirected to the write record → `Forged(MarkerMismatch)`

Chain tamper is localized to the exact record index (`ChainTampered { index }`); receipt
field tamper is named (`ReceiptDigestMismatch`); receipt byte tamper fails decode.

**Kill condition 2 — modes not distinguishable: NOT TRIGGERED.** `tests/crypto_unrecoverable.rs`:
logical erasure verifies as `ErasedLogical` only; cryptographic erasure verifies as
`ErasedCryptographic` only; a logical receipt presented on a crypto-erased chain →
`Forged(MarkerMismatch)`, never erased. Cryptographic erasure leaves the holder unable to
recover (`recover_as_holder → None`); logical erasure leaves the target invisible to the
system but holder-recoverable (by design).

## Threat-model disclosure (honest)

**What stage 1 proves.** Within the chain-bound state the store owns: (a) the erasure
record is present at the claimed index, chain-bound (prev-hash linked to the claimed
pre-state root) and carries the mode's domain-separated marker; (b) the receipt is
self-authenticating (any field tamper breaks its digest); (c) the hash chain is
tamper-evident with exact-index fault localization (weight-journal); (d) for cryptographic
mode the key slot is wiped to a shred pattern, the chain carries only a one-way commitment
(SHA-256 of the destroyed key), and the remaining archive is provably ciphertext
(archive-digest witness) — no holder reconstructs the plaintext through the store.

**What it does NOT guarantee.**

- No erasure from real disks, backups, replicas, snapshots or crash logs — only from the
  chain-bound state the store owns.
- The cipher is a toy XOR stream (SHA-256 keystream); key derivation is deterministic from
  a master seed. A holder of the master seed can re-derive content keys — the seed is the
  root of trust. Stage 1 models key-wrap + destroy; it is not production key management.
- The live-view index (which targets are addressable) is kept off-chain in stage 1: the
  chain proves the erasure record was appended, and the store applies it, but a store
  operator could mutate the index outside the chain. Stage 2 must chain-protect or
  make the index derivable from the chain.
- Cryptographic erasure does not remove the ciphertext (that is the point: unrecoverable,
  not absent); no key rotation, re-wrap or escrow semantics; no cross-replica/CRDT erasure
  propagation.
- Tensor ids are 64-bit truncations of target digests (collision caveat inherited from
  weight-journal; callers needing exactness keep the full digest and verify on lookup).

## What stage 2 needs

1. receipt-ledger integration (sibling lane, not yet published — stage 1 deliberately
   depends only on weight-journal + honest-core).
2. Production key-wrap: real AEAD (or our own vetted crypto) + external KMS/HSM-backed
   key derivation so no in-process master seed re-derives keys.
3. Chain-protected live view (index derivable from the chain, or itself chained).
4. Key rotation + re-wrap protocol, and erasure propagation across replicas/CRDT lanes.
5. honest-core `Chain`/`Verifier` row-level anchoring of receipts (verdict-log/run/v1
   mapping via weight-journal's adapter).
