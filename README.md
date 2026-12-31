# forget-cert

Verifiable deletion receipts for persistent records, with logical and
cryptographic erasure modes.

Persistent systems forget in two different ways, and a plain `rm` proves
neither. `forget-cert` turns erasure into a **receipted, verifiable
operation**:

- **Logical erasure** — the targeted record becomes *invisible to the system*
  (tombstoned in an append-only hash chain), but the bytes may remain
  recoverable by a holder.
- **Cryptographic erasure** — the targeted record's content key is destroyed
  (key-shred). The ciphertext may remain, but *no holder can reconstruct the
  plaintext* from it anymore, and the receipt carries a chain-bound commitment
  proving the key is gone.

A regulator does not take the system's word for it: every erasure produces an
`ErasureReceipt` bound into the chain, and `verify_erasure` checks the claim
against the chain and returns a typed verdict — `ErasedLogical`,
`ErasedCryptographic`, `NotErased(reason)` or `Forged(reason)`. A forged
"deleted" claim (target still recoverable, or tombstone not chain-bound)
never verifies as erased.

## Usage

```rust
use forget_cert::{ErasureMode, ErasureRequest, ErasureStore, ErasureVerdict, verify_erasure};
use weight_journal::Hlc;

let mut store = ErasureStore::<64>::new(master_seed);
store.write(target_digest, b"patient note", 1, Hlc::new(ts, 0).unwrap()).unwrap();

// GDPR-style erasure request:
let receipt = store.erase(&ErasureRequest {
    target_digest,
    mode: ErasureMode::Cryptographic,
    requester: regulator_id,
    logical_time: Hlc::new(ts + 1, 0).unwrap(),
})?;

assert_eq!(verify_erasure(&receipt, &store), ErasureVerdict::ErasedCryptographic);
```

## What is in the box

- `ErasureRequest` — target digest, mode (`Logical` | `Cryptographic`),
  requester, logical time.
- `ErasureReceipt` — mode, target, pre-state chain root, post-state chain
  root, proof witness (tombstone or key-shred), canonical encoding, and a
  self-authenticating receipt digest. Any field tamper is detected.
- `ErasureStore` — a record store whose writes are chain-bound
  (`weight-journal` hash chain) and whose erasures append tombstone or
  key-shred records. Content is stored encrypted under a per-record content
  key.
- `verify_erasure(receipt, store)` — typed verdict; negative verdicts name
  their reason (receipt digest mismatch, chain tamper at the exact record
  index, witness not chain-bound, root mismatch, marker mismatch, revival,
  target still recoverable, ...).
- `to_honest_verdict` — maps the verdict onto the closed `honest-core`
  decision vocabulary (`Accept` / `Refuse(Evidence)` / `Refuse(Malformed)` /
  `Refuse(Inconsistent)`).

## Threat model (honest)

Stage 1 proves erasure **within the chain-bound state the store owns**, with
a toy XOR stream cipher and deterministic key derivation from a master seed:

- Cryptographic erasure guarantees: the key slot holds no key material (it is
  wiped to a shred pattern); the chain carries only one-way commitments
  (SHA-256 of the key); what remains in the archive is ciphertext; no holder
  can decrypt through the store's recovery path. The receipt and chain are
  tamper-evident.
- It does **not** guarantee: erasure from real disks, backups, replicas or
  crash logs; production-grade cryptography; freedom from a master-seed
  holder (who can re-derive keys — the seed is the root of trust); protection
  of the live-view index itself (stage 1 keeps it off-chain); 64-bit tensor-id
  collision resistance (inherited caveat from `weight-journal`).

See `RESULTS.md` for measured results and the full disclosure.

## Build

```
cargo test                      # stable
cargo +1.70.0 test              # MSRV
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Dependencies: `weight-journal` 0.1.2 (append-only hash chain) and
`honest-core` 0.1.2 (decision vocabulary). Zero other third-party
dependencies; `unsafe` is forbidden; MSRV 1.70.

License: MIT OR Apache-2.0.
