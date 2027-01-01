//! Receipt-ledger integration: one ledger row per erasure verdict.
//!
//! The row attests the erasure receipt digest and the honest-core mapping
//! of the verdict. It does not upgrade `NotErased` or `Forged` to accept.
//! Without an out-of-band anchor, ledger verify is `Unanchored`.

use receipt_ledger::{Receipt, Verdict};

use crate::receipt::ErasureReceipt;
use crate::verify::{to_honest_verdict, ErasureVerdict};

/// Stable ledger actor for forget-cert rows.
pub const LEDGER_ACTOR: &str = "forget-cert";

/// Build a receipt-ledger row for a verified (or rejected) erasure claim.
///
/// `action_kind` is the verdict code (`ERASED-LOGICAL`,
/// `ERASED-CRYPTOGRAPHIC`, `NOT-ERASED`, `FORGED`). The payload digest is
/// the erasure receipt's self-authenticating digest. The ledger verdict is
/// [`to_honest_verdict`], so a negative erasure verdict is not `Accept`.
pub fn to_ledger_receipt(erasure: &ErasureReceipt, verdict: &ErasureVerdict) -> Receipt {
    Receipt::new(
        LEDGER_ACTOR,
        verdict.code(),
        erasure.receipt_digest,
        to_honest_verdict(verdict),
        erasure.logical_time.0,
        None,
    )
}

/// Whether a ledger verdict is an acceptance. Negative erasure verdicts
/// must not pass this check.
pub fn ledger_accepts(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Accept)
}
