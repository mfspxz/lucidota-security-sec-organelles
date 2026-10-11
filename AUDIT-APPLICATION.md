# AUDIT-APPLICATION — sec-organelles (sec-013)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## Code changes in this pass
- Adapted one test to provenance's `record()` returning `Result`
  (`.unwrap()`). No behavior change.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches contract violations at the
boundary; does NOT catch host compromise; `Valence::Proven` is manifest
terminology (pure computation), not a proof claim.

## R-3 (out-of-band head)
N/A — no hash-chained log in this crate. Marker in
`oob-heads/sec-organelles.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. The
`SUPERSEDED-wave1-placeholder.json` in `organelles/` is a historical note
(wave-1 placeholder manifest superseded by seal/verify manifests), not a
backlog item. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic.

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** `verify` is the consumer of `seal`'s
output; `verify_provenance` returns invalid (never throws) on bad input —
the gate is the invalid verdict, enforced by callers. No unenforced
tripwires.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 11 tests
cover seal/verify round-trips and manifest validation. Individual labeling
is a LOW backlog item; no expectation rewritten.

## R-8 (honest signing / unsigned provenance)
**Applied (documentation).** `Valence::Proven` on the manifests could invite
misreading as "proven secure" — BOUNDS.md now states explicitly it is
organelle-manifest terminology for pure computation. The `verify` op
validates provenance chains (now signature-checked since the provenance
R-8 fix); it does not itself sign.

## R-9 (frozen schemas)
N/A — no claim/falsification log. (The SUPERSEDED placeholder is a static
note with explicit `superseded_by` links — the honest pattern.)

## R-10 (record in the same motion)
N/A — pure computation; host receipts are the host's record.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: host-side receipt completeness assumed, not verified from
inside the organelle.

## R-12 (no unsourced footnotes)
**Applied.** The `Valence::Proven` terminology note above was the one
misread-risk; addressed.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p sec-organelles`: 11 passed, 0 failed

## Wont-fix list (R-4)
None. No standing findings.

## BRUTAL-AUDIT ROLLOUT ROUND 3 — LANE 6 (2026-10-10)

**Scope:** CallOk migration for the 6 security crates round 2 deliberately left
for their owners (in-flight WIP).

**This repo:**
- Commit(s): af251eb
- Tests: 11/11
- Change: CallOk API: X[".."] => X.output[".."] (20 lines / 23 index sites, test-only).
- Method: mechanical, test-only, zero behavior change. Selective staging;
  the other lane's WIP (BOUNDS.md, this file, `c.record(...).unwrap()` sig
  change) left unstaged and untouched.
- NOTE (lane 6): this file is untracked (another lane's doc) — section left
  unstaged for the owner.
