# BOUNDS — sec-organelles (sec-013)

**Date:** 2026-10-10 (brutal-audit R-2). `seal` and `verify` organelles on the
org-002 host: pure computation over cute-e2ee + provenance.

## What this crate catches

- Contract violations at the organelle boundary: malformed inputs rejected,
  `verify` never throws on bad input (returns invalid, fail-closed).
- Seal/verify round-trip integrity via the underlying crates' guarantees.

## What it does NOT catch (documented residuals)

- **Host compromise:** if the organelle host is owned, the organelles' purity
  is moot. Trust root is the host, declared in the manifest.
- **"Proven" valence is manifest terminology** (organelle-manifest's
  `Valence::Proven` = pure computation), NOT a claim that the code is proven
  correct. Do not misread it as a security proof (R-8/R-11).
- Key material: none persists inside the organelle by design — which also
  means key lifecycle is entirely the caller's problem.

## UNKNOWN (R-11)

- Host-side receipt completeness: the organelle assumes the host receipts
  every call; not verified from inside the organelle.
