# sec-organelles (sec-013) — organelle mapping decisions

VERIFIED, not assumed: this repo was already organelle-shaped (Tier A
native `Organelle` impls against `organelle-host`, 9 tests green at wave-2
start). Wave-2 work: real static manifests (replacing the 3-byte wave-1
placeholder), this justification record, execution.json, and
manifest-equality + receipt-chain tests.

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 428 lines)

| Unit | Source | Organelle | Decision |
|---|---|---|---|
| E2EE envelope service: keygen, sealed boxes, secretboxes, fingerprints — computation is `cute_e2ee` calls | `seal_organelle` / `seal_handle` | `seal` (codon `sl`) | **Bespoke, pre-existing.** The service-level deployment of the E2EE primitives. See the duplication note below. |
| Fail-closed verification: `verify_seal` (check a sealed box opens — returns `valid:false`, NEVER throws on bad input) and `verify_provenance` (provenance-chain JSON validity, sec-006) | `verify_organelle` / `verify_handle` | `verify` (codon `vf`) | **Bespoke, pre-existing.** Justification vs `ref-hash-seal`: `verify_seal` checks AEAD decryptability of an envelope, not hash matching; `verify_provenance` checks a hash-CHAIN's link validity. Neither is a standalone seal/verify attestation. Justification vs `cute-e2ee`'s `open_box`: `open_box` returns the plaintext or an ERROR; `verify_seal` returns a boolean and never throws — a different contract for a different consumer (policy checks, not data recovery). |

## Why two organelles, not one

`seal` CONSTRUCTS (keygen, seal, open — error-returning crypto ops);
`verify` ATTESTS (boolean checks that never throw, plus cross-crate
provenance-chain verification). Different authority postures, different
consumers, no shared state. The seam is construction vs verification —
the code's actual split (`seal_handle` vs `verify_handle`).

## Known duplication: `sl` vs `cute-e2ee`'s `ce`

The `seal` organelle's op set (keygen/seal_box/open_box/secretbox_*/
fingerprint) is near-identical to the `cute-e2ee` organelle (codon `ce`,
sec-001). Recorded honestly:
- `ce` = primitive/library-native boundary — the crypto as the crate defines it.
- `sl` = pre-existing service-level deployment, composed with `vf` here.
Both pass the six aspects; both stay (archive-don't-delete).
Consolidation (`sl` delegating to `ce`) is queued future work, not this wave.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-hash-seal`: different computation (see verify row above). Not adopted.
- `ref-kv-store`, `ref-file-cas`, `ref-json-validate`, `ref-text-transform`,
  `ref-ledger-append`, `ref-notify`, `ref-time-oracle`, `ref-geo-point`,
  `ref-http-fetch`, `ref-scrape-extract`, `ref-model-call`: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Deliberate exclusions

- `validate_all()` is a test/setup helper, not a capability — not an op.
  Recorded so the omission is visible.
- The wave-1 single placeholder `sec-organelles.manifest.json` did not
  correspond to any real organelle; it is superseded by `seal.manifest.json`
  + `verify.manifest.json` (pointer doc left in place, not deleted).

## Execution facts

- Both ReadOnly, Proven (pure computation over audited primitives;
  deterministic; `verify_*` never throws).
- No fs, no network. Secret policy: key material arrives per-call, zeroized
  after use, never persisted, never in env, never in manifests (capability
  names only).
- Stateless: suspend = no-op, kill = drop in-flight.
- Envelope: 1 cpu / 256 MB / 60 s wall-time each.
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
