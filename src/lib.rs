//! sec-013 Security as organelles.
//!
//! `seal` (codon `sl`) and `verify` (codon `vf`) organelles, implemented
//! against the org-002 host (`organelle-host`) and validated against the
//! org-001 manifest schema. Both are ReadOnly/Proven: pure computation over
//! the audited primitives in `cute-e2ee` — no key material ever persists
//! inside the organelle, and every call is receipted by the host.

use base64::prelude::*;
use cute_e2ee::{Keypair, PublicKey, SecretKey};
use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    validate_manifest_json, Authority, Contract, MutationClass, OrganelleManifest,
    ReceiptPolicy, Transport, Valence, MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;

fn b64d(s: &str) -> Result<Vec<u8>, OrganelleError> {
    BASE64_STANDARD
        .decode(s)
        .map_err(|e| OrganelleError::failed(format!("bad base64: {}", e)))
}

fn str_field(input: &Value, name: &str) -> Result<String, OrganelleError> {
    input
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| OrganelleError::failed(format!("missing string field '{}'", name)))
}

fn contract(op: &str, desc: &str, required: &[&str]) -> Contract {
    Contract {
        op: op.to_string(),
        description: desc.to_string(),
        input_schema: serde_json::json!({
            "type": "object",
            "required": required,
        }),
        mutation_class: None,
        required_capability: None,
    }
}

fn base_manifest(name: &str, codon: &str, description: &str, contracts: Vec<Contract>) -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: name.to_string(),
        codon: codon.to_string(),
        version: "1.0.0".to_string(),
        description: description.to_string(),
        contracts,
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Proven,
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

// ---------------------------------------------------------------------------
// seal organelle
// ---------------------------------------------------------------------------

pub struct SealOrganelle {
    manifest: OrganelleManifest,
}

pub fn seal_organelle() -> SealOrganelle {
    SealOrganelle {
        manifest: base_manifest(
            "seal",
            "sl",
            "E2EE envelope organelle: keygen, sealed boxes, secretboxes (X25519 + ChaCha20-Poly1305)",
            vec![
                contract("keygen", "generate a fresh X25519 keypair", &[]),
                contract("seal_box", "seal plaintext to a recipient public key", &["recipient_pub_b64", "plaintext_b64"]),
                contract("open_box", "open a sealed box", &["secret_key_b64", "sealed_b64"]),
                contract("secretbox_seal", "symmetric seal under a 256-bit key", &["key_b64", "plaintext_b64"]),
                contract("secretbox_open", "symmetric open", &["key_b64", "sealed_b64"]),
                contract("fingerprint", "public-key fingerprint", &["public_key_b64"]),
            ],
        ),
    }
}

fn seal_handle(op: &str, input: Value) -> Result<Value, OrganelleError> {
    match op {
        "keygen" => {
            let kp = Keypair::generate();
            Ok(serde_json::json!({
                "secret_key_b64": kp.secret.to_base64(),
                "public_key_b64": kp.public.to_base64(),
                "fingerprint": kp.public.fingerprint(),
            }))
        }
        "seal_box" => {
            let recipient = PublicKey::from_base64(&str_field(&input, "recipient_pub_b64")?)
                .map_err(|e| OrganelleError::failed(e.to_string()))?;
            let pt = b64d(&str_field(&input, "plaintext_b64")?)?;
            let sealed = cute_e2ee::seal(&recipient, &pt)
                .map_err(|e| OrganelleError::failed(e.to_string()))?;
            Ok(serde_json::json!({ "sealed_b64": BASE64_STANDARD.encode(&sealed) }))
        }
        "open_box" => {
            let sk = SecretKey::from_base64(&str_field(&input, "secret_key_b64")?)
                .map_err(|e| OrganelleError::failed(e.to_string()))?;
            let sealed = b64d(&str_field(&input, "sealed_b64")?)?;
            let pt = cute_e2ee::open(&sk, &sealed)
                .map_err(|e| OrganelleError::failed(format!("open failed: {}", e)))?;
            Ok(serde_json::json!({ "plaintext_b64": BASE64_STANDARD.encode(&pt) }))
        }
        "secretbox_seal" => {
            let key = b64d(&str_field(&input, "key_b64")?)?;
            if key.len() != 32 {
                return Err(OrganelleError::failed("key_b64 must be 32 bytes"));
            }
            let mut kb = [0u8; 32];
            kb.copy_from_slice(&key);
            let pt = b64d(&str_field(&input, "plaintext_b64")?)?;
            let sealed = cute_e2ee::secretbox_seal(&kb, &pt)
                .map_err(|e| OrganelleError::failed(e.to_string()))?;
            Ok(serde_json::json!({ "sealed_b64": BASE64_STANDARD.encode(&sealed) }))
        }
        "secretbox_open" => {
            let key = b64d(&str_field(&input, "key_b64")?)?;
            if key.len() != 32 {
                return Err(OrganelleError::failed("key_b64 must be 32 bytes"));
            }
            let mut kb = [0u8; 32];
            kb.copy_from_slice(&key);
            let sealed = b64d(&str_field(&input, "sealed_b64")?)?;
            let pt = cute_e2ee::secretbox_open(&kb, &sealed)
                .map_err(|e| OrganelleError::failed(format!("open failed: {}", e)))?;
            Ok(serde_json::json!({ "plaintext_b64": BASE64_STANDARD.encode(&pt) }))
        }
        "fingerprint" => {
            let pk = PublicKey::from_base64(&str_field(&input, "public_key_b64")?)
                .map_err(|e| OrganelleError::failed(e.to_string()))?;
            Ok(serde_json::json!({ "fingerprint": pk.fingerprint() }))
        }
        _ => Err(OrganelleError::not_found(format!("unknown op '{}'", op))),
    }
}

impl Organelle for SealOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }
    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        seal_handle(op, input)
    }
}

// ---------------------------------------------------------------------------
// verify organelle
// ---------------------------------------------------------------------------

pub struct VerifyOrganelle {
    manifest: OrganelleManifest,
}

pub fn verify_organelle() -> VerifyOrganelle {
    VerifyOrganelle {
        manifest: base_manifest(
            "verify",
            "vf",
            "verification organelle: sealed-box validity and provenance-chain validity (never throws on bad input)",
            vec![
                contract("verify_seal", "check a sealed box opens with the given secret key", &["secret_key_b64", "sealed_b64"]),
                contract("verify_provenance", "check a provenance-chain JSON (sec-006)", &["chain_json"]),
            ],
        ),
    }
}

fn verify_handle(op: &str, input: Value) -> Result<Value, OrganelleError> {
    match op {
        "verify_seal" => {
            // Fail-closed: any malformed input -> valid:false, never an error throw.
            let valid = (|| -> Result<bool, ()> {
                let sk_b64 = input.get("secret_key_b64").and_then(|v| v.as_str()).ok_or(())?;
                let sealed_b64 = input.get("sealed_b64").and_then(|v| v.as_str()).ok_or(())?;
                let sk = SecretKey::from_base64(sk_b64).map_err(|_| ())?;
                let sealed = BASE64_STANDARD.decode(sealed_b64).map_err(|_| ())?;
                Ok(cute_e2ee::open(&sk, &sealed).is_ok())
            })()
            .unwrap_or(false);
            Ok(serde_json::json!({ "valid": valid }))
        }
        "verify_provenance" => {
            let chain_json = str_field(&input, "chain_json")?;
            let valid = provenance::Chain::from_json(&chain_json).is_ok();
            Ok(serde_json::json!({ "valid": valid }))
        }
        _ => Err(OrganelleError::not_found(format!("unknown op '{}'", op))),
    }
}

impl Organelle for VerifyOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }
    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        verify_handle(op, input)
    }
}

/// Validate both manifests against the org-001 schema. Used by tests and the host.
pub fn validate_all() -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    for o in [&seal_organelle().manifest as &OrganelleManifest, &verify_organelle().manifest] {
        // audit-allow: panic-path to_value is infallible for derived Serialize types
        let v = serde_json::to_value(o).unwrap();
        if let Err(e) = validate_manifest_json(&v) {
            for me in e {
                errs.push(format!("{}: {}", me.field, me.message));
            }
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use std::sync::Arc;

    fn host() -> (Arc<Host>, CallContext) {
        let h = Host::new();
        h.register(Arc::new(seal_organelle())).unwrap();
        h.register(Arc::new(verify_organelle())).unwrap();
        (h, CallContext::new("test", vec![]))
    }

    #[test]
    fn manifests_validate() {
        validate_all().expect("manifests must validate");
    }

    fn static_manifest(name: &str) -> Value {
        let txt = std::fs::read_to_string(format!("organelles/{name}.manifest.json"))
            .expect("static manifest file must exist");
        serde_json::from_str(&txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifests_validate_and_match_rust() {
        for (name, codon, m) in [
            ("seal", "sl", seal_organelle().manifest()),
            ("verify", "vf", verify_organelle().manifest()),
        ] {
            let v = static_manifest(name);
            let parsed = validate_manifest_json(&v).expect("static manifest must validate");
            assert_eq!(parsed.name, name);
            assert_eq!(parsed.codon, codon);
            let from_rust = serde_json::to_value(&m).unwrap();
            assert_eq!(
                from_rust, v,
                "Rust manifest() and organelles/{name}.manifest.json must agree"
            );
        }
    }

    #[test]
    fn receipt_chain_verifies() {
        let (h, ctx) = host();
        let kg = h.call(&ctx, "sl", "keygen", serde_json::json!({})).unwrap();
        h.call(
            &ctx,
            "vf",
            "verify_seal",
            serde_json::json!({"secret_key_b64": kg.output["secret_key_b64"], "sealed_b64": "!!!"}),
        )
        .unwrap();
        let n = h.verify_chain().expect("receipt chain must verify");
        assert!(n >= 4, "2 registers + 2 calls = >=4 receipts, got {n}");
    }

    #[test]
    fn manifest_authority_is_readonly() {
        for m in [seal_organelle().manifest(), verify_organelle().manifest()] {
            assert_eq!(m.authority.mutation_class, MutationClass::ReadOnly);
            assert_eq!(m.authority.declared_valence, Valence::Proven);
        }
    }

    #[test]
    fn host_roundtrip_seal_box() {
        let (h, ctx) = host();
        let kg = h.call(&ctx, "sl", "keygen", serde_json::json!({})).unwrap();
        let pk = kg.output["public_key_b64"].as_str().unwrap();
        let sk = kg.output["secret_key_b64"].as_str().unwrap();
        let pt_b64 = BASE64_STANDARD.encode(b"organelle mail");
        let sealed = h
            .call(
                &ctx,
                "sl",
                "seal_box",
                serde_json::json!({"recipient_pub_b64": pk, "plaintext_b64": pt_b64}),
            )
            .unwrap();
        let opened = h
            .call(
                &ctx,
                "sl",
                "open_box",
                serde_json::json!({"secret_key_b64": sk, "sealed_b64": sealed.output["sealed_b64"]}),
            )
            .unwrap();
        assert_eq!(opened.output["plaintext_b64"], serde_json::json!(pt_b64));
    }

    #[test]
    fn host_wrong_key_fails_closed() {
        let (h, ctx) = host();
        let a = h.call(&ctx, "sl", "keygen", serde_json::json!({})).unwrap();
        let b = h.call(&ctx, "sl", "keygen", serde_json::json!({})).unwrap();
        let sealed = h
            .call(
                &ctx,
                "sl",
                "seal_box",
                serde_json::json!({
                    "recipient_pub_b64": a.output["public_key_b64"],
                    "plaintext_b64": BASE64_STANDARD.encode(b"x"),
                }),
            )
            .unwrap();
        let err = h
            .call(
                &ctx,
                "sl",
                "open_box",
                serde_json::json!({"secret_key_b64": b.output["secret_key_b64"], "sealed_b64": sealed.output["sealed_b64"]}),
            )
            .unwrap_err();
        assert_eq!(err.verdict, organelle_host::CallVerdict::Failed);
    }

    #[test]
    fn host_secretbox_roundtrip() {
        let (h, ctx) = host();
        let key_b64 = BASE64_STANDARD.encode([3u8; 32]);
        let pt_b64 = BASE64_STANDARD.encode(b"symmetric");
        let sealed = h
            .call(
                &ctx,
                "sl",
                "secretbox_seal",
                serde_json::json!({"key_b64": key_b64, "plaintext_b64": pt_b64}),
            )
            .unwrap();
        let opened = h
            .call(
                &ctx,
                "sl",
                "secretbox_open",
                serde_json::json!({"key_b64": key_b64, "sealed_b64": sealed.output["sealed_b64"]}),
            )
            .unwrap();
        assert_eq!(opened.output["plaintext_b64"], serde_json::json!(pt_b64));
    }

    #[test]
    fn host_fingerprint_matches_native() {
        let (h, ctx) = host();
        let kg = h.call(&ctx, "sl", "keygen", serde_json::json!({})).unwrap();
        let fp = h
            .call(
                &ctx,
                "sl",
                "fingerprint",
                serde_json::json!({"public_key_b64": kg.output["public_key_b64"]}),
            )
            .unwrap();
        assert_eq!(fp.output["fingerprint"], kg.output["fingerprint"]);
    }

    #[test]
    fn verify_seal_true_and_false() {
        let (h, ctx) = host();
        let kg = h.call(&ctx, "sl", "keygen", serde_json::json!({})).unwrap();
        let sealed = h
            .call(
                &ctx,
                "sl",
                "seal_box",
                serde_json::json!({
                    "recipient_pub_b64": kg.output["public_key_b64"],
                    "plaintext_b64": BASE64_STANDARD.encode(b"v"),
                }),
            )
            .unwrap();
        let good = h
            .call(
                &ctx,
                "vf",
                "verify_seal",
                serde_json::json!({"secret_key_b64": kg.output["secret_key_b64"], "sealed_b64": sealed.output["sealed_b64"]}),
            )
            .unwrap();
        assert_eq!(good.output["valid"], serde_json::json!(true));
        // tampered
        let mut bad_bytes = BASE64_STANDARD.decode(sealed.output["sealed_b64"].as_str().unwrap()).unwrap();
        let last = bad_bytes.len() - 1;
        bad_bytes[last] ^= 1;
        let bad = h
            .call(
                &ctx,
                "vf",
                "verify_seal",
                serde_json::json!({"secret_key_b64": kg.output["secret_key_b64"], "sealed_b64": BASE64_STANDARD.encode(&bad_bytes)}),
            )
            .unwrap();
        assert_eq!(bad.output["valid"], serde_json::json!(false));
        // malformed-but-schema-valid input -> valid:false, not an error
        // (schema-invalid input is rejected by the host before handle runs)
        let garbage = h
            .call(&ctx, "vf", "verify_seal", serde_json::json!({"secret_key_b64": "!!!", "sealed_b64": "!!!"}))
            .unwrap();
        assert_eq!(garbage.output["valid"], serde_json::json!(false));
    }

    #[test]
    fn verify_provenance_chain() {
        let (h, ctx) = host();
        let mut c = provenance::Chain::new();
        c.record("a", "created", "x", &cute_e2ee::hash_hex(b"x"), &[]).unwrap();
        let good = h
            .call(&ctx, "vf", "verify_provenance", serde_json::json!({"chain_json": c.to_json()}))
            .unwrap();
        assert_eq!(good.output["valid"], serde_json::json!(true));
        let bad = h
            .call(&ctx, "vf", "verify_provenance", serde_json::json!({"chain_json": "[1,2"}))
            .unwrap();
        assert_eq!(bad.output["valid"], serde_json::json!(false));
    }

    #[test]
    fn unknown_op_rejected() {
        let (h, ctx) = host();
        // unknown op never reaches handle: the host denies it at the contract boundary
        let err = h.call(&ctx, "sl", "nope", serde_json::json!({})).unwrap_err();
        assert_eq!(err.verdict, organelle_host::CallVerdict::Denied);
    }
}
