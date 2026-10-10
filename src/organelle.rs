//! sec-organelles as an organelle (Tier A native migration).
//!
//! The security organelle registry (codon `so`) — the meta organelle for the
//! sec-013 family, alongside the pre-existing `seal` (sl) and `verify` (vf)
//! organelles in lib.rs:
//!   validate_manifests {} -> validate every security organelle manifest
//!   registry {}           -> the so/sl/vf manifests as JSON
//!
//! Execution personality: pure in-memory computation, no fs, no network, no
//! secrets. Stateless: suspend = no-op, kill = drop in-flight.
//! Resource envelope: 1 cpu, 256 MB, 60 s wall-time.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::Arc;

use crate::{seal_organelle, validate_all, verify_organelle};

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "sec-organelles".to_string(),
        codon: "so".to_string(),
        version: "0.1.0".to_string(),
        description: "security organelle registry: validate + inventory the sec organelle family (organelle)"
            .to_string(),
        contracts: vec![
            Contract {
                op: "validate_manifests".to_string(),
                description: "validate every security organelle manifest against the org-001 schema"
                    .to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                mutation_class: None, // organelle-level ReadOnly
                required_capability: None,
            },
            Contract {
                op: "registry".to_string(),
                description: "return the so/sl/vf organelle manifests".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Proven, // deterministic validation over fixed manifests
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

pub struct SecOrganellesRegistry {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(SecOrganellesRegistry { manifest: manifest() })
}

impl Organelle for SecOrganellesRegistry {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        _input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "validate_manifests" => match validate_all() {
                Ok(()) => Ok(serde_json::json!({ "valid": true, "errors": [] })),
                Err(errs) => Ok(serde_json::json!({ "valid": false, "errors": errs })),
            },
            "registry" => {
                let so = serde_json::to_value(manifest())
                    .map_err(|e| OrganelleError::failed(format!("so manifest: {e}")))?;
                let sl = serde_json::to_value(seal_organelle().manifest())
                    .map_err(|e| OrganelleError::failed(format!("sl manifest: {e}")))?;
                let vf = serde_json::to_value(verify_organelle().manifest())
                    .map_err(|e| OrganelleError::failed(format!("vf manifest: {e}")))?;
                Ok(serde_json::json!({ "organelles": [so, sl, vf] }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/sec-organelles.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn tmp_emit_manifest() {
        let v = serde_json::to_value(manifest()).unwrap();
        std::fs::write(
            "organelles/sec-organelles.manifest.json",
            serde_json::to_string(&v).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "sec-organelles");
        assert_eq!(m.codon, "so");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        // the whole family composes on one host: registry (so) + seal (sl) + verify (vf)
        host.register(organelle()).expect("so registration must succeed");
        host.register(Arc::new(seal_organelle())).expect("sl registration");
        host.register(Arc::new(verify_organelle())).expect("vf registration");
        let ctx = CallContext::new("secorg-test", vec![]);

        let v = host
            .call(&ctx, "so", "validate_manifests", serde_json::json!({}))
            .expect("validate_manifests");
        assert_eq!(v["valid"], serde_json::json!(true));
        assert!(v["errors"].as_array().unwrap().is_empty());

        let reg = host.call(&ctx, "so", "registry", serde_json::json!({})).expect("registry");
        let orgs = reg["organelles"].as_array().unwrap();
        assert_eq!(orgs.len(), 3);
        let codons: Vec<&str> = orgs.iter().map(|o| o["codon"].as_str().unwrap()).collect();
        assert!(codons.contains(&"so") && codons.contains(&"sl") && codons.contains(&"vf"));

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 5, "3 registrations + 2 calls = >=5 receipts, got {n}");
    }
}
