//! RFC 6962 domain-separated BLAKE3 Merkle Tree and Ed25519 Signed Tree Head
//! (STH) cryptographic audit vault.
//!
//! Every fuzzing campaign, comparative benchmark, minimized reproducer,
//! decompilation equivalence proof, and unified showcase run is sealed as an
//! append-only leaf:
//!
//! - Leaf hash: `BLAKE3(0x00 || canonical_payload_bytes)`
//! - Interior node hash: `BLAKE3(0x01 || left_32B || right_32B)`
//! - Empty tree hash: `BLAKE3(b"")`
//! - Ed25519 STH message: `b"HYPERION-FORGE-STH-V1\0" || tree_size_be_u64 ||
//!   timestamp_unix_ms_be_u64 || root_hash_32B`
//!
//! Secret key material is wrapped in a `ZeroizeOnDrop` container and all digest
//! equality checks use constant-time comparison via [`subtle::ConstantTimeEq`].

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, CoreResult};

/// RFC 6962 leaf domain-separation prefix byte.
pub const LEAF_DOMAIN_PREFIX: u8 = 0x00;

/// RFC 6962 interior-node domain-separation prefix byte.
pub const NODE_DOMAIN_PREFIX: u8 = 0x01;

/// Domain separation prefix for Ed25519 Signed Tree Head (STH) signatures.
pub const STH_SIGNATURE_DOMAIN: &[u8] = b"HYPERION-FORGE-STH-V1\0";

/// Zeroize-on-drop wrapper around a 32-byte Ed25519 signing seed.
#[derive(Zeroize, ZeroizeOnDrop)]
struct VaultSeed {
    bytes: [u8; 32],
}

impl VaultSeed {
    fn from_os_rng() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    fn from_deterministic_seed(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.bytes)
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.signing_key().verifying_key()
    }
}

/// Signed Tree Head (STH) attesting to a BLAKE3 Merkle root with Ed25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    /// Total number of leaves committed in the tree.
    pub tree_size: usize,
    /// RFC 3339 UTC timestamp when this STH was signed.
    pub timestamp_utc: String,
    /// Unix epoch timestamp in milliseconds covered by the Ed25519 signature.
    pub timestamp_unix_ms: u64,
    /// Lowercase hex-encoded 32-byte RFC 6962 BLAKE3 Merkle root.
    pub root_hash_hex: String,
    /// Lowercase hex-encoded 64-byte Ed25519 signature.
    pub signature_hex: String,
    /// Lowercase hex-encoded 32-byte Ed25519 verifying public key.
    pub public_key_hex: String,
}

/// Summary metadata for a single sealed audit vault leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntrySummary {
    /// Zero-based leaf index in the append-only Merkle tree.
    pub index: usize,
    /// Entry category (e.g. `fuzz_campaign`, `fuzz_compare`, `decompile`, `showcase`).
    pub kind: String,
    /// Subject identifier (target ID, sample ID, or showcase run ID).
    pub subject_id: String,
    /// Concise human-readable description of the sealed artifact.
    pub summary: String,
    /// Lowercase hex BLAKE3 digest of the raw canonical JSON payload.
    pub payload_blake3: String,
    /// Lowercase hex RFC 6962 leaf hash (`BLAKE3(0x00 || payload)`).
    pub leaf_hash_hex: String,
    /// RFC 3339 UTC timestamp when the leaf was sealed.
    pub timestamp_utc: String,
}

/// Cryptographic receipt returned immediately when sealing an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryReceipt {
    /// Zero-based leaf index of the sealed artifact.
    pub leaf_index: usize,
    /// Entry category label.
    pub kind: String,
    /// Sealed subject identifier.
    pub subject_id: String,
    /// Lowercase hex RFC 6962 leaf hash.
    pub leaf_hash_hex: String,
    /// Lowercase hex Merkle root immediately after appending this leaf.
    pub root_hash_hex: String,
    /// Tree size immediately after appending this leaf.
    pub tree_size: usize,
    /// Lowercase hex Ed25519 signature over the new STH.
    pub signature_hex: String,
    /// RFC 6962 Merkle audit inclusion path (hex-encoded sibling hashes).
    pub inclusion_path_hex: Vec<String>,
}

/// Full cryptographic audit verification report for the Merkle vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultVerificationReport {
    /// `true` iff signature, root recomputation, inclusion proofs, and consistency
    /// proof all pass without error.
    pub valid: bool,
    /// Current number of sealed leaves in the audit vault.
    pub tree_size: usize,
    /// Current lowercase hex BLAKE3 Merkle root.
    pub root_hash_hex: String,
    /// Lowercase hex Ed25519 verifying public key.
    pub public_key_hex: String,
    /// Whether the Ed25519 signature on the latest STH verified cleanly.
    pub signature_valid: bool,
    /// Whether recomputing the Merkle root from stored payloads matched the STH root.
    pub root_recomputed_match: bool,
    /// Whether every leaf's RFC 6962 inclusion proof verified in constant time.
    pub all_inclusion_proofs_valid: bool,
    /// Whether the RFC 6962 consistency proof from the previous STH verified cleanly.
    pub consistency_proof_valid: bool,
    /// Number of individual leaves whose inclusion proofs were verified.
    pub verified_leaves: usize,
    /// Latest Ed25519 Signed Tree Head.
    pub sth: SignedTreeHead,
    /// Ordered metadata summaries for every sealed leaf.
    pub entries: Vec<VaultEntrySummary>,
    /// Any verification failure diagnostics (empty when `valid == true`).
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct StoredRecord {
    summary: VaultEntrySummary,
    canonical_payload: Vec<u8>,
    leaf_hash: [u8; 32],
}

/// Append-only RFC 6962 BLAKE3 Merkle Tree + Ed25519 STH cryptographic vault.
pub struct AuditVault {
    seed: VaultSeed,
    verifying_key: VerifyingKey,
    records: Vec<StoredRecord>,
    latest_sth: SignedTreeHead,
    previous_sth: Option<SignedTreeHead>,
}

impl AuditVault {
    /// Creates a new empty audit vault with a fresh OS-entropy Ed25519 keypair.
    #[must_use]
    pub fn new_random() -> Self {
        Self::from_seed(VaultSeed::from_os_rng())
    }

    /// Creates a new empty audit vault with a deterministic `ChaCha20Rng` keypair
    /// (useful for reproducible testing and CLI proofs).
    #[must_use]
    pub fn from_deterministic_seed(seed: u64) -> Self {
        Self::from_seed(VaultSeed::from_deterministic_seed(seed))
    }

    fn from_seed(seed: VaultSeed) -> Self {
        let verifying_key = seed.verifying_key();
        let empty_root = hash_empty();
        let latest_sth = sign_tree_head(&seed, &verifying_key, 0, &empty_root);
        Self {
            seed,
            verifying_key,
            records: Vec::new(),
            latest_sth,
            previous_sth: None,
        }
    }

    /// Returns the number of sealed leaves currently in the vault.
    #[must_use]
    pub fn tree_size(&self) -> usize {
        self.records.len()
    }

    /// Returns the lowercase hex-encoded Ed25519 verifying public key.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key.to_bytes())
    }

    /// Returns the lowercase hex-encoded current BLAKE3 Merkle root.
    #[must_use]
    pub fn root_hash_hex(&self) -> String {
        self.latest_sth.root_hash_hex.clone()
    }

    /// Returns a clone of the most recent Signed Tree Head.
    #[must_use]
    pub fn latest_sth(&self) -> SignedTreeHead {
        self.latest_sth.clone()
    }

    /// Resets the vault to an empty tree with a fresh signed empty STH.
    pub fn reset(&mut self) {
        self.records.clear();
        self.previous_sth = None;
        let empty_root = hash_empty();
        self.latest_sth = sign_tree_head(&self.seed, &self.verifying_key, 0, &empty_root);
    }

    fn leaf_hashes(&self) -> Vec<[u8; 32]> {
        self.records.iter().map(|r| r.leaf_hash).collect()
    }

    /// Seals a serializable artifact into the append-only Merkle tree, signs the
    /// updated STH with Ed25519, and returns an inclusion proof receipt.
    pub fn append_json<T: Serialize>(
        &mut self,
        kind: impl Into<String>,
        subject_id: impl Into<String>,
        summary_text: impl Into<String>,
        payload: &T,
    ) -> CoreResult<VaultEntryReceipt> {
        let canonical = serde_json::to_vec(payload)?;
        self.append_bytes(kind, subject_id, summary_text, canonical)
    }

    /// Seals raw canonical bytes into the Merkle tree and updates the signed STH.
    pub fn append_bytes(
        &mut self,
        kind: impl Into<String>,
        subject_id: impl Into<String>,
        summary_text: impl Into<String>,
        canonical_payload: Vec<u8>,
    ) -> CoreResult<VaultEntryReceipt> {
        let kind_str = kind.into();
        let subject_str = subject_id.into();
        let summary_str = summary_text.into();

        let index = self.records.len();
        let payload_blake3 = hex::encode(blake3::hash(&canonical_payload).as_bytes());
        let leaf_hash = hash_leaf(&canonical_payload);
        let leaf_hash_hex = hex::encode(leaf_hash);
        let now = Utc::now();

        let entry_summary = VaultEntrySummary {
            index,
            kind: kind_str.clone(),
            subject_id: subject_str.clone(),
            summary: summary_str,
            payload_blake3,
            leaf_hash_hex: leaf_hash_hex.clone(),
            timestamp_utc: now.to_rfc3339(),
        };

        self.previous_sth = Some(self.latest_sth.clone());
        self.records.push(StoredRecord {
            summary: entry_summary,
            canonical_payload,
            leaf_hash,
        });

        let leaves = self.leaf_hashes();
        let root = compute_merkle_root(&leaves);
        let sth = sign_tree_head(&self.seed, &self.verifying_key, self.records.len(), &root);
        self.latest_sth = sth.clone();

        let audit_path = build_inclusion_proof(&leaves, index)?;
        let inclusion_path_hex = audit_path.iter().map(hex::encode).collect();

        Ok(VaultEntryReceipt {
            leaf_index: index,
            kind: kind_str,
            subject_id: subject_str,
            leaf_hash_hex,
            root_hash_hex: sth.root_hash_hex,
            tree_size: sth.tree_size,
            signature_hex: sth.signature_hex,
            inclusion_path_hex,
        })
    }

    /// Builds an RFC 6962 inclusion proof for leaf `index` against the current tree.
    pub fn inclusion_proof(&self, index: usize) -> CoreResult<Vec<[u8; 32]>> {
        let leaves = self.leaf_hashes();
        build_inclusion_proof(&leaves, index)
    }

    /// Builds an RFC 6962 consistency proof from `first_size` to the current tree size.
    pub fn consistency_proof(&self, first_size: usize) -> CoreResult<Vec<[u8; 32]>> {
        let leaves = self.leaf_hashes();
        build_consistency_proof(&leaves, first_size)
    }

    /// Mutates a stored leaf payload *without* recomputing hashes or re-signing
    /// the STH, strictly for negative cryptographic tamper-detection tests.
    pub fn inject_tamper_payload(
        &mut self,
        index: usize,
        tampered_payload: Vec<u8>,
    ) -> CoreResult<()> {
        let record = self.records.get_mut(index).ok_or_else(|| {
            CoreError::Vault(format!("leaf index {index} out of bounds"))
        })?;
        record.canonical_payload = tampered_payload;
        Ok(())
    }

    /// Runs full end-to-end cryptographic verification of the vault:
    /// 1. Ed25519 STH signature verification.
    /// 2. Full Merkle root recomputation from stored canonical leaf payloads.
    /// 3. Constant-time RFC 6962 inclusion proof verification for every leaf.
    /// 4. Constant-time RFC 6962 consistency proof verification from the prior STH.
    #[must_use]
    pub fn verify(&self) -> VaultVerificationReport {
        let mut errors = Vec::new();
        let tree_size = self.records.len();

        let signature_valid = verify_sth_signature(&self.latest_sth).is_ok();
        if !signature_valid {
            errors.push("Ed25519 STH signature verification failed".to_string());
        }

        if self.latest_sth.tree_size != tree_size {
            errors.push(format!(
                "STH tree_size {} does not match record count {tree_size}",
                self.latest_sth.tree_size
            ));
        }

        let sth_root = decode_hash_32(&self.latest_sth.root_hash_hex);
        let recomputed_leaves: Vec<[u8; 32]> = self
            .records
            .iter()
            .map(|r| hash_leaf(&r.canonical_payload))
            .collect();
        let recomputed_root = compute_merkle_root(&recomputed_leaves);

        let root_recomputed_match = match &sth_root {
            Ok(expected) => ct_hash_eq(&recomputed_root, expected),
            Err(err) => {
                errors.push(format!("invalid STH root hex: {err}"));
                false
            }
        };
        if !root_recomputed_match {
            let msg = "recomputed BLAKE3 Merkle root diverges from signed STH root";
            errors.push(msg.to_string());
        }

        let mut all_inclusion_proofs_valid = true;
        let mut verified_leaves = 0usize;

        let stored_leaves = self.leaf_hashes();

        if let Ok(expected_root) = sth_root {
            for (idx, rec) in self.records.iter().enumerate() {
                let leaf_digest = hash_leaf(&rec.canonical_payload);
                if !ct_hash_eq(&leaf_digest, &rec.leaf_hash) {
                    all_inclusion_proofs_valid = false;
                    let msg = format!("leaf {idx} payload digest mismatch (tampering detected)");
                    errors.push(msg);
                    continue;
                }
                match build_inclusion_proof(&stored_leaves, idx) {
                    Ok(path) => {
                        let ok = verify_inclusion_proof(
                            &rec.canonical_payload,
                            idx,
                            tree_size,
                            &path,
                            &expected_root,
                        );
                        if ok {
                            verified_leaves += 1;
                        } else {
                            all_inclusion_proofs_valid = false;
                            errors.push(format!("leaf {idx} RFC 6962 inclusion proof failed"));
                        }
                    }
                    Err(err) => {
                        all_inclusion_proofs_valid = false;
                        errors.push(format!("leaf {idx} inclusion proof build error: {err}"));
                    }
                }
            }
        } else {
            all_inclusion_proofs_valid = false;
        }

        let consistency_proof_valid =
            self.verify_prior_consistency(&recomputed_leaves, &mut errors);

        let valid = signature_valid
            && root_recomputed_match
            && all_inclusion_proofs_valid
            && consistency_proof_valid
            && errors.is_empty();

        let entries = self.records.iter().map(|r| r.summary.clone()).collect();

        VaultVerificationReport {
            valid,
            tree_size,
            root_hash_hex: self.latest_sth.root_hash_hex.clone(),
            public_key_hex: self.public_key_hex(),
            signature_valid,
            root_recomputed_match,
            all_inclusion_proofs_valid,
            consistency_proof_valid,
            verified_leaves,
            sth: self.latest_sth.clone(),
            entries,
            errors,
        }
    }

    fn verify_prior_consistency(
        &self,
        recomputed_leaves: &[[u8; 32]],
        errors: &mut Vec<String>,
    ) -> bool {
        let Some(prev) = &self.previous_sth else {
            return true;
        };
        if prev.tree_size == 0 || prev.tree_size >= self.records.len() {
            return true;
        }
        if verify_sth_signature(prev).is_err() {
            errors.push("previous STH Ed25519 signature failed".to_string());
            return false;
        }
        let Ok(first_root) = decode_hash_32(&prev.root_hash_hex) else {
            errors.push("invalid previous STH root hash".to_string());
            return false;
        };
        let Ok(second_root) = decode_hash_32(&self.latest_sth.root_hash_hex) else {
            errors.push("invalid latest STH root hash".to_string());
            return false;
        };
        match build_consistency_proof(recomputed_leaves, prev.tree_size) {
            Ok(proof) => {
                let ok = verify_consistency_proof(
                    prev.tree_size,
                    recomputed_leaves.len(),
                    &first_root,
                    &second_root,
                    &proof,
                );
                if !ok {
                    let msg = "RFC 6962 consistency proof from previous STH failed";
                    errors.push(msg.to_string());
                }
                ok
            }
            Err(err) => {
                errors.push(format!("consistency proof error: {err}"));
                false
            }
        }
    }
}

/// Constant-time equality comparison for 32-byte digests via `subtle`.
#[must_use]
pub fn ct_hash_eq(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

/// Computes the RFC 6962 empty-tree hash (`BLAKE3(b"")`).
#[must_use]
pub fn hash_empty() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// Computes the RFC 6962 domain-separated leaf hash `BLAKE3(0x00 || payload)`.
#[must_use]
pub fn hash_leaf(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[LEAF_DOMAIN_PREFIX]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Computes the RFC 6962 domain-separated interior node hash
/// `BLAKE3(0x01 || left || right)`.
#[must_use]
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[NODE_DOMAIN_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes the exact RFC 6962 Merkle Tree Hash `MTH(D[0..n])`.
#[must_use]
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => hash_empty(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_merkle_root(&leaves[..k]);
            let right = compute_merkle_root(&leaves[k..]);
            hash_node(&left, &right)
        }
    }
}

/// Generates an RFC 6962 §2.1.1 Merkle audit inclusion proof for `leaf_index`.
pub fn build_inclusion_proof(leaves: &[[u8; 32]], leaf_index: usize) -> CoreResult<Vec<[u8; 32]>> {
    if leaf_index >= leaves.len() {
        return Err(CoreError::Vault(format!(
            "leaf index {leaf_index} >= tree size {}",
            leaves.len()
        )));
    }
    let mut path = Vec::new();
    collect_inclusion_path(leaves, leaf_index, &mut path);
    Ok(path)
}

fn collect_inclusion_path(leaves: &[[u8; 32]], leaf_index: usize, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if leaf_index < k {
        collect_inclusion_path(&leaves[..k], leaf_index, out);
        out.push(compute_merkle_root(&leaves[k..]));
    } else {
        collect_inclusion_path(&leaves[k..], leaf_index - k, out);
        out.push(compute_merkle_root(&leaves[..k]));
    }
}

/// Verifies an RFC 6962 §2.1.1 Merkle inclusion proof in constant time.
#[must_use]
pub fn verify_inclusion_proof(
    leaf_payload: &[u8],
    leaf_index: usize,
    tree_size: usize,
    audit_path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if tree_size == 0 || leaf_index >= tree_size {
        return false;
    }
    let mut fn_idx = leaf_index;
    let mut sn_idx = tree_size - 1;
    let mut current = hash_leaf(leaf_payload);

    for sibling in audit_path {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            current = hash_node(sibling, &current);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            current = hash_node(&current, sibling);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && ct_hash_eq(&current, expected_root)
}

/// Generates an RFC 6962 §2.1.2 Merkle consistency proof from `first_size`
/// to `leaves.len()`.
pub fn build_consistency_proof(
    leaves: &[[u8; 32]],
    first_size: usize,
) -> CoreResult<Vec<[u8; 32]>> {
    let second_size = leaves.len();
    if first_size == 0 || first_size > second_size {
        return Err(CoreError::Vault(format!(
            "invalid consistency range {first_size}..={second_size}"
        )));
    }
    if first_size == second_size {
        return Ok(Vec::new());
    }
    let mut proof = Vec::new();
    subproof(first_size, leaves, true, &mut proof);
    Ok(proof)
}

fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !complete {
            out.push(compute_merkle_root(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        subproof(m, &leaves[..k], complete, out);
        out.push(compute_merkle_root(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(compute_merkle_root(&leaves[..k]));
    }
}

/// Verifies an RFC 6962 §2.1.2 Merkle consistency proof in constant time.
#[must_use]
pub fn verify_consistency_proof(
    first_size: usize,
    second_size: usize,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if first_size == 0 || first_size > second_size {
        return false;
    }
    if first_size == second_size {
        return proof.is_empty() && ct_hash_eq(first_root, second_root);
    }
    if proof.is_empty() {
        return false;
    }

    let mut fn_idx = first_size - 1;
    let mut sn_idx = second_size - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let (mut fr, mut sr, start_idx) = if first_size.is_power_of_two() {
        (*first_root, *first_root, 0usize)
    } else {
        (proof[0], proof[0], 1usize)
    };

    for hash in &proof[start_idx..] {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = hash_node(hash, &fr);
            sr = hash_node(hash, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = hash_node(&sr, hash);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && ct_hash_eq(&fr, first_root) && ct_hash_eq(&sr, second_root)
}

/// Verifies the Ed25519 signature of a [`SignedTreeHead`].
pub fn verify_sth_signature(sth: &SignedTreeHead) -> CoreResult<()> {
    let pk_bytes = decode_hash_32(&sth.public_key_hex)?;
    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|err| CoreError::Vault(format!("invalid public key: {err}")))?;

    let sig_vec = hex::decode(&sth.signature_hex)
        .map_err(|err| CoreError::Vault(format!("invalid signature hex: {err}")))?;
    let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|_| {
        CoreError::Vault("Ed25519 signature must be 64 bytes".to_string())
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    let root_bytes = decode_hash_32(&sth.root_hash_hex)?;
    let msg = encode_sth_signing_payload(sth.tree_size, sth.timestamp_unix_ms, &root_bytes);

    verifying_key
        .verify(&msg, &signature)
        .map_err(|err| CoreError::Vault(format!("signature verify failed: {err}")))
}

fn sign_tree_head(
    seed: &VaultSeed,
    verifying_key: &VerifyingKey,
    tree_size: usize,
    root: &[u8; 32],
) -> SignedTreeHead {
    let now: DateTime<Utc> = Utc::now();
    let timestamp_unix_ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
    let msg = encode_sth_signing_payload(tree_size, timestamp_unix_ms, root);
    let signing_key = seed.signing_key();
    let sig = signing_key.sign(&msg);

    SignedTreeHead {
        tree_size,
        timestamp_utc: now.to_rfc3339(),
        timestamp_unix_ms,
        root_hash_hex: hex::encode(root),
        signature_hex: hex::encode(sig.to_bytes()),
        public_key_hex: hex::encode(verifying_key.to_bytes()),
    }
}

fn encode_sth_signing_payload(
    tree_size: usize,
    timestamp_unix_ms: u64,
    root: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(STH_SIGNATURE_DOMAIN.len() + 8 + 8 + 32);
    buf.extend_from_slice(STH_SIGNATURE_DOMAIN);
    buf.extend_from_slice(&(tree_size as u64).to_be_bytes());
    buf.extend_from_slice(&timestamp_unix_ms.to_be_bytes());
    buf.extend_from_slice(root);
    buf
}

fn decode_hash_32(hex_str: &str) -> CoreResult<[u8; 32]> {
    let raw = hex::decode(hex_str)
        .map_err(|err| CoreError::Vault(format!("invalid hex digest: {err}")))?;
    raw.try_into()
        .map_err(|_| CoreError::Vault("expected 32-byte digest".to_string()))
}

const fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}
