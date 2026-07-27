//! Known-answer tests against NIST's official ACVP vectors for FIPS 205.
//!
//! This is the correctness gate for the entire project. Every later phase --
//! the benchmarks, the optimization experiments, the gas model, the migration
//! proposal -- is only worth reading if the verifier underneath actually
//! implements the standard. Self-consistency proves nothing: an implementation
//! that hashes in the wrong order will happily sign and verify its own
//! signatures forever while agreeing with no one else on earth.
//!
//! Vectors come from `usnistgov/ACVP-Server`, reduced to a committable subset
//! by `scripts/extract_vectors.py`. Every one of the twelve parameter sets,
//! both signature interfaces, and both the deterministic and hedged signing
//! modes are covered.
//!
//! The `sigVer` file additionally supplies NIST's own *negative* cases, with
//! the failure deliberately placed in a named region of the signature. Those
//! are more valuable than hand-written negative tests, because they were
//! written by someone trying to catch implementations exactly like this one.
//!
//! Run with `cargo test -p ky-slhdsa --release`; a debug build is roughly
//! thirty times slower and the `s` parameter sets will feel it.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

use flate2::read::GzDecoder;
use ky_slhdsa::{ParamSet, Slhdsa, Verdict};
use serde::Deserialize;
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Vector file schema
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct VectorFile<G> {
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Debug, Deserialize)]
struct KeyGenGroup {
    #[serde(rename = "tgId")]
    tg_id: u32,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<KeyGenCase>,
}

#[derive(Debug, Deserialize)]
struct KeyGenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    #[serde(rename = "skSeed")]
    sk_seed: String,
    #[serde(rename = "skPrf")]
    sk_prf: String,
    #[serde(rename = "pkSeed")]
    pk_seed: String,
    sk: String,
    pk: String,
}

#[derive(Debug, Deserialize)]
struct SigGenGroup {
    #[serde(rename = "tgId")]
    tg_id: u32,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    tests: Vec<SigGenCase>,
}

#[derive(Debug, Deserialize)]
struct SigGenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    sk: String,
    message: String,
    #[serde(default)]
    context: String,
    /// Present only for the hedged (non-deterministic) groups.
    #[serde(rename = "additionalRandomness")]
    additional_randomness: Option<String>,
    /// SHA-256 of the expected signature; see `scripts/extract_vectors.py`.
    #[serde(rename = "signatureSha256")]
    signature_sha256: String,
    #[serde(rename = "signatureLen")]
    signature_len: usize,
}

#[derive(Debug, Deserialize)]
struct SigVerGroup {
    #[serde(rename = "tgId")]
    tg_id: u32,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    tests: Vec<SigVerCase>,
}

#[derive(Debug, Deserialize)]
struct SigVerCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    #[serde(default)]
    reason: String,
    pk: String,
    message: String,
    #[serde(default)]
    context: String,
    signature: String,
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

fn vectors_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR is <repo>/crates/ky-slhdsa.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
}

fn load<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = vectors_dir().join(name);
    let file = File::open(&path)
        .unwrap_or_else(|e| panic!("cannot open {}: {e}. Run scripts/extract_vectors.py", path.display()));

    let mut raw = String::new();
    if name.ends_with(".gz") {
        GzDecoder::new(file)
            .read_to_string(&mut raw)
            .unwrap_or_else(|e| panic!("cannot decompress {}: {e}", path.display()));
    } else {
        let mut file = file;
        file.read_to_string(&mut raw)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    }

    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector field is not valid hex")
}

fn param_set(name: &str) -> ParamSet {
    *ParamSet::by_name(name).unwrap_or_else(|| panic!("unknown parameter set in vectors: {name}"))
}

/// Tracks which parameter sets a run actually touched, so that a silently
/// truncated vector file cannot let the suite pass on partial coverage.
fn assert_full_coverage(seen: &BTreeSet<String>, what: &str) {
    assert_eq!(
        seen.len(),
        12,
        "{what}: expected all 12 parameter sets, saw {} ({seen:?})",
        seen.len()
    );
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

/// Validates the whole tree-construction path: `PRF`, `F`, `H`, `T_l`, WOTS+
/// public key generation, and the top-layer XMSS root.
///
/// A key generation vector is a strong test precisely because `PK.root` is the
/// hash of everything below it. If any of the several hundred thousand hash
/// calls beneath it is wrong -- wrong address, wrong padding, wrong order --
/// the root differs and this fails.
#[test]
fn acvp_keygen() {
    let file: VectorFile<KeyGenGroup> = load("slhdsa-keygen-acvp.json");
    let mut seen = BTreeSet::new();
    let mut cases = 0usize;

    for g in &file.test_groups {
        let p = param_set(&g.parameter_set);
        seen.insert(g.parameter_set.clone());
        let s = Slhdsa::new(p);

        for t in &g.tests {
            let (sk, pk) = s
                .keygen_from_seeds(&unhex(&t.sk_seed), &unhex(&t.sk_prf), &unhex(&t.pk_seed))
                .unwrap_or_else(|e| panic!("tg{} tc{}: {e}", g.tg_id, t.tc_id));

            assert_eq!(
                hex::encode_upper(pk.as_bytes()),
                t.pk.to_uppercase(),
                "{} tg{} tc{}: public key mismatch",
                g.parameter_set,
                g.tg_id,
                t.tc_id
            );
            assert_eq!(
                hex::encode_upper(sk.as_bytes()),
                t.sk.to_uppercase(),
                "{} tg{} tc{}: private key mismatch",
                g.parameter_set,
                g.tg_id,
                t.tc_id
            );
            cases += 1;
        }
    }

    assert_full_coverage(&seen, "keyGen");
    assert!(cases >= 120, "expected at least 120 keygen cases, ran {cases}");
    println!("acvp_keygen: {cases} cases across {} parameter sets", seen.len());
}

// ---------------------------------------------------------------------------
// Signature generation
// ---------------------------------------------------------------------------

/// Validates that signatures are byte-for-byte what NIST expects.
///
/// This is the strictest test in the suite. Verification has slack -- several
/// distinct implementations of `verify` accept the same signatures -- but
/// signing has none. Matching the expected bytes means the FORS index
/// extraction, the hypertree index split, the message randomizer, the layer
/// ordering, and every address in between are all exactly right.
#[test]
fn acvp_siggen() {
    let file: VectorFile<SigGenGroup> = load("slhdsa-siggen-acvp.json.gz");
    let mut seen = BTreeSet::new();
    let mut cases = 0usize;
    let mut interfaces = BTreeSet::new();

    for g in &file.test_groups {
        let p = param_set(&g.parameter_set);
        seen.insert(g.parameter_set.clone());
        interfaces.insert(g.signature_interface.clone());
        let s = Slhdsa::new(p);

        for t in &g.tests {
            let sk = ky_slhdsa::SecretKey::from_bytes(p, &unhex(&t.sk))
                .unwrap_or_else(|e| panic!("tg{} tc{}: {e}", g.tg_id, t.tc_id));
            let msg = unhex(&t.message);
            let addrnd = t.additional_randomness.as_ref().map(|r| unhex(r));

            let sig = match g.signature_interface.as_str() {
                "internal" => s.sign_internal(&msg, &sk, addrnd.as_deref()),
                "external" => s
                    .sign(&msg, &unhex(&t.context), &sk, addrnd.as_deref())
                    .expect("context within the 255-byte limit"),
                other => panic!("unexpected signature interface {other}"),
            };

            assert_eq!(
                sig.len(),
                t.signature_len,
                "{} tg{} tc{}: signature length",
                g.parameter_set,
                g.tg_id,
                t.tc_id
            );
            assert_eq!(
                hex::encode(Sha256::digest(&sig)),
                t.signature_sha256.to_lowercase(),
                "{} tg{} tc{} ({}): signature does not match the expected bytes",
                g.parameter_set,
                g.tg_id,
                t.tc_id,
                g.signature_interface
            );
            cases += 1;
        }
    }

    assert_full_coverage(&seen, "sigGen");
    assert_eq!(
        interfaces.len(),
        2,
        "expected both internal and external interfaces, saw {interfaces:?}"
    );
    println!("acvp_siggen: {cases} cases across {} parameter sets", seen.len());
}

// ---------------------------------------------------------------------------
// Signature verification, including NIST's negative cases
// ---------------------------------------------------------------------------

/// Validates acceptance *and* rejection.
///
/// The negative cases matter more than the positive ones. NIST places the
/// corruption in a specific named region -- `R`, `SIGFORS`, `SIGHT`, the
/// message, or the length -- so a verifier that skips a stage entirely is
/// caught by whichever region it ignores. An implementation that returned
/// `true` unconditionally would pass every positive vector and fail here.
#[test]
fn acvp_sigver() {
    let file: VectorFile<SigVerGroup> = load("slhdsa-sigver-acvp.json.gz");
    let mut seen = BTreeSet::new();
    let mut reasons = BTreeSet::new();
    let (mut accepted, mut rejected) = (0usize, 0usize);

    for g in &file.test_groups {
        let p = param_set(&g.parameter_set);
        seen.insert(g.parameter_set.clone());
        let s = Slhdsa::new(p);

        for t in &g.tests {
            let pk = ky_slhdsa::PublicKey::from_bytes(p, &unhex(&t.pk))
                .unwrap_or_else(|e| panic!("tg{} tc{}: {e}", g.tg_id, t.tc_id));
            let msg = unhex(&t.message);
            let sig = unhex(&t.signature);

            let verdict = match g.signature_interface.as_str() {
                "internal" => s.verify_internal(&msg, &sig, &pk),
                "external" => s.verify(&msg, &unhex(&t.context), &sig, &pk),
                other => panic!("unexpected signature interface {other}"),
            };

            if t.test_passed {
                assert_eq!(
                    verdict,
                    Verdict::Valid,
                    "{} tg{} tc{}: valid signature was rejected ({verdict})",
                    g.parameter_set,
                    g.tg_id,
                    t.tc_id
                );
                accepted += 1;
            } else {
                assert!(
                    !verdict.is_valid(),
                    "{} tg{} tc{}: forged signature was ACCEPTED (reason: {})",
                    g.parameter_set,
                    g.tg_id,
                    t.tc_id,
                    t.reason
                );
                reasons.insert(t.reason.clone());
                rejected += 1;
            }
        }
    }

    assert_full_coverage(&seen, "sigVer");
    assert!(rejected > 0, "no negative cases ran; the suite proves nothing");
    // The six ways NIST corrupts a signature. Losing one silently would mean
    // an entire verification stage stopped being tested.
    for expected in [
        "modified message",
        "modified signature - R",
        "modified signature - SIGFORS",
        "modified signature - SIGHT",
        "invalid signature - too large",
        "invalid signature - too small",
    ] {
        assert!(
            reasons.contains(expected),
            "negative coverage lost the case '{expected}'; have {reasons:?}"
        );
    }
    println!(
        "acvp_sigver: {accepted} accepted, {rejected} rejected across {} parameter sets",
        seen.len()
    );
}

/// A signature must not verify under the wrong parameter set even when the
/// lengths happen to be compatible.
///
/// Not covered by the ACVP vectors, but worth pinning: the SHA-2 and SHAKE
/// variants of a given size have identical key and signature lengths, so
/// nothing structural distinguishes them. Only the hashing does.
#[test]
fn families_of_the_same_size_do_not_cross_verify() {
    let file: VectorFile<SigVerGroup> = load("slhdsa-sigver-acvp.json.gz");

    let mut checked = 0usize;
    for g in &file.test_groups {
        if g.signature_interface != "internal" {
            continue;
        }
        let p = param_set(&g.parameter_set);
        // Pair each set with its opposite-family twin, which has identical sizes.
        let twin_name = if g.parameter_set.contains("SHA2") {
            g.parameter_set.replace("SHA2", "SHAKE")
        } else {
            g.parameter_set.replace("SHAKE", "SHA2")
        };
        let twin = param_set(&twin_name);
        assert_eq!(p.sig_bytes(), twin.sig_bytes());

        let s_twin = Slhdsa::new(twin);
        for t in g.tests.iter().filter(|t| t.test_passed) {
            let pk = ky_slhdsa::PublicKey::from_bytes(twin, &unhex(&t.pk)).unwrap();
            let verdict = s_twin.verify_internal(&unhex(&t.message), &unhex(&t.signature), &pk);
            assert!(
                !verdict.is_valid(),
                "{} signature verified under {twin_name}",
                g.parameter_set
            );
            checked += 1;
        }
    }
    assert!(checked > 0, "no cross-family pairs were checked");
}
