//! The Rust client is tested against the same fixture files as the Python client,
//! so a disagreement between the two is a test failure rather than a support ticket.

use std::path::PathBuf;

use serde_json::Value;
use undelete_license::machine::Components;
use undelete_license::{verify_license_with, Keyring, License, LicenseError};

/// Fixtures live next to the repo (`../fixtures`) or inside the crate when it is
/// vendored (`./fixtures`). An explicit override wins.
fn fixture_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("UNDELETE_LICENSE_FIXTURES") {
        return PathBuf::from(dir);
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sibling = manifest.join("..").join("fixtures");
    if sibling.join("expected.json").exists() {
        return sibling;
    }
    manifest.join("fixtures")
}

fn fixture(name: &str) -> String {
    let path = fixture_dir().join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn expected() -> Value {
    let text = fixture("expected.json");
    serde_json::from_str(&text).expect("expected.json is valid JSON")
}

/// The machine a fixture was minted for, rebuilt from its component hashes.
fn machine(name: &str) -> Components {
    let expected = expected();
    let entry = &expected["machines"][name];
    assert!(entry.is_object(), "no machine {name:?} in expected.json");
    let pairs: Vec<(String, String)> = entry["components"]
        .as_object()
        .expect("components object")
        .iter()
        .map(|(key, value)| (key.clone(), value.as_str().unwrap().to_string()))
        .collect();
    Components::from_hashes(pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .expect("machine components parse")
}

/// Verify a fixture against the machine it was minted for.
fn check(name: &str, now: u64, app_major: u32) -> Result<License, LicenseError> {
    let expected = expected();
    let machine_name = expected["fixtures"]
        .as_array()
        .expect("fixtures array")
        .iter()
        .find(|case| case["file"].as_str() == Some(name))
        .map(|case| case["machine"].as_str().unwrap_or("this").to_string())
        .unwrap_or_else(|| "this".to_string());
    let this_machine = machine(&machine_name);
    verify_license_with(
        &fixture(name),
        &Keyring::embedded(),
        now,
        app_major,
        None,
        Some(&this_machine),
    )
}

/// A license the Python signer produced is accepted and unlocks the Pro features.
#[test]
fn valid_license_is_accepted() {
    let license = check("valid.license", 1_797_120_000, 1).expect("valid license");
    assert_eq!(license.edition, "personal");
    assert!(license.terms.starts_with("personal:"), "{}", license.terms);
    assert_eq!(license.product, "undelete-pro");
    assert_eq!(license.max_major_version, 1);
    assert_eq!(license.expires_at, None);
    assert!(license.has_feature("scan.carve"));
    assert!(license.has_feature("scan.usnjrnl"));
    assert!(!license.has_feature("scan.telegram"));
    assert_eq!(license.features.len(), 2);
    assert_eq!(license.email_sha256.len(), 64);
    assert_eq!(license.order_ref, "lemonsqueezy:5521");
    assert_eq!(license.machine.len(), 4);
    assert_eq!(license.machine_threshold, 2);
}

/// The same license on a different computer is refused.
#[test]
fn a_license_for_another_machine_is_rejected() {
    let this_machine = machine("this");
    let error = verify_license_with(
        &fixture("wrong_machine.license"),
        &Keyring::embedded(),
        1_797_120_000,
        1,
        None,
        Some(&this_machine),
    )
    .expect_err("wrong machine");
    assert_eq!(error.code(), "E_MACHINE", "{error}");
    match error {
        LicenseError::WrongMachine { matched, required } => {
            assert_eq!(matched, 0);
            assert_eq!(required, 2);
        }
        other => panic!("unexpected error {other:?}"),
    }
}

/// A clean OS reinstall that kept the system volume changes the OS id only; the
/// firmware and volume facts still match, so the buyer keeps working.
#[test]
fn an_os_reinstall_keeps_the_license_working() {
    let reinstalled = machine("reinstall");
    let license = verify_license_with(
        &fixture("os_reinstalled.license"),
        &Keyring::embedded(),
        1_797_120_000,
        1,
        None,
        Some(&reinstalled),
    )
    .expect("reinstall still matches two of three facts");
    assert_eq!(license.machine_threshold, 2);
}

/// A replaced mainboard is an honest repair, not a new computer: the firmware
/// fact is gone, the OS id and the volume still match, so the licence keeps
/// working and the buyer does not spend their one machine change.
#[test]
fn a_replaced_mainboard_keeps_the_license_working() {
    let new_board = machine("mainboard");
    let license = verify_license_with(
        &fixture("mainboard_replaced.license"),
        &Keyring::embedded(),
        1_797_120_000,
        1,
        None,
        Some(&new_board),
    )
    .expect("a new mainboard still matches two facts");
    assert_eq!(license.machine_threshold, 2);
}

/// The same licence on another computer from the same batch: identical SMBIOS
/// values are one fact, not two, so the copy is refused. A wipe-and-reinstall
/// looks the same from here and is also refused.
#[test]
fn a_batch_sibling_with_the_same_firmware_is_refused() {
    let sibling = machine("batch");
    let error = verify_license_with(
        &fixture("batch_copy.license"),
        &Keyring::embedded(),
        1_797_120_000,
        1,
        None,
        Some(&sibling),
    )
    .expect_err("a batch copy");
    assert_eq!(error.code(), "E_MACHINE", "{error}");
    match error {
        LicenseError::WrongMachine { matched, required } => {
            assert_eq!(matched, 1);
            assert_eq!(required, 2);
        }
        other => panic!("unexpected error {other:?}"),
    }
}

/// The two editions carry the same features and different terms, and an edition
/// this build does not know is refused rather than half-honoured.
#[test]
fn editions_are_carried_in_the_licence() {
    let personal = check("valid.license", 1_797_120_000, 1).expect("personal");
    let commercial = check("commercial.license", 1_797_120_000, 1).expect("commercial");
    assert_eq!(personal.edition, "personal");
    assert_eq!(commercial.edition, "commercial");
    assert_eq!(personal.features, commercial.features);
    assert_ne!(personal.terms, commercial.terms);
    assert!(personal.terms.contains("no business or paid-work use"));
    assert!(commercial.terms.contains("paid work"));
    let error = check("unknown_edition.license", 1_797_120_000, 1).expect_err("unknown edition");
    assert_eq!(error.code(), "E_EDITION");
}

/// One flipped bit in the payload or in the signature is refused.
#[test]
fn tampered_license_is_rejected() {
    for name in ["tampered_payload.license", "tampered_signature.license"] {
        let error = check(name, 1_797_120_000, 1).expect_err(name);
        assert_eq!(error.code(), "E_SIG", "{name}: {error}");
    }
}

/// A license past its expiry is refused, and the message says when it expired.
#[test]
fn expired_license_is_rejected() {
    let error = check("expired.license", 1_797_120_000, 1).expect_err("expired");
    assert_eq!(error.code(), "E_EXPIRED");
    match error {
        LicenseError::Expired {
            expires_at,
            checked_at,
        } => {
            assert_eq!(expires_at, 1_767_225_600);
            assert_eq!(checked_at, 1_797_120_000);
        }
        other => panic!("unexpected error {other:?}"),
    }
    // ...and the same license is fine one second before it expires
    assert!(check("expired.license", 1_767_225_599, 1).is_ok());
}

/// A license signed by any key other than the embedded one is refused.
#[test]
fn license_signed_by_the_wrong_key_is_rejected() {
    let error = check("wrong_key.license", 1_797_120_000, 1).expect_err("wrong key");
    assert_eq!(error.code(), "E_SIG");
}

/// Every fixture, and the exact error code the Python client reports for it.
#[test]
fn all_fixtures_match_the_python_expectations() {
    let expected = expected();
    let cases = expected["fixtures"].as_array().expect("fixtures array");
    assert!(cases.len() >= 19);
    for case in cases {
        let name = case["file"].as_str().unwrap();
        let now = case["now"].as_u64().unwrap();
        let app_major = case["app_major"].as_u64().unwrap() as u32;
        let want = case["expect"].as_str().unwrap();
        let result = check(name, now, app_major);
        match (want, result) {
            ("ok", Ok(license)) => {
                let expected_features: Vec<String> = case["features"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(license.features, expected_features, "{name}");
            }
            ("ok", Err(error)) => panic!("{name}: expected ok, got {error}"),
            (code, Ok(_)) => panic!("{name}: expected {code}, verification succeeded"),
            (code, Err(error)) => assert_eq!(error.code(), code, "{name}: {error}"),
        }
    }
}

/// The machine code this crate builds is byte for byte the one the Python side
/// builds, for every machine in the fixtures.
#[test]
fn machine_codes_match_the_python_side() {
    let expected = expected();
    for (name, entry) in expected["machines"].as_object().expect("machines") {
        let want = entry["code"].as_str().unwrap();
        let components = machine(name);
        assert_eq!(components.code().unwrap(), want, "code for {name}");
        let parsed = Components::parse_code(want).expect("code parses");
        assert_eq!(parsed, components, "round trip for {name}");
        assert_eq!(
            components.threshold(),
            entry["threshold"].as_u64().unwrap() as usize,
            "threshold for {name}"
        );
    }
}

/// Verification is not tied to the fixtures: a license signed here verifies here.
#[test]
fn freshly_signed_license_verifies() {
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    let signing_key = SigningKey::generate(&mut OsRng);
    let public_hex: String = signing_key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    // canonical key order: edition, email_sha256, features, iat, lid, machine,
    // max_major_version, product, ref, terms, v
    let payload = concat!(
        r#"{"edition":"commercial","email_sha256":"#,
        r#""0000000000000000000000000000000000000000000000000000000000000000","#,
        r#""features":["scan.carve","scan.vss"],"iat":1796083200,"lid":"8d1c0e0a-test","#,
        r#""machine":{"algo":"fp1","components":{"os_machine_id":"0011223344556677"},"threshold":1},"#,
        r#""max_major_version":1,"product":"undelete-pro","ref":"test:1","#,
        r#""terms":"commercial: a business, or one person in the course of paid work","v":2}"#
    );

    let mut message = Vec::new();
    message.extend_from_slice(b"UNDELETE-PRO-LIC");
    message.push(2); // format version
    message.push(7); // key id
    message.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    message.extend_from_slice(payload.as_bytes());

    let signature = signing_key.sign(&message);
    let mut blob = message.clone();
    blob.extend_from_slice(&signature.to_bytes());

    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&blob);
    let text = format!(
        "-----BEGIN UNDELETE PRO LICENSE-----\n{encoded}\n-----END UNDELETE PRO LICENSE-----\n"
    );

    let this_machine = Components::from_hashes([("os_machine_id", "0011223344556677")]).unwrap();
    let keyring = Keyring::from_hex(&[(7, &public_hex)]).expect("keyring");
    let license = verify_license_with(&text, &keyring, 1_797_120_000, 1, None, Some(&this_machine))
        .expect("verifies");
    assert_eq!(license.license_id, "8d1c0e0a-test");
    assert_eq!(license.features, vec!["scan.carve", "scan.vss"]);
    assert!(license.has_feature("scan.vss"));
    assert_eq!(license.edition, "commercial");

    // the same license under the wrong key id is refused
    let other = Keyring::from_hex(&[(8, &public_hex)]).expect("keyring");
    assert_eq!(
        verify_license_with(&text, &other, 1_797_120_000, 1, None, Some(&this_machine))
            .unwrap_err()
            .code(),
        "E_KEY"
    );

    // and on a machine with a different identifier it is refused
    let elsewhere = Components::from_hashes([("os_machine_id", "8899aabbccddeeff")]).unwrap();
    assert_eq!(
        verify_license_with(&text, &keyring, 1_797_120_000, 1, None, Some(&elsewhere))
            .unwrap_err()
            .code(),
        "E_MACHINE"
    );
}

/// The embedded key must be the key that signed every fixture, or every other
/// test in this file would be meaningless.
#[test]
fn embedded_key_is_the_key_that_signed_the_fixtures() {
    const SIGNER: &str = "f5ac0094d094f5f520ffa95d203b03139b2ded6b9548a695dfe11edfee25c6b5";
    assert_eq!(undelete_license::EMBEDDED_PUBLIC_KEYS.len(), 1);
    assert_eq!(undelete_license::EMBEDDED_PUBLIC_KEYS[0].0, 1);
    assert_eq!(undelete_license::EMBEDDED_PUBLIC_KEYS[0].1, SIGNER);
}

/// A license file saved by an editor that adds a UTF-8 BOM still verifies.
#[test]
fn utf8_bom_is_tolerated() {
    let text = format!("\u{feff}{}", fixture("valid.license"));
    let this_machine = machine("this");
    assert!(verify_license_with(
        &text,
        &Keyring::embedded(),
        1_797_120_000,
        1,
        None,
        Some(&this_machine)
    )
    .is_ok());
}

#[test]
fn email_check_matches_the_buyer() {
    let text = fixture("valid.license");
    let this_machine = machine("this");
    assert!(verify_license_with(
        &text,
        &Keyring::embedded(),
        1_797_120_000,
        1,
        Some("Buyer@Example.com"),
        Some(&this_machine)
    )
    .is_ok());
    assert_eq!(
        verify_license_with(
            &text,
            &Keyring::embedded(),
            1_797_120_000,
            1,
            Some("thief@example.net"),
            Some(&this_machine)
        )
        .unwrap_err()
        .code(),
        "E_EMAIL"
    );
}
