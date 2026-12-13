//! The machine code's contract: one shape, the same code for the same machine, a
//! different code for a different one, and no raw fact inside the result.

use jx_forensics_core::machine::{code_from, fingerprint, machine_code, MachineCodeError, PREFIX};

fn sample() -> Vec<(&'static str, String)> {
    vec![
        ("machine-id", "3a4ef3aec6c64e3da79ba1efc49f435c".to_string()),
        (
            "product-uuid",
            "4C4C4544-0033-4B10-8051-B4C04F4E4E32".to_string(),
        ),
        (
            "root-fs-uuid",
            "6f1c9e2a-1b7d-4c2e-9d38-0a1b2c3d4e5f".to_string(),
        ),
    ]
}

#[test]
fn the_code_has_the_shape_the_licence_screen_shows() {
    let code = code_from(&sample());
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups[0], PREFIX, "the prefix names the product");
    assert_eq!(groups.len(), 9, "prefix plus eight groups: {code}");
    for group in &groups[1..] {
        assert_eq!(group.len(), 8, "every group is eight digits: {code}");
        assert!(
            group
                .chars()
                .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)),
            "uppercase hex only: {code}"
        );
    }
    assert_eq!(code.len(), PREFIX.len() + 1 + 8 * 8 + 7);
}

#[test]
fn the_same_facts_give_the_same_code_and_different_facts_do_not() {
    let code = code_from(&sample());
    assert_eq!(code, code_from(&sample()), "stable across calls");

    let mut other = sample();
    other[0].1 = "00000000000000000000000000000000".to_string();
    assert_ne!(
        code,
        code_from(&other),
        "a different machine id is a different code"
    );

    let mut reordered = sample();
    reordered.swap(0, 1);
    assert_ne!(
        code,
        code_from(&reordered),
        "the order is part of the digest"
    );

    // The name is hashed with the value, so a value moving between fields is a
    // different machine rather than the same one.
    let mut moved = sample();
    moved[0] = ("machine-id", sample()[1].1.clone());
    assert_ne!(code, code_from(&moved));
}

#[test]
fn case_and_padding_do_not_change_the_code_and_blank_facts_are_dropped() {
    let lower = vec![(
        "product-uuid",
        "4c4c4544-0033-4b10-8051-b4c04f4e4e32".to_string(),
    )];
    let upper = vec![(
        "product-uuid",
        "  4C4C4544-0033-4B10-8051-B4C04F4E4E32 \n".to_string(),
    )];
    assert_eq!(
        code_from(&lower),
        code_from(&upper),
        "case and whitespace are normalised"
    );

    let with_blank = vec![
        ("machine-id", "3a4ef3aec6c64e3da79ba1efc49f435c".to_string()),
        ("product-uuid", String::new()),
    ];
    let without = vec![("machine-id", "3a4ef3aec6c64e3da79ba1efc49f435c".to_string())];
    assert_eq!(
        code_from(&with_blank),
        code_from(&without),
        "a fact that could not be read is left out, not hashed as empty"
    );
}

#[test]
fn the_code_carries_no_raw_fact() {
    let code = code_from(&sample());
    for (_, value) in sample() {
        assert!(
            !code.contains(&value),
            "the digest must not contain {value}"
        );
    }
}

#[test]
fn this_machine_has_a_code() {
    // Whatever platform the suite runs on, the reader either finds a fact or
    // says it cannot; it never invents one.
    match machine_code() {
        Ok(code) => {
            assert!(code.starts_with(PREFIX), "{code}");
            assert_eq!(
                code,
                code_from(&fingerprint()),
                "the code is the digest of the facts"
            );
            assert_eq!(
                code,
                machine_code().expect("stable"),
                "stable within a process"
            );
        }
        Err(MachineCodeError::NoIdentity) => {
            assert!(
                fingerprint().iter().all(|(_, v)| v.trim().is_empty()),
                "NoIdentity only when nothing readable was found"
            );
        }
    }
}
