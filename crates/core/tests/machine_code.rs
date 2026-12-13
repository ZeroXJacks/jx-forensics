//! The machine code's contract, from docs/machine-code-spec.md: both published
//! vectors byte for byte, the folding rules that decide which components exist,
//! and the threshold that decides whether a licence matches this machine.

use jx_forensics_core::machine::{code_from_raw, machine_code, parse_code, PREFIX};

const OS_MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";
const DMI_PRODUCT_UUID: &str = "4C4C4544-0038-3110-8043-B4C04F4A4E32";
const DMI_BOARD_SERIAL: &str = "PF2XK3J7";
const SYSTEM_VOLUME_ID: &str = "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d";

/// The vector the issuer's implementation and this one both have to produce.
const ALL_FOUR: &str =
    "UPRO1-010400D7-8A772157-37DCE201-9A0B9AE2-67D51B56-0277EEAA-A2563332-E803309E-35FC47F3-CB28";
/// The same machine with only the first three readable.
const FIRST_THREE: &str = "UPRO1-010300D7-8A772157-37DCE201-9A0B9AE2-67D51B56-0277EEAA-A2563332-E8";

fn vector(volume: Option<&str>) -> String {
    let mut pairs = vec![
        ("os_machine_id", OS_MACHINE_ID),
        ("dmi_product_uuid", DMI_PRODUCT_UUID),
        ("dmi_board_serial", DMI_BOARD_SERIAL),
    ];
    if let Some(volume) = volume {
        pairs.push(("system_volume_id", volume));
    }
    code_from_raw(pairs).expect("the vector makes a code")
}

#[test]
fn the_shared_vector_reproduces_byte_for_byte() {
    assert_eq!(vector(Some(SYSTEM_VOLUME_ID)), ALL_FOUR);
    assert_eq!(vector(None), FIRST_THREE);
}

#[test]
fn the_code_has_the_shape_the_licence_screen_shows() {
    let code = vector(Some(SYSTEM_VOLUME_ID));
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups[0], PREFIX, "the prefix names the product");
    // The body is 2 + N*9 bytes, written as uppercase hex in groups of four
    // bytes, so the last group can be short.
    let digits: usize = groups[1..].concat().len();
    assert_eq!(digits, 2 * (2 + 4 * 9), "the body length: {code}");
    for group in &groups[1..groups.len() - 1] {
        assert_eq!(group.len(), 8, "every full group is eight digits: {code}");
        assert!(
            group
                .chars()
                .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c)),
            "uppercase hex only: {code}"
        );
    }
}

#[test]
fn folding_makes_the_same_machine_read_the_same() {
    // Case, a trailing newline, and a run of spaces inside a value all fold
    // away before hashing.
    let plain = vector(Some(SYSTEM_VOLUME_ID));
    assert_eq!(
        code_from_raw([
            ("os_machine_id", "0123456789abcdef0123456789abcdef\n"),
            ("dmi_product_uuid", "4c4c4544-0038-3110-8043-b4c04f4a4e32"),
            ("dmi_board_serial", "  PF2XK3J7  "),
            ("system_volume_id", SYSTEM_VOLUME_ID),
        ])
        .expect("folding still makes a code"),
        plain
    );
}

#[test]
fn a_placeholder_component_is_absent_rather_than_hashed() {
    // A board that reports "To be filled by O.E.M." has told us nothing, so the
    // component does not exist and the code drops to three components.
    let code = code_from_raw([
        ("os_machine_id", OS_MACHINE_ID),
        ("dmi_product_uuid", DMI_PRODUCT_UUID),
        ("dmi_board_serial", "To be filled by O.E.M."),
        ("system_volume_id", SYSTEM_VOLUME_ID),
    ])
    .expect("a code with the placeholder dropped");
    let digits: usize = code.split('-').skip(1).collect::<Vec<_>>().concat().len();
    assert_eq!(digits, 2 * (2 + 3 * 9), "three components: {code}");
    assert_ne!(code, ALL_FOUR);
    assert!(
        code.starts_with("UPRO1-0103"),
        "three components, not four: {code}"
    );
}

#[test]
fn a_code_reads_back_into_the_components_it_was_built_from() {
    let parsed = parse_code(ALL_FOUR).expect("the published vector parses");
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed.threshold(), 2);
    // Buyers paste out of a chat: case, spaces and dashes are not significant.
    let pasted = ALL_FOUR.to_lowercase().replace('-', " ");
    let same = parse_code(&pasted).expect("a pasted code parses");
    assert_eq!(same.code().expect("re-encodes"), ALL_FOUR);
}

#[test]
fn a_damaged_code_is_refused_rather_than_guessed_at() {
    for broken in [
        "UPRO1",
        "UPRO1-ZZZZ",
        "UPRO1-0103AABB",
        "UPRO2-010400D7-8A772157",
        "UPRO1-0100",
        "UPRO1-010500D78A77",
    ] {
        assert!(parse_code(broken).is_err(), "{broken} must be refused");
    }
}

#[test]
fn the_threshold_counts_facts_from_the_stored_binding() {
    // 2.1.0 groups the four components into three facts: the OS id, the DMI
    // pair as one hardware fact, and the system volume id. A licence is
    // licensed when the facts that match reach min(2, facts it names).
    let stored = parse_code(ALL_FOUR).expect("stored binding");
    assert_eq!(stored.facts_present(), 3);
    assert_eq!(stored.threshold(), 2, "two facts of three must match");

    let licensed = |pairs: Vec<(&str, &str)>| {
        let current = parse_code(&code_from_raw(pairs).expect("a code")).expect("parses");
        stored.matched(&current) >= stored.threshold()
    };

    // Nothing changed: every fact still matches.
    assert!(licensed(vec![
        ("os_machine_id", OS_MACHINE_ID),
        ("dmi_product_uuid", DMI_PRODUCT_UUID),
        ("dmi_board_serial", DMI_BOARD_SERIAL),
        ("system_volume_id", SYSTEM_VOLUME_ID),
    ]));

    // Clean reinstall that keeps the volume: the OS id changes, the firmware
    // and the volume still match, so two of three facts hold.
    assert!(licensed(vec![
        ("os_machine_id", "ffffffffffffffffffffffffffffffff"),
        ("dmi_product_uuid", DMI_PRODUCT_UUID),
        ("dmi_board_serial", DMI_BOARD_SERIAL),
        ("system_volume_id", SYSTEM_VOLUME_ID),
    ]));

    // A new mainboard: the firmware fact is gone, the OS and the volume hold.
    assert!(licensed(vec![
        ("os_machine_id", OS_MACHINE_ID),
        ("dmi_product_uuid", "BBBBBBBB-1111-2222-3333-444444444444"),
        ("dmi_board_serial", "ZZZZ9999"),
        ("system_volume_id", SYSTEM_VOLUME_ID),
    ]));

    // A full wipe and reinstall loses the OS id and the volume id, so only the
    // firmware fact survives: refused. This is the cost the buyer copy states.
    assert!(!licensed(vec![
        ("os_machine_id", "ffffffffffffffffffffffffffffffff"),
        ("dmi_product_uuid", DMI_PRODUCT_UUID),
        ("dmi_board_serial", DMI_BOARD_SERIAL),
        ("system_volume_id", "00000000-0000-0000-0000-00000000000f"),
    ]));

    // A batch sibling: the firmware pair is identical, which is exactly why the
    // pair counts as one fact. One fact is not enough.
    let sibling = parse_code(
        &code_from_raw([
            ("os_machine_id", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("dmi_product_uuid", DMI_PRODUCT_UUID),
            ("dmi_board_serial", DMI_BOARD_SERIAL),
            ("system_volume_id", "99999999-8888-7777-6666-555555555555"),
        ])
        .expect("sibling code"),
    )
    .expect("parses");
    assert_eq!(stored.matched(&sibling), 1, "the firmware fact alone");
    assert!(stored.matched(&sibling) < stored.threshold());

    // Another computer entirely: nothing matches.
    let other = parse_code(
        &code_from_raw([
            ("os_machine_id", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("dmi_product_uuid", "BBBBBBBB-1111-2222-3333-444444444444"),
            ("dmi_board_serial", "ZZZZ9999"),
            ("system_volume_id", "99999999-8888-7777-6666-555555555555"),
        ])
        .expect("other code"),
    )
    .expect("parses");
    assert_eq!(stored.matched(&other), 0);
    assert!(stored.matched(&other) < stored.threshold());
}

#[test]
fn this_machine_offers_a_code_of_its_own() {
    let code = machine_code().expect("this machine offers at least one component");
    let parsed = parse_code(&code).expect("what we print, we can read");
    assert_eq!(parsed.code().expect("re-encodes"), code);
    assert!(code.starts_with("UPRO1-01"));
}
